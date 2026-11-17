//! HTTP clients for the external systems Cicada talks to:
//! Vault / OpenBao, OpenStack (Keystone + Barbican), the OVHcloud
//! KMS, and other Cicada Cores. The encryption-key, secret
//! mapping and filesystem sync subsystems build on these, so the
//! clients (and the credential source types they share) live below
//! all of them.

use std::hash::Hash;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;

use mogh_encryption::Zeroizing;
use mogh_error::AddStatusCodeError as _;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub mod barbican;
pub mod cicada;
pub mod git;
pub mod okms;
pub mod vault;

/// A credential for an external system (Vault token / AppRole
/// secret id, Keystone application credential secret, OVH bearer
/// token): the path of a file on the Core host, read on use, or a
/// value held inline (decrypted from the database, or supplied
/// directly when testing a candidate config).
///
/// Values are [SecretString]s: wiped when dropped, redacted by
/// `Debug`, read through `expose_secret` at the call that sends
/// them.
pub enum ProviderCredential {
  /// A credential file on the Core host (`token_path`), read on use.
  File(String),
  /// The decrypted inline credential.
  Inline(SecretString),
  /// The workload identity token file on the Core host
  /// (`jwt_path`), read on use: no credential, a JWT the platform
  /// issues and rotates, which the provider's client logs in with
  /// (a Vault JWT login, a Cicada token exchange, Keystone's
  /// federated login).
  Jwt(String),
}

impl ProviderCredential {
  /// Whether this is a workload identity token rather than a
  /// credential.
  pub fn is_jwt(&self) -> bool {
    matches!(self, Self::Jwt(_))
  }

  /// The credential value: the inline value, or the trimmed
  /// contents of the file (a credential file or the workload
  /// identity token file).
  pub async fn value(
    &self,
  ) -> mogh_error::anyhow::Result<SecretString> {
    match self {
      Self::Inline(value) => Ok(SecretString::from(
        value.expose_secret().trim().to_string(),
      )),
      Self::Jwt(path) => {
        let contents = Zeroizing::new(
          tokio::fs::read_to_string(path).await.context(
            "Failed to read the workload identity token file",
          )?,
        );
        Ok(SecretString::from(contents.trim().to_string()))
      }
      Self::File(path) => {
        let contents = Zeroizing::new(
          tokio::fs::read_to_string(path)
            .await
            .context("Failed to read provider credential file")?,
        );
        Ok(SecretString::from(contents.trim().to_string()))
      }
    }
  }
}

/// The decrypted inline credential of a provider, stored
/// JSON-serialized in the provider's credential envelope. Each
/// kind uses the parts it needs. The parts are [SecretString]s
/// (wiped on drop, redacted by `Debug`); serializing exposes them
/// only into the buffer that is encrypted right after.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyCredential {
  /// OvhKms bearer token / Vault token (or AppRole secret id) /
  /// Barbican application credential secret.
  #[serde(default)]
  pub token: Option<SecretString>,
  /// OvhKms mTLS access certificate PEM, with its private key
  /// appended.
  #[serde(default)]
  pub certificate: Option<SecretString>,
}

impl Serialize for KeyCredential {
  fn serialize<S: serde::Serializer>(
    &self,
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let mut fields =
      serializer.serialize_struct("KeyCredential", 2)?;
    if let Some(token) = &self.token {
      fields.serialize_field("token", token.expose_secret())?;
    }
    if let Some(certificate) = &self.certificate {
      fields.serialize_field(
        "certificate",
        certificate.expose_secret(),
      )?;
    }
    fields.end()
  }
}

/// A provider's token-shaped credential source: the decrypted
/// inline token, the `token_path` file on the Core host, or its
/// workload identity token file (`jwt_path`).
pub fn provider_token(
  provider: &cicada_client::entities::provider::ProviderRecord,
  credential: Option<KeyCredential>,
) -> mogh_error::anyhow::Result<ProviderCredential> {
  if let Some(jwt_path) = &provider.jwt_path {
    return Ok(ProviderCredential::Jwt(jwt_path.clone()));
  }
  match credential.and_then(|c| c.token) {
    Some(token) => Ok(ProviderCredential::Inline(token)),
    None => provider
      .token_path
      .clone()
      .map(ProviderCredential::File)
      .with_context(|| {
        format!(
          "Provider '{}' has no credential (neither an inline credential nor 'token_path' nor 'jwt_path' is set)",
          provider.name
        )
      }),
  }
}

/// Bounds on one synced tree walk (a git tree, a filesystem of
/// another Cicada Core), so a huge, deep or hostile tree can exhaust
/// neither memory nor the walking thread's stack: the entries
/// walked, how deep folders nest, and the bytes the paths add up to
/// (a deep tree's paths grow quadratically).
pub(crate) const MAX_WALK_NODES: usize = 100_000;
pub(crate) const MAX_WALK_DEPTH: usize = 256;
pub(crate) const MAX_WALK_PATH_BYTES: usize = 256 << 20;

/// The longest a minted token is reused for, whatever lease the
/// remote answers with: Vault's default `max_lease_ttl` (768h). The
/// lease is the remote's answer (Vault's `lease_duration` is any
/// u64), and a lease too long for the clock must not panic the
/// request adding it; a longer one only means a fresh login sooner
/// than needed.
pub(crate) const MAX_TOKEN_LEASE: Duration =
  Duration::from_secs(32 * 24 * 60 * 60);

/// A token minted for an external system (a Vault AppRole login, a
/// remote Cicada api token), and until when it is reused: None for
/// a token without a lease (dropped only when the remote refuses
/// it, or its provider is written).
pub(crate) struct CachedToken {
  pub token: SecretString,
  pub expires_at: Option<Instant>,
  /// When it was minted (see [TokenCache::drop_token_unless_fresh]).
  pub minted_at: Instant,
  /// Whether the remote ends the token after a number of uses (a
  /// Vault role's `token_num_uses`): its refusal can be the end of
  /// its uses at any age, so it is never taken for a policy answer
  /// (see [TokenCache::drop_token_unless_fresh]).
  pub use_limited: bool,
}

impl CachedToken {
  /// A token reused until 90% of its lease has passed, so a call is
  /// never attempted with one about to expire. A zero lease means
  /// none: reused until refused. The lease is capped at
  /// [MAX_TOKEN_LEASE] before it meets the clock.
  pub(crate) fn leased(token: SecretString, lease: Duration) -> Self {
    let lease = lease.min(MAX_TOKEN_LEASE);
    let minted_at = Instant::now();
    CachedToken {
      token,
      expires_at: (!lease.is_zero())
        .then(|| minted_at.checked_add(lease.mul_f64(0.9)))
        .flatten(),
      minted_at,
      use_limited: false,
    }
  }

  /// The token marked as one the remote ends after a number of uses
  /// (see `use_limited`), when `use_limited` holds.
  pub(crate) fn with_use_limit(mut self, use_limited: bool) -> Self {
    self.use_limited = use_limited;
    self
  }

  fn valid(&self) -> bool {
    self.expires_at.is_none_or(|at| Instant::now() < at)
  }
}

/// One key's cached token, locked around its mint.
pub(crate) type TokenSlot =
  Arc<tokio::sync::Mutex<Option<CachedToken>>>;

/// Minted tokens shared by the clients of one key — the provider
/// plus whatever the token is bound to (the endpoint it was minted
/// at, the credential or role), so a client built from a record read
/// before an endpoint move never hands its token to the new
/// endpoint. Each key's slot is locked around the mint, so N
/// concurrent misses mint one token, and a token the remote refused
/// is dropped compare-and-clear: a newer one another call minted
/// meanwhile stays.
pub(crate) struct TokenCache<K> {
  slots: LazyLock<DashMap<K, TokenSlot>>,
}

impl<K: Eq + Hash + Clone> TokenCache<K> {
  pub(crate) const fn new() -> Self {
    TokenCache {
      slots: LazyLock::new(DashMap::new),
    }
  }

  /// The key's slot, created empty on first use. The map's shard
  /// guard drops at the end of the statement: only the slot's own
  /// lock is ever held across a mint.
  pub(crate) fn slot(&self, key: &K) -> TokenSlot {
    self.slots.entry(key.clone()).or_default().clone()
  }

  /// The key's cached token while it is valid, else the one `mint`
  /// makes, cached. `mint` runs under the slot's lock: concurrent
  /// misses wait for it and take its token.
  pub(crate) async fn get_or_mint<Fut>(
    &self,
    key: &K,
    mint: impl FnOnce() -> Fut,
  ) -> mogh_error::anyhow::Result<SecretString>
  where
    Fut: Future<Output = mogh_error::anyhow::Result<CachedToken>>,
  {
    let slot = self.slot(key);
    let mut cached = slot.lock().await;
    if let Some(token) = cached.as_ref()
      && token.valid()
    {
      return Ok(token.token.clone());
    }
    let minted = mint().await?;
    let token = minted.token.clone();
    *cached = Some(minted);
    Ok(token)
  }

  /// Drop `token` from the key's slot if it is the one cached there
  /// (compare and clear).
  pub(crate) async fn drop_token(&self, key: &K, token: &str) {
    let Some(slot) = self.slots.get(key).map(|slot| slot.clone())
    else {
      return;
    };
    let mut cached = slot.lock().await;
    if cached
      .as_ref()
      .is_some_and(|cached| cached.token.expose_secret() == token)
    {
      *cached = None;
    }
  }

  /// [TokenCache::drop_token] for a refusal that may be the remote's
  /// policy as well as the token's end (Vault answers both with
  /// 403): the cached token is kept while it was minted less than
  /// `fresh_for` ago, since a token refused moments after its login
  /// is refused by policy, and a new login would be refused the same
  /// (one more token and, for an AppRole, one more use of its secret
  /// id per call). A use limited token is the exception: its uses can
  /// run out within any time (the token is shared by every call of
  /// the provider), so its refusal drops it whatever its age, and the
  /// retry logs in again. Whether a retry can get another token:
  /// false only when the refused token is the cached one, still
  /// fresh and not use limited.
  pub(crate) async fn drop_token_unless_fresh(
    &self,
    key: &K,
    token: &str,
    fresh_for: Duration,
  ) -> bool {
    let Some(slot) = self.slots.get(key).map(|slot| slot.clone())
    else {
      return true;
    };
    let mut cached = slot.lock().await;
    match cached.as_ref() {
      Some(current) if current.token.expose_secret() == token => {
        if !current.use_limited
          && current.minted_at.elapsed() < fresh_for
        {
          return false;
        }
        *cached = None;
        true
      }
      // Another token was minted meanwhile (or none is cached).
      _ => true,
    }
  }

  /// Keep only the slots whose key `keep` holds on to (eg. drop a
  /// provider's slots on its writes).
  pub(crate) fn retain(&self, mut keep: impl FnMut(&K) -> bool) {
    self.slots.retain(|key, _| keep(key));
  }

  #[cfg(test)]
  pub(crate) fn any(
    &self,
    mut matches: impl FnMut(&K) -> bool,
  ) -> bool {
    self.slots.iter().any(|entry| matches(entry.key()))
  }
}

/// Concurrent per-name remote calls of one Path mode batch, so a
/// file referencing hundreds of names does not open hundreds of
/// connections to the store at once.
pub(crate) const FAN_OUT: usize = 8;

/// The client builder shared by the external system clients, for
/// clients needing extra configuration (eg. an mTLS identity).
/// Redirects are followed within the origin of the request only
/// ([same_origin_redirects]).
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
  reqwest::Client::builder()
    .timeout(Duration::from_secs(30))
    .redirect(same_origin_redirects())
}

/// How many redirects one request follows, all within its origin.
pub(crate) const MAX_REDIRECTS: usize = 3;

/// The redirect policy of the external system clients (Vault,
/// Barbican, Keystone, OVH KMS): a redirect is followed only when
/// it stays at the origin the request went to (same scheme, host
/// and port), at most [MAX_REDIRECTS] of them. reqwest strips only
/// the standard auth headers on a cross-host hop, so the Vault /
/// Keystone token headers would ride along to wherever a redirect
/// to another origin points (with the AppRole secret id or the
/// application credential secret in a re-sent 307 body, and the
/// mTLS identity presented to that host): such a redirect is not
/// followed, its 3xx answer an error asking for the endpoint's
/// final address instead ([ensure_success]). A Vault HA standby
/// answering 307 with the active node on another host is one.
fn same_origin_redirects() -> reqwest::redirect::Policy {
  reqwest::redirect::Policy::custom(|attempt| {
    let within = attempt
      .previous()
      .first()
      .is_some_and(|origin| same_origin(origin, attempt.url()));
    if !within {
      attempt.stop()
    } else if attempt.previous().len() > MAX_REDIRECTS {
      attempt.error(format!(
        "more than {MAX_REDIRECTS} redirects in a row"
      ))
    } else {
      attempt.follow()
    }
  })
}

/// Whether two urls share their origin: scheme, host and port (the
/// scheme's default when left out).
fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
  a.scheme() == b.scheme()
    && a.host() == b.host()
    && a.port_or_known_default() == b.port_or_known_default()
}

/// The reqwest client shared by the external system clients:
/// built once per process (the TLS root store is loaded on
/// build, and a shared client pools connections), handed out as
/// a cheap clone. Clients needing extra configuration build their
/// own from [http_client_builder].
pub(crate) fn http_client(
  what: &str,
) -> mogh_error::anyhow::Result<reqwest::Client> {
  static HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
  if let Some(client) = HTTP_CLIENT.get() {
    return Ok(client.clone());
  }
  let client = http_client_builder()
    .build()
    .with_context(|| format!("Failed to build {what} http client"))?;
  // A concurrent first build loses the race: its client is
  // dropped in favor of the stored one.
  Ok(HTTP_CLIENT.get_or_init(|| client).clone())
}

/// Send the request. A transport error (unreachable, refused,
/// timed out) comes back as "Failed to reach {remote}" without the
/// url: the endpoint is connection config (redacted from reads
/// without `provider:read`), the path names the mapping's location
/// and the secret, and these errors reach every reader of an
/// interpolated file, the audit log and the logs.
pub(crate) async fn send_request(
  request: reqwest::RequestBuilder,
  remote: &str,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  request.send().await.map_err(|e| {
    mogh_error::anyhow::Error::from(e.without_url())
      .context(format!("Failed to reach {remote}"))
  })
}

/// One url path segment made of a name or id, percent-encoded: the
/// url crate's own path segment set — controls (TAB / LF / CR would
/// otherwise be dropped by the url parser), space, `"`, `#`, `<`,
/// `>`, `?`, `` ` ``, `{`, `}`, `/`, `%`, `\` — and every non-ASCII
/// byte. What a plain name holds is encoded exactly as the url
/// parser encodes it, so its url does not change.
fn encode_path_segment(segment: &str) -> String {
  use std::fmt::Write as _;
  let mut encoded = String::with_capacity(segment.len());
  for byte in segment.bytes() {
    if byte.is_ascii_control()
      || !byte.is_ascii()
      || matches!(
        byte,
        b' '
          | b'"'
          | b'#'
          | b'<'
          | b'>'
          | b'?'
          | b'`'
          | b'{'
          | b'}'
          | b'/'
          | b'%'
          | b'\\'
      )
    {
      let _ = write!(encoded, "%{byte:02X}");
    } else {
      encoded.push(char::from(byte));
    }
  }
  encoded
}

/// `base` — an endpoint plus a fixed path, the provider's own
/// config — with `segments` appended, each percent-encoded as one
/// path segment (see [encode_path_segment]): a name or id taken
/// from a template, a request or a remote can never add a
/// separator, open a query / fragment or vanish on the way out.
/// Empty and dot segments ("." / ".."), which the url parser would
/// drop or resolve, are refused, and the parsed url must keep the
/// path exactly as built. The segments are never echoed: they may
/// be anything.
pub(crate) fn url_with_segments<'a>(
  base: &str,
  segments: impl IntoIterator<Item = &'a str>,
) -> mogh_error::anyhow::Result<reqwest::Url> {
  let mut url =
    reqwest::Url::parse(base).context("Invalid endpoint url")?;
  let mut path = url.path().to_string();
  for segment in segments {
    if segment.is_empty() || segment == "." || segment == ".." {
      return Err(anyhow!(
        "Invalid url path segment: empty, '.' or '..'"
      ));
    }
    if !path.ends_with('/') {
      path.push('/');
    }
    path.push_str(&encode_path_segment(segment));
  }
  url.set_path(&path);
  if url.path() != path {
    return Err(anyhow!(
      "Invalid url path segment: the url parser changes it"
    ));
  }
  Ok(url)
}

/// How much of a remote error body is read and echoed into an
/// error string. A failed key load is cached for the key cache's
/// `FAILURE_TTL` (`crate::encryption::keys`), an interpolation error
/// reaches the reader and the audit log, and the Test* requests
/// return them. An endpoint answering with megabytes must not be
/// read, nor stored.
const MAX_ERROR_BODY_BYTES: usize = 1024;

/// Caps on what the Vault / Barbican / Keystone / OVH KMS clients
/// read of a successful answer (the remote Cicada client keeps its
/// own, see [cicada]): a secret's data, a payload or a listing
/// page, and a small answer (a login, a stored secret's ref, a data
/// key). An answer over its cap is refused, see [read_capped].
pub(crate) const PAYLOAD_CAP: usize = 16 << 20;
pub(crate) const SMALL_ANSWER_CAP: usize = 64 << 10;

/// Read the body, refusing one over `cap` (by its declared length,
/// else as it streams in). `transport_error` maps a failed read.
/// Wiped on drop: answers carry secrets. A body arriving without a
/// length (chunked, as Go's net/http sends anything past its 4 KB
/// buffer) is grown by hand ([grow_wiped]): `Vec`'s own growth would
/// free every smaller buffer unwiped, each a copy of the answer so
/// far.
pub(crate) async fn read_capped(
  mut response: reqwest::Response,
  cap: usize,
  transport_error: fn(reqwest::Error) -> mogh_error::anyhow::Error,
) -> mogh_error::anyhow::Result<Zeroizing<Vec<u8>>> {
  let too_large = || anyhow!("The response exceeds {cap} bytes");
  if let Some(length) = response.content_length()
    && length > cap as u64
  {
    return Err(too_large());
  }
  let mut body = Zeroizing::new(Vec::with_capacity(
    response
      .content_length()
      .map(|length| length as usize)
      .unwrap_or_default(),
  ));
  while let Some(chunk) =
    response.chunk().await.map_err(transport_error)?
  {
    let needed = body.len() + chunk.len();
    if needed > cap {
      return Err(too_large());
    }
    grow_wiped(&mut body, needed, cap);
    body.extend_from_slice(&chunk);
  }
  Ok(body)
}

/// Makes room for `needed` bytes in `buffer` without `Vec`'s
/// growth, which frees the smaller buffer unwiped: past its
/// capacity, the contents move to a new buffer twice as large (at
/// most `cap`, at least `needed`), and the old one is dropped,
/// wiped.
fn grow_wiped(
  buffer: &mut Zeroizing<Vec<u8>>,
  needed: usize,
  cap: usize,
) {
  if needed <= buffer.capacity() {
    return;
  }
  let capacity = buffer.capacity().saturating_mul(2).min(cap);
  let mut grown =
    Zeroizing::new(Vec::with_capacity(capacity.max(needed)));
  grown.extend_from_slice(buffer);
  *buffer = grown;
}

/// A failed body read, without the url: the endpoint is connection
/// config, and these errors reach readers without `provider:read`.
fn body_error(e: reqwest::Error) -> mogh_error::anyhow::Error {
  mogh_error::anyhow::Error::from(e.without_url())
    .context("Failed to read the response")
}

/// One JSON call: send the request ([send_request], `remote` names
/// the endpoint in a transport error), check the answer
/// ([ensure_success], `failed` names the call), then read it up to
/// `cap` and parse it ([read_json], `parse` names the answer).
pub(crate) async fn send_json<T: DeserializeOwned>(
  request: reqwest::RequestBuilder,
  remote: &str,
  failed: &str,
  parse: &'static str,
  cap: usize,
) -> mogh_error::anyhow::Result<T> {
  let response = send_request(request, remote).await?;
  let response = ensure_success(response, failed).await?;
  read_json(response, cap, parse).await
}

/// The JSON answer of a lookup: None on a 404 (nothing there), else
/// checked ([ensure_success], `failed` names the call), read up to
/// `cap` and parsed ([read_json], `parse` names the answer).
pub(crate) async fn found_json<T: DeserializeOwned>(
  response: reqwest::Response,
  failed: &str,
  parse: &'static str,
  cap: usize,
) -> mogh_error::anyhow::Result<Option<T>> {
  if response.status() == reqwest::StatusCode::NOT_FOUND {
    return Ok(None);
  }
  let response = ensure_success(response, failed).await?;
  read_json(response, cap, parse).await.map(Some)
}

/// The JSON answer, read up to `cap` ([read_capped]) and parsed.
/// `context` names what failed to parse.
pub(crate) async fn read_json<T: DeserializeOwned>(
  response: reqwest::Response,
  cap: usize,
  context: &'static str,
) -> mogh_error::anyhow::Result<T> {
  let bytes = read_capped(response, cap, body_error).await?;
  serde_json::from_slice(&bytes)
    .map_err(json_error)
    .context(context)
}

/// A JSON parse error of a remote answer or a decrypted payload, as
/// it may be echoed. Syntax errors keep serde's message (it never
/// quotes the input), and so does a missing field (it names only
/// the expected field). Any other data error is named by its
/// position only: serde quotes the offending value
/// (`invalid type: string "..."`), which may be secret material, eg.
/// a secret's value in a KV v1 answer read as KV v2.
pub(crate) fn json_error(
  e: serde_json::Error,
) -> mogh_error::anyhow::Error {
  if e.is_data() && !e.to_string().starts_with("missing field `") {
    return anyhow!(
      "the JSON is not of the expected shape at line {} column {}",
      e.line(),
      e.column()
    );
  }
  mogh_error::anyhow::Error::from(e)
}

/// The text answer (a secret payload), read up to `cap`
/// ([read_capped]), decoded lossily like `reqwest`'s own `text()`.
pub(crate) async fn read_text(
  response: reqwest::Response,
  cap: usize,
) -> mogh_error::anyhow::Result<Zeroizing<String>> {
  let bytes = read_capped(response, cap, body_error).await?;
  Ok(Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()))
}

/// `text` as it goes into an error string or a status column: at
/// most `max` bytes, cut on a character boundary and marked as cut
/// (the marker comes on top).
pub(crate) fn truncate(mut text: String, max: usize) -> String {
  if text.len() <= max {
    return text;
  }
  let end = (0..=max)
    .rev()
    .find(|at| text.is_char_boundary(*at))
    .unwrap_or_default();
  text.truncate(end);
  text.push_str("... (truncated)");
  text
}

/// Bail with `"{what} | {status} | {body}"` unless the response
/// succeeded: the error shape shared by every external call. Only
/// the start of the body is read, and echoed capped, see
/// [error_body]. A redirect the clients did not follow (one to
/// another origin, see [same_origin_redirects]) asks for the
/// endpoint's final address instead.
pub(crate) async fn ensure_success(
  response: reqwest::Response,
  what: &str,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  let status = response.status();
  if status.is_redirection() {
    return Err(anyhow!(
      "{what} | {status} | the endpoint answered a redirect, which \
      is not followed: only a redirect within the endpoint's own \
      origin (scheme, host and port) is, since another would carry \
      the credential along. Configure the final address as the \
      endpoint"
    ));
  }
  if !status.is_success() {
    let body = error_body(response).await;
    // Only a Cicada Core answers 508: the Cicada provider chain's
    // loop guard, somewhere past the remote (see
    // [cicada::hops_layer]). Typed, so a chain through a Core's
    // Vault compatible API fails the way one through its native
    // api does, and is never cached as the remote's failure.
    if status == reqwest::StatusCode::LOOP_DETECTED {
      return Err(
        mogh_error::anyhow::Error::from(cicada::HopLimit::Remote)
          .context(format!("{what} | {status} | {body}")),
      );
    }
    return Err(anyhow!("{what} | {status} | {body}"));
  }
  Ok(response)
}

/// The start of an error answer as it is echoed: read only until
/// it is longer than [MAX_ERROR_BODY_BYTES] (the rest is never
/// read), decoded lossily, then cut to it by [truncate].
async fn error_body(mut response: reqwest::Response) -> String {
  let mut body = Vec::new();
  while body.len() <= MAX_ERROR_BODY_BYTES {
    match response.chunk().await {
      Ok(Some(chunk)) => body.extend_from_slice(&chunk),
      _ => break,
    }
  }
  // A few bytes past the cap: enough for truncate to see the body
  // was longer, whatever character the cut falls in.
  body.truncate(MAX_ERROR_BODY_BYTES + 4);
  escape_control(truncate(
    String::from_utf8_lossy(&body).into_owned(),
    MAX_ERROR_BODY_BYTES,
  ))
}

/// The text with control characters escaped (`\n`, `\u{1b}`, ...):
/// an error body is the remote's to choose, these errors are
/// logged (every poll sync failure is), and a raw line break in a
/// log line would forge log lines.
pub(crate) fn escape_control(text: String) -> String {
  if !text.chars().any(char::is_control) {
    return text;
  }
  let mut escaped = String::with_capacity(text.len() + 8);
  for c in text.chars() {
    if c.is_control() {
      escaped.extend(c.escape_debug());
    } else {
      escaped.push(c);
    }
  }
  escaped
}

/// Provider endpoints never
/// carry URL userinfo: `https://<token>@github.com` is not a
/// supported credential path (credentials live in the provider's
/// `credential` / `token_path`), and an endpoint is guarded far
/// more loosely than a credential — it reaches every client that
/// can read a filesystem sourced from the provider (as `link`),
/// and rides along in connection error messages. 400 rather than
/// a quietly published token.
pub fn ensure_endpoint_no_userinfo(
  endpoint: &str,
) -> mogh_error::Result<()> {
  if endpoint_has_userinfo(endpoint) {
    return Err(
      anyhow!(
        "Endpoints must not carry credentials \
        (`scheme://user:password@host`). Use 'credential' / \
        'token_path' for the credential."
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// A url of a trusted issuer or login provider (issuer, JWKS,
/// OIDC provider / redirect host) never carries URL userinfo
/// either: a key set and a discovery document are public by
/// design, so there is no credential to hold for them, and a
/// userinfo credential would rest in the configuration as
/// plaintext, go out as an `Authorization: Basic` header, and ride
/// along in fetch errors. `field` names the url in the 400; the
/// url itself is never echoed, it carries the credential.
pub fn ensure_url_no_userinfo(
  field: &str,
  url: &str,
) -> mogh_error::Result<()> {
  if endpoint_has_userinfo(url) {
    return Err(
      anyhow!(
        "'{field}' must not carry credentials \
        (`scheme://user:password@host`)"
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Whether the endpoint's authority carries userinfo. Only the
/// authority counts: an `@` after it belongs to the path or query
/// (`https://host/users/me@example.com`), and a string without a
/// scheme has no authority at all. What the http client makes of
/// it counts too: it reads `http:user:password@host` (no `//`) as
/// that host with credentials.
fn endpoint_has_userinfo(endpoint: &str) -> bool {
  let in_authority =
    endpoint.split_once("://").is_some_and(|(_, rest)| {
      rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .contains('@')
    });
  in_authority
    || reqwest::Url::parse(endpoint).is_ok_and(|url| {
      !url.username().is_empty() || url.password().is_some()
    })
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The certificates of Periphery's TLS tests (its `tests/tls`):
  /// two unrelated roots, A and B, and a server certificate for
  /// `127.0.0.1` B issued, with its key (kept without its armor).
  mod tls {
    pub const ROOT_A: &str =
      include_str!("../../../periphery/src/tests/tls/root_a.pem");
    pub const ROOT_B: &str =
      include_str!("../../../periphery/src/tests/tls/root_b.pem");
    const LEAF_B: &str =
      include_str!("../../../periphery/src/tests/tls/leaf_b.pem");
    const LEAF_B_KEY: &str = include_str!(
      "../../../periphery/src/tests/tls/leaf_b.key.base64"
    );

    /// Serves `https://127.0.0.1:<port>` with the certificate B
    /// issued, answering each request 204, on a thread of its own
    /// for the rest of the process.
    pub fn serve() -> String {
      use std::{
        io::{Read as _, Write as _},
        sync::Arc,
      };

      use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, pem::PemObject as _,
      };
      let certificate =
        CertificateDer::from_pem_slice(LEAF_B.as_bytes()).unwrap();
      let key = format!(
        "-----BEGIN {0}-----\n{1}\n-----END {0}-----\n",
        "PRIVATE KEY",
        LEAF_B_KEY.trim(),
      );
      let key =
        PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
      let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
          rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap(),
      );
      let listener =
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
      let address =
        format!("https://{}", listener.local_addr().unwrap());
      std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
          let Ok(connection) =
            rustls::ServerConnection::new(config.clone())
          else {
            continue;
          };
          let mut stream = rustls::StreamOwned::new(connection, tcp);
          // The request head, then the answer. A client refusing
          // the certificate ends the handshake here instead.
          let mut head = Vec::new();
          let mut byte = [0u8];
          while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
              Ok(1) => head.push(byte[0]),
              _ => break,
            }
          }
          let _ = stream.write_all(
            b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n",
          );
          stream.conn.send_close_notify();
          let _ = stream.flush();
        }
      });
      address
    }
  }

  /// What tells [ssl_cert_dir_child] started by
  /// [clients_trust_a_root_under_ssl_cert_dir] apart from a plain
  /// `--ignored` run, and what it must find: `reached` or `refused`.
  const SSL_CERT_DIR_CHILD: &str = "CICADA_TEST_SSL_CERT_DIR_CHILD";

  /// The images point `SSL_CERT_FILE` at the system bundle and
  /// `SSL_CERT_DIR` at `/usr/local/share/ca-certificates`, where an
  /// operator mounts a private root (a Vault, an OIDC issuer behind
  /// their own CA). The outbound clients ([http_client_builder]:
  /// every provider, the remote Cicada, the KMS) trust a root found
  /// there besides the bundle: with root B in the directory (an
  /// unrelated root A as the bundle) a server B vouches for is
  /// reached, without the directory it is refused. reqwest's
  /// platform verifier reads both variables from the environment,
  /// which one test cannot change for the tests next to it: each
  /// side runs in a child process, the test binary again.
  #[test]
  fn clients_trust_a_root_under_ssl_cert_dir() {
    for with_dir in [true, false] {
      let dir = std::env::temp_dir().join(format!(
        "cicada-core-ssl-cert-dir-{}-{with_dir}",
        std::process::id()
      ));
      let _ = std::fs::remove_dir_all(&dir);
      let custom_cas = dir.join("ca-certificates");
      std::fs::create_dir_all(&custom_cas).unwrap();
      let bundle = dir.join("ca-certificates.crt");
      std::fs::write(&bundle, tls::ROOT_A).unwrap();
      std::fs::write(custom_cas.join("root_b.crt"), tls::ROOT_B)
        .unwrap();
      let child = format!(
        "{}::ssl_cert_dir_child",
        module_path!().split_once("::").unwrap().1
      );
      let mut command =
        std::process::Command::new(std::env::current_exe().unwrap());
      command
        .args([&child, "--exact", "--ignored", "--test-threads=1"])
        .env(
          SSL_CERT_DIR_CHILD,
          if with_dir { "reached" } else { "refused" },
        )
        .env("SSL_CERT_FILE", &bundle);
      if with_dir {
        command.env("SSL_CERT_DIR", &custom_cas);
      } else {
        command.env_remove("SSL_CERT_DIR");
      }
      let output = command.output().unwrap();
      let report = String::from_utf8_lossy(&output.stdout);
      let errors = String::from_utf8_lossy(&output.stderr);
      assert!(
        output.status.success(),
        "with_dir {with_dir}: {report}\n{errors}"
      );
      assert!(
        report.contains("1 passed"),
        "with_dir {with_dir}: {report}\n{errors}"
      );
      let _ = std::fs::remove_dir_all(&dir);
    }
  }

  /// See [clients_trust_a_root_under_ssl_cert_dir].
  #[tokio::test]
  #[ignore = "run by clients_trust_a_root_under_ssl_cert_dir"]
  async fn ssl_cert_dir_child() {
    let Ok(expected) = std::env::var(SSL_CERT_DIR_CHILD) else {
      return;
    };
    let _ =
      rustls::crypto::aws_lc_rs::default_provider().install_default();
    let address = tls::serve();
    let answer = http_client_builder()
      .build()
      .unwrap()
      .get(format!("{address}/"))
      .send()
      .await;
    match expected.as_str() {
      "reached" => {
        assert_eq!(answer.unwrap().status(), 204);
      }
      "refused" => {
        let error =
          answer.expect_err("a root only the directory holds");
        assert!(
          format!("{error:?}").contains("UnknownIssuer"),
          "{error:?}"
        );
      }
      other => panic!("{SSL_CERT_DIR_CHILD}={other}"),
    }
  }

  #[test]
  fn remote_error_bodies_are_capped() {
    let truncated_body = |body| truncate(body, MAX_ERROR_BODY_BYTES);
    assert_eq!(truncated_body(String::from("short")), "short");
    // Multi byte characters are never cut in half.
    let body = truncated_body("é".repeat(MAX_ERROR_BODY_BYTES));
    assert!(body.ends_with("... (truncated)"), "{body}");
    assert!(
      body.len() <= MAX_ERROR_BODY_BYTES + "... (truncated)".len(),
      "{}",
      body.len()
    );
    assert!(body.starts_with("éé"), "{body}");
  }

  #[test]
  fn leased_tokens_expire_early_and_unleased_never() {
    let token = || SecretString::from(String::from("t"));
    assert!(
      CachedToken::leased(token(), Duration::ZERO)
        .expires_at
        .is_none()
    );
    let at = CachedToken::leased(token(), Duration::from_secs(100))
      .expires_at
      .unwrap();
    let left = at.saturating_duration_since(Instant::now());
    assert!(left <= Duration::from_secs(90), "{left:?}");
    assert!(left > Duration::from_secs(85), "{left:?}");
  }

  /// The lease is the remote's answer: one too long to add to the
  /// clock (Vault's `lease_duration` is any u64) is capped at
  /// [MAX_TOKEN_LEASE], never a panic of the request minting it.
  #[test]
  fn absurd_leases_are_capped() {
    let token = || SecretString::from(String::from("t"));
    for lease in [
      Duration::from_secs(u64::MAX),
      Duration::MAX,
      MAX_TOKEN_LEASE * 2,
    ] {
      let at = CachedToken::leased(token(), lease)
        .expires_at
        .expect("a lease, capped");
      let left = at.saturating_duration_since(Instant::now());
      assert!(left <= MAX_TOKEN_LEASE.mul_f64(0.9), "{left:?}");
      assert!(left > MAX_TOKEN_LEASE.mul_f64(0.8), "{left:?}");
    }
  }

  /// Concurrent misses of one key mint once; a refused token is
  /// dropped only while it is the cached one.
  #[tokio::test]
  async fn token_caches_mint_once_and_drop_compare_and_clear() {
    static CACHE: TokenCache<&'static str> = TokenCache::new();
    let mints = std::sync::atomic::AtomicUsize::new(0);
    let mint = || async {
      tokio::time::sleep(Duration::from_millis(20)).await;
      let n = mints.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
      Ok(CachedToken::leased(
        SecretString::from(format!("t{n}")),
        Duration::from_secs(60),
      ))
    };
    let (a, b) = tokio::join!(
      CACHE.get_or_mint(&"k", mint),
      CACHE.get_or_mint(&"k", mint)
    );
    assert_eq!(a.unwrap().expose_secret(), "t0");
    assert_eq!(b.unwrap().expose_secret(), "t0");
    // A stale token leaves the cached one; the cached one goes.
    CACHE.drop_token(&"k", "stale").await;
    assert_eq!(
      CACHE.get_or_mint(&"k", mint).await.unwrap().expose_secret(),
      "t0"
    );
    CACHE.drop_token(&"k", "t0").await;
    assert_eq!(
      CACHE.get_or_mint(&"k", mint).await.unwrap().expose_secret(),
      "t1"
    );
    CACHE.retain(|key| *key != "k");
    assert!(!CACHE.any(|key| *key == "k"));
  }

  /// Grown by hand, never by `Vec` (which would leave the smaller
  /// buffers behind unwiped): twice the capacity, within the cap,
  /// at least what is needed, the contents kept.
  #[test]
  fn buffers_grow_into_new_wiped_buffers() {
    let mut buffer = Zeroizing::new(Vec::with_capacity(4));
    buffer.extend_from_slice(b"abcd");
    let before = buffer.as_ptr();
    grow_wiped(&mut buffer, 4, 64);
    assert_eq!(buffer.as_ptr(), before, "room left: no move");
    grow_wiped(&mut buffer, 5, 64);
    assert_eq!(buffer.capacity(), 8);
    assert_eq!(buffer.as_slice(), b"abcd");
    grow_wiped(&mut buffer, 40, 64);
    assert_eq!(buffer.capacity(), 40);
    grow_wiped(&mut buffer, 41, 64);
    assert_eq!(buffer.capacity(), 64, "never past the cap");
    let mut empty = Zeroizing::new(Vec::new());
    grow_wiped(&mut empty, 3, 64);
    assert!(empty.capacity() >= 3);
  }

  /// A chunked answer (no content length) is read whole across
  /// the hand-made growth, and refused past the cap.
  #[tokio::test]
  async fn chunked_answers_are_read_whole_within_the_cap() {
    use crate::db::tests::cicada_mock::MockCore;
    let mock = MockCore::start().await;
    let client = http_client("test").unwrap();
    let url = format!("{}/chunked", mock.endpoint());
    mock.script_stream("/chunked", 1000, 300);
    let response = client.get(&url).send().await.unwrap();
    assert!(response.content_length().is_none());
    let body =
      read_capped(response, 300_000, body_error).await.unwrap();
    assert_eq!(body.len(), 300_000);
    assert!(body.iter().all(|byte| *byte == b'x'));
    assert!(body.capacity() <= 300_000);
    mock.script_stream("/chunked", 1000, 301);
    let response = client.get(&url).send().await.unwrap();
    let error = read_capped(response, 300_000, body_error)
      .await
      .unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");
  }

  #[test]
  fn json_errors_never_quote_values() {
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Answer {
      data: std::collections::HashMap<String, String>,
      version: u64,
    }
    let error = |json: &str| {
      format!(
        "{:#}",
        json_error(serde_json::from_str::<Answer>(json).unwrap_err())
      )
    };
    for json in [
      r#"{"data": "supersecretvalue", "version": 1}"#,
      r#"{"data": {"A": 5}, "version": "supersecretvalue"}"#,
      r#""supersecretvalue""#,
      r#"["supersecretvalue"]"#,
    ] {
      let error = error(json);
      assert!(!error.contains("supersecretvalue"), "{error}");
      assert!(error.contains("expected shape at line 1"), "{error}");
    }
    // Syntax errors and missing fields keep serde's message.
    assert!(error(r#"{"data": {}"#).contains("EOF while parsing"));
    assert!(error("not json").contains("expected ident"));
    assert!(
      error(r#"{"data": {}}"#).contains("missing field `version`")
    );
  }

  /// Each segment stays one segment under the base, whatever it
  /// holds: no separator, query, fragment, dropped character or
  /// dot segment gets through the url parser.
  #[test]
  fn url_segments_stay_under_the_base() {
    let base = "https://vault.example.com:8200/v1/secret/data/team-a";
    let url = |segments: &[&str]| {
      url_with_segments(base, segments.iter().copied())
    };
    // Plain names come out exactly as the url parser would put them.
    for name in ["db-password", "a b", "pässword", "a+b=c@d:e"] {
      let built = url(&[name]).unwrap();
      let parsed =
        reqwest::Url::parse(&format!("{base}/{name}")).unwrap();
      assert_eq!(built, parsed, "{name:?}");
    }
    assert_eq!(
      url(&["ok", "sub"]).unwrap().path(),
      "/v1/secret/data/team-a/ok/sub"
    );
    // A base ending in '/' takes the segment without another one.
    assert_eq!(
      url_with_segments("https://v/v1/secret/data/", ["x"])
        .unwrap()
        .path(),
      "/v1/secret/data/x"
    );
    for segment in [
      "..\\team-b\\db-password",
      ".\t.",
      ".\n.",
      ".\r.",
      "%2e%2e",
      ".%2e",
      "a?list=true",
      "a#b",
      "a/../../b",
      "..\u{1}",
      " .. ",
    ] {
      let built = url(&[segment]).unwrap();
      let path = built.path();
      let tail = path
        .strip_prefix("/v1/secret/data/team-a/")
        .unwrap_or_else(|| panic!("{segment:?} -> {built}"));
      assert!(!tail.is_empty() && !tail.contains('/'), "{built}");
      assert_eq!(built.query(), None, "{segment:?}");
      assert_eq!(built.fragment(), None, "{segment:?}");
    }
    // Dot and empty segments would be resolved / dropped.
    for segment in ["..", ".", ""] {
      assert!(url(&[segment]).is_err(), "{segment:?}");
    }
    assert!(url(&["ok", "..", "x"]).is_err());
  }

  #[test]
  fn origins_are_scheme_host_and_port() {
    let url = |url: &str| reqwest::Url::parse(url).unwrap();
    for (a, b) in [
      ("https://vault.test/v1/a", "https://vault.test/v1/b?x=1"),
      ("https://vault.test/a", "https://vault.test:443/b"),
      ("http://vault.test:80/a", "http://vault.test/b"),
      ("https://VAULT.test/a", "https://vault.test/b"),
      ("http://127.0.0.1:8200/a", "http://127.0.0.1:8200/b"),
    ] {
      assert!(same_origin(&url(a), &url(b)), "{a} {b}");
    }
    for (a, b) in [
      ("http://vault.test/a", "https://vault.test/a"),
      ("https://vault.test/a", "https://vault.test:8200/a"),
      ("https://vault.test/a", "https://other.test/a"),
      ("https://vault.test/a", "https://sub.vault.test/a"),
      ("http://127.0.0.1:8200/a", "http://localhost:8200/a"),
    ] {
      assert!(!same_origin(&url(a), &url(b)), "{a} {b}");
    }
  }

  #[test]
  fn endpoints_carrying_userinfo_are_refused() {
    for endpoint in [
      "https://token@github.com",
      "https://user:password@vault.example.com:8200",
      "https://user@host/path",
      "ssh://git@github.com",
      "https://:password@host",
      // No `//`: parsed as the host with credentials all the same.
      "http:user:password@vault.example.com",
    ] {
      assert!(
        ensure_endpoint_no_userinfo(endpoint).is_err(),
        "{endpoint}"
      );
    }
    for endpoint in [
      "https://vault.example.com:8200",
      // An `@` outside the authority is path / query, not a
      // credential.
      "https://example.com/users/me@example.com",
      "https://example.com/?to=me@example.com",
      "file:///var/lib/cicada/repos",
      "vault.example.com:8200",
    ] {
      assert!(
        ensure_endpoint_no_userinfo(endpoint).is_ok(),
        "{endpoint}"
      );
    }
  }

  #[test]
  fn urls_carrying_userinfo_are_refused_without_echoing_them() {
    let err = ensure_url_no_userinfo(
      "keys",
      "http://user:hunter2@idp.example.com/jwks",
    )
    .unwrap_err();
    assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
    let message = format!("{:#}", err.error);
    assert!(message.contains("'keys'"), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
    assert!(
      ensure_url_no_userinfo(
        "issuer",
        "https://token.actions.githubusercontent.com"
      )
      .is_ok()
    );
    assert!(ensure_url_no_userinfo("redirect_host", "").is_ok());
    assert!(
      ensure_url_no_userinfo(
        "provider",
        "https:sso:pw@idp.example.com"
      )
      .is_err()
    );
  }
}
