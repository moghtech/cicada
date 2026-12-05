//! Client for another Cicada Core: the remote side of the `Cicada`
//! provider kind (secrets, filesystems and the KMS api).
//!
//! An async reqwest client of its own rather than `cicada_client`'s,
//! for the auth modes and the hardening below: requests are the
//! typed `cicada_client` read requests, posted to
//! `{endpoint}/read/{Variant}`; responses parse into small local
//! structs that tolerate fields a newer or older remote adds or
//! lacks.
//!
//! Auth follows the provider's `credential_id` (see [credential]):
//! api key mode exchanges the key for short-lived api tokens (the
//! secret only ever travels to `/write/CreateApiToken`), signing
//! key mode signs every request, for the host of the endpoint.
//!
//! Hardening: no redirects (reqwest would carry the credential
//! headers along), capped response reads, and errors that echo
//! only the remote's own error message (capped), never a url or an
//! arbitrary body — `last_error` and interpolation errors reach
//! readers without `provider:read`.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use axum::http::{HeaderValue, Method, StatusCode};
use cicada_client::api::read::{
  GetCoreInfo, GetEnvironmentSecrets, GetEnvironmentsFingerprint,
  GetFilesystem, GetNode, ListNodes, UnwrapKey, WrapKey,
};
use cicada_client::entities::{
  ClientType, filesystem::FilesystemId, node::NodeId,
};
use dashmap::DashMap;
use mogh_encryption::Zeroizing;
use mogh_error::AddStatusCodeError as _;
use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_resolver::HasResponse;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::clients::{
  CachedToken, ProviderCredential, TokenCache, http_client_builder,
  json_error, read_capped, truncate,
};

pub mod credential;
pub mod kms;

pub use credential::{
  CicadaAuth, canonical_credential, ensure_cicada_endpoint,
  validate_api_key_id, warn_http,
};

// ================
//  LOOP GUARD
// ================

/// The ids of the Cores a request has passed through, oldest first
/// and comma separated: a local read that resolves a Cicada mapping
/// (a rendered source, a wrapped key) appends this Core's id, and a
/// Core finding its own id among them refuses the request (508 Loop
/// Detected). Secret mappings or sources between Cores forming a
/// cycle then fail fast instead of recursing until timeouts,
/// whatever the cycle's length. Unsigned: a best effort loop guard,
/// not a security control.
pub const VIA_HEADER: &str = "x-cicada-via";

/// How many Cores a request has passed through: sent as hops + 1,
/// refused past [MAX_HOPS] (508) by the Core answering. The bound
/// under [VIA_HEADER]: a chain stays finite even where the ids
/// don't tell the Cores apart (a Core whose id is random after a
/// database it can't identify, say).
pub const HOPS_HEADER: &str = "x-cicada-hops";

/// The longest Cicada provider chain a request may travel, loop or
/// not: far beyond any deployment chains Cores, and short enough
/// that a chain the ids don't catch still fails within seconds.
pub const MAX_HOPS: u8 = 8;

tokio::task_local! {
  /// The hop count of the request being served. Read dispatch
  /// never spawns, so every provider resolution a read triggers
  /// runs inside the scope [hops_layer] sets.
  static HOPS: u8;
  /// The ids of the Cores the request being served passed through
  /// ([VIA_HEADER]), oldest first.
  static VIA: Arc<Vec<String>>;
}

/// The error of a call refused by the loop guard. Typed, so callers
/// can tell it apart: it depends on the request's chain, not on
/// the remote, so it is never negative cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopLimit {
  /// The request came back to a Core it passed through.
  Loop,
  /// The chain is longer than [MAX_HOPS].
  Exceeded,
  /// A Core further along refused the chain (its 508).
  Remote,
}

impl std::fmt::Display for HopLimit {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      HopLimit::Loop => write!(
        f,
        "Cicada provider chain loops back to this Core (secret \
        mappings or sources between Cores form a cycle)"
      ),
      HopLimit::Exceeded => {
        write!(f, "Cicada provider chain exceeds {MAX_HOPS} hops")
      }
      HopLimit::Remote => write!(
        f,
        "A Core along the Cicada provider chain refused the request \
        as a loop, or past its hop limit"
      ),
    }
  }
}

impl std::error::Error for HopLimit {}

/// Whether the error is (or wraps) a [HopLimit].
pub fn is_hop_limit(error: &anyhow::Error) -> bool {
  error.chain().any(|cause| cause.is::<HopLimit>())
}

/// The hop count of the request being served (0 outside one: the
/// poll loop, writes, the device websocket).
pub fn current_hops() -> u8 {
  HOPS.try_with(|hops| *hops).unwrap_or(0)
}

/// The ids of the Cores the request being served passed through
/// (none outside one).
pub fn current_via() -> Arc<Vec<String>> {
  VIA.try_with(Arc::clone).unwrap_or_default()
}

/// The hop count an outbound call carries, or [HopLimit::Exceeded]
/// past [MAX_HOPS] (nothing is sent then). The Vault client
/// ([crate::clients::vault]) sends [current_hops] + 1 as well,
/// since its endpoint may be another Core's Vault compatible API,
/// which resolves the environment's mappings like the native reads
/// do; it does not refuse locally, since a Vault or OpenBao ignores
/// the header, and a Core past the limit refuses the request itself
/// ([hops_layer]).
fn outbound_hops() -> anyhow::Result<u8> {
  let next =
    HOPS.try_with(|hops| *hops).unwrap_or(0).saturating_add(1);
  if next > MAX_HOPS {
    return Err(HopLimit::Exceeded.into());
  }
  Ok(next)
}

/// The [VIA_HEADER] an outbound call carries: the request's chain
/// with this Core appended. Sent with every hop count (the Vault
/// client's too): the Core at the other end tells a loop by it.
pub fn outbound_via() -> String {
  current_via()
    .iter()
    .map(String::as_str)
    .chain([own_id()])
    .collect::<Vec<_>>()
    .join(",")
}

/// Runs `fut` as a request `hops` hops in, through the Cores
/// `via`, would: for the tests of what the clients send.
#[cfg(test)]
pub(crate) async fn with_chain<T>(
  hops: u8,
  via: Vec<String>,
  fut: impl Future<Output = T>,
) -> T {
  HOPS.scope(hops, VIA.scope(Arc::new(via), fut)).await
}

/// The `/read` router layer reading [HOPS_HEADER] (absent = 0) and
/// [VIA_HEADER] (absent = none): 400 on garbage, 508 over
/// [MAX_HOPS] or with this Core's own id among the ids (a loop),
/// else the request runs with its chain in scope for outbound
/// Cicada calls.
///
/// The count is checked before the ids: a request one hop past the
/// limit carries one id more than a chain may hold (each Core
/// appends its own, and the Vault client sends past the limit, its
/// endpoint possibly a real Vault), and must get the typed 508, not
/// the 400 of a malformed chain.
pub async fn hops_layer(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> mogh_error::Result<axum::response::Response> {
  let hops = match req.headers().get(HOPS_HEADER) {
    None => 0,
    Some(value) => value
      .to_str()
      .ok()
      .and_then(|value| value.trim().parse::<u8>().ok())
      .ok_or_else(|| {
        anyhow!("Invalid '{HOPS_HEADER}' header")
          .status_code(StatusCode::BAD_REQUEST)
      })?,
  };
  if hops > MAX_HOPS {
    return Err(
      anyhow::Error::from(HopLimit::Exceeded)
        .status_code(StatusCode::LOOP_DETECTED),
    );
  }
  let via = match req.headers().get(VIA_HEADER) {
    None => Vec::new(),
    Some(value) => value
      .to_str()
      .ok()
      .map(|value| {
        value
          .split(',')
          .map(str::trim)
          .filter(|id| !id.is_empty())
          .map(String::from)
          .collect::<Vec<_>>()
      })
      // Ids of the id charset, no more of them than hops a chain
      // may have: anything else is garbage, not a chain.
      .filter(|ids| {
        ids.len() <= usize::from(MAX_HOPS)
          && ids.iter().all(|id| valid_remote_id(id))
      })
      .ok_or_else(|| {
        anyhow!("Invalid '{VIA_HEADER}' header")
          .status_code(StatusCode::BAD_REQUEST)
      })?,
  };
  if via.iter().any(|id| id == own_id()) {
    return Err(
      anyhow::Error::from(HopLimit::Loop)
        .status_code(StatusCode::LOOP_DETECTED),
    );
  }
  Ok(
    HOPS
      .scope(hops, VIA.scope(Arc::new(via), next.run(req)))
      .await,
  )
}

// ================
//  LIMITS
// ================

/// Response caps: metadata (listings, records), the resolved
/// secrets of an environment, error bodies, and a minted api token.
const METADATA_CAP: usize = 32 << 20;
const SECRETS_CAP: usize = 64 << 20;
const ERROR_BODY_CAP: usize = 64 << 10;
const TOKEN_CAP: usize = 16 << 10;

/// Files whose listed size exceeds this are skipped by the sync
/// (like git's oversize blobs), keeping their previous content.
pub const MAX_REMOTE_FILE_BYTES: u64 = 64 << 20;

/// How much a rendered file may grow over its listed (template)
/// size: secrets resolved into it.
pub const RENDER_GROWTH_BYTES: u64 = 4 << 20;

/// The bytes of content answers (a file's GetNode, its data
/// included) Core holds in flight at once, across every sync of
/// every Cicada provider: a fetch reserves its answer cap before
/// the request and holds it until the answer is parsed and checked
/// ([reserve_content]), so what a remote can make Core buffer is
/// bounded however many files and providers sync at once (the
/// prefetch budgets only bound what a sync keeps afterwards). The
/// parsed copy of an answer is at most as large as the answer.
///
/// 256 MiB: a file listed at [MAX_REMOTE_FILE_BYTES] (or without a
/// size) caps its answer at the JSON escaping worst case, six times
/// its size plus 1 MiB (about 385 / 409 MiB), so it reserves all of
/// it and fetches alone; a file of a few KiB reserves about 1 MiB,
/// so a couple of hundred of those fetch at once before any waits.
const CONTENT_IN_FLIGHT_BYTES: usize = 256 << 20;

/// The permits of [CONTENT_IN_FLIGHT_BYTES], one per byte.
static CONTENT_PERMITS: std::sync::LazyLock<tokio::sync::Semaphore> =
  std::sync::LazyLock::new(|| {
    tokio::sync::Semaphore::new(CONTENT_IN_FLIGHT_BYTES)
  });

/// Reserve an answer cap of `cap` bytes out of the `budget` the
/// semaphore holds (all of it for a larger cap: that fetch runs
/// alone), waiting while other fetches hold them.
async fn reserve_content(
  permits: &tokio::sync::Semaphore,
  budget: usize,
  cap: usize,
) -> anyhow::Result<tokio::sync::SemaphorePermit<'_>> {
  let weight = u32::try_from(cap.min(budget)).unwrap_or(u32::MAX);
  permits
    .acquire_many(weight)
    .await
    .context("The content fetch limit is closed")
}

/// How much of a remote error message is echoed.
const MAX_REMOTE_MESSAGE_BYTES: usize = 1024;

/// The default per request timeout, and the one of content reads.
const TIMEOUT: Duration = Duration::from_secs(30);
const CONTENT_TIMEOUT: Duration = Duration::from_secs(300);

/// Api tokens are minted for an hour and reused for 90% of it,
/// measured on the local clock (skew between the Cores is
/// irrelevant).
const TOKEN_TTL_SECS: i64 = 3600;
const CANDIDATE_TOKEN_TTL_SECS: i64 = 60;

/// How long a stored provider (resp. a candidate) is backed off
/// after the remote refused its credential. Every refused attempt
/// counts against the remote's per-IP auth limiter, shared by
/// every provider on this Core reaching that remote.
const AUTH_BACKOFF: Duration = Duration::from_secs(60);
const CANDIDATE_AUTH_BACKOFF: Duration = Duration::from_secs(15);

/// The remote's rate limit answer carries no Retry-After: its
/// message names the wait ("Try again in Ns"), else this, capped.
const DEFAULT_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(30);
const MAX_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(300);

/// The marker the remote's auth limiter appends to a counted auth
/// failure (mogh_rate_limit: " | You have N attempts remaining").
const COUNTED_FAILURE_MARKER: &str = "attempts remaining";

// ================
//  CACHES
// ================

/// Where a token / backoff belongs: the provider id ("" for
/// candidates), the normalized endpoint and the credential's
/// [CicadaAuth::fingerprint]. An endpoint move or a new credential
/// is a new slot, so a token is never sent to another endpoint.
#[derive(Clone, PartialEq, Eq, Hash)]
struct AuthKey {
  provider: String,
  endpoint: String,
  credential: [u8; 32],
}

/// Cached api tokens, by [AuthKey]: N concurrent misses of one
/// provider mint one token.
static TOKENS: TokenCache<AuthKey> = TokenCache::new();

/// Credentials the remote refused recently: calls fail locally
/// (with the remote's message) until the instant passes.
static AUTH_BACKOFFS: LazyLock<DashMap<AuthKey, (Instant, String)>> =
  LazyLock::new(Default::default);

/// Remotes (by origin) that rate limited this Core: every provider
/// reaching them waits.
static ENDPOINT_BACKOFFS: LazyLock<
  DashMap<String, (Instant, String)>,
> = LazyLock::new(Default::default);

/// Signed requests in flight per remote origin, below the remote
/// auth limiter's default budget (5 failures per 15s).
const SIGNED_CONCURRENCY: usize = 4;

fn signed_permits(origin: &str) -> Arc<tokio::sync::Semaphore> {
  static PERMITS: LazyLock<
    DashMap<String, Arc<tokio::sync::Semaphore>>,
  > = LazyLock::new(Default::default);
  PERMITS
    .entry(origin.to_string())
    .or_insert_with(|| {
      Arc::new(tokio::sync::Semaphore::new(SIGNED_CONCURRENCY))
    })
    .clone()
}

/// Drop the provider's cached tokens and backoffs. Call on
/// provider-level writes (endpoint / credential may have changed),
/// archive, purge and restore. Minted tokens are not revoked: they
/// expire within the hour, and deleting the remote api key cuts
/// them off at once.
pub fn forget_tokens(provider_id: &str) {
  TOKENS.retain(|key| key.provider != provider_id);
  AUTH_BACKOFFS.retain(|key, _| key.provider != provider_id);
}

/// Drop the provider's auth backoff, so a Test action reaches the
/// remote even right after a refusal (the remote side may have been
/// fixed since).
pub fn clear_backoff(provider_id: &str) {
  AUTH_BACKOFFS.retain(|key, _| key.provider != provider_id);
}

fn check_backoffs(key: &AuthKey, origin: &str) -> anyhow::Result<()> {
  let now = Instant::now();
  if let Some(entry) = ENDPOINT_BACKOFFS.get(origin) {
    let (until, message) = entry.value();
    if *until > now {
      return Err(anyhow!(
        "The remote Cicada Core rate limited this Core ({message}); \
        retrying in {}s",
        (*until - now).as_secs() + 1
      ));
    }
  }
  if let Some(entry) = AUTH_BACKOFFS.get(key) {
    let (until, message) = entry.value();
    if *until > now {
      return Err(anyhow!(
        "The remote Cicada Core refused this credential ({message}); \
        retrying in {}s",
        (*until - now).as_secs() + 1
      ));
    }
  }
  Ok(())
}

fn set_auth_backoff(key: &AuthKey, message: &str) {
  let duration = if key.provider.is_empty() {
    CANDIDATE_AUTH_BACKOFF
  } else {
    AUTH_BACKOFF
  };
  let now = Instant::now();
  AUTH_BACKOFFS.retain(|_, (until, _)| *until > now);
  AUTH_BACKOFFS
    .insert(key.clone(), (now + duration, message.to_string()));
}

/// The wait a rate limit message names ("Try again in 12s" /
/// "in 500ms"), rounded up to a second.
fn rate_limit_wait(message: &str) -> Option<Duration> {
  let rest = message.split("Try again in ").nth(1)?;
  let digits = rest
    .chars()
    .take_while(char::is_ascii_digit)
    .collect::<String>();
  let value = digits.parse::<u64>().ok()?;
  let unit = &rest[digits.len()..];
  let secs = if unit.starts_with("ms") {
    value.div_ceil(1000)
  } else if unit.starts_with('s') {
    value
  } else {
    return None;
  };
  Some(Duration::from_secs(secs.max(1)))
}

fn set_endpoint_backoff(origin: &str, message: &str) {
  let wait = rate_limit_wait(message)
    .unwrap_or(DEFAULT_RATE_LIMIT_BACKOFF)
    .min(MAX_RATE_LIMIT_BACKOFF);
  let now = Instant::now();
  ENDPOINT_BACKOFFS.retain(|_, (until, _)| *until > now);
  ENDPOINT_BACKOFFS
    .insert(origin.to_string(), (now + wait, message.to_string()));
}

// ================
//  CLIENT
// ================

/// The reqwest client of every remote Cicada call: no redirects at
/// all (not even the same-origin ones the other external clients
/// follow: a Core answers none, and a signed request is bound to
/// its path), idle connections dropped before the remote Core drops
/// them (it closes idle keep-alives at 30s).
fn http_client() -> anyhow::Result<reqwest::Client> {
  static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
  if let Some(client) = CLIENT.get() {
    return Ok(client.clone());
  }
  let client = http_client_builder()
    .redirect(reqwest::redirect::Policy::none())
    .connect_timeout(Duration::from_secs(10))
    .pool_idle_timeout(Duration::from_secs(20))
    .build()
    .context("Failed to build the remote Cicada http client")?;
  Ok(CLIENT.get_or_init(|| client).clone())
}

/// A connection to another Cicada Core, as one provider's remote
/// user.
pub struct RemoteCicada {
  /// Normalized, without a trailing `/`. May carry a path prefix
  /// (a reverse proxy strips it; the signed path never has it).
  endpoint: String,
  /// Scheme + host + port: the rate limit backoff key.
  origin: String,
  /// The host of the endpoint, which signed requests are made for
  /// (signing key mode): the remote accepts them for its `host` and
  /// its `extra_hosts`.
  host: String,
  credential_id: Option<String>,
  credential: ProviderCredential,
  /// The provider id tokens / backoffs are cached under.
  /// None for candidates (a probe of a credential not stored yet),
  /// which never populate the shared caches.
  provider: Option<String>,
  auth: tokio::sync::OnceCell<Arc<CicadaAuth>>,
  /// A candidate's token: one mint per instance.
  own_token: tokio::sync::Mutex<Option<SecretString>>,
}

impl RemoteCicada {
  /// A client of a stored provider. `credential` must be the
  /// provider's stored credential (its tokens are shared across
  /// clients of the provider).
  pub fn for_provider(
    provider_id: &str,
    endpoint: &str,
    credential_id: Option<&str>,
    credential: ProviderCredential,
  ) -> anyhow::Result<RemoteCicada> {
    RemoteCicada::new(
      Some(provider_id.to_string()),
      endpoint,
      credential_id,
      credential,
    )
  }

  /// A client of a candidate config (a credential not stored yet,
  /// or a provider not created yet): nothing it mints or fetches is
  /// shared.
  pub fn candidate(
    endpoint: &str,
    credential_id: Option<&str>,
    credential: ProviderCredential,
  ) -> anyhow::Result<RemoteCicada> {
    RemoteCicada::new(None, endpoint, credential_id, credential)
  }

  /// The client a provider's probe reaches the remote with: a
  /// [RemoteCicada::candidate] for a credential not stored yet
  /// (`candidate`) or a provider not created yet (empty
  /// `provider_id`), which must neither be served from nor populate
  /// the stored provider's tokens; else the stored provider's.
  pub fn for_probe(
    provider_id: &str,
    endpoint: &str,
    credential_id: Option<&str>,
    credential: ProviderCredential,
    candidate: bool,
  ) -> anyhow::Result<RemoteCicada> {
    if candidate || provider_id.is_empty() {
      RemoteCicada::candidate(endpoint, credential_id, credential)
    } else {
      RemoteCicada::for_provider(
        provider_id,
        endpoint,
        credential_id,
        credential,
      )
    }
  }

  fn new(
    provider: Option<String>,
    endpoint: &str,
    credential_id: Option<&str>,
    credential: ProviderCredential,
  ) -> anyhow::Result<RemoteCicada> {
    // The write handlers validate endpoints; this is the runtime
    // backstop (rows written another way).
    ensure_cicada_endpoint(endpoint).map_err(|e| e.error)?;
    crate::clients::ensure_endpoint_no_userinfo(endpoint)
      .map_err(|e| e.error)?;
    let url = reqwest::Url::parse(endpoint.trim())
      .context("Invalid remote Cicada endpoint")?;
    Ok(RemoteCicada {
      endpoint: url.as_str().trim_end_matches('/').to_string(),
      origin: url.origin().ascii_serialization(),
      host: cicada_client::url_host(url.as_str())
        .context("Invalid remote Cicada endpoint")?,
      credential_id: credential_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string),
      credential,
      provider,
      auth: Default::default(),
      own_token: Default::default(),
    })
  }

  /// The parsed credential: the `token_path` file is read (and a
  /// credential that does not parse is refused) on first use.
  async fn auth(&self) -> anyhow::Result<Arc<CicadaAuth>> {
    self
      .auth
      .get_or_try_init(|| async {
        if let ProviderCredential::Jwt(jwt_path) = &self.credential {
          // Read at each exchange, never parsed as a credential.
          return Ok(Arc::new(CicadaAuth::Workload {
            jwt_path: jwt_path.clone(),
          }));
        }
        let value = self.credential.value().await?;
        CicadaAuth::parse(self.credential_id.as_deref(), &value)
          .map(Arc::new)
      })
      .await
      .cloned()
  }

  fn auth_key(&self, auth: &CicadaAuth) -> AuthKey {
    AuthKey {
      provider: self.provider.clone().unwrap_or_default(),
      endpoint: self.endpoint.clone(),
      credential: auth.fingerprint(),
    }
  }

  // ================
  //  REQUESTS
  // ================

  /// A read request (`POST {endpoint}/read/{Variant}` with the
  /// params-only body), its answer parsed into `T`.
  async fn read<R, T>(
    &self,
    request: &R,
    cap: usize,
    timeout: Duration,
  ) -> anyhow::Result<T>
  where
    R: HasResponse + Serialize,
    T: DeserializeOwned,
  {
    let variant = R::req_type();
    let body = Zeroizing::new(
      serde_json::to_vec(request)
        .context("Failed to serialize the remote request")?,
    );
    let bytes = self
      .request(
        Method::POST,
        &format!("/read/{variant}"),
        Some(&body),
        cap,
        timeout,
        variant,
      )
      .await?;
    serde_json::from_slice(&bytes).map_err(json_error).with_context(
      || {
        format!(
          "Failed to parse the remote Cicada Core's {variant} response"
        )
      },
    )
  }

  /// One authenticated request, retried once where a retry can
  /// succeed (an expired token, a timestamp refusal). Returns the
  /// success body, read up to `cap`.
  async fn request(
    &self,
    method: Method,
    path: &str,
    body: Option<&[u8]>,
    cap: usize,
    timeout: Duration,
    what: &str,
  ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let hops = outbound_hops()?;
    let auth = self.auth().await?;
    let key = self.auth_key(&auth);
    // Only what the remote's auth limiter gates waits out the
    // backoffs: the mint (in [RemoteCicada::token]) and signed
    // requests. A valid api token is never limited.
    let limited = matches!(&*auth, CicadaAuth::SigningKey { .. });
    if limited {
      check_backoffs(&key, &self.origin)?;
    }
    let response = match &*auth {
      CicadaAuth::ApiKey { .. } | CicadaAuth::Workload { .. } => {
        // An api token goes in its header, an exchanged Cicada
        // token as the bearer.
        let bearer = matches!(&*auth, CicadaAuth::Workload { .. });
        fn as_auth(bearer: bool, token: &SecretString) -> Auth<'_> {
          if bearer {
            Auth::Bearer(token)
          } else {
            Auth::Token(token)
          }
        }
        let token = self.token(&auth, &key, hops).await?;
        let response = self
          .send(
            &method,
            path,
            body,
            as_auth(bearer, &token),
            hops,
            timeout,
          )
          .await?;
        if response.status() == StatusCode::UNAUTHORIZED {
          // Expired or revoked on the remote: mint anew, once.
          self.drop_token(&key, &token).await;
          let token = self.token(&auth, &key, hops).await?;
          self
            .send(
              &method,
              path,
              body,
              as_auth(bearer, &token),
              hops,
              timeout,
            )
            .await?
        } else {
          response
        }
      }
      CicadaAuth::SigningKey { keys } => {
        let response = self
          .send(
            &method,
            path,
            body,
            Auth::Signed(keys),
            hops,
            timeout,
          )
          .await?;
        if response.status() != StatusCode::UNAUTHORIZED {
          response
        } else {
          let message = remote_message(response).await;
          if let Some(refusal) =
            signed_request_refusal(&key, keys, &message)
          {
            return Err(refusal);
          }
          // The remote refused the timestamp, which the request may
          // only have been slow to arrive with (it was signed before
          // the connection was open): once more, signed anew. The
          // remote counts such a refusal against nobody.
          let response = self
            .send(
              &method,
              path,
              body,
              Auth::Signed(keys),
              hops,
              timeout,
            )
            .await?;
          if response.status() == StatusCode::UNAUTHORIZED {
            let message = remote_message(response).await;
            return Err(
              signed_request_refusal(&key, keys, &message)
                .unwrap_or_else(|| clock_refused(&message)),
            );
          }
          response
        }
      }
    };
    self.success_body(response, cap, what, &key, limited).await
  }

  /// The body of a successful answer, or the error an unsuccessful
  /// one maps to (backoffs set on the way).
  async fn success_body(
    &self,
    response: reqwest::Response,
    cap: usize,
    what: &str,
    key: &AuthKey,
    limited: bool,
  ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let status = response.status();
    if status.is_success() {
      return read_capped(response, cap, transport_error)
        .await
        .with_context(|| {
          format!(
            "Failed to read the remote Cicada Core's {what} response"
          )
        });
    }
    if status.is_redirection() {
      return Err(anyhow!(
        "{what} | the remote answered a redirect ({status}): \
        configure the final address of the remote Cicada Core as \
        the endpoint"
      ));
    }
    let message = remote_message(response).await;
    match status {
      StatusCode::TOO_MANY_REQUESTS => {
        // Only the remote's auth limiter answers this to a limited
        // request (a token call's 429 is a proxy's own).
        if limited {
          set_endpoint_backoff(&self.origin, &message);
        }
        Err(anyhow!("{what} | {status} | {message}"))
      }
      StatusCode::UNAUTHORIZED => {
        if limited && message.contains(COUNTED_FAILURE_MARKER) {
          set_auth_backoff(key, &message);
        }
        Err(anyhow!(
          "{what} | {status} | the remote Cicada Core refused the \
          credential | {message}"
        ))
      }
      // The remote's refusal of a credential which authenticated as
      // a disabled user (403 "User is not enabled", counted nowhere).
      StatusCode::FORBIDDEN if message.contains(USER_NOT_ENABLED) => {
        Err(anyhow!(
          "{what} | {status} | the remote user of this credential is \
          disabled | {message}"
        ))
      }
      StatusCode::FORBIDDEN => {
        if limited && message.contains(COUNTED_FAILURE_MARKER) {
          // A source ip whitelist refusal, counted like a bad
          // credential.
          set_auth_backoff(key, &message);
        }
        Err(anyhow!(
          "{what} | {status} | not found or not granted to the \
          remote user (or outside its source IP whitelist) | \
          {message}"
        ))
      }
      // The chain's hop limit, somewhere past the remote: typed, so
      // it is never cached as the remote's failure.
      StatusCode::LOOP_DETECTED => Err(
        anyhow::Error::from(HopLimit::Remote)
          .context(format!("{what} | {status} | {message}")),
      ),
      _ if message.contains("unknown variant") => Err(anyhow!(
        "{what} | {status} | the remote Cicada Core is too old for \
        this request | {message}"
      )),
      _ => Err(anyhow!("{what} | {status} | {message}")),
    }
  }

  /// Send one request, authenticated with a token or signed anew.
  async fn send(
    &self,
    method: &Method,
    path: &str,
    body: Option<&[u8]>,
    auth: Auth<'_>,
    hops: u8,
    timeout: Duration,
  ) -> anyhow::Result<reqwest::Response> {
    let mut request = http_client()?
      .request(method.clone(), format!("{}{path}", self.endpoint))
      .header(HOPS_HEADER, hops.to_string())
      .header(VIA_HEADER, outbound_via())
      .timeout(timeout);
    match auth {
      Auth::Token(token) => {
        request = request
          .header("x-api-token", sensitive(token.expose_secret())?);
      }
      Auth::Bearer(token) => {
        request = request.header(
          reqwest::header::AUTHORIZATION,
          sensitive(&format!("Bearer {}", token.expose_secret()))?,
        );
      }
      Auth::Signed(keys) => {
        // Signed right before sending, over exactly the bytes sent,
        // for the host of the endpoint. The permit bounds the signed
        // requests in flight to the remote: each is an auth attempt
        // its limiter counts should it fail (a refused key fails
        // every one in flight), and queueing after signing would
        // eat into the timestamp tolerance.
        let permit = signed_permits(&self.origin)
          .acquire_owned()
          .await
          .context("Signed request permits closed")?;
        request = request.header(
          cicada_client::API_TYPE_HEADER,
          ClientType::User.as_ref(),
        );
        for (header, value) in cicada_client::signed_request_headers(
          keys,
          &self.host,
          method,
          path,
          body.unwrap_or_default(),
        )? {
          request = request.header(header, value);
        }
        if let Some(body) = body {
          request = request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());
        }
        let response = request.send().await.map_err(transport_error);
        drop(permit);
        return response;
      }
    }
    if let Some(body) = body {
      request = request
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_vec());
    }
    request.send().await.map_err(transport_error)
  }

  // ================
  //  API KEY MODE
  // ================

  /// A valid api token for the api key: cached (stored providers)
  /// or the instance's own (candidates), minted when missing.
  async fn token(
    &self,
    auth: &CicadaAuth,
    key: &AuthKey,
    hops: u8,
  ) -> anyhow::Result<SecretString> {
    if self.provider.is_none() {
      let mut own = self.own_token.lock().await;
      if let Some(token) = &*own {
        return Ok(token.clone());
      }
      check_backoffs(key, &self.origin)?;
      let minted = self.mint(auth, key, hops).await?;
      *own = Some(minted.token.clone());
      return Ok(minted.token);
    }
    // A valid token is served whatever the backoffs: token calls
    // never pass the remote's auth limiter.
    TOKENS
      .get_or_mint(key, || async {
        // Waiters behind a refused mint fail fast.
        check_backoffs(key, &self.origin)?;
        self.mint(auth, key, hops).await
      })
      .await
  }

  /// Drop `token` from the cache (compare and clear: a token a
  /// concurrent call already replaced stays).
  async fn drop_token(&self, key: &AuthKey, token: &SecretString) {
    if self.provider.is_none() {
      let mut own = self.own_token.lock().await;
      if own.as_ref().is_some_and(|own| {
        own.expose_secret() == token.expose_secret()
      }) {
        *own = None;
      }
      return;
    }
    TOKENS.drop_token(key, token.expose_secret()).await;
  }

  /// Exchange the workload identity token for a Cicada token at
  /// the remote's `/auth/token` (RFC 8693 token exchange): the only
  /// request the token travels with. The remote's trusted issuer
  /// rule for the token's issuer names the workload user; the
  /// Cicada token lives as long as that rule says.
  async fn exchange(
    &self,
    jwt_path: &str,
    key: &AuthKey,
    hops: u8,
  ) -> anyhow::Result<CachedToken> {
    #[derive(Deserialize)]
    struct Exchanged {
      access_token: String,
      #[serde(default)]
      expires_in: Option<u64>,
    }
    #[derive(Deserialize)]
    struct Refusal {
      #[serde(default)]
      error: String,
      #[serde(default)]
      error_description: Option<String>,
    }
    let jwt = ProviderCredential::Jwt(jwt_path.to_string())
      .value()
      .await?;
    let response = http_client()?
      .post(format!("{}/auth/token", self.endpoint))
      .header(HOPS_HEADER, hops.to_string())
      .header(VIA_HEADER, outbound_via())
      .form(&[
        (
          "grant_type",
          "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", jwt.expose_secret()),
        (
          "subject_token_type",
          "urn:ietf:params:oauth:token-type:jwt",
        ),
      ])
      .timeout(TIMEOUT)
      .send()
      .await
      .map_err(transport_error)?;
    let status = response.status();
    if !status.is_success() {
      if status.is_redirection() {
        return Err(anyhow!(
          "Token exchange | the remote answered a redirect \
          ({status}): configure the final address of the remote \
          Cicada Core as the endpoint"
        ));
      }
      // An OAuth error answer names the reason; anything else is
      // read as the remote's message. Either is the remote's to
      // choose (JSON strings decode `\n` into real line breaks), and
      // is logged, backed off with and stored as a sync error:
      // capped and control-escaped like [remote_message].
      let message =
        match read_capped(response, TOKEN_CAP, transport_error).await
        {
          Ok(bytes) => {
            let message =
              match serde_json::from_slice::<Refusal>(&bytes) {
                Ok(refusal) if !refusal.error.is_empty() => format!(
                  "{}{}",
                  refusal.error,
                  refusal
                    .error_description
                    .map(|description| format!(": {description}"))
                    .unwrap_or_default()
                ),
                _ => {
                  String::from_utf8_lossy(&bytes).trim().to_string()
                }
              };
            crate::clients::escape_control(truncate(
              message,
              MAX_REMOTE_MESSAGE_BYTES,
            ))
          }
          Err(e) => format!("{e:#}"),
        };
      return Err(match status {
        StatusCode::UNAUTHORIZED
        | StatusCode::FORBIDDEN
        | StatusCode::BAD_REQUEST => {
          set_auth_backoff(key, &message);
          anyhow!(
            "Token exchange | {status} | the remote Cicada Core \
            refused the workload identity token (check that a \
            trusted issuer rule there matches the token, that the \
            workload user it names is enabled, and that this Core's \
            egress IP is within its source IP whitelist) | {message}"
          )
        }
        StatusCode::TOO_MANY_REQUESTS => {
          set_endpoint_backoff(&self.origin, &message);
          anyhow!("Token exchange | {status} | {message}")
        }
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
          anyhow!(
            "Token exchange | {status} | not a Cicada Core, or one \
            without trusted issuers (workload identity) support"
          )
        }
        _ => anyhow!("Token exchange | {status} | {message}"),
      });
    }
    let bytes =
      read_capped(response, TOKEN_CAP, transport_error).await?;
    let exchanged: Exchanged =
      serde_json::from_slice(&bytes).map_err(json_error).context(
        "Failed to parse the remote token exchange response",
      )?;
    let token = Zeroizing::new(exchanged.access_token);
    Ok(CachedToken::leased(
      SecretString::from(token.to_string()),
      Duration::from_secs(exchanged.expires_in.unwrap_or(300)),
    ))
  }

  /// Exchange the api key for a token at the remote's
  /// `/write/CreateApiToken`: the only request the secret travels
  /// with. A workload identity is exchanged instead
  /// ([RemoteCicada::exchange]).
  async fn mint(
    &self,
    auth: &CicadaAuth,
    key: &AuthKey,
    hops: u8,
  ) -> anyhow::Result<CachedToken> {
    #[derive(Serialize)]
    struct CreateApiToken {
      ttl_seconds: i64,
      name: String,
    }
    #[derive(Deserialize)]
    struct Minted {
      token: String,
    }
    let (api_key, secret) = match auth {
      CicadaAuth::ApiKey { key, secret } => (key, secret),
      CicadaAuth::Workload { jwt_path } => {
        return self.exchange(jwt_path, key, hops).await;
      }
      CicadaAuth::SigningKey { .. } => {
        return Err(anyhow!("Not an api key credential"));
      }
    };
    // A candidate's token serves one probe (and is revoked after
    // it): minted for the shortest ttl the remote allows.
    let ttl_seconds = if self.provider.is_some() {
      TOKEN_TTL_SECS
    } else {
      CANDIDATE_TOKEN_TTL_SECS
    };
    let body = serde_json::to_vec(&CreateApiToken {
      ttl_seconds,
      name: match &self.provider {
        Some(provider) => format!("cicada provider {provider}"),
        None => String::from("cicada provider probe"),
      },
    })?;
    let response = http_client()?
      .post(format!("{}/write/CreateApiToken", self.endpoint))
      .header(HOPS_HEADER, hops.to_string())
      .header(VIA_HEADER, outbound_via())
      .header("x-api-key", sensitive(api_key)?)
      .header("x-api-secret", sensitive(secret.expose_secret())?)
      .header(reqwest::header::CONTENT_TYPE, "application/json")
      .timeout(TIMEOUT)
      .body(body)
      .send()
      .await
      .map_err(transport_error)?;
    let status = response.status();
    if !status.is_success() {
      if status.is_redirection() {
        return Err(anyhow!(
          "CreateApiToken | the remote answered a redirect \
          ({status}): configure the final address of the remote \
          Cicada Core as the endpoint"
        ));
      }
      let message = remote_message(response).await;
      return Err(match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
          set_auth_backoff(key, &message);
          anyhow!(
            "CreateApiToken | {status} | the remote Cicada Core \
            refused the api key (check the key and secret, that the \
            key and its user are enabled, and this Core's egress IP \
            is within their source IP whitelists) | {message}"
          )
        }
        StatusCode::TOO_MANY_REQUESTS => {
          set_endpoint_backoff(&self.origin, &message);
          anyhow!("CreateApiToken | {status} | {message}")
        }
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
          anyhow!(
            "CreateApiToken | {status} | not a Cicada Core, or one \
            too old for api key auth (use a signing key)"
          )
        }
        _ => anyhow!("CreateApiToken | {status} | {message}"),
      });
    }
    let bytes =
      read_capped(response, TOKEN_CAP, transport_error).await?;
    let minted: Minted =
      serde_json::from_slice(&bytes).map_err(json_error).context(
        "Failed to parse the remote CreateApiToken response",
      )?;
    let minted = Zeroizing::new(minted.token);
    Ok(CachedToken::leased(
      SecretString::from(minted.to_string()),
      Duration::from_secs(ttl_seconds as u64),
    ))
  }

  // ================
  //  API
  // ================

  /// Verify the connection: the endpoint is another Cicada Core
  /// (not this one), and the credential authenticates as an
  /// enabled remote user within its source IP whitelists. Reads no
  /// secret, and nothing the remote audits (besides the api key
  /// mode's token mint).
  pub async fn probe(&self) -> anyhow::Result<()> {
    let result = self.check_connection().await;
    // A candidate's token served this probe, whatever its outcome.
    self.revoke_own_token().await;
    result
  }

  async fn check_connection(&self) -> anyhow::Result<()> {
    #[derive(Deserialize)]
    struct CoreInfo {
      #[serde(default)]
      id: String,
    }
    #[derive(Deserialize)]
    struct RemoteUser {
      #[serde(default)]
      username: String,
      #[serde(default)]
      admin: bool,
    }
    let this_core = || {
      anyhow!(
        "The endpoint is this Cicada Core itself: a Cicada provider \
        points at another Core"
      )
    };
    // Asked before the credential is presented: this Core would
    // refuse the one of a remote user, and count that against its
    // own address.
    if self.serves_id(own_id()).await {
      return Err(this_core());
    }
    let info: CoreInfo =
      self.read(&GetCoreInfo {}, METADATA_CAP, TIMEOUT).await?;
    // A Core's id only tells it from another: the one behind the
    // endpoint has this Core's own when it is this Core. Also where
    // `/id` is not passed on to it.
    if info.id.trim() == own_id() {
      return Err(this_core());
    }
    // Best effort: warn when the remote user is an admin (a
    // provider's remote user needs only read grants).
    if let Ok(bytes) = self
      .request(
        Method::GET,
        "/user",
        None,
        METADATA_CAP,
        TIMEOUT,
        "user",
      )
      .await
      && let Ok(user) = serde_json::from_slice::<RemoteUser>(&bytes)
      && user.admin
    {
      // Debug-quoted and capped: the name is the remote's to choose.
      warn!(
        "Remote Cicada user {:?} is an admin: a provider's remote \
        user needs only read grants on what it sources",
        truncate(user.username, MAX_REMOTE_MESSAGE_BYTES)
      );
    }
    Ok(())
  }

  /// Whether the Core behind the endpoint says its id is `id`
  /// (`GET /id`, which takes no credential). Best effort: an
  /// endpoint which doesn't answer it is told what is wrong with it
  /// by the requests which follow.
  async fn serves_id(&self, id: &str) -> bool {
    const ID_CAP: usize = 4 << 10;
    let Ok(client) = http_client() else {
      return false;
    };
    let Ok(response) = client
      .get(format!("{}/id", self.endpoint))
      .timeout(Duration::from_secs(10))
      .send()
      .await
    else {
      return false;
    };
    if !response.status().is_success() {
      return false;
    }
    read_capped(response, ID_CAP, transport_error)
      .await
      .is_ok_and(|served| {
        std::str::from_utf8(&served)
          .is_ok_and(|served| served.trim() == id)
      })
  }

  /// Best effort: revoke a candidate's token (it served its probe).
  async fn revoke_own_token(&self) {
    let Some(token) = self.own_token.lock().await.take() else {
      return;
    };
    // An exchanged Cicada token has no revoke: it expires with its
    // rule's ttl.
    if self.auth.get().is_some_and(|auth| {
      matches!(**auth, CicadaAuth::Workload { .. })
    }) {
      return;
    }
    let Ok(client) = http_client() else {
      return;
    };
    let Ok(token) = sensitive(token.expose_secret()) else {
      return;
    };
    let _ = client
      .post(format!("{}/write/RevokeApiToken", self.endpoint))
      .header("x-api-token", token)
      .header(reqwest::header::CONTENT_TYPE, "application/json")
      .timeout(Duration::from_secs(10))
      .body("{}")
      .send()
      .await;
  }

  /// The resolved secrets of the remote environment (id or path):
  /// what a remote device mounting it sees — its ancestors' and
  /// own secrets, and the values its own secret mappings resolve.
  /// An empty environment is an empty map.
  pub async fn environment_secrets(
    &self,
    environment: &str,
  ) -> anyhow::Result<HashMap<String, Zeroizing<String>>> {
    #[derive(Deserialize)]
    struct Entry {
      name: String,
      value: String,
    }
    let entries: Vec<Entry> = self
      .read(
        &GetEnvironmentSecrets {
          environments: vec![environment.to_string()],
          local_only: false,
          keys: Vec::new(),
        },
        SECRETS_CAP,
        TIMEOUT,
      )
      .await?;
    Ok(
      entries
        .into_iter()
        .map(|entry| (entry.name, Zeroizing::new(entry.value)))
        .collect(),
    )
  }

  /// The remote fingerprint of the environments' secret material
  /// (metadata only, unaudited on the remote), and whether it is
  /// volatile (values may move without it).
  pub async fn environments_fingerprint(
    &self,
    environments: &[String],
  ) -> anyhow::Result<RemoteFingerprint> {
    let fingerprint: RemoteFingerprint = self
      .read(
        &GetEnvironmentsFingerprint {
          environments: environments.to_vec(),
          keys: Vec::new(),
        },
        METADATA_CAP,
        TIMEOUT,
      )
      .await?;
    // Stored in the local sync stamps.
    if !valid_remote_id(&fingerprint.fingerprint) {
      return Err(anyhow!(
        "The remote Cicada Core answered an invalid fingerprint"
      ));
    }
    Ok(fingerprint)
  }

  /// Wrap key material under the remote encryption key `kek` (id
  /// or name, flagged `kms` there): the opaque blob only the same
  /// remote turns back into the plaintext. What rests locally is
  /// the blob alone.
  pub async fn wrap_key(
    &self,
    kek: &str,
    plaintext: &[u8],
  ) -> anyhow::Result<String> {
    #[derive(Deserialize)]
    struct Wrapped {
      blob: String,
    }
    // The request struct's copy of the key material (base64) is
    // wiped before the result is even looked at, and the serialized
    // body is a `Zeroizing` buffer. Not every copy is: reqwest takes
    // an owned copy of the body it never wipes (each send, retries
    // included), and so do hyper's write buffers and the TLS layer,
    // all beyond reach here.
    use zeroize::Zeroize as _;
    let mut request = WrapKey {
      key: kek.to_string(),
      plaintext: data_encoding::BASE64.encode(plaintext),
      context: String::new(),
    };
    let result: anyhow::Result<Wrapped> =
      self.read(&request, kms::MAX_BLOB_BYTES * 4, TIMEOUT).await;
    request.plaintext.zeroize();
    let wrapped = result?;
    if wrapped.blob.len() > kms::MAX_BLOB_BYTES {
      return Err(anyhow!(
        "The remote Cicada Core answered an oversized blob"
      ));
    }
    Ok(wrapped.blob)
  }

  /// Unwrap a [RemoteCicada::wrap_key] blob at the remote key that
  /// wrapped it.
  pub async fn unwrap_key(
    &self,
    kek: &str,
    blob: &str,
  ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    #[derive(Deserialize)]
    struct Unwrapped {
      plaintext: String,
    }
    let unwrapped: Unwrapped = self
      .read(
        &UnwrapKey {
          key: kek.to_string(),
          blob: blob.to_string(),
          context: String::new(),
        },
        kms::MAX_BLOB_BYTES * 4,
        TIMEOUT,
      )
      .await?;
    let encoded = Zeroizing::new(unwrapped.plaintext);
    data_encoding::BASE64
      .decode(encoded.as_bytes())
      .map(Zeroizing::new)
      .context("The remote answered invalid key material")
  }

  /// The remote filesystem, by id or name.
  pub async fn filesystem(
    &self,
    reference: &str,
  ) -> anyhow::Result<RemoteFilesystem> {
    let fs: RemoteFilesystem = self
      .read(
        &GetFilesystem {
          id: reference.to_string(),
        },
        METADATA_CAP,
        TIMEOUT,
      )
      .await?;
    // Stored in the local sync stamps and errors.
    if !valid_remote_id(&fs.id) {
      return Err(anyhow!(
        "The remote Cicada Core answered an invalid filesystem id"
      ));
    }
    Ok(fs)
  }

  /// The nodes directly under `parent` (inode) on the remote
  /// filesystem, paged through until an empty page (not a short
  /// one: a remote capping the page size would otherwise end the
  /// listing early, and the sync would archive what it missed). A
  /// page repeating what was listed (a remote ignoring the page)
  /// ends it too. With `name`, only the node of exactly that name
  /// (the remote filters by substring, the exact match is done
  /// here).
  /// At most `budget` nodes are accepted (a remote paging forever
  /// fails the listing instead of exhausting memory).
  pub async fn list_nodes(
    &self,
    filesystem: &str,
    parent: u64,
    name: Option<&str>,
    budget: usize,
  ) -> anyhow::Result<Vec<RemoteNode>> {
    const PAGE: u32 = 1000;
    let mut nodes: Vec<RemoteNode> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for page in 0.. {
      let listed: Vec<RemoteNode> = self
        .read(
          &ListNodes {
            filesystem: FilesystemId(filesystem.to_string()),
            parent,
            terms: name
              .map(|name| vec![name.to_string()])
              .unwrap_or_default(),
            limit: Some(PAGE),
            page: Some(page),
            sort_by: Default::default(),
            sort_desc: None,
          },
          METADATA_CAP,
          TIMEOUT,
        )
        .await?;
      if listed.len() > PAGE as usize {
        return Err(anyhow!(
          "The remote Cicada Core answered a listing page longer \
          than requested"
        ));
      }
      if let Some(node) =
        listed.iter().find(|node| !valid_remote_id(&node.id))
      {
        return Err(anyhow!(
          "The remote Cicada Core listed a node with an invalid id \
          ({} bytes)",
          node.id.len()
        ));
      }
      let fresh = listed
        .into_iter()
        .filter(|node| seen.insert(node.id.clone()))
        .collect::<Vec<_>>();
      if fresh.is_empty() {
        break;
      }
      if nodes.len() + fresh.len() > budget {
        return Err(anyhow!(
          "The remote listing holds more than {budget} nodes"
        ));
      }
      nodes.extend(fresh);
    }
    if let Some(name) = name {
      nodes.retain(|node| node.name == name);
    }
    Ok(nodes)
  }

  /// The node with its content: stored (`render` None) or rendered
  /// by the remote against the environments. The entity is
  /// validated: an archived node, one on another filesystem or not
  /// a file is gone (the next walk sees it); encrypted data the
  /// remote could not decrypt is an error, never an empty file; and
  /// content past the listed size (plus [RENDER_GROWTH_BYTES] when
  /// rendered; [MAX_REMOTE_FILE_BYTES] stands in for a size the
  /// listing left out) is refused, so the JSON escaping allowance
  /// of the answer cap never lets a remote store more than it
  /// listed. The answer is fetched under [CONTENT_IN_FLIGHT_BYTES].
  pub async fn node_contents(
    &self,
    id: &str,
    filesystem: &str,
    listed_size: Option<u64>,
    render: Option<&[String]>,
  ) -> anyhow::Result<RemoteContents> {
    #[derive(Deserialize)]
    struct Entity {
      #[serde(flatten)]
      node: RemoteNode,
      #[serde(default)]
      data: Option<String>,
      #[serde(default)]
      encryption_key: Option<String>,
    }
    let growth = if render.is_some() {
      RENDER_GROWTH_BYTES
    } else {
      0
    };
    // The content the file may hold, and its answer's cap: JSON
    // escapes a byte into six at worst.
    let allowed = listed_size
      .unwrap_or(MAX_REMOTE_FILE_BYTES)
      .saturating_add(growth);
    let cap = usize::try_from(
      allowed.saturating_mul(6).saturating_add(1 << 20),
    )
    .unwrap_or(usize::MAX);
    // Held until the answer is parsed and checked.
    let _reserved =
      reserve_content(&CONTENT_PERMITS, CONTENT_IN_FLIGHT_BYTES, cap)
        .await?;
    let entity: Entity = self
      .read(
        &GetNode {
          id: NodeId(id.to_string()),
          interpolated: render.is_some(),
          environments: render
            .map(<[String]>::to_vec)
            .unwrap_or_default(),
        },
        cap,
        CONTENT_TIMEOUT,
      )
      .await?;
    let Entity {
      node,
      data,
      encryption_key,
    } = entity;
    // The name as the answer gives it, the remote's to choose (the
    // walk validated the listed one): debug-quoted and capped.
    let name =
      || truncate(node.name.clone(), MAX_REMOTE_MESSAGE_BYTES);
    if node.id != id
      || node.archived.is_some()
      || node.filesystem != filesystem
      || node.kind != "File"
    {
      return Err(anyhow!(
        "Remote file {:?} changed while syncing (archived, moved or \
        replaced); the next sync picks it up",
        name()
      ));
    }
    let data = match (data, encryption_key) {
      (Some(data), _) => Zeroizing::new(data),
      (None, Some(_)) => {
        return Err(anyhow!(
          "The remote Cicada Core could not decrypt {:?} (its \
          encryption key is not initialized)",
          name()
        ));
      }
      (None, None) => Zeroizing::new(String::new()),
    };
    if data.len() as u64 > allowed {
      let listed = listed_size
        .map_or(String::from("no size"), |size| {
          format!("{size} bytes")
        });
      // A rendered file grows by what its secrets add, which is the
      // same on every sync while the template and the secrets stay
      // as they are: past the allowance it is refused each time, and
      // the operator must hear that it is a limit, not a file that
      // changed between the listing and the fetch.
      if render.is_some() {
        return Err(anyhow!(
          "The remote Cicada Core rendered {:?} to {} bytes, listed at \
          {listed}: rendering added more than {RENDER_GROWTH_BYTES} \
          bytes, the most a rendered file may grow (at most {allowed} \
          accepted). This is a limit: the file is refused on every \
          sync until its rendered content shrinks (fewer or smaller \
          secrets in it)",
          name(),
          data.len(),
        ));
      }
      return Err(anyhow!(
        "The remote Cicada Core answered {} bytes of content for a \
        file listed at {listed} (at most {allowed} accepted); the next \
        sync picks up a file that changed meanwhile",
        data.len(),
      ));
    }
    Ok(RemoteContents { node, data })
  }
}

enum Auth<'a> {
  /// A short-lived api token (`X-API-TOKEN`).
  Token(&'a SecretString),
  /// An exchanged Cicada token, as the Authorization bearer.
  Bearer(&'a SecretString),
  Signed(&'a mogh_pki::EncodedKeyPair),
}

/// A remote node, as listed (or fetched, minus the data).
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteNode {
  pub id: String,
  #[serde(default)]
  pub filesystem: String,
  pub inode: u64,
  pub name: String,
  #[serde(default)]
  pub perm: Option<u16>,
  /// `Folder` / `File` (a string: an unknown kind of a newer remote
  /// is skipped, not a parse failure).
  pub kind: String,
  /// The node's own interpolation mode (`Inherit` = the
  /// filesystem's).
  #[serde(default)]
  pub interpolation: Option<String>,
  #[serde(default)]
  pub synced_oid: Option<String>,
  /// The plaintext size. Unknown (None) on remotes predating it.
  #[serde(default)]
  pub size: Option<u64>,
  #[serde(default)]
  pub archived: Option<chrono::DateTime<chrono::Utc>>,
  pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// A remote node with its content.
pub struct RemoteContents {
  pub node: RemoteNode,
  pub data: Zeroizing<String>,
}

/// A remote filesystem.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteFilesystem {
  pub id: String,
  /// The filesystem-level interpolation mode.
  #[serde(default)]
  pub interpolation: Option<String>,
  #[serde(default)]
  pub archived: Option<chrono::DateTime<chrono::Utc>>,
}

/// A remote environments fingerprint.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteFingerprint {
  pub fingerprint: String,
  #[serde(default)]
  pub volatile: bool,
}

/// A remote id (filesystem, node) or fingerprint: untrusted text
/// that ends up in local columns (sync stamps, markers) and
/// errors, so bounded and of the id charset.
pub fn valid_remote_id(id: &str) -> bool {
  !id.is_empty()
    && id.len() <= 128
    && id.bytes().all(|b| {
      b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':')
    })
}

/// This Core's own id (as `GetCoreInfo` answers it).
fn own_id() -> &'static str {
  crate::config::core_id()
}

/// A sensitive header value (redacted by reqwest's Debug).
fn sensitive(value: &str) -> anyhow::Result<HeaderValue> {
  let mut value = HeaderValue::from_str(value).map_err(|_| {
    anyhow!("The credential is not a valid header value")
  })?;
  value.set_sensitive(true);
  Ok(value)
}

/// A transport error, without the url (the endpoint is connection
/// config, the errors reach readers without `provider:read`).
fn transport_error(e: reqwest::Error) -> anyhow::Error {
  let timeout = e.is_timeout();
  let e = anyhow::Error::from(e.without_url());
  if timeout {
    e.context("The remote Cicada Core did not answer in time")
  } else {
    e.context("Failed to reach the remote Cicada Core")
  }
}

/// What a Cicada Core answers a credential which authenticated as a
/// disabled user (the request apis' `user_not_enabled`).
const USER_NOT_ENABLED: &str = "User is not enabled";

/// The remote's own error message (a mogh `Serror` body), capped;
/// a body of another shape is never echoed.
async fn remote_message(response: reqwest::Response) -> String {
  let status = response.status();
  let Ok(bytes) =
    read_capped(response, ERROR_BODY_CAP, transport_error).await
  else {
    return format!("{status} (unreadable response)");
  };
  let Ok(serror) = mogh_error::try_deserialize_serror_bytes(&bytes)
  else {
    return String::from("not a Cicada response");
  };
  let mut message = serror.error;
  for trace in serror.trace {
    message.push_str(" | ");
    message.push_str(&trace);
  }
  // Escaped like the raw bodies (`escape_control`): the Serror
  // strings are the remote's to choose too.
  crate::clients::escape_control(truncate(
    message,
    MAX_REMOTE_MESSAGE_BYTES,
  ))
}

/// The remote is not configured with the host of the endpoint,
/// which the requests are signed for. Without the host, and without
/// the remote's message, which names it: the endpoint is connection
/// config, and this error reaches readers without `provider:read`.
const HOST_REFUSED: &str = "The remote Cicada Core does not take \
  signed requests for the host of this provider's endpoint: add the \
  endpoint's address to the remote's extra_hosts (or use the address \
  in its host)";

fn signing_refused(
  keys: &mogh_pki::EncodedKeyPair,
  message: &str,
) -> anyhow::Error {
  // With the fingerprint of its post-quantum key: a remote which
  // only takes enrolled keys refuses the public key alone. The keys
  // signed the request, so there is one.
  let public_key = cicada_client::hybrid_public_key(keys)
    .unwrap_or_else(|_| keys.public.as_str().to_string());
  anyhow!(
    "The remote Cicada Core refused the signing key: register its \
    public key {public_key} as a signing key of an enabled remote \
    user, check the key is enabled and unexpired, and that this \
    Core's egress IP is within the key's and the user's source IP \
    whitelists | {message}"
  )
}

/// What a 401 to a signed request means, unless it is about the
/// time it was signed at (None: worth one more attempt). The remote
/// says what it refuses: the host the request is signed for, or the
/// key otherwise. Either waits like a refused credential: nothing
/// changes it but the remote's configuration, or another key.
fn signed_request_refusal(
  key: &AuthKey,
  keys: &mogh_pki::EncodedKeyPair,
  message: &str,
) -> Option<anyhow::Error> {
  // The remote doesn't know itself by the endpoint's host: no
  // signing key gets through until its hosts change.
  if message.contains(cicada_client::SIGNED_FOR_ANOTHER_HOST) {
    set_auth_backoff(key, HOST_REFUSED);
    return Some(anyhow!(HOST_REFUSED));
  }
  if message.contains(cicada_client::SIGNED_AT_ANOTHER_TIME) {
    return None;
  }
  set_auth_backoff(key, message);
  Some(signing_refused(keys, message))
}

/// The remote refused the time the request was signed at, twice:
/// the clocks differ. The remote's message says by how much.
fn clock_refused(message: &str) -> anyhow::Error {
  anyhow!(
    "The remote Cicada Core refused the signed request: signed \
    requests need both Cores' clocks within the remote's \
    signed_request_timestamp_tolerance_ms (run NTP, raise the \
    remote's tolerance, or use api key auth) | {message}"
  )
}

#[cfg(test)]
mod tests;
