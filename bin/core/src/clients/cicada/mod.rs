//! Client for another Cicada Core: the remote side of the `Cicada`
//! secret provider and filesystem provider kinds.
//!
//! Core's own `cicada_client::CicadaClient` is compiled blocking
//! here (feature `core`), so this is an async reqwest client of its
//! own. Requests are the typed `cicada_client` read requests,
//! posted to `{endpoint}/read/{Variant}`; responses parse into small
//! local structs that tolerate fields a newer or older remote adds
//! or lacks.
//!
//! Auth follows the provider's `credential_id` (see [credential]):
//! api key mode exchanges the key for short-lived api tokens (the
//! secret only ever travels to `/write/CreateApiToken`), signing
//! key mode signs every request for the remote's public key.
//!
//! Hardening: no redirects (reqwest would carry the credential
//! headers along), capped response reads, and errors that echo
//! only the remote's own error message (capped), never a url or an
//! arbitrary body — `last_error` and interpolation errors reach
//! non-admins.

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
use mogh_pki::SpkiPublicKey;
use mogh_resolver::HasResponse;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::clients::{ProviderCredential, http_client_builder};

pub mod credential;
pub mod kms;

pub use credential::{
  CicadaAuth, canonical_credential, ensure_cicada_endpoint,
  validate_api_key_id, warn_http,
};

// ================
//  LOOP GUARD
// ================

/// How many Cores a request has passed through: a local read that
/// resolves a Cicada mapping sends hops + 1, and a Core answering a
/// request over [MAX_HOPS] refuses it (508). Secret mappings (or
/// rendered filesystem sources) between Cores forming a loop then
/// fail fast instead of recursing until timeouts. Unsigned: a best
/// effort loop guard, not a security control.
pub const HOPS_HEADER: &str = "x-cicada-hops";

/// The longest Cicada provider chain a request may travel.
pub const MAX_HOPS: u8 = 3;

tokio::task_local! {
  /// The hop count of the request being served. Read dispatch
  /// never spawns, so every provider resolution a read triggers
  /// runs inside the scope [hops_layer] sets.
  static HOPS: u8;
}

/// The error of an outbound call refused past [MAX_HOPS]. Typed,
/// so callers can tell it apart: it depends on the request's hop
/// count, not on the remote, so it is never negative cached.
#[derive(Debug)]
pub struct HopLimit;

impl std::fmt::Display for HopLimit {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "Cicada provider chain exceeds {MAX_HOPS} hops (do secret \
      mappings or sources between Cores form a loop?)"
    )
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

/// The hop count an outbound call carries, or [HopLimit] past
/// [MAX_HOPS] (nothing is sent then).
fn outbound_hops() -> anyhow::Result<u8> {
  let next =
    HOPS.try_with(|hops| *hops).unwrap_or(0).saturating_add(1);
  if next > MAX_HOPS {
    return Err(HopLimit.into());
  }
  Ok(next)
}

/// The `/read` router layer reading [HOPS_HEADER] (absent = 0):
/// 400 on garbage, 508 over [MAX_HOPS], else the request runs with
/// its hop count in scope for outbound Cicada calls.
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
      anyhow::Error::from(HopLimit)
        .status_code(StatusCode::LOOP_DETECTED),
    );
  }
  Ok(HOPS.scope(hops, next.run(req)).await)
}

// ================
//  LIMITS
// ================

/// Response caps: metadata (listings, records), the resolved
/// secrets of an environment, error bodies, and the public key.
const METADATA_CAP: usize = 32 << 20;
const SECRETS_CAP: usize = 64 << 20;
const ERROR_BODY_CAP: usize = 64 << 10;
const PUBLIC_KEY_CAP: usize = 4 << 10;

/// Files whose listed size exceeds this are skipped by the sync
/// (like git's oversize blobs), keeping their previous content.
pub const MAX_REMOTE_FILE_BYTES: u64 = 64 << 20;

/// How much a rendered file may grow over its listed (template)
/// size: secrets resolved into it.
pub const RENDER_GROWTH_BYTES: u64 = 4 << 20;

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

/// A remote public key is refetched after this (Core keys change
/// only on restart), or when a signature is refused.
const REMOTE_KEY_TTL: Duration = Duration::from_secs(3600);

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

struct CachedToken {
  token: SecretString,
  expires_at: Instant,
}

/// Cached api tokens. Each slot is locked around the mint only, so
/// N concurrent misses of one provider mint one token.
type TokenSlot = Arc<tokio::sync::Mutex<Option<CachedToken>>>;
static TOKENS: LazyLock<DashMap<AuthKey, TokenSlot>> =
  LazyLock::new(Default::default);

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

/// Remote public keys by endpoint (signing key mode), for stored
/// providers.
static REMOTE_KEYS: LazyLock<DashMap<String, ([u8; 32], Instant)>> =
  LazyLock::new(Default::default);

/// Drop the provider's cached tokens and backoffs. Call on
/// provider-level writes (endpoint / credential may have changed),
/// archive, purge and restore. Minted tokens are not revoked: they
/// expire within the hour, and deleting the remote api key cuts
/// them off at once.
pub fn forget_tokens(provider_id: &str) {
  TOKENS.retain(|key, _| key.provider != provider_id);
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

/// The reqwest client of every remote Cicada call: no redirects,
/// idle connections dropped before the remote Core drops them (it
/// closes idle keep-alives at 30s).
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
  credential_id: Option<String>,
  credential: ProviderCredential,
  /// The provider id tokens / keys / backoffs are cached under.
  /// None for candidates (a probe of a credential not stored yet),
  /// which never populate the shared caches.
  provider: Option<String>,
  auth: tokio::sync::OnceCell<Arc<CicadaAuth>>,
  /// A candidate's token / remote key: one mint / fetch per
  /// instance.
  own_token: tokio::sync::Mutex<Option<SecretString>>,
  own_remote_key: tokio::sync::Mutex<Option<[u8; 32]>>,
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
      credential_id: credential_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string),
      credential,
      provider,
      auth: Default::default(),
      own_token: Default::default(),
      own_remote_key: Default::default(),
    })
  }

  /// The parsed credential: the `token_path` file is read (and a
  /// credential that does not parse is refused) on first use.
  async fn auth(&self) -> anyhow::Result<Arc<CicadaAuth>> {
    self
      .auth
      .get_or_try_init(|| async {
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
    serde_json::from_slice(&bytes).with_context(|| {
      format!(
        "Failed to parse the remote Cicada Core's {variant} response"
      )
    })
  }

  /// One authenticated request, retried once where a retry can
  /// succeed (an expired token, a refused signature after the
  /// remote's key changed, a timestamp refusal). Returns the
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
      CicadaAuth::ApiKey { .. } => {
        let token = self.token(&auth, &key, hops).await?;
        let response = self
          .send(
            &method,
            path,
            body,
            Auth::Token(&token),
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
              Auth::Token(&token),
              hops,
              timeout,
            )
            .await?
        } else {
          response
        }
      }
      CicadaAuth::SigningKey {
        private_key,
        public_key,
      } => {
        let remote = self.remote_key(None).await?;
        let response = self
          .send(
            &method,
            path,
            body,
            Auth::Signed(private_key, &remote),
            hops,
            timeout,
          )
          .await?;
        if response.status() != StatusCode::UNAUTHORIZED {
          response
        } else {
          let message = remote_message(response).await;
          let counted = message.contains(COUNTED_FAILURE_MARKER);
          let fresh = self.remote_key(Some(remote)).await?;
          if fresh == remote && counted {
            set_auth_backoff(&key, &message);
            return Err(signing_refused(public_key, &message));
          }
          // The remote restarted with a new key, or refused the
          // timestamp (not counted): once more, signed anew.
          let response = self
            .send(
              &method,
              path,
              body,
              Auth::Signed(private_key, &fresh),
              hops,
              timeout,
            )
            .await?;
          if response.status() == StatusCode::UNAUTHORIZED {
            let date = response
              .headers()
              .get(reqwest::header::DATE)
              .and_then(|date| date.to_str().ok())
              .map(str::to_string);
            let message = remote_message(response).await;
            let skew = clock_skew_secs(date.as_deref());
            if message.contains(COUNTED_FAILURE_MARKER) {
              set_auth_backoff(&key, &message);
              return Err(signing_refused(public_key, &message));
            }
            // The remote refuses a stale timestamp and an unknown key
            // alike ("Invalid client credentials"), and counts
            // neither without its auth limiter: the clocks decide.
            if skew.is_some_and(|skew| skew >= 1) {
              return Err(clock_refused(&message, skew));
            }
            set_auth_backoff(&key, &message);
            return Err(signing_or_clock_refused(
              public_key, &message,
            ));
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
      return read_capped(response, cap).await.with_context(|| {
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
        anyhow::Error::from(HopLimit)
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
      .timeout(timeout);
    match auth {
      Auth::Token(token) => {
        request = request
          .header("x-api-token", sensitive(token.expose_secret())?);
      }
      Auth::Signed(private_key, remote) => {
        // Signed right before sending, over exactly the bytes sent.
        // The permit bounds the signed requests in flight to the
        // remote: each is an auth attempt its limiter counts should
        // it fail (a key change fails every one in flight), and
        // queueing after signing would eat into the timestamp
        // tolerance.
        let permit = signed_permits(&self.origin)
          .acquire_owned()
          .await
          .context("Signed request permits closed")?;
        let (timestamp, signature) = cicada_client::sign_request(
          private_key,
          remote,
          method,
          path,
          body.unwrap_or_default(),
        )?;
        request = request
          .header(
            cicada_client::API_TYPE_HEADER,
            ClientType::User.as_ref(),
          )
          .header(cicada_client::API_SIGNATURE_HEADER, signature)
          .header(cicada_client::API_TIMESTAMP_HEADER, timestamp);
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
    // The shard guard drops at the end of the statement: only the
    // slot's own lock is held across the mint.
    let slot = TOKENS.entry(key.clone()).or_default().clone();
    let mut cached = slot.lock().await;
    // A valid token is served whatever the backoffs: token calls
    // never pass the remote's auth limiter.
    if let Some(token) = &*cached
      && token.expires_at > Instant::now()
    {
      return Ok(token.token.clone());
    }
    // Waiters behind a refused mint fail fast.
    check_backoffs(key, &self.origin)?;
    let minted = self.mint(auth, key, hops).await?;
    let token = minted.token.clone();
    *cached = Some(minted);
    Ok(token)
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
    let Some(slot) = TOKENS.get(key).map(|slot| slot.clone()) else {
      return;
    };
    let mut cached = slot.lock().await;
    if cached.as_ref().is_some_and(|cached| {
      cached.token.expose_secret() == token.expose_secret()
    }) {
      *cached = None;
    }
  }

  /// Exchange the api key for a token at the remote's
  /// `/write/CreateApiToken`: the only request the secret travels
  /// with.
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
    let CicadaAuth::ApiKey {
      key: api_key,
      secret,
    } = auth
    else {
      return Err(anyhow!("Not an api key credential"));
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
    let bytes = read_capped(response, PUBLIC_KEY_CAP * 4).await?;
    let minted: Minted = serde_json::from_slice(&bytes).context(
      "Failed to parse the remote CreateApiToken response",
    )?;
    let minted = Zeroizing::new(minted.token);
    Ok(CachedToken {
      token: SecretString::from(minted.to_string()),
      expires_at: Instant::now()
        + Duration::from_secs(ttl_seconds as u64).mul_f64(0.9),
    })
  }

  // ================
  //  SIGNING KEY MODE
  // ================

  /// The remote Core's public key, the one requests are signed for.
  /// `used`: the key a refused request was signed for, forcing a
  /// fresh fetch.
  async fn remote_key(
    &self,
    used: Option<[u8; 32]>,
  ) -> anyhow::Result<[u8; 32]> {
    if self.provider.is_none() {
      let mut own = self.own_remote_key.lock().await;
      if used.is_none()
        && let Some(key) = *own
      {
        return Ok(key);
      }
      let key = self.fetch_public_key().await?;
      *own = Some(key);
      return Ok(key);
    }
    if used.is_none()
      && let Some(entry) = REMOTE_KEYS.get(&self.endpoint)
      && entry.value().1.elapsed() < REMOTE_KEY_TTL
    {
      return Ok(entry.value().0);
    }
    let key = self.fetch_public_key().await?;
    REMOTE_KEYS.insert(self.endpoint.clone(), (key, Instant::now()));
    Ok(key)
  }

  /// `GET {endpoint}/public_key` (unauthenticated).
  async fn fetch_public_key(&self) -> anyhow::Result<[u8; 32]> {
    let response = http_client()?
      .get(format!("{}/public_key", self.endpoint))
      .timeout(Duration::from_secs(10))
      .send()
      .await
      .map_err(transport_error)?;
    let status = response.status();
    let not_a_key = || {
      anyhow!(
        "The remote did not answer /public_key with an X25519 key \
        ({status}): is the endpoint a Cicada Core? (a reverse proxy \
        must strip any path prefix)"
      )
    };
    if !status.is_success() {
      return Err(not_a_key());
    }
    let bytes = read_capped(response, PUBLIC_KEY_CAP)
      .await
      .map_err(|_| not_a_key())?;
    let text =
      std::str::from_utf8(&bytes).map_err(|_| not_a_key())?;
    SpkiPublicKey::maybe_pem_to_raw_bytes(text)
      .map_err(|_| not_a_key())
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
      public_key: String,
    }
    #[derive(Deserialize)]
    struct RemoteUser {
      #[serde(default)]
      username: String,
      #[serde(default)]
      admin: bool,
      #[serde(default)]
      super_admin: bool,
    }
    let own = own_public_key()?;
    let auth = self.auth().await?;
    if matches!(&*auth, CicadaAuth::SigningKey { .. }) {
      // Always fresh: the key the requests are signed for (a key
      // that is this Core's own is the self check's early answer).
      let remote = self.fetch_public_key().await?;
      if remote == own {
        return Err(anyhow!(
          "The endpoint is this Cicada Core itself: a Cicada \
          provider points at another Core"
        ));
      }
      if self.provider.is_none() {
        *self.own_remote_key.lock().await = Some(remote);
      } else {
        REMOTE_KEYS
          .insert(self.endpoint.clone(), (remote, Instant::now()));
      }
    }
    let info: CoreInfo =
      self.read(&GetCoreInfo {}, METADATA_CAP, TIMEOUT).await?;
    if SpkiPublicKey::maybe_pem_to_raw_bytes(&info.public_key)
      .is_ok_and(|key| key == own)
    {
      return Err(anyhow!(
        "The endpoint is this Cicada Core itself: a Cicada provider \
        points at another Core"
      ));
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
      && (user.admin || user.super_admin)
    {
      warn!(
        "Remote Cicada user '{}' is an admin: a provider's remote \
        user needs only read grants on what it sources",
        user.username
      );
    }
    Ok(())
  }

  /// Best effort: revoke a candidate's token (it served its probe).
  async fn revoke_own_token(&self) {
    let Some(token) = self.own_token.lock().await.take() else {
      return;
    };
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
    // The request struct holds the one copy of the key material
    // outside `Zeroizing` buffers: wiped before the result is even
    // looked at.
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
  /// remote could not decrypt is an error, never an empty file.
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
    let cap = listed_size
      .map(|size| (size + growth).saturating_mul(6) + (1 << 20))
      .unwrap_or((MAX_REMOTE_FILE_BYTES + growth) * 6 + (1 << 20));
    let entity: Entity = self
      .read(
        &GetNode {
          id: NodeId(id.to_string()),
          interpolated: render.is_some(),
          environments: render
            .map(<[String]>::to_vec)
            .unwrap_or_default(),
        },
        usize::try_from(cap).unwrap_or(usize::MAX),
        CONTENT_TIMEOUT,
      )
      .await?;
    let Entity {
      node,
      data,
      encryption_key,
    } = entity;
    if node.id != id
      || node.archived.is_some()
      || node.filesystem != filesystem
      || node.kind != "File"
    {
      return Err(anyhow!(
        "Remote file '{}' changed while syncing (archived, moved or \
        replaced); the next sync picks it up",
        node.name
      ));
    }
    let data = match (data, encryption_key) {
      (Some(data), _) => Zeroizing::new(data),
      (None, Some(_)) => {
        return Err(anyhow!(
          "The remote Cicada Core could not decrypt '{}' (its \
          encryption key is not initialized)",
          node.name
        ));
      }
      (None, None) => Zeroizing::new(String::new()),
    };
    Ok(RemoteContents { node, data })
  }
}

enum Auth<'a> {
  Token(&'a SecretString),
  Signed(&'a [u8; 32], &'a [u8; 32]),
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

/// This Core's own public key, raw.
fn own_public_key() -> anyhow::Result<[u8; 32]> {
  SpkiPublicKey::maybe_pem_to_raw_bytes(
    crate::config::core_keys().load().public.as_str(),
  )
  .context("Failed to read this Core's public key")
}

/// A sensitive header value (redacted by reqwest's Debug).
fn sensitive(value: &str) -> anyhow::Result<HeaderValue> {
  let mut value = HeaderValue::from_str(value).map_err(|_| {
    anyhow!("The credential is not a valid header value")
  })?;
  value.set_sensitive(true);
  Ok(value)
}

/// A transport error, without the url (the endpoint is admin-only
/// config, the errors reach non-admins).
fn transport_error(e: reqwest::Error) -> anyhow::Error {
  let timeout = e.is_timeout();
  let e = anyhow::Error::from(e.without_url());
  if timeout {
    e.context("The remote Cicada Core did not answer in time")
  } else {
    e.context("Failed to reach the remote Cicada Core")
  }
}

/// The remote's own error message (a mogh `Serror` body), capped;
/// a body of another shape is never echoed.
async fn remote_message(response: reqwest::Response) -> String {
  let status = response.status();
  let Ok(bytes) = read_capped(response, ERROR_BODY_CAP).await else {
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
  truncate(message, MAX_REMOTE_MESSAGE_BYTES)
}

fn truncate(mut message: String, max: usize) -> String {
  if message.len() <= max {
    return message;
  }
  let end = (0..=max)
    .rev()
    .find(|at| message.is_char_boundary(*at))
    .unwrap_or_default();
  message.truncate(end);
  message.push_str("... (truncated)");
  message
}

/// Read the body, refusing one over `cap` (by its declared length,
/// else as it streams in).
async fn read_capped(
  mut response: reqwest::Response,
  cap: usize,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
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
    if body.len() + chunk.len() > cap {
      return Err(too_large());
    }
    body.extend_from_slice(&chunk);
  }
  Ok(body)
}

fn signing_refused(public_key: &str, message: &str) -> anyhow::Error {
  anyhow!(
    "The remote Cicada Core refused the signing key: register its \
    public key {public_key} as a signing key of an enabled remote \
    user, check the key is enabled and unexpired, and that this \
    Core's egress IP is within the key's and the user's source IP \
    whitelists | {message}"
  )
}

/// How far the remote's clock (its `Date` header) is from ours,
/// in whole seconds.
fn clock_skew_secs(date: Option<&str>) -> Option<i64> {
  let remote = chrono::DateTime::parse_from_rfc2822(date?).ok()?;
  Some((chrono::Utc::now() - remote.to_utc()).num_seconds().abs())
}

fn clock_refused(message: &str, skew: Option<i64>) -> anyhow::Error {
  let skew = skew
    .map(|skew| format!(" (the clocks differ by about {skew}s)"))
    .unwrap_or_default();
  anyhow!(
    "The remote Cicada Core refused the signed request{skew}: signed \
    requests need both Cores' clocks within the remote's \
    signed_request_timestamp_tolerance_ms (run NTP, raise the \
    remote's tolerance, or use api key auth) | {message}"
  )
}

/// A refused signature a remote without its auth limiter does not
/// tell apart: the key, or the clocks.
fn signing_or_clock_refused(
  public_key: &str,
  message: &str,
) -> anyhow::Error {
  anyhow!(
    "The remote Cicada Core refused the signed request: either the \
    signing key (public key {public_key}) is not registered to an \
    enabled remote user, is disabled or expired, or this Core's \
    egress IP is outside its source IP whitelists; or the clocks \
    differ by more than the remote's \
    signed_request_timestamp_tolerance_ms | {message}"
  )
}

#[cfg(test)]
mod tests;
