//! Vault / OpenBao compatible API, served under `/vault/v1`.
//!
//! Exposes cicada secrets as a single KV v2 secrets engine mounted
//! at `secret`, so Vault clients (the CLI, the official SDKs,
//! External Secrets Operator, Vault Agent templates — and another
//! cicada's Vault secret provider) can read and write them with
//! `VAULT_ADDR` pointed at `<core>/vault`.
//!
//! Path mapping: the longest leading part of the path that is an
//! active environment's path (`app/prod`) is the environment,
//! preferring the longest one the client can read; the rest is the
//! secret name (which may itself contain `/`). Reads see the
//! environment's effective secrets (ancestors included, the
//! nearest wins); writes, deletes, undeletes and destroys are local
//! to the addressed environment. `secret/data/<environment path>`
//! (no name) is the read only Map mode view: every effective secret
//! of the environment as one name -> value map. See [kv].
//! Versions are the secret's checkpoint chain (see
//! `checkpoints.version` in the schema), delete / undelete map
//! onto archive / restore, and destroy clears checkpoints' data,
//! keeping their tombstones (`checkpoints.destroyed_at`).
//!
//! Auth, in order of preference: AppRole login (`role_id` = api
//! key, `secret_id` = its secret) returns a short lived `T_..`
//! token — renewable via `token/renew-self`, revocable via
//! `revoke-self`, exactly the lease model Vault clients expect —
//! which then rides in `X-Vault-Token`. Alternatively the header
//! can carry the api key statically as `<key>:<secret>` (or the
//! bare `K_.._KS_.._S` concatenation); such static credentials are
//! cached briefly so polling clients do not pay the bcrypt
//! verification per request. A Cicada session jwt is accepted
//! too: the one the auth api hands a user, and the one a
//! workload gets from the JWT auth method (`auth/jwt/login`, or
//! `auth/kubernetes/login` for a pod's service account token, see
//! [jwt]) or the auth server's token exchange.

use std::{
  collections::HashMap,
  net::IpAddr,
  sync::{Arc, LazyLock, Mutex},
  time::{Duration, Instant},
};

use axum::{
  Extension, Json, Router,
  extract::{Path, Request},
  http::{HeaderMap, StatusCode},
  middleware::Next,
  response::{IntoResponse, Response},
  routing::get,
};
use mogh_auth_server::{
  AuthImpl as _, RequestAuthentication, request_ip::RequestIp,
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode as _, AddStatusCodeError as _};
use mogh_rate_limit::WithFailureRateLimit as _;
use serde::Deserialize;
use serde_json::json;
use sha2::Digest as _;
use ulid::Ulid;

use cicada_client::entities::{
  ClientType,
  api_token::ApiTokenId,
  log::{LogOperation, LogTargetKind},
  typeid::ResourceId as _,
};

use crate::audit::{AuditActor, AuditTarget, record_actor};
use crate::auth::{
  CicadaAuthImpl,
  middleware::{
    Authenticated, Client, KeySession, get_client_from_auth,
  },
  token::{
    MintedToken, TOKEN_PREFIX, TokenSession, mint_api_token,
    renew_api_token, resolve_api_token, revoke_api_token,
  },
};

mod jwt;
mod kv;

/// The db-backed KV handler suite, run from `crate::db::tests`'
/// `full_db_suite` (the `kv` module is private to this one).
#[cfg(test)]
pub(crate) use kv::{
  vault_capability_suite, vault_kv_suite, vault_retention_suite,
};
#[cfg(test)]
pub(crate) use test_suite::vault_auth_suite;

/// The name of the (single, virtual) KV v2 mount.
pub const MOUNT: &str = "secret";

pub fn router() -> Router {
  // sys/health and sys/seal-status are unauthenticated, like on
  // Vault itself (load balancer health checks, `vault status`).
  let unauthenticated = Router::new()
    .route("/sys/health", get(sys_health))
    .route("/sys/seal-status", get(sys_seal_status))
    .route("/sys/leader", get(sys_leader))
    // AppRole login mints the short lived token, so it is the one
    // credentialed endpoint outside the token middleware.
    .route(
      "/auth/approle/login",
      axum::routing::post(approle_login).put(approle_login),
    )
    // The JWT auth method: workload identity and provider tokens.
    .route(
      "/auth/jwt/login",
      axum::routing::post(jwt::login).put(jwt::login),
    )
    // Vault's Kubernetes auth method: the same exchange, under the
    // path its clients post a pod's service account token to.
    .route(
      "/auth/kubernetes/login",
      axum::routing::post(jwt::login).put(jwt::login),
    );
  hiding_server_errors(unauthenticated)
    .merge(
      Router::new()
        .route("/sys/internal/ui/mounts/{*path}", get(sys_mount))
        .route("/auth/token/lookup-self", get(lookup_self))
        .route(
          "/auth/token/renew-self",
          axum::routing::post(renew_self).put(renew_self),
        )
        .route(
          "/auth/token/revoke-self",
          axum::routing::post(revoke_self).put(revoke_self),
        )
        .route("/secret/data/{*path}", axum::routing::any(kv::data))
        .route(
          "/secret/metadata",
          axum::routing::any(kv::metadata_root),
        )
        .route(
          "/secret/metadata/",
          axum::routing::any(kv::metadata_root),
        )
        .route(
          "/secret/metadata/{*path}",
          axum::routing::any(kv::metadata),
        )
        // The Vault CLI sends these as PUT, the docs say POST —
        // accept both.
        .route(
          "/secret/delete/{*path}",
          axum::routing::post(kv::delete_versions)
            .put(kv::delete_versions),
        )
        .route(
          "/secret/undelete/{*path}",
          axum::routing::post(kv::undelete).put(kv::undelete),
        )
        .route(
          "/secret/destroy/{*path}",
          axum::routing::any(kv::destroy),
        )
        // Runs after authentication. Counts Cicada provider hops, just like the
        // native api reads (see [hops]).
        .layer(axum::middleware::from_fn(hops))
        .layer(axum::middleware::from_fn(authenticate)),
    )
    .fallback(|| async {
      VaultError::new(StatusCode::NOT_FOUND, "unsupported path")
    })
}

// ============
// = RESPONSE =
// ============

/// Wraps response data in the Vault response envelope.
pub(crate) fn respond(data: serde_json::Value) -> Response {
  respond_with_warnings(data, Vec::new())
}

pub(crate) fn respond_with_warnings(
  data: serde_json::Value,
  warnings: Vec<String>,
) -> Response {
  Json(json!({
    "request_id": Ulid::generate().to_string().to_lowercase(),
    "lease_id": "",
    "renewable": false,
    "lease_duration": 0,
    "data": data,
    "wrap_info": null,
    "warnings": if warnings.is_empty() { serde_json::Value::Null } else { json!(warnings) },
    "auth": null,
    "mount_type": "kv",
  }))
  .into_response()
}

/// `router` (the routes answering without a token: the logins,
/// sys/*) answering a server error (5xx) with its top-level message
/// alone, its causes only in Core's log (target `mogh_error`), as the
/// auth router's logins and the supporter api answer (L1-6:
/// mogh_error's hide_server_error_details, in Message mode): a cause
/// can name internals (a database error under a JWT login's user
/// lookup), while the top-level message is Core's own or meant for
/// the caller (a 503 "error validating token: ..."). The body stays
/// in Vault's dialect ([in_vault_dialect]). The token routes keep
/// their details, as the auth router's management api does: their
/// middleware refuses with Vault's bare "permission denied" before
/// anything else runs.
fn hiding_server_errors(router: Router) -> Router {
  router
    .layer(mogh_error::hide_server_error_details(
      mogh_error::ServerErrorDetail::Message,
    ))
    .layer(axum::middleware::map_response(in_vault_dialect))
}

/// [crate::clients::cicada::hops_layer] on the token routes, its
/// refusals (a garbage header, a chain past the limit) in the
/// Vault dialect. The KV reads resolve the environment's secret
/// mappings the way the native reads do, so a chain of Cicada
/// Cores mapping each other's environments through this API (a
/// Vault provider pointed at another Core) carries its hop count
/// here too, and a loop fails fast with 508 instead of recursing
/// until timeouts.
async fn hops(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> Response {
  match crate::clients::cicada::hops_layer(req, next).await {
    Ok(res) => res,
    Err(e) => VaultError::from(e).into_response(),
  }
}

/// The most of a hidden server error's body [in_vault_dialect]
/// reads: the hiding layer wrote one message.
const HIDDEN_ERROR_BODY_BYTES: usize = 64 * 1024;

/// A server error the hiding layer rewrote (mogh's
/// `{ "error", "trace": [] }`) in Vault's `{ "errors": [...] }`,
/// which Vault clients read, with its message; anything unreadable
/// as the status' reason.
async fn in_vault_dialect(res: Response) -> Response {
  if !res.status().is_server_error() {
    return res;
  }
  let (parts, body) = res.into_parts();
  let message = axum::body::to_bytes(body, HIDDEN_ERROR_BODY_BYTES)
    .await
    .ok()
    .and_then(|body| {
      mogh_error::try_deserialize_serror_bytes(&body).ok()
    })
    .map(|serror| serror.error)
    .unwrap_or_else(|| {
      parts
        .status
        .canonical_reason()
        .unwrap_or("Server Error")
        .to_string()
    });
  let mut res =
    VaultError::new(parts.status, message).into_response();
  // The full error stays for the outer layers, as the hiding layer
  // left it.
  *res.extensions_mut() = parts.extensions;
  res
}

/// A Vault dialect error: `{"errors": [...]}` with the status.
pub(crate) struct VaultError {
  status: StatusCode,
  errors: Vec<String>,
  /// The error a server error (5xx) came from, whole, for the
  /// response's [mogh_error::ServerError] extension (as a
  /// [mogh_error::Error] response carries it): the detail hiding of
  /// [hiding_server_errors] keeps its top-level message and logs the
  /// rest. None for an error given as its message.
  error: Option<Arc<mogh_error::anyhow::Error>>,
}

/// Refuses (403, before anything about the request is counted) a
/// Vault login a web browser sent from another site, by the auth
/// server's rule for its token exchanges
/// ([is_cross_site_browser_request](mogh_auth_server::middleware::is_cross_site_browser_request):
/// `Sec-Fetch-Site` other than `same-origin` / `none`, else an
/// `Origin` which isn't Core's). The logins take a body of any
/// content type ("Vault clients do not send a json content type"),
/// so any page can have its visitors post a made up role or jwt
/// with a `no-cors` fetch: counted on the limiter guarding every
/// request of Cicada, that would get everybody behind the visitors'
/// ip refused. Vault CLIs and agents send neither header.
pub(crate) fn refuse_cross_site_login(
  headers: &HeaderMap,
) -> Result<(), VaultError> {
  if mogh_auth_server::middleware::is_cross_site_browser_request(
    &CicadaAuthImpl,
    headers,
  ) {
    return Err(VaultError::new(
      StatusCode::FORBIDDEN,
      "a web browser sent this login from another site: Vault \
      logins are refused to web pages of other sites",
    ));
  }
  Ok(())
}

impl VaultError {
  pub(crate) fn new(
    status: StatusCode,
    message: impl Into<String>,
  ) -> VaultError {
    VaultError {
      status,
      errors: vec![message.into()],
      error: None,
    }
  }

  /// KV 404s carry an empty errors array.
  pub(crate) fn not_found() -> VaultError {
    VaultError {
      status: StatusCode::NOT_FOUND,
      errors: Vec::new(),
      error: None,
    }
  }

  pub(crate) fn bad_request(
    message: impl Into<String>,
  ) -> VaultError {
    VaultError::new(StatusCode::BAD_REQUEST, message)
  }
}

impl From<mogh_error::Error> for VaultError {
  fn from(e: mogh_error::Error) -> VaultError {
    let e = crate::db::sql::conflict_on_unique_violation(e);
    // A read failing on the Cicada provider hop limit answers 508,
    // like the native reads: the calling Core then knows the
    // failure is the chain's, not the remote store's.
    let status = if crate::clients::cicada::is_hop_limit(&e.error) {
      StatusCode::LOOP_DETECTED
    } else {
      e.status
    };
    VaultError {
      status,
      errors: vec![crate::audit::error_text(&e.error)],
      error: Some(Arc::new(e.error)),
    }
  }
}

impl IntoResponse for VaultError {
  fn into_response(self) -> Response {
    // A server error's whole error (its message, when given as
    // one), where the hiding layer finds it.
    let error = self.status.is_server_error().then(|| {
      self.error.unwrap_or_else(|| {
        Arc::new(anyhow!("{}", self.errors.join("; ")))
      })
    });
    let mut res =
      (self.status, Json(json!({ "errors": self.errors })))
        .into_response();
    if let Some(error) = error {
      res.extensions_mut().insert(mogh_error::ServerError(error));
    }
    res
  }
}

/// [Path] answering its rejection (a path that isn't valid UTF-8
/// once percent-decoded) in the Vault dialect, `{"errors": [...]}`
/// with 400, like every other Vault error, rather than axum's plain
/// text a Vault client can't read. The message never repeats the
/// path.
pub(crate) struct VaultPath(pub String);

impl<S: Send + Sync> axum::extract::FromRequestParts<S>
  for VaultPath
{
  type Rejection = VaultError;

  async fn from_request_parts(
    parts: &mut axum::http::request::Parts,
    state: &S,
  ) -> Result<Self, Self::Rejection> {
    Path::<String>::from_request_parts(parts, state)
      .await
      .map(|Path(path)| VaultPath(path))
      .map_err(|_| VaultError::bad_request("invalid path"))
  }
}

/// [axum::extract::Query] answering its rejection (`?version=abc`)
/// in the Vault dialect, like [VaultPath]. The message names the
/// parameter, never its value.
pub(crate) struct VaultQuery<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned>
  axum::extract::FromRequestParts<S> for VaultQuery<T>
{
  type Rejection = VaultError;

  async fn from_request_parts(
    parts: &mut axum::http::request::Parts,
    state: &S,
  ) -> Result<Self, Self::Rejection> {
    axum::extract::Query::<T>::from_request_parts(parts, state)
      .await
      .map(|axum::extract::Query(query)| VaultQuery(query))
      .map_err(|e| VaultError::bad_request(e.body_text()))
  }
}

/// Vault reports missing KV paths as 404 with empty errors; every
/// other failure keeps its message.
pub(crate) fn kv_err(e: mogh_error::Error) -> VaultError {
  if e.status == StatusCode::NOT_FOUND {
    VaultError::not_found()
  } else {
    e.into()
  }
}

// ========
// = AUTH =
// ========

/// How long a verified token skips the bcrypt secret compare. Only
/// the compare is cached: the key row (enabled, expiry, cidr
/// whitelist) and the user row are re-checked on every request,
/// so revocation applies immediately.
const TOKEN_CACHE_TTL: Duration = Duration::from_secs(60);

/// sha256(token) -> verified at. Never holds token plaintext.
type TokenCache = HashMap<[u8; 32], Instant>;

static TOKEN_CACHE: LazyLock<Mutex<TokenCache>> =
  LazyLock::new(Default::default);

/// What the presented `X-Vault-Token` is, for the token self
/// endpoints (lookup / renew / revoke).
#[derive(Clone)]
enum VaultSession {
  /// A static api key credential: no lease.
  Static,
  /// A short lived api token (AppRole login): renewable, revocable.
  ApiToken(TokenSession),
  /// A Cicada session jwt: expires, neither renewable nor
  /// revocable (a new one comes from logging in again).
  Jwt {
    expires: chrono::DateTime<chrono::Utc>,
  },
}

async fn authenticate(
  RequestIp(ip): RequestIp,
  mut req: Request,
  next: Next,
) -> Response {
  match client_for_request(req.headers(), ip).await {
    Ok((client, session)) => {
      req.extensions_mut().insert(client);
      req.extensions_mut().insert(session);
      next.run(req).await
    }
    Err(e) => token_refusal(e).into_response(),
  }
}

/// The token middleware's answer to a failed authentication: Vault's
/// bare 403 "permission denied" for a refused token (the reason stays
/// in Core's log), a 429 for the rate limiter's refusal (the client
/// backs off rather than log in again). Core's own failure (a 5xx
/// from the token, key or user lookups, say the database restarting)
/// is no verdict on the token: answered as a server error, so a
/// client does not discard a token that works again a minute later.
/// The token routes have no layer hiding a server error's causes, so
/// that answer is a fixed text and the causes go to the log. A
/// database error the central mapping puts on the client (a value
/// Postgres cannot store, say) is a refusal like any other.
fn token_refusal(e: mogh_error::Error) -> VaultError {
  let e = crate::db::sql::conflict_on_unique_violation(e);
  if e.status.is_server_error() {
    warn!("VAULT AUTH FAILED on Core's side | {:#}", e.error);
    return VaultError::new(e.status, "internal error");
  }
  debug!("VAULT AUTH FAILED | {:#}", e.error);
  // Back off on rate limit instead of retrying.
  if e.status == StatusCode::TOO_MANY_REQUESTS {
    return VaultError::new(
      StatusCode::TOO_MANY_REQUESTS,
      "too many failed authentication attempts",
    );
  }
  VaultError::new(StatusCode::FORBIDDEN, "permission denied")
}

async fn client_for_request(
  headers: &HeaderMap,
  ip: IpAddr,
) -> mogh_error::Result<(Client, VaultSession)> {
  // The client's to fix, not Core's failure (a 500 would be
  // answered as one, see [token_refusal]).
  let token = headers
    .get("x-vault-token")
    .context("Missing X-Vault-Token")
    .status_code(StatusCode::UNAUTHORIZED)?
    .to_str()
    .context("X-Vault-Token is not valid UTF-8")
    .status_code(StatusCode::UNAUTHORIZED)?
    .trim();

  // A short lived token from AppRole login (or the write api's
  // CreateApiToken): resolved from the token store, no bcrypt, so
  // it is not rate limited here (one indexed lookup).
  if token.starts_with(TOKEN_PREFIX) && !token.contains(':') {
    let (client, session) =
      resolve_api_token(token, ip, true).await?;
    return Ok((client, VaultSession::ApiToken(session)));
  }

  // A Cicada session jwt (an HMAC check and one user lookup, no
  // bcrypt, so not rate limited either): everything the request
  // apis check for a jwt, ie the user's whitelist and `enabled`.
  if looks_like_jwt(token) {
    // The expiry for lookup-self; the request apis' own jwt path
    // below verifies the token again (a second HMAC, cheap) so the
    // user, whitelist and `enabled` checks stay in one place.
    let expires = CicadaAuthImpl
      .jwt_provider()
      .decode_claims(token)
      .ok()
      .and_then(|claims| {
        chrono::DateTime::from_timestamp(claims.exp as i64, 0)
      })
      .context("Invalid client credentials")
      .status_code(StatusCode::UNAUTHORIZED)?;
    let Authenticated { client, .. } = get_client_from_auth(
      RequestAuthentication::Jwt(token.to_string()),
      ip,
      true,
      headers,
    )
    .await?;
    return Ok((client, VaultSession::Jwt { expires }));
  }

  // Static api key credentials: a cache miss pays a bcrypt
  // verification, so this path is failure-rate-limited per ip like
  // every other credential check (AppRole login, the request apis,
  // login). Its 429 travels up to [authenticate].
  static_credential_client(headers, token, ip)
    .with_failure_rate_limit_using_ip(
      CicadaAuthImpl::new().general_rate_limiter(),
      &ip,
    )
    .await
    .map(|client| (client, VaultSession::Static))
}

/// Three base64url segments: a jwt, never an api key (`K_..`,
/// `S_..`) or a `key:secret` pair.
fn looks_like_jwt(token: &str) -> bool {
  !token.contains(':')
    && token.split('.').count() == 3
    && token.bytes().all(|byte| {
      byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)
    })
}

/// The `<key>:<secret>` (or bare `K_.._KS_.._S`) api key
/// credential: the bcrypt compare is cached for
/// [TOKEN_CACHE_TTL], the key row, the user row and both
/// whitelists are read per request either way.
async fn static_credential_client(
  headers: &HeaderMap,
  token: &str,
  ip: IpAddr,
) -> mogh_error::Result<Client> {
  let (key, secret) = split_token(token)?;
  let hash: [u8; 32] = sha2::Sha256::digest(token).into();
  let cached = {
    // Poison tolerant: the cache is a plain map, so a panic while
    // holding the lock cannot leave an entry torn.
    let cache = TOKEN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache
      .get(&hash)
      .is_some_and(|verified| verified.elapsed() < TOKEN_CACHE_TTL)
  };
  if cached {
    // Everything [get_client_from_auth] checks except the bcrypt
    // compare, against the current rows, through the same function
    // as its api key path: a disabled or expired key is an authentic
    // credential the cache entry vouches for, refused uncounted.
    let key = crate::db::query::api_key::find_api_key(key).await?;
    return crate::auth::api_key::api_key_client(key, ip, true)
      .await
      .map(|authenticated| authenticated.client);
  }

  let Authenticated { client, .. } = get_client_from_auth(
    RequestAuthentication::ApiKey { key, secret },
    ip,
    true,
    headers,
  )
  .await?;

  let mut cache =
    TOKEN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
  // The cache stays tiny in practice (one entry per distinct
  // token); drop stale entries opportunistically.
  cache.retain(|_, verified| verified.elapsed() < TOKEN_CACHE_TTL);
  cache.insert(hash, Instant::now());
  Ok(client)
}

/// A Vault token is a cicada api key as `<key>:<secret>`, or the
/// bare `K_.._KS_.._S` concatenation (key and secret are
/// alphanumeric between their `K_`/`_K` and `S_`/`_S` delimiters,
/// so both splits are unambiguous).
fn split_token(token: &str) -> mogh_error::Result<(String, String)> {
  if let Some((key, secret)) = token.split_once(':') {
    return Ok((key.to_string(), secret.to_string()));
  }
  if let Some(split) = token.find("_KS_") {
    let (key, secret) = token.split_at(split + 2);
    return Ok((key.to_string(), secret.to_string()));
  }
  // A 401, which counts against the ip like any other malformed
  // credential (a 5xx would not count since mogh_rate_limit 3).
  Err(
    anyhow!(
      "X-Vault-Token must be a cicada api key as '<key>:<secret>'"
    )
    .status_code(StatusCode::UNAUTHORIZED),
  )
}

// =======
// = SYS =
// =======

async fn sys_health() -> Response {
  Json(json!({
    "initialized": true,
    "sealed": false,
    "standby": false,
    "performance_standby": false,
    "replication_performance_mode": "disabled",
    "replication_dr_mode": "disabled",
    "server_time_utc": chrono::Utc::now().timestamp(),
    "version": format!("cicada/{}", env!("CARGO_PKG_VERSION")),
    "cluster_name": "cicada",
    "cluster_id": "",
  }))
  .into_response()
}

async fn sys_seal_status() -> Response {
  Json(json!({
    "type": "shamir",
    "initialized": true,
    "sealed": false,
    "t": 0,
    "n": 0,
    "progress": 0,
    "nonce": "",
    "version": format!("cicada/{}", env!("CARGO_PKG_VERSION")),
    "build_date": "",
    "migration": false,
    "recovery_seal": false,
    "storage_type": "postgres",
  }))
  .into_response()
}

/// `vault status` / HA aware clients probe this after seal-status.
async fn sys_leader() -> Response {
  // No `active_time`: Go clients parse it as RFC3339 when present.
  Json(json!({
    "ha_enabled": false,
    "is_self": false,
    "leader_address": "",
    "leader_cluster_address": "",
    "performance_standby": false,
    "performance_standby_last_remote_wal": 0,
  }))
  .into_response()
}

/// Mount discovery: `vault kv` subcommands call this to learn the
/// mount is KV v2 before building `data/` / `metadata/` paths.
async fn sys_mount(
  VaultPath(path): VaultPath,
) -> Result<Response, VaultError> {
  let path = path.trim_matches('/');
  if path != MOUNT && !path.starts_with(&format!("{MOUNT}/")) {
    return Err(VaultError::new(
      StatusCode::FORBIDDEN,
      format!(
        "preflight capability check returned 403, please ensure \
         client's policies grant access to path \"{path}/\"",
      ),
    ));
  }
  Ok(respond(json!({
    "accessor": "kv_cicada",
    "path": format!("{MOUNT}/"),
    "type": "kv",
    "options": { "version": "2" },
    "local": false,
    "seal_wrap": false,
    "external_entropy_access": false,
  })))
}

// ==============
// = AUTH TOKEN =
// ==============

/// The token string the request presented, echoed back where
/// Vault responses carry the token (lookup-self, renew-self).
fn presented_token(headers: &HeaderMap) -> String {
  headers
    .get("x-vault-token")
    .and_then(|token| token.to_str().ok())
    .map(|token| token.trim().to_string())
    .unwrap_or_default()
}

/// Login / renew responses carry the `auth` block instead of data.
fn respond_auth(auth: serde_json::Value) -> Response {
  Json(json!({
    "request_id": Ulid::generate().to_string().to_lowercase(),
    "lease_id": "",
    "renewable": false,
    "lease_duration": 0,
    "data": null,
    "wrap_info": null,
    "warnings": null,
    "auth": auth,
  }))
  .into_response()
}

#[derive(Deserialize)]
struct ApproleLoginBody {
  role_id: String,
  secret_id: String,
}

/// AppRole login: `role_id` is a cicada api key, `secret_id` its
/// secret. Mints a short lived token (see `auth::token`) — the
/// lease model AppRole capable clients (Vault Agent, External
/// Secrets Operator, another cicada) expect: the durable
/// credential only travels here, everything else presents the
/// expiring, revocable token.
async fn approle_login(
  RequestIp(ip): RequestIp,
  headers: HeaderMap,
  // Bytes, not Json: Vault clients do not send a json content
  // type header.
  body: axum::body::Bytes,
) -> Result<Response, VaultError> {
  refuse_cross_site_login(&headers)?;
  let body: ApproleLoginBody = serde_json::from_slice(&body)
    .map_err(|_| {
      VaultError::bad_request("unable to parse request body")
    })?;
  let minted = mint_api_token(
    body.role_id,
    body.secret_id,
    ip,
    String::from("approle login"),
    None,
  )
  .with_failure_rate_limit_using_ip(
    CicadaAuthImpl::new().general_rate_limiter(),
    &ip,
  )
  .await
  .map_err(approle_refusal)?;
  record_approle_login(ip, &minted);
  let lease = lease_seconds(minted.expires);
  Ok(respond_auth(json!({
    "client_token": minted.token,
    "accessor": "",
    "policies": ["default"],
    "token_policies": ["default"],
    "identity_policies": [],
    "metadata": { "username": minted.user.username },
    "lease_duration": lease,
    "renewable": true,
    "entity_id": minted.user.id.0,
    "token_type": "service",
    "orphan": true,
    "num_uses": 0,
  })))
}

/// The AppRole login's answer to a failed mint: Vault's 400
/// "invalid role or secret ID" for refused credentials, a 429 for
/// the rate limiter's refusal (not a verdict on the credentials: the
/// client backs off instead of treating its, possibly valid, role as
/// invalid). Core's own failure (a 5xx from the key, user or token
/// queries) is answered as itself: the role may be fine, and the
/// route's [hiding_server_errors] layer keeps the causes out of the
/// answer. A database error the central mapping puts on the client
/// (a NUL in the role id, which Postgres cannot store) stays a
/// refused credential. The limiter counted (or not) before this
/// mapping runs.
fn approle_refusal(e: mogh_error::Error) -> VaultError {
  debug!("VAULT APPROLE LOGIN FAILED | {:#}", e.error);
  let e = crate::db::sql::conflict_on_unique_violation(e);
  if e.status.is_server_error() {
    return VaultError::from(e);
  }
  if e.status == StatusCode::TOO_MANY_REQUESTS {
    return VaultError::new(
      StatusCode::TOO_MANY_REQUESTS,
      "too many failed authentication attempts",
    );
  }
  VaultError::bad_request("invalid role or secret ID")
}

/// The lease a login or renewal hands out: the seconds until the
/// token expires, rounded up, so a token minted for an hour reports
/// `3600` as Vault does, not the `3599` the milliseconds since the
/// mint would truncate it to.
fn lease_seconds(expires: chrono::DateTime<chrono::Utc>) -> i64 {
  let remaining =
    (expires - chrono::Utc::now()).num_milliseconds().max(0);
  (remaining + 999) / 1000
}

/// Records a granted AppRole login like every other login (one
/// `Login` per session or token granted): by the key's user,
/// targeting the api key it came through (as a provider or issuer
/// login targets those), stamped with when the token expires. The
/// native `CreateApiToken` is recorded too (a `Create`, by the
/// write dispatch), so the moment and ip a key minted a credential
/// reach the trail either way. Refused logins are not recorded
/// (Core's logs and rate limiting cover them), like the others.
fn record_approle_login(ip: IpAddr, minted: &MintedToken) {
  let Ok(id) = minted.user.id.to_u128() else {
    // An authenticated user always carries a well formed id.
    error!("Invalid user id recording an AppRole login");
    return;
  };
  record_actor(
    LogOperation::Login,
    "VaultAppRoleLogin",
    AuditActor {
      kind: ClientType::User,
      id: uuid::Uuid::from_u128(id),
      name: Some(minted.user.username.clone()),
    },
    ip,
    minted.key.audit_target().into_iter().collect(),
    None,
    Some(minted.expires),
  );
}

/// The api token a token self operation acts on, as its record's
/// target: the token the request presented, none for a static key
/// or a session jwt (whose operation is refused).
fn presented_token_target(
  session: &VaultSession,
) -> Option<AuditTarget> {
  match session {
    VaultSession::ApiToken(session) => AuditTarget::id(
      LogTargetKind::ApiToken,
      &ApiTokenId::from_u128(session.id.as_u128()),
    ),
    VaultSession::Static | VaultSession::Jwt { .. } => None,
  }
}

/// Records a token self operation (renew-self / revoke-self) like
/// its native counterpart's write (`RenewApiToken` /
/// `RevokeApiToken`), succeeded or refused, the refusal's message
/// kept.
fn record_token_self(
  operation: LogOperation,
  method: &'static str,
  client: &Client,
  ip: IpAddr,
  target: Option<AuditTarget>,
  error: Option<&VaultError>,
) {
  let error = error.map(|e| {
    anyhow!("{}", e.errors.join("; ")).status_code(e.status)
  });
  crate::audit::record(
    operation,
    method,
    client,
    ip,
    target.into_iter().collect(),
    error.as_ref(),
  );
}

#[derive(Default, Deserialize)]
struct RenewSelfBody {
  /// Integer seconds, or a Go style duration string ("90m").
  increment: Option<serde_json::Value>,
}

fn increment_seconds(
  increment: Option<serde_json::Value>,
) -> Option<i64> {
  match increment? {
    serde_json::Value::Number(number) => number.as_i64(),
    serde_json::Value::String(duration) => {
      let duration = duration.trim();
      if let Ok(seconds) = duration.parse::<i64>() {
        return Some(seconds);
      }
      // Split on chars, not bytes: a multi-byte final char would
      // make a byte-indexed split_at panic on request data.
      let mut chars = duration.chars();
      let unit = chars.next_back()?;
      let value = chars.as_str().parse::<i64>().ok()?;
      // Checked: an absurd value would otherwise overflow into a
      // negative increment (which the ttl clamp turns into the
      // 60 second floor), instead of being ignored like the
      // other unparseable increments.
      match unit {
        's' => Some(value),
        'm' => value.checked_mul(60),
        'h' => value.checked_mul(3_600),
        _ => None,
      }
    }
    _ => None,
  }
}

/// Extends the presented token's lease (default ttl when no
/// increment given), capped at its hard max — after which the
/// client re-authenticates through AppRole login. Recorded like
/// the native `RenewApiToken` (an `Update`, `VaultRenewApiToken`).
async fn renew_self(
  Extension(client): Extension<Client>,
  Extension(session): Extension<VaultSession>,
  RequestIp(ip): RequestIp,
  headers: HeaderMap,
  body: axum::body::Bytes,
) -> Result<Response, VaultError> {
  let mut targets = presented_token_target(&session)
    .into_iter()
    .collect::<Vec<_>>();
  // The record is written by a task of its own. A client can revoke
  // the token before that.
  crate::audit::snapshot_names(&mut targets).await;
  let res = renew_presented_token(session, &headers, &body).await;
  record_token_self(
    LogOperation::Update,
    "VaultRenewApiToken",
    &client,
    ip,
    targets.pop(),
    res.as_ref().err(),
  );
  res
}

async fn renew_presented_token(
  session: VaultSession,
  headers: &HeaderMap,
  body: &[u8],
) -> Result<Response, VaultError> {
  let session = match session {
    VaultSession::ApiToken(session) => session,
    VaultSession::Static => {
      return Err(VaultError::bad_request(
        "lease is not renewable: static api key credentials have \
         no lease (log in through auth/approle/login for a \
         renewable token)",
      ));
    }
    VaultSession::Jwt { .. } => {
      return Err(VaultError::bad_request(
        "lease is not renewable: a session token lives for its \
         ttl (log in again for a new one)",
      ));
    }
  };
  // Bytes, not Json: Vault clients do not send a json content
  // type header, and `bao token renew` sends no body at all.
  let body: RenewSelfBody =
    serde_json::from_slice(body).unwrap_or_default();
  let expires =
    renew_api_token(&session, increment_seconds(body.increment))
      .await?;
  let lease = lease_seconds(expires);
  Ok(respond_auth(json!({
    "client_token": presented_token(headers),
    "accessor": "",
    "policies": ["default"],
    "token_policies": ["default"],
    "metadata": null,
    "lease_duration": lease,
    "renewable": true,
    "token_type": "service",
    "orphan": true,
    "num_uses": 0,
  })))
}

/// Revokes the presented token immediately. Recorded like the
/// native `RevokeApiToken` (a `Delete`, `VaultRevokeApiToken`),
/// the token named before its row goes.
async fn revoke_self(
  Extension(client): Extension<Client>,
  Extension(session): Extension<VaultSession>,
  RequestIp(ip): RequestIp,
) -> Result<Response, VaultError> {
  let mut targets = presented_token_target(&session)
    .into_iter()
    .collect::<Vec<_>>();
  crate::audit::snapshot_names(&mut targets).await;
  let res = revoke_presented_token(session).await;
  record_token_self(
    LogOperation::Delete,
    "VaultRevokeApiToken",
    &client,
    ip,
    targets.pop(),
    res.as_ref().err(),
  );
  res
}

async fn revoke_presented_token(
  session: VaultSession,
) -> Result<Response, VaultError> {
  let session = match session {
    VaultSession::ApiToken(session) => session,
    VaultSession::Static => {
      return Err(VaultError::bad_request(
        "static api key credentials have no token to revoke",
      ));
    }
    // Vault's answer for a batch token, which a session token is
    // (see [lookup_self]).
    VaultSession::Jwt { .. } => {
      return Err(VaultError::bad_request(
        "a session token is a batch token: it cannot be revoked, \
         and expires with its ttl",
      ));
    }
  };
  revoke_api_token(&session).await?;
  Ok(StatusCode::NO_CONTENT.into_response())
}

/// Token self lookup, used by clients to validate credentials on
/// startup (including cicada's own Vault secret provider probe).
/// Short lived tokens and session jwts report their real ttl;
/// static api key credentials report a non-expiring token. A
/// session jwt is a `batch` token in Vault's terms (stateless,
/// neither renewable nor revocable, gone at its ttl), which the
/// clients that revoke their token after use, External Secrets
/// Operator among them, check for and then leave alone; the
/// others are `service` tokens.
async fn lookup_self(
  Extension(client): Extension<Client>,
  Extension(session): Extension<VaultSession>,
  headers: HeaderMap,
) -> Result<Response, VaultError> {
  let user = client.as_user().map_err(VaultError::from)?;
  let token_type = match session {
    VaultSession::Jwt { .. } => "batch",
    VaultSession::ApiToken(_) | VaultSession::Static => "service",
  };
  let expire_time = |expires: chrono::DateTime<chrono::Utc>| {
    json!(
      expires.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    )
  };
  let (id, ttl, expire_time, renewable, display_name) = match session
  {
    VaultSession::ApiToken(session) => (
      presented_token(&headers),
      session.ttl_seconds(),
      expire_time(session.expires),
      true,
      format!(
        "{} ({})",
        match session.key {
          KeySession::ApiKey(_) => "cicada-api-key",
          KeySession::SigningKey(_) => "cicada-signing-key",
        },
        user.username
      ),
    ),
    VaultSession::Jwt { expires } => (
      presented_token(&headers),
      (expires - chrono::Utc::now()).num_seconds().max(0),
      expire_time(expires),
      false,
      format!(
        "{} ({})",
        if user.workload.is_some() {
          "cicada-jwt-workload"
        } else {
          "cicada-jwt"
        },
        user.username
      ),
    ),
    VaultSession::Static => (
      String::new(),
      0,
      json!(null),
      false,
      format!("cicada-api-key ({})", user.username),
    ),
  };
  Ok(respond(json!({
    "accessor": "",
    "creation_time": 0,
    "creation_ttl": 0,
    "display_name": display_name,
    "entity_id": user.id.0,
    "expire_time": expire_time,
    "explicit_max_ttl": 0,
    "id": id,
    "issue_time": "",
    "meta": { "username": user.username },
    "num_uses": 0,
    "orphan": true,
    "path": "auth/token/create",
    "policies": ["default"],
    "renewable": renewable,
    "ttl": ttl,
    "type": token_type,
  })))
}

#[cfg(test)]
mod tests {
  use super::*;

  /// `auth/kubernetes/login` is the JWT login under the path Vault's
  /// Kubernetes auth method uses: both take the same body (here
  /// refused the same way, before anything is exchanged), as POST
  /// and as PUT, the Vault CLI's method. Any other auth method
  /// stays an unsupported path.
  #[tokio::test]
  async fn kubernetes_login_is_the_jwt_login() {
    use axum::{body::Body, extract::ConnectInfo};
    use tower::ServiceExt as _;
    let app = router();
    let answer = async |method: &str, path: &str, body: &str| {
      let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .body(Body::from(body.to_string()))
        .unwrap();
      // What the request ip extractor falls back to.
      request.extensions_mut().insert(ConnectInfo(
        std::net::SocketAddr::from(([127, 0, 0, 1], 4000)),
      ));
      let response = app.clone().oneshot(request).await.unwrap();
      let status = response.status();
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      (
        status,
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
      )
    };
    for method in ["POST", "PUT"] {
      let jwt =
        answer(method, "/auth/jwt/login", r#"{"jwt": ""}"#).await;
      assert_eq!(
        jwt,
        (
          StatusCode::BAD_REQUEST,
          json!({ "errors": ["missing jwt"] })
        ),
        "{method}"
      );
      assert_eq!(
        answer(method, "/auth/kubernetes/login", r#"{"jwt": ""}"#)
          .await,
        jwt,
        "{method}"
      );
    }
    assert_eq!(
      answer("POST", "/auth/ldap/login", "{}").await.0,
      StatusCode::NOT_FOUND
    );
  }

  /// The hop count layer on the token routes refuses in the Vault
  /// dialect (a chain past the limit 508, a garbage header 400),
  /// and a read failing on the limit converts to 508, as the
  /// native reads answer it. The requests carry what a calling
  /// Core sends: the count with the chain of Core ids, one per Core
  /// passed.
  #[tokio::test]
  async fn hop_limit_refusals_in_vault_dialect() {
    use axum::{body::Body, routing::get};
    use tower::ServiceExt as _;

    use crate::clients::cicada::{HOPS_HEADER, MAX_HOPS, VIA_HEADER};
    let app = Router::new()
      .route("/secret/data/{*path}", get(|| async { StatusCode::OK }))
      .layer(axum::middleware::from_fn(hops));
    let answer = async |hops: &str, cores: u8| {
      let via = (0..cores)
        .map(|i| format!("core{i}"))
        .collect::<Vec<_>>()
        .join(",");
      let response = app
        .clone()
        .oneshot(
          axum::http::Request::builder()
            .uri("/secret/data/app/x")
            .header(HOPS_HEADER, hops)
            .header(VIA_HEADER, via)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
      let status = response.status();
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      (
        status,
        serde_json::from_slice::<serde_json::Value>(&body).ok(),
      )
    };
    assert_eq!(
      answer(&MAX_HOPS.to_string(), MAX_HOPS).await.0,
      StatusCode::OK
    );
    let (status, body) =
      answer(&(MAX_HOPS + 1).to_string(), MAX_HOPS + 1).await;
    assert_eq!(status, StatusCode::LOOP_DETECTED);
    let message =
      body.unwrap()["errors"][0].as_str().unwrap().to_string();
    assert!(
      message.contains(&format!("exceeds {MAX_HOPS} hops")),
      "{message}"
    );
    let (status, body) = answer("many", 1).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
      body.unwrap()["errors"],
      json!(["Invalid 'x-cicada-hops' header"])
    );
    let e = VaultError::from(mogh_error::Error::from(
      mogh_error::anyhow::Error::from(
        crate::clients::cicada::HopLimit::Loop,
      ),
    ));
    assert_eq!(e.status, StatusCode::LOOP_DETECTED);
  }

  /// The routes answering without a token (the logins, sys/*) keep a
  /// server error's causes to Core's log: their Vault dialect body
  /// holds the top-level message alone (Core's own, or one meant for
  /// the caller), and a server error built from no error its
  /// status' reason. The token routes keep theirs whole.
  #[tokio::test]
  async fn unauthenticated_server_errors_hide_their_causes() {
    use axum::{body::Body, routing::post};
    use tower::ServiceExt as _;
    async fn failing() -> Result<Response, VaultError> {
      Err(
        mogh_error::Error::from(
          anyhow!("db.internal:5432 refused the connection")
            .context("Failed to query database for user"),
        )
        .into(),
      )
    }
    async fn unavailable() -> Result<Response, VaultError> {
      Err(VaultError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "error validating token: the issuer's keys could not be \
        fetched",
      ))
    }
    async fn bare() -> StatusCode {
      StatusCode::BAD_GATEWAY
    }
    let app = hiding_server_errors(
      Router::new()
        .route("/auth/jwt/login", post(failing))
        .route("/sys/health", get(unavailable))
        .route("/sys/leader", get(bare)),
    )
    .merge(Router::new().route("/secret/data/{*path}", get(failing)));
    let answer = async |method: &str, path: &str| {
      let response = app
        .clone()
        .oneshot(
          axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
      let status = response.status();
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      let body: serde_json::Value =
        serde_json::from_slice(&body).unwrap();
      (status, body)
    };
    assert_eq!(
      answer("POST", "/auth/jwt/login").await,
      (
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "errors": ["Failed to query database for user"] })
      )
    );
    assert_eq!(
      answer("GET", "/sys/health").await,
      (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({ "errors": [
          "error validating token: the issuer's keys could not be fetched"
        ] })
      )
    );
    assert_eq!(
      answer("GET", "/sys/leader").await,
      (
        StatusCode::BAD_GATEWAY,
        json!({ "errors": ["Bad Gateway"] })
      )
    );
    let (status, body) = answer("GET", "/secret/data/app/x").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.to_string().contains("db.internal"), "{body}");
  }

  /// Core's own failure under the AppRole login or the token
  /// middleware (a 5xx from the key, user or token lookups) is a
  /// server error, never "invalid role or secret ID" / "permission
  /// denied": the credentials may be fine. Refusals keep Vault's
  /// answers. The login's hiding layer trims the server error to its
  /// top-level message; the token routes have none, so the middleware
  /// answers a fixed text.
  #[tokio::test]
  async fn core_failures_are_no_credential_refusals() {
    use axum::{body::Body, routing::post};
    use tower::ServiceExt as _;
    fn failed(status: StatusCode) -> mogh_error::Error {
      anyhow!("db.internal:5432 refused the connection")
        .context("Failed to query database for api key")
        .status_code(status)
    }
    let answer = |e: VaultError| (e.status, e.errors);
    let refused = |message: &str| vec![String::from(message)];

    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
      assert_eq!(
        answer(approle_refusal(failed(status))),
        (
          StatusCode::BAD_REQUEST,
          refused("invalid role or secret ID")
        )
      );
      assert_eq!(
        answer(token_refusal(failed(status))),
        (StatusCode::FORBIDDEN, refused("permission denied"))
      );
    }
    let backoff = (
      StatusCode::TOO_MANY_REQUESTS,
      refused("too many failed authentication attempts"),
    );
    assert_eq!(
      answer(approle_refusal(failed(StatusCode::TOO_MANY_REQUESTS))),
      backoff
    );
    assert_eq!(
      answer(token_refusal(failed(StatusCode::TOO_MANY_REQUESTS))),
      backoff
    );
    for status in [
      StatusCode::INTERNAL_SERVER_ERROR,
      StatusCode::SERVICE_UNAVAILABLE,
    ] {
      assert_eq!(approle_refusal(failed(status)).status, status);
      assert_eq!(
        answer(token_refusal(failed(status))),
        (status, refused("internal error"))
      );
    }

    // Through the login's layer: the top-level message only.
    let app = hiding_server_errors(Router::new().route(
      "/auth/approle/login",
      post(async || -> Result<Response, VaultError> {
        Err(approle_refusal(failed(
          StatusCode::INTERNAL_SERVER_ERROR,
        )))
      }),
    ));
    let response = app
      .oneshot(
        axum::http::Request::post("/auth/approle/login")
          .body(Body::empty())
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
      .await
      .unwrap();
    let body: serde_json::Value =
      serde_json::from_slice(&body).unwrap();
    assert_eq!(
      body,
      json!({ "errors": ["Failed to query database for api key"] })
    );
  }

  #[test]
  fn tokens_split_on_colon_or_the_key_secret_boundary() {
    // The explicit `<key>:<secret>` form.
    assert_eq!(
      split_token("K_abc_K:S_def_S").unwrap(),
      (String::from("K_abc_K"), String::from("S_def_S")),
    );
    // The bare concatenation splits at the `_KS_` boundary.
    assert_eq!(
      split_token("K_abc_KS_def_S").unwrap(),
      (String::from("K_abc_K"), String::from("S_def_S")),
    );
    assert!(split_token("garbage").is_err());
    assert!(split_token("").is_err());
  }

  #[test]
  fn increments_parse_seconds_and_go_style_durations() {
    assert_eq!(increment_seconds(None), None);
    // Integer seconds, and integer seconds as a string.
    assert_eq!(increment_seconds(Some(json!(300))), Some(300));
    assert_eq!(increment_seconds(Some(json!("300"))), Some(300));
    // Go style duration suffixes.
    assert_eq!(increment_seconds(Some(json!("45s"))), Some(45));
    assert_eq!(increment_seconds(Some(json!("5m"))), Some(300));
    assert_eq!(increment_seconds(Some(json!("1h"))), Some(3600));
    assert_eq!(increment_seconds(Some(json!(" 90m "))), Some(5400));
    // Garbage yields None (renew falls back to the default ttl).
    assert_eq!(increment_seconds(Some(json!("soon"))), None);
    assert_eq!(increment_seconds(Some(json!("10d"))), None);
    assert_eq!(increment_seconds(Some(json!(""))), None);
    assert_eq!(increment_seconds(Some(json!(true))), None);
    // So does a value whose unit conversion would overflow,
    // rather than a wrapped (negative) increment.
    assert_eq!(
      increment_seconds(Some(json!(format!("{}m", i64::MAX)))),
      None
    );
    assert_eq!(
      increment_seconds(Some(json!(format!("{}h", i64::MIN)))),
      None
    );
  }
}

/// Db-backed auth tests, called from `crate::db::tests`'
/// `full_db_suite` (see the kv suite for why they live here).
#[cfg(test)]
mod test_suite {
  use std::net::Ipv4Addr;

  use axum::http::{HeaderValue, StatusCode};
  use cicada_client::api::write::{
    CreateUser, UpdateApiKey, UpdateUser,
  };

  use cicada_client::entities::log::LogRecord;

  use super::*;
  use crate::db::{query, sql::Page, tests::TEST_IP};

  /// The user's audit records of `method`, once at least `count`
  /// landed (recording runs on a spawned task), and a moment longer
  /// so one too many would show.
  async fn records_of(
    user: uuid::Uuid,
    method: &str,
    count: usize,
  ) -> Vec<LogRecord> {
    let records = async || {
      query::log::list_logs(
        query::log::LogFilters {
          actors: vec![user],
          methods: vec![String::from(method)],
          ..Default::default()
        },
        &[],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap()
    };
    for _ in 0..250 {
      if records().await.len() >= count {
        tokio::time::sleep(Duration::from_millis(100)).await;
        return records().await;
      }
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {count} {method} record(s)");
  }

  /// The Vault token auth: a static `key:secret` token resolves the
  /// key holder; a repeat presents from the bcrypt cache and still
  /// re-checks the key row (disabled) and the key / user
  /// whitelists against the request ip, so revocation and
  /// whitelist changes apply on the next request, not after the
  /// cache ttl. A token with the wrong secret never hits the cache
  /// (different string, different hash). Then the AppRole login,
  /// the token middleware's answers, session jwts as tokens, and
  /// the JWT auth method end to end.
  pub(crate) async fn vault_auth_suite() {
    const OUTSIDE: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

    let user = query::user::create_user(CreateUser {
      username: String::from("vault-auth-user"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: Some(false),
      cidr_whitelist: None,
    })
    .await
    .unwrap();
    let secret = "vault-auth-secret";
    let key = query::api_key::create_api_key(
      query::api_key::CreateApiKeyQuery {
        user: user.id.clone(),
        name: String::from("vault-auth-key"),
        key: String::from("K_vaultauth_K"),
        // Low cost keeps the bcrypt verifications fast in tests.
        secret: bcrypt::hash(secret, 4).unwrap(),
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap();
    let token = format!("{}:{secret}", key.key);
    let mut headers = HeaderMap::new();
    headers.insert(
      "x-vault-token",
      HeaderValue::from_str(&token).unwrap(),
    );
    let resolve = |ip| client_for_request(&headers, ip);
    let refused =
      |result: mogh_error::Result<_>, status, label: &str| {
        match result {
          Ok(_) => panic!("{label} must be refused"),
          Err(e) => assert_eq!(e.status, status, "{label}"),
        }
      };
    let hash: [u8; 32] = sha2::Sha256::digest(&token).into();
    let cached = || {
      TOKEN_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&hash)
    };

    // The bcrypt path, which fills the cache...
    assert!(!cached());
    let (client, session) = resolve(TEST_IP).await.unwrap();
    assert!(matches!(client, Client::User(u) if u.id.0 == user.id.0));
    assert!(matches!(session, VaultSession::Static));
    assert!(cached());
    // ...then the cached path.
    assert!(resolve(TEST_IP).await.is_ok());

    // A key whitelist set after caching applies on the next request.
    query::api_key::update_api_key(UpdateApiKey {
      id: key.id.clone(),
      name: None,
      enabled: None,
      cidr_whitelist: Some(vec![String::from("10.1.2.0/24")]),
    })
    .await
    .unwrap();
    assert!(cached());
    refused(
      resolve(OUTSIDE).await,
      StatusCode::FORBIDDEN,
      "cached, outside key whitelist",
    );
    assert!(resolve(TEST_IP).await.is_ok());

    // So does the user's.
    let set_user = |cidr_whitelist: Vec<String>| {
      query::user::update_user(UpdateUser {
        id: user.id.clone(),
        username: None,
        enabled: None,
        groups: None,
        admin: None,
        cidr_whitelist: Some(cidr_whitelist),
      })
    };
    set_user(vec![String::from("203.0.113.0/24")])
      .await
      .unwrap();
    refused(
      resolve(TEST_IP).await,
      StatusCode::FORBIDDEN,
      "cached, outside user whitelist",
    );
    set_user(Vec::new()).await.unwrap();
    assert!(resolve(TEST_IP).await.is_ok());

    // Disabling the key cuts the cached token off immediately.
    query::api_key::update_api_key(UpdateApiKey {
      id: key.id.clone(),
      name: None,
      enabled: Some(true),
      cidr_whitelist: None,
    })
    .await
    .unwrap();
    assert!(resolve(TEST_IP).await.is_ok());
    query::api_key::update_api_key(UpdateApiKey {
      id: key.id.clone(),
      name: None,
      enabled: Some(false),
      cidr_whitelist: None,
    })
    .await
    .unwrap();
    assert!(cached());
    refused(
      resolve(TEST_IP).await,
      StatusCode::UNAUTHORIZED,
      "cached, key disabled",
    );
    // The cache entry vouches for the secret, so the refusals of the
    // disabled and of the expired key are of an authentic
    // credential: uncounted, like on the bcrypt path. Past the
    // attempt limit from one ip, a valid static token from that ip
    // still passes (a pod polling with its revoked key does not
    // lock out its node's other clients). From an ip of its own in
    // the key's whitelist.
    let config = crate::config::core_config();
    if !config.auth_rate_limit_disabled {
      const POLLER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 212));
      let attempts = config.auth_rate_limit_max_attempts as usize;
      for attempt in 0..=attempts {
        assert!(cached());
        refused(
          resolve(POLLER).await,
          StatusCode::UNAUTHORIZED,
          &format!("cached, key disabled, attempt {attempt}"),
        );
      }
      query::api_key::update_api_key(UpdateApiKey {
        id: key.id.clone(),
        name: None,
        enabled: Some(true),
        cidr_whitelist: None,
      })
      .await
      .unwrap();
      let expire =
        |expires_at: Option<chrono::DateTime<chrono::Utc>>| {
          sqlx::query(
            "UPDATE api_keys SET expires_at = $2 WHERE key = $1",
          )
          .bind(key.key.clone())
          .bind(expires_at)
          .execute(crate::db::pool())
        };
      expire(Some(chrono::Utc::now() - chrono::Duration::seconds(1)))
        .await
        .unwrap();
      for attempt in 0..=attempts {
        assert!(cached());
        refused(
          resolve(POLLER).await,
          StatusCode::UNAUTHORIZED,
          &format!("cached, key expired, attempt {attempt}"),
        );
      }
      expire(None).await.unwrap();
      assert!(resolve(POLLER).await.is_ok());
      query::api_key::update_api_key(UpdateApiKey {
        id: key.id.clone(),
        name: None,
        enabled: Some(false),
        cidr_whitelist: None,
      })
      .await
      .unwrap();
    }

    // The wrong secret is a different token string: never cached.
    let mut wrong = HeaderMap::new();
    wrong.insert(
      "x-vault-token",
      HeaderValue::from_str(&format!("{}:nope", key.key)).unwrap(),
    );
    // Guesses at a key that cannot authenticate (disabled here) are
    // refused before any bcrypt, uncounted whatever the secret
    // (mogh_auth_server 10, D-L2): never past the attempt limit, from
    // an ip of their own.
    let config = crate::config::core_config();
    if !config.auth_rate_limit_disabled {
      const DISABLED_GUESSER: IpAddr =
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
      let attempts = config.auth_rate_limit_max_attempts as usize;
      for attempt in 0..=attempts {
        refused(
          client_for_request(&wrong, DISABLED_GUESSER).await,
          StatusCode::UNAUTHORIZED,
          &format!("disabled key, wrong secret, attempt {attempt}"),
        );
      }
    }
    // The guesses below are at the usable key: the bcrypt refusal.
    query::api_key::update_api_key(UpdateApiKey {
      id: key.id.clone(),
      name: None,
      enabled: Some(true),
      cidr_whitelist: None,
    })
    .await
    .unwrap();
    refused(
      client_for_request(&wrong, TEST_IP).await,
      StatusCode::UNAUTHORIZED,
      "wrong secret",
    );

    // Static credentials are failure-rate-limited per ip like
    // every other credential path: past the configured attempts
    // the guesses stop reaching bcrypt at all, and the refusal is
    // 429 (which [authenticate] passes through instead of
    // reporting a permission denial). From its own ip, so the
    // suite's other refusals above keep their meaning.
    let config = crate::config::core_config();
    if !config.auth_rate_limit_disabled {
      const GUESSER: IpAddr =
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
      let attempts = config.auth_rate_limit_max_attempts as usize;
      for attempt in 0..attempts {
        refused(
          client_for_request(&wrong, GUESSER).await,
          StatusCode::UNAUTHORIZED,
          &format!("wrong secret, attempt {attempt}"),
        );
      }
      refused(
        client_for_request(&wrong, GUESSER).await,
        StatusCode::TOO_MANY_REQUESTS,
        "wrong secret, past the attempt limit",
      );
      // Even the right credentials wait out the window.
      refused(
        client_for_request(&headers, GUESSER).await,
        StatusCode::TOO_MANY_REQUESTS,
        "rate limited ip, valid credentials",
      );
    }

    // ==== AppRole login ====

    // `role_id` = an api key, `secret_id` = its secret: mints a
    // renewable short lived token, which then authenticates as the
    // key's user. Wrong credentials are a 400 in Vault's words, and
    // failure-rate-limited per ip: past the attempts, 429 (backing
    // off), not another 400. From ips of their own, so the failures
    // counted per ip stay apart from the other checks'.
    const APPROLE_IP: IpAddr =
      IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    const PROBE_IP: IpAddr =
      IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
    let approle_secret = "vault-approle-secret";
    let approle_key = query::api_key::create_api_key(
      query::api_key::CreateApiKeyQuery {
        user: user.id.clone(),
        name: String::from("vault-approle-key"),
        key: String::from("K_vaultapprole_K"),
        secret: bcrypt::hash(approle_secret, 4).unwrap(),
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap();
    let approle = |ip: IpAddr, secret_id: &str| {
      approle_login(
        RequestIp(ip),
        HeaderMap::new(),
        axum::body::Bytes::from(
          json!({"role_id": approle_key.key, "secret_id": secret_id})
            .to_string(),
        ),
      )
    };
    let Ok(response) = approle(APPROLE_IP, approle_secret).await
    else {
      panic!("approle login with the right secret");
    };
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
      .await
      .unwrap();
    let body: serde_json::Value =
      serde_json::from_slice(&body).unwrap();
    assert_eq!(body["auth"]["renewable"], true);
    assert_eq!(body["auth"]["metadata"]["username"], user.username);
    assert!(body["auth"]["lease_duration"].as_i64().unwrap() > 0);
    let client_token = body["auth"]["client_token"].as_str().unwrap();
    assert!(client_token.starts_with(TOKEN_PREFIX), "{client_token}");
    let mut minted = HeaderMap::new();
    minted.insert(
      "x-vault-token",
      HeaderValue::from_str(client_token).unwrap(),
    );
    let (client, session) =
      client_for_request(&minted, APPROLE_IP).await.unwrap();
    assert!(matches!(client, Client::User(u) if u.id.0 == user.id.0));
    assert!(matches!(session, VaultSession::ApiToken(_)));

    // Recorded like every other login, one `Login` per token
    // granted: by the key's user, targeting the api key, stamped
    // with when the token expires. A second login's token then
    // renews and revokes itself, recorded like the native
    // RenewApiToken / RevokeApiToken (`Update` / `Delete` of the
    // token, named before its row went).
    let user_uuid = uuid::Uuid::from_u128(user.id.to_u128().unwrap());
    let key_uuid =
      uuid::Uuid::from_u128(approle_key.id.to_u128().unwrap());
    let logins = records_of(user_uuid, "VaultAppRoleLogin", 1).await;
    assert_eq!(logins.len(), 1, "{logins:?}");
    assert_eq!(logins[0].operation, LogOperation::Login);
    assert!(logins[0].login_expires_at.is_some());
    assert!(logins[0].error.is_none());
    let target = logins[0].target.as_ref().unwrap();
    assert_eq!(target.kind, LogTargetKind::ApiKey);
    assert_eq!(
      target.id.as_deref().map(|id| {
        uuid::Uuid::from_u128(
          cicada_client::entities::typeid::decode_any(id).unwrap(),
        )
      }),
      Some(key_uuid)
    );
    assert_eq!(target.name.as_deref(), Some("vault-approle-key"));
    {
      let Ok(response) = approle(APPROLE_IP, approle_secret).await
      else {
        panic!("a second approle login");
      };
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      let body: serde_json::Value =
        serde_json::from_slice(&body).unwrap();
      let mut headers = HeaderMap::new();
      headers.insert(
        "x-vault-token",
        HeaderValue::from_str(
          body["auth"]["client_token"].as_str().unwrap(),
        )
        .unwrap(),
      );
      let (client, session) =
        client_for_request(&headers, APPROLE_IP).await.unwrap();
      assert!(
        renew_self(
          Extension(client.clone()),
          Extension(session.clone()),
          RequestIp(APPROLE_IP),
          headers.clone(),
          axum::body::Bytes::new(),
        )
        .await
        .is_ok()
      );
      assert!(
        revoke_self(
          Extension(client),
          Extension(session),
          RequestIp(APPROLE_IP)
        )
        .await
        .is_ok()
      );
      assert_eq!(
        records_of(user_uuid, "VaultAppRoleLogin", 2).await.len(),
        2
      );
      for (method, operation) in [
        ("VaultRenewApiToken", LogOperation::Update),
        ("VaultRevokeApiToken", LogOperation::Delete),
      ] {
        let records = records_of(user_uuid, method, 1).await;
        assert_eq!(records.len(), 1, "{method}: {records:?}");
        assert_eq!(records[0].operation, operation, "{method}");
        assert!(records[0].error.is_none(), "{method}");
        let target = records[0].target.as_ref().unwrap();
        assert_eq!(target.kind, LogTargetKind::ApiToken, "{method}");
        assert_eq!(
          target.name.as_deref(),
          Some("approle login"),
          "{method}"
        );
      }
    }
    // The record of a renewal is written by a task of its own, which
    // the suite's runtime (one thread) runs at its next wait. A token
    // whose row is gone by then is named all the same: the renewal
    // takes the name before it changes anything. The row goes on a
    // connection of another thread, so the task can't run first.
    {
      let Ok(response) = approle(APPROLE_IP, approle_secret).await
      else {
        panic!("a third approle login");
      };
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      let body: serde_json::Value =
        serde_json::from_slice(&body).unwrap();
      let mut headers = HeaderMap::new();
      headers.insert(
        "x-vault-token",
        HeaderValue::from_str(
          body["auth"]["client_token"].as_str().unwrap(),
        )
        .unwrap(),
      );
      let (client, session) =
        client_for_request(&headers, APPROLE_IP).await.unwrap();
      let VaultSession::ApiToken(token) = &session else {
        panic!("an api token session");
      };
      let id = token.id;
      assert!(
        renew_self(
          Extension(client),
          Extension(session),
          RequestIp(APPROLE_IP),
          headers,
          axum::body::Bytes::new(),
        )
        .await
        .is_ok()
      );
      let options = (*crate::db::pool().connect_options()).clone();
      std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
          .enable_all()
          .build()
          .unwrap()
          .block_on(async {
            use sqlx::Connection as _;
            let mut conn = sqlx::PgConnection::connect_with(&options)
              .await
              .unwrap();
            let deleted =
              sqlx::query("DELETE FROM api_tokens WHERE id = $1")
                .bind(id)
                .execute(&mut conn)
                .await
                .unwrap();
            assert_eq!(deleted.rows_affected(), 1);
            conn.close().await.unwrap();
          })
      })
      .join()
      .unwrap();
      let records =
        records_of(user_uuid, "VaultRenewApiToken", 2).await;
      assert_eq!(records.len(), 2, "{records:?}");
      let renewal = records
        .iter()
        .find(|record| {
          record.target.as_ref().and_then(|target| {
            target.id.as_deref().map(|target| {
              cicada_client::entities::typeid::decode_any(target)
                .unwrap()
            })
          }) == Some(id.as_u128())
        })
        .expect("the record of the renewal");
      assert_eq!(
        renewal.target.as_ref().unwrap().name.as_deref(),
        Some("approle login"),
        "{renewal:?}"
      );
    }

    let vault_error =
      |result: Result<Response, VaultError>| match result {
        Ok(response) => {
          panic!("expected an error, got {}", response.status())
        }
        Err(e) => (e.status, e.errors),
      };
    assert_eq!(
      vault_error(approle(APPROLE_IP, "nope").await),
      (
        StatusCode::BAD_REQUEST,
        vec![String::from("invalid role or secret ID")]
      )
    );
    assert_eq!(
      vault_error(
        approle_login(
          RequestIp(APPROLE_IP),
          HeaderMap::new(),
          axum::body::Bytes::from("not json"),
        )
        .await
      ),
      (
        StatusCode::BAD_REQUEST,
        vec![String::from("unable to parse request body")]
      )
    );
    // A web page of another site having its visitors' browsers post
    // logins (a `no-cors` fetch, a form): refused before anything is
    // counted, so it can't lock everyone behind the visitors' ip out.
    // By fetch metadata, and without it by the `Origin`.
    {
      const BROWSER_IP: IpAddr =
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
      let cross_site = |name: &'static str, value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_str(value).unwrap());
        headers
      };
      for headers in [
        cross_site("sec-fetch-site", "cross-site"),
        cross_site("sec-fetch-site", "same-site"),
        cross_site("origin", "https://evil.example"),
      ] {
        for attempt in 0..config.auth_rate_limit_max_attempts + 2 {
          let (status, errors) = vault_error(
            approle_login(
              RequestIp(BROWSER_IP),
              headers.clone(),
              axum::body::Bytes::from(
                json!({"role_id": approle_key.key, "secret_id": "x"})
                  .to_string(),
              ),
            )
            .await,
          );
          assert_eq!(status, StatusCode::FORBIDDEN, "{attempt}");
          assert!(errors[0].contains("another site"), "{errors:?}");
          let (status, _) = vault_error(
            jwt::login(
              RequestIp(BROWSER_IP),
              headers.clone(),
              axum::body::Bytes::from(r#"{"jwt":"a.b.c"}"#),
            )
            .await,
          );
          assert_eq!(status, StatusCode::FORBIDDEN, "{attempt}");
        }
      }
      // The ip was never counted: its real login goes through, and
      // so does one a page of Core itself sends.
      assert!(approle(BROWSER_IP, approle_secret).await.is_ok());
      assert!(
        approle_login(
          RequestIp(BROWSER_IP),
          cross_site("sec-fetch-site", "same-origin"),
          axum::body::Bytes::from(
            json!({
              "role_id": approle_key.key,
              "secret_id": approle_secret,
            })
            .to_string(),
          ),
        )
        .await
        .is_ok()
      );
    }
    if !config.auth_rate_limit_disabled {
      const APPROLE_GUESSER: IpAddr =
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
      for attempt in 0..config.auth_rate_limit_max_attempts {
        assert_eq!(
          vault_error(approle(APPROLE_GUESSER, "nope").await).0,
          StatusCode::BAD_REQUEST,
          "attempt {attempt}"
        );
      }
      assert_eq!(
        vault_error(approle(APPROLE_GUESSER, approle_secret).await),
        (
          StatusCode::TOO_MANY_REQUESTS,
          vec![String::from(
            "too many failed authentication attempts"
          )]
        )
      );
    }

    // ==== the token middleware ====

    // [authenticate] in front of a route: a valid token reaches it
    // with the client, every refusal is Vault's `403 permission
    // denied` (the reason stays in Core's log), except the rate
    // limiter's, passed through as 429.
    {
      use tower::ServiceExt as _;
      let app = Router::new()
        .route(
          "/probe",
          get(|Extension(client): Extension<Client>| async move {
            client.as_user().unwrap().username.clone()
          }),
        )
        .layer(axum::middleware::from_fn(authenticate));
      let probe = |ip: IpAddr, token: Option<&str>| {
        let mut request = axum::http::Request::get("/probe");
        if let Some(token) = token {
          request = request.header("x-vault-token", token);
        }
        let mut request =
          request.body(axum::body::Body::empty()).unwrap();
        request.extensions_mut().insert(axum::extract::ConnectInfo(
          std::net::SocketAddr::new(ip, 12345),
        ));
        app.clone().oneshot(request)
      };
      let read = |response: Response| async move {
        let status = response.status();
        let body =
          axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
      };
      let static_token =
        format!("{}:{approle_secret}", approle_key.key);
      let (status, body) =
        read(probe(PROBE_IP, Some(&static_token)).await.unwrap())
          .await;
      assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "vault-auth-user")
      );
      let (status, body) =
        read(probe(PROBE_IP, Some(client_token)).await.unwrap())
          .await;
      assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "vault-auth-user")
      );
      let denied = (
        StatusCode::FORBIDDEN,
        String::from(r#"{"errors":["permission denied"]}"#),
      );
      // Missing, wrong, and a disabled key's.
      for token in [
        None,
        Some(format!("{}:nope", approle_key.key)),
        Some(token.clone()),
      ] {
        assert_eq!(
          read(probe(PROBE_IP, token.as_deref()).await.unwrap())
            .await,
          denied,
          "{token:?}"
        );
      }
      if !config.auth_rate_limit_disabled {
        // The static credential guesser above, still in its
        // window.
        let (status, body) = read(
          probe(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            Some(&static_token),
          )
          .await
          .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
          body.contains("too many failed authentication attempts"),
          "{body}"
        );
      }
    }
    query::api_key::delete_api_key_with_key(approle_key.key.clone())
      .await
      .unwrap();

    // ==== session jwts ====

    // A Cicada session jwt is a token too: the user's whitelist
    // and `enabled` apply, and the session reports its expiry
    // (no lease to renew or revoke).
    use mogh_auth_server::AuthImpl as _;
    let jwt_header = |jwt: &str| {
      let mut headers = HeaderMap::new();
      headers
        .insert("x-vault-token", HeaderValue::from_str(jwt).unwrap());
      headers
    };
    let jwt = crate::auth::CicadaAuthImpl
      .jwt_provider()
      .encode_sub(&user.id.0)
      .unwrap()
      .jwt;
    assert!(looks_like_jwt(&jwt));
    assert!(!looks_like_jwt(&token));
    assert!(!looks_like_jwt("K_abc_KS_def_S"));
    let headers = jwt_header(&jwt);
    let (client, session) =
      client_for_request(&headers, TEST_IP).await.unwrap();
    assert!(matches!(client, Client::User(u) if u.id.0 == user.id.0));
    let VaultSession::Jwt { expires } = session else {
      panic!("a jwt session");
    };
    assert!(expires > chrono::Utc::now());
    set_user(vec![String::from("203.0.113.0/24")])
      .await
      .unwrap();
    refused(
      client_for_request(&headers, TEST_IP).await,
      StatusCode::FORBIDDEN,
      "jwt, outside user whitelist",
    );
    set_user(Vec::new()).await.unwrap();
    query::user::update_user(UpdateUser {
      id: user.id.clone(),
      username: None,
      enabled: Some(false),
      groups: None,
      admin: None,
      cidr_whitelist: None,
    })
    .await
    .unwrap();
    refused(
      client_for_request(&headers, TEST_IP).await,
      StatusCode::FORBIDDEN,
      "jwt, user disabled",
    );
    // A forged one is refused (cheaply: no bcrypt, no lookup).
    let forged = mogh_auth_server::provider::jwt::JwtProvider::new(
      b"other", 60_000,
    )
    .encode_sub(&user.id.0)
    .unwrap()
    .jwt;
    refused(
      client_for_request(&jwt_header(&forged), TEST_IP).await,
      StatusCode::UNAUTHORIZED,
      "forged jwt",
    );
    // A workload user's exchanged token is a session jwt, which is
    // how workloads reach the Vault api at all (they hold no api
    // key). It says so in the token lookup.
    let (workload, _) = crate::db::tests::orphan_workload_user(
      "vaultSuiteCi0001",
      "reader",
      "Vault Reader",
      &["readers"],
      "repo:org/app",
    )
    .await;
    let jwt = crate::auth::CicadaAuthImpl
      .jwt_provider()
      .encode_sub(&workload.id.0)
      .unwrap()
      .jwt;
    let headers = jwt_header(&jwt);
    let (client, session) =
      client_for_request(&headers, TEST_IP).await.unwrap();
    let Ok(response) = lookup_self(
      Extension(client),
      Extension(session),
      headers.clone(),
    )
    .await
    else {
      panic!("lookup-self with a jwt")
    };
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
      .await
      .unwrap();
    let body: serde_json::Value =
      serde_json::from_slice(&body).unwrap();
    assert_eq!(
      body["data"]["display_name"],
      "cicada-jwt-workload (workload-vault-reader)"
    );
    assert_eq!(body["data"]["renewable"], false);
    assert!(body["data"]["ttl"].as_i64().unwrap() > 0);
    assert_eq!(body["data"]["id"], jwt);
    // A batch token: what clients that revoke their token after
    // use (External Secrets Operator) check before asking.
    assert_eq!(body["data"]["type"], "batch");
    // Neither renewable nor revocable: both refusals recorded, with
    // no token to target.
    let (client, session) =
      client_for_request(&headers, TEST_IP).await.unwrap();
    let renewed = renew_self(
      Extension(client.clone()),
      Extension(session.clone()),
      RequestIp(TEST_IP),
      headers.clone(),
      axum::body::Bytes::new(),
    )
    .await;
    assert!(renewed.is_err());
    assert!(
      revoke_self(
        Extension(client),
        Extension(session),
        RequestIp(TEST_IP)
      )
      .await
      .is_err()
    );
    let workload_uuid =
      uuid::Uuid::from_u128(workload.id.to_u128().unwrap());
    for (method, error) in [
      ("VaultRenewApiToken", "lease is not renewable"),
      ("VaultRevokeApiToken", "cannot be revoked"),
    ] {
      let records = records_of(workload_uuid, method, 1).await;
      assert_eq!(records.len(), 1, "{method}: {records:?}");
      assert!(records[0].target.is_none(), "{method}");
      assert!(
        records[0].error.as_deref().unwrap().contains(error),
        "{method}: {:?}",
        records[0].error
      );
    }
    // Leave no rule-less workload user for the later suites.
    query::user::delete_user(workload.id).await.unwrap();

    // ==== the JWT auth method ====

    super::jwt::tests::jwt_login_suite().await;
  }
}
