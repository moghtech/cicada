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
//! workload gets from the JWT auth method (`auth/jwt/login`, see
//! [jwt]) or the auth server's token exchange.

use std::{
  collections::HashMap,
  net::IpAddr,
  sync::{LazyLock, Mutex},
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
  AuthImpl as _, RequestAuthentication,
  middleware::check_cidr_whitelist, request_ip::RequestIp,
};
use mogh_error::AddStatusCode as _;
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_rate_limit::WithFailureRateLimit as _;
use serde::Deserialize;
use serde_json::json;
use sha2::Digest as _;
use ulid::Ulid;

use crate::{
  auth::{
    CicadaAuthImpl,
    middleware::{Authenticated, Client, get_client_from_auth},
    token::{
      TOKEN_PREFIX, TokenSession, mint_api_token, renew_api_token,
      resolve_api_token, revoke_api_token,
    },
  },
  db::query::user::get_user_entity,
};

mod jwt;
mod kv;

/// The db-backed KV handler suite, run from `crate::db::tests`'
/// `full_db_suite` (the `kv` module is private to this one).
#[cfg(test)]
pub(crate) use kv::vault_kv_suite;
#[cfg(test)]
pub(crate) use test_suite::vault_auth_suite;

/// The name of the (single, virtual) KV v2 mount.
pub const MOUNT: &str = "secret";

pub fn router() -> Router {
  // sys/health and sys/seal-status are unauthenticated, like on
  // Vault itself (load balancer health checks, `vault status`).
  Router::new()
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

/// A Vault dialect error: `{"errors": [...]}` with the status.
pub(crate) struct VaultError {
  status: StatusCode,
  errors: Vec<String>,
}

impl VaultError {
  pub(crate) fn new(
    status: StatusCode,
    message: impl Into<String>,
  ) -> VaultError {
    VaultError {
      status,
      errors: vec![message.into()],
    }
  }

  /// KV 404s carry an empty errors array.
  pub(crate) fn not_found() -> VaultError {
    VaultError {
      status: StatusCode::NOT_FOUND,
      errors: Vec::new(),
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
    VaultError {
      status: e.status,
      errors: vec![crate::audit::error_text(&e.error)],
    }
  }
}

impl IntoResponse for VaultError {
  fn into_response(self) -> Response {
    (self.status, Json(json!({ "errors": self.errors })))
      .into_response()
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
    Err(e) => {
      debug!("VAULT AUTH FAILED | {:#}", e.error);
      // Back off on rate limit instead of retrying.
      if e.status == StatusCode::TOO_MANY_REQUESTS {
        return VaultError::new(
          StatusCode::TOO_MANY_REQUESTS,
          "too many failed authentication attempts",
        )
        .into_response();
      }
      VaultError::new(StatusCode::FORBIDDEN, "permission denied")
        .into_response()
    }
  }
}

async fn client_for_request(
  headers: &HeaderMap,
  ip: IpAddr,
) -> mogh_error::Result<(Client, VaultSession)> {
  let token = headers
    .get("x-vault-token")
    .context("Missing X-Vault-Token")?
    .to_str()
    .context("X-Vault-Token is not valid UTF-8")?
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
    // compare, against the current rows.
    let key = crate::db::query::api_key::find_api_key(key).await?;
    crate::auth::api_key::verify_status(&key)?;
    check_cidr_whitelist(ip, &key.cidr_whitelist)?;
    let user = get_user_entity(key.user.0).await?;
    check_cidr_whitelist(ip, &user.cidr_whitelist)?;
    if !user.enabled {
      return Err(anyhow!("User is disabled").into());
    }
    return Ok(Client::User(user));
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
  Err(
    anyhow!(
      "X-Vault-Token must be a cicada api key as '<key>:<secret>'"
    )
    .into(),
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
  Path(path): Path<String>,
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
  // Bytes, not Json: Vault clients do not send a json content
  // type header.
  body: axum::body::Bytes,
) -> Result<Response, VaultError> {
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
  .map_err(|e| {
    debug!("VAULT APPROLE LOGIN FAILED | {:#}", e.error);
    // The rate limiter's refusal is not a verdict on the
    // credentials: pass the 429 through so the client backs off
    // instead of treating its (possibly valid) role as invalid.
    if e.status == StatusCode::TOO_MANY_REQUESTS {
      VaultError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed authentication attempts",
      )
    } else {
      VaultError::bad_request("invalid role or secret ID")
    }
  })?;
  let lease =
    (minted.expires - chrono::Utc::now()).num_seconds().max(0);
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
/// client re-authenticates through AppRole login.
async fn renew_self(
  Extension(session): Extension<VaultSession>,
  headers: HeaderMap,
  body: axum::body::Bytes,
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
    serde_json::from_slice(&body).unwrap_or_default();
  let expires =
    renew_api_token(&session, increment_seconds(body.increment))
      .await?;
  let lease = (expires - chrono::Utc::now()).num_seconds().max(0);
  Ok(respond_auth(json!({
    "client_token": presented_token(&headers),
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

/// Revokes the presented token immediately.
async fn revoke_self(
  Extension(session): Extension<VaultSession>,
) -> Result<Response, VaultError> {
  let session = match session {
    VaultSession::ApiToken(session) => session,
    VaultSession::Static => {
      return Err(VaultError::bad_request(
        "static api key credentials have no token to revoke",
      ));
    }
    VaultSession::Jwt { .. } => {
      return Err(VaultError::bad_request(
        "a session token cannot be revoked: it expires with its ttl",
      ));
    }
  };
  revoke_api_token(&session).await?;
  Ok(StatusCode::NO_CONTENT.into_response())
}

/// Token self lookup, used by clients to validate credentials on
/// startup (including cicada's own Vault secret provider probe).
/// Short lived tokens and session jwts report their real ttl;
/// static api key credentials report a non-expiring token.
async fn lookup_self(
  Extension(client): Extension<Client>,
  Extension(session): Extension<VaultSession>,
  headers: HeaderMap,
) -> Result<Response, VaultError> {
  let user = client.as_user().map_err(VaultError::from)?;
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
      format!("cicada-api-key ({})", user.username),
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
    "type": "service",
  })))
}

#[cfg(test)]
mod tests {
  use super::*;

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

  use super::*;
  use crate::db::{query, tests::TEST_IP};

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
      super_admin: None,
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
        super_admin: None,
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

    // The wrong secret is a different token string: never cached,
    // always the bcrypt refusal.
    let mut wrong = HeaderMap::new();
    wrong.insert(
      "x-vault-token",
      HeaderValue::from_str(&format!("{}:nope", key.key)).unwrap(),
    );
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
          axum::body::Bytes::from("not json"),
        )
        .await
      ),
      (
        StatusCode::BAD_REQUEST,
        vec![String::from("unable to parse request body")]
      )
    );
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
      super_admin: None,
      cidr_whitelist: None,
    })
    .await
    .unwrap();
    refused(
      client_for_request(&headers, TEST_IP).await,
      StatusCode::UNAUTHORIZED,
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
    let (workload, _) = query::user::get_or_create_workload_user(
      query::user::WorkloadUser {
        issuer_id: String::from("vault-suite-ci"),
        rule_id: String::from("reader"),
        rule_name: String::from("Vault Reader"),
        groups: vec![String::from("readers")],
        admin: false,
        subject: String::from("repo:org/app"),
        stored_issuer: false,
      },
    )
    .await
    .unwrap();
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
    // Neither renewable nor revocable.
    let (_, session) =
      client_for_request(&headers, TEST_IP).await.unwrap();
    let renewed = renew_self(
      Extension(session.clone()),
      headers.clone(),
      axum::body::Bytes::new(),
    )
    .await;
    assert!(renewed.is_err());
    assert!(revoke_self(Extension(session)).await.is_err());
    // Leave no rule-less workload user for the later suites.
    query::user::delete_user(workload.id).await.unwrap();

    // ==== the JWT auth method ====

    super::jwt::tests::jwt_login_suite().await;
  }
}
