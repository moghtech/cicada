//! Short lived api tokens over the native api, served under
//! `/token`. `POST /token` exchanges api key credentials
//! (`X-API-KEY` / `X-API-SECRET`) for a `T_.._T` token; requests
//! then present it as `X-API-TOKEN` (or an Authorization bearer)
//! anywhere the api accepts credentials, so the long lived key
//! only ever travels to this one endpoint. The token endpoints
//! below `/token` itself authenticate with the token they act on.
//! See `auth::token` for the lifecycle rules.

use axum::{
  Extension, Json, Router,
  http::{HeaderMap, StatusCode},
  routing::{get, post},
};
use cicada_client::entities::Iso8601Timestamp;
use mogh_auth_server::{
  AuthImpl as _, middleware::extract_request_key_and_secret,
  request_ip::RequestIp,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};
use mogh_rate_limit::WithFailureRateLimit as _;
use serde::{Deserialize, Serialize};

use crate::auth::{
  CicadaAuthImpl,
  middleware::authenticate_request_with_tokens,
  token::{
    TokenSession, mint_api_token, renew_api_token, revoke_api_token,
  },
};

pub fn router() -> Router {
  Router::new()
    // Mint authenticates itself from the api key headers (and
    // rate limits failures by ip), so no middleware here.
    .route("/", post(create))
    .merge(
      Router::new()
        .route("/info", get(info))
        .route("/renew", post(renew))
        .route("/revoke", post(revoke))
        .layer(axum::middleware::from_fn(
          authenticate_request_with_tokens::<true>,
        )),
    )
}

#[derive(Default, Deserialize)]
struct CreateTokenBody {
  /// Seconds until the token expires. Defaults to 1 hour,
  /// clamped to [60, 86400].
  ttl_seconds: Option<i64>,
  /// Optional label, shown nowhere yet but stored on the row.
  #[serde(default)]
  name: String,
}

#[derive(Serialize)]
struct CreatedToken {
  /// Returned exactly once; only its hash is stored.
  token: String,
  expires: Iso8601Timestamp,
  /// Renewals cannot push `expires` past this; re-authenticate
  /// with the api key for a fresh token instead.
  max_expires: Iso8601Timestamp,
  renewable: bool,
}

async fn create(
  RequestIp(ip): RequestIp,
  headers: HeaderMap,
  body: Option<Json<CreateTokenBody>>,
) -> mogh_error::Result<Json<CreatedToken>> {
  let (key, secret) = extract_request_key_and_secret(&headers)?
    .context("Missing X-API-KEY / X-API-SECRET")
    .status_code(StatusCode::UNAUTHORIZED)?;
  let Json(body) = body.unwrap_or_default();
  let minted =
    mint_api_token(key, secret, body.name, body.ttl_seconds)
      .with_failure_rate_limit_using_ip(
        CicadaAuthImpl::new().general_rate_limiter(),
        &ip,
      )
      .await?;
  Ok(Json(CreatedToken {
    token: minted.token,
    expires: minted.expires,
    max_expires: minted.max_expires,
    renewable: true,
  }))
}

#[derive(Serialize)]
struct TokenInfo {
  expires: Iso8601Timestamp,
  max_expires: Iso8601Timestamp,
  ttl_seconds: i64,
}

/// The session extension is only present when the request
/// authenticated with a token; the other credential kinds have
/// nothing here to act on.
fn session(
  session: Option<Extension<TokenSession>>,
) -> mogh_error::Result<TokenSession> {
  session.map(|Extension(session)| session).ok_or_else(|| {
    anyhow!("This endpoint acts on the presented token: authenticate with X-API-TOKEN")
      .status_code(StatusCode::BAD_REQUEST)
  })
}

async fn info(
  current: Option<Extension<TokenSession>>,
) -> mogh_error::Result<Json<TokenInfo>> {
  let current = session(current)?;
  Ok(Json(TokenInfo {
    expires: current.expires,
    max_expires: current.max_expires,
    ttl_seconds: current.ttl_seconds(),
  }))
}

#[derive(Default, Deserialize)]
struct RenewTokenBody {
  /// Seconds to extend by (from now). Defaults to 1 hour; the
  /// result never passes `max_expires`.
  increment_seconds: Option<i64>,
}

#[derive(Serialize)]
struct RenewedToken {
  expires: Iso8601Timestamp,
  max_expires: Iso8601Timestamp,
}

async fn renew(
  current: Option<Extension<TokenSession>>,
  body: Option<Json<RenewTokenBody>>,
) -> mogh_error::Result<Json<RenewedToken>> {
  let current = session(current)?;
  let Json(body) = body.unwrap_or_default();
  let expires =
    renew_api_token(&current, body.increment_seconds).await?;
  Ok(Json(RenewedToken {
    expires,
    max_expires: current.max_expires,
  }))
}

async fn revoke(
  current: Option<Extension<TokenSession>>,
) -> mogh_error::Result<Json<serde_json::Value>> {
  let current = session(current)?;
  revoke_api_token(&current).await?;
  Ok(Json(serde_json::json!({})))
}
