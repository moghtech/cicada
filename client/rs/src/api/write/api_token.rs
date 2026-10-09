use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{I64, Iso8601Timestamp, NoData, api_token::ApiTokenId},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateApiToken",
  description = "Mint a short lived api token from the request's api key credentials",
  request_body(content = CreateApiToken),
  responses(
    (status = 200, description = "The minted token, returned exactly once", body = CreateApiTokenResponse),
    (status = 400, description = "The request did not authenticate with api key credentials", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_api_token() {}

/// Mint a short lived `T_.._T` api token from the api key the
/// request authenticated with (`X-API-KEY` / `X-API-SECRET`), so
/// the long lived key only ever travels to this request; everything
/// else presents the expiring token as `X-API-TOKEN` (or an
/// Authorization bearer) anywhere the api accepts credentials.
/// Requests authenticated any other way (jwt, signature, token)
/// cannot mint. Response: [CreateApiTokenResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateApiTokenResponse)]
#[error(mogh_error::Error)]
pub struct CreateApiToken {
  /// Seconds until the token expires. Defaults to 1 hour,
  /// clamped to [60, 86400].
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl_seconds: Option<I64>,
  /// Optional label stored on the token row. A non-empty label
  /// follows the api key name rule: not blank, at most 200
  /// characters, no control characters (400 Bad Request
  /// otherwise).
  #[serde(default)]
  pub name: String,
}

/// Response for [CreateApiToken].
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateApiTokenResponse {
  /// The `T_.._T` token. Returned exactly once; only its hash is
  /// stored.
  pub token: String,
  /// When the token expires.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub expires: Iso8601Timestamp,
  /// Renewals cannot push `expires` past this; re-authenticate
  /// with the api key for a fresh token instead.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub max_expires: Iso8601Timestamp,
  /// Whether the token can be extended with [RenewApiToken] (up to
  /// `max_expires`). Always true for a minted token.
  pub renewable: bool,
}

crate::redact::debug_redacting!(CreateApiTokenResponse {
  token: secret,
  expires,
  max_expires,
  renewable,
});

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RenewApiToken",
  description = "Extend the api token the request authenticated with",
  request_body(content = RenewApiToken),
  responses(
    (status = 200, description = "The new expiry", body = RenewApiTokenResponse),
    (status = 400, description = "The request did not authenticate with a token", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn renew_api_token() {}

/// Extend the api token the request authenticated with
/// (`X-API-TOKEN`), never past its `max_expires` — the hard cap
/// set at mint time. Response: [RenewApiTokenResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RenewApiTokenResponse)]
#[error(mogh_error::Error)]
pub struct RenewApiToken {
  /// Seconds to extend by (from now). Defaults to 1 hour; the
  /// result never passes `max_expires`.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub increment_seconds: Option<I64>,
}

/// Response for [RenewApiToken].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RenewApiTokenResponse {
  /// The new expiry.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub expires: Iso8601Timestamp,
  /// Unchanged by renewal.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub max_expires: Iso8601Timestamp,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RevokeApiToken",
  description = "Revoke an api token: the one presented, or one of the calling user's by id",
  request_body(content = RevokeApiToken),
  responses(
    (status = 200, description = "Revoked", body = RevokeApiTokenResponse),
    (status = 400, description = "No id was given and the request did not authenticate with a token", body = mogh_error::Serror),
    (status = 404, description = "No token with the id belongs to one of the calling user's api keys", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn revoke_api_token() {}

/// Revoke an api token: it stops authenticating immediately.
/// Without `id`, revokes the token the request authenticated with
/// (`X-API-TOKEN`). With `id`, revokes that token, which must have
/// been minted from one of the calling user's api keys — any
/// credential may call this form (find ids with
/// [ListApiTokens](crate::api::read::ListApiTokens)).
/// Response: [RevokeApiTokenResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RevokeApiTokenResponse)]
#[error(mogh_error::Error)]
pub struct RevokeApiToken {
  /// The token to revoke, by id. Unset: the token the request
  /// authenticated with.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub id: Option<ApiTokenId>,
}

/// Response for [RevokeApiToken].
#[typeshare]
pub type RevokeApiTokenResponse = NoData;
