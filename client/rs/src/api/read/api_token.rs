use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{I64, Iso8601Timestamp},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetApiTokenInfo",
  description = "The expiry of the api token the request authenticated with",
  request_body(content = GetApiTokenInfo),
  responses(
    (status = 200, description = "The token info", body = GetApiTokenInfoResponse),
    (status = 400, description = "The request did not authenticate with a token", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_api_token_info() {}

/// The expiry of the short lived api token the request
/// authenticated with (`X-API-TOKEN`).
/// Response: [GetApiTokenInfoResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetApiTokenInfoResponse)]
#[error(mogh_error::Error)]
pub struct GetApiTokenInfo {}

/// Response for [GetApiTokenInfo].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetApiTokenInfoResponse {
  /// When the token expires.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub expires: Iso8601Timestamp,
  /// Renewals cannot push `expires` past this.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub max_expires: Iso8601Timestamp,
  /// Seconds until the token expires.
  pub ttl_seconds: I64,
}
