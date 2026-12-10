use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    I64, Iso8601Timestamp,
    api_token::{ApiTokenRecord, ApiTokenSortBy},
  },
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

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListApiTokens",
  description = "List the live api tokens minted from the calling user's api keys and signing keys.",
  request_body(content = ListApiTokens),
  responses(
    (status = 200, description = "List of api tokens", body = [ApiTokenRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_api_tokens() {}

/// List the live api tokens minted from the calling user's api
/// keys and signing keys. Expired tokens no longer authenticate
/// and are purged lazily, so they are never listed; a revoked
/// token is deleted outright. The token strings themselves are
/// returned exactly once at mint time and cannot be listed.
/// Users only (devices are refused).
/// Response: [ListApiTokensResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListApiTokensResponse)]
#[error(mogh_error::Error)]
pub struct ListApiTokens {
  /// Only list tokens minted from this api key (by id, one of the
  /// calling user's). Unset: tokens of all the user's keys.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub api_key: Option<String>,
  /// Only list the tokens that this signing key made (by id, one of
  /// the signing keys of the user that sends the request). Not set:
  /// no filter for the signing key.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub signing_key: Option<String>,
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [ApiTokenSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: ApiTokenSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [ApiTokenSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListApiTokens].
#[typeshare]
pub type ListApiTokensResponse = Vec<ApiTokenRecord>;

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
