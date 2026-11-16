use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::api_key::{ApiKeyRecord, ApiKeySortBy},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListApiKeys",
  description = "List api keys for the calling user.",
  request_body(content = ListApiKeys),
  responses(
    (status = 200, description = "List of api keys", body = [ApiKeyRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_api_keys() {}

/// List api keys. Users only (devices are refused).
/// Response: [ListApiKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListApiKeysResponse)]
#[error(mogh_error::Error)]
pub struct ListApiKeys {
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
  /// across pages. Default: [ApiKeySortBy::Name].
  #[serde(default)]
  pub sort_by: ApiKeySortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [ApiKeySortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListApiKeys].
#[typeshare]
pub type ListApiKeysResponse = Vec<ApiKeyRecord>;
