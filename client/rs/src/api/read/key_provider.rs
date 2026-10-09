use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::key_provider::{
    KeyProviderId, KeyProviderRecord, KeyProviderSortBy,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListKeyProviders",
  description = "List available key providers.",
  request_body(content = ListKeyProviders),
  responses(
    (status = 200, description = "List of key providers", body = [KeyProviderRecord]),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_key_providers() {}

/// List key providers. Users only (devices are refused).
/// Response: [ListKeyProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListKeyProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListKeyProviders {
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
  /// across pages. Default: [KeyProviderSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: KeyProviderSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [KeyProviderSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListKeyProviders].
#[typeshare]
pub type ListKeyProvidersResponse = Vec<KeyProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedKeyProviders",
  description = "List key providers in the archive.",
  request_body(content = ListArchivedKeyProviders),
  responses(
    (status = 200, description = "List of archived key providers", body = [KeyProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_key_providers() {}

/// List key providers in the archive (deleted once, not yet
/// restored or fully deleted). Admin only.
/// Response: [ListArchivedKeyProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedKeyProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedKeyProviders {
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
}

/// Response for [ListArchivedKeyProviders].
#[typeshare]
pub type ListArchivedKeyProvidersResponse = Vec<KeyProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetKeyProvider",
  description = "Get a key provider by id",
  request_body(content = GetKeyProvider),
  responses(
    (status = 200, description = "The key provider", body = GetKeyProviderResponse),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 404, description = "Failed to find key provider with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_key_provider() {}

/// Get a key provider. Users only (devices are refused).
/// An archived provider is served to admins only: to anyone else
/// it is the 404 of a missing one.
/// Response: [GetKeyProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct GetKeyProvider {
  /// The key provider id
  pub id: KeyProviderId,
}

/// Response for [GetKeyProvider].
#[typeshare]
pub type GetKeyProviderResponse = KeyProviderRecord;
