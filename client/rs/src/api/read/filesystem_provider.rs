use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::filesystem_provider::{
    FilesystemProviderId, FilesystemProviderRecord,
    FilesystemProviderSortBy,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListFilesystemProviders",
  description = "List available filesystem providers.",
  request_body(content = ListFilesystemProviders),
  responses(
    (status = 200, description = "List of filesystem providers", body = [FilesystemProviderRecord]),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_filesystem_providers() {}

/// List filesystem providers. Users only (devices are refused).
/// Response: [ListFilesystemProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListFilesystemProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListFilesystemProviders {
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
  /// across pages. Default: [FilesystemProviderSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: FilesystemProviderSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [FilesystemProviderSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListFilesystemProviders].
#[typeshare]
pub type ListFilesystemProvidersResponse =
  Vec<FilesystemProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedFilesystemProviders",
  description = "List filesystem providers in the archive.",
  request_body(content = ListArchivedFilesystemProviders),
  responses(
    (status = 200, description = "List of archived filesystem providers", body = [FilesystemProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_filesystem_providers() {}

/// List filesystem providers in the archive (deleted once, not
/// yet restored or fully deleted). Admin only.
/// Response: [ListArchivedFilesystemProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedFilesystemProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedFilesystemProviders {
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

/// Response for [ListArchivedFilesystemProviders].
#[typeshare]
pub type ListArchivedFilesystemProvidersResponse =
  Vec<FilesystemProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetFilesystemProvider",
  description = "Get a filesystem provider by id",
  request_body(content = GetFilesystemProvider),
  responses(
    (status = 200, description = "The filesystem provider", body = GetFilesystemProviderResponse),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 404, description = "Filesystem provider not found (or archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_filesystem_provider() {}

/// Get a filesystem provider. Users only (devices are refused).
/// An archived provider is served to admins only: to anyone else
/// it is the 404 of a missing one.
/// Response: [GetFilesystemProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetFilesystemProviderResponse)]
#[error(mogh_error::Error)]
pub struct GetFilesystemProvider {
  /// The filesystem provider id
  pub id: FilesystemProviderId,
}

/// Response for [GetFilesystemProvider].
#[typeshare]
pub type GetFilesystemProviderResponse = FilesystemProviderRecord;
