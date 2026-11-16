use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    filesystem::{
      ArchivedFilesystemListItem, FilesystemRecord, FilesystemSortBy,
    },
    provider::ProviderId,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListFilesystems",
  description = "List available filesystems",
  request_body(content = ListFilesystems),
  responses(
    (status = 200, description = "List of filesystems", body = [FilesystemRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_filesystems() {}

/// List filesystems. Response: [ListFilesystemsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListFilesystemsResponse)]
#[error(mogh_error::Error)]
pub struct ListFilesystems {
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
  /// across pages. Default: [FilesystemSortBy::Name].
  #[serde(default)]
  pub sort_by: FilesystemSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [FilesystemSortBy]).
  pub sort_desc: Option<bool>,
  /// Only list filesystems sourced from this provider.
  /// Default: no source filter.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<ProviderId>,
}

impl ListFilesystems {
  /// Every filesystem (`limit: 0` disables pagination), unfiltered,
  /// in the default order.
  pub fn all() -> ListFilesystems {
    ListFilesystems {
      terms: Vec::new(),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
      provider: None,
    }
  }
}

/// Response for [ListFilesystems].
#[typeshare]
pub type ListFilesystemsResponse = Vec<FilesystemRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetFilesystem",
  description = "Get a specific filesystem by id or name",
  request_body(content = GetFilesystem),
  responses(
    (status = 200, description = "The requested filesystem", body = FilesystemRecord),
    (status = 403, description = "The client is not granted the filesystem (or, scoped to its grants, no such filesystem exists)", body = mogh_error::Serror),
    (status = 404, description = "Failed to find filesystem with given parameters", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_filesystem() {}

/// Get a specific active filesystem by id or name.
/// FORBIDDEN (403) unless the client may read it: to a client
/// granted specific filesystems, a reference outside its grants is
/// the same 403 whether or not the filesystem exists (an id a
/// policy grants it stays a 404 once archived).
/// Response: [GetFilesystemResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct GetFilesystem {
  /// Filesystem id or name
  pub id: String,
}

/// Response for [GetFilesystem].
#[typeshare]
pub type GetFilesystemResponse = FilesystemRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedFilesystems",
  description = "List archived filesystems",
  request_body(content = ListArchivedFilesystems),
  responses(
    (status = 200, description = "List of archived filesystems", body = [ArchivedFilesystemListItem]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_filesystems() {}

/// List filesystems in the archive (deleted once, not yet restored
/// or fully deleted). Response: [ListArchivedFilesystemsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedFilesystemsResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedFilesystems {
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

/// Response for [ListArchivedFilesystems].
#[typeshare]
pub type ListArchivedFilesystemsResponse =
  Vec<ArchivedFilesystemListItem>;
