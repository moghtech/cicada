use std::path::PathBuf;

use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    InterpolationMode, U64,
    filesystem::FilesystemId,
    node::{
      ArchivedNodeListItem, NodeEntity, NodeId, NodeListItem,
      NodeSortBy,
    },
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListNodes",
  description = "List folders and files on a filesystem.",
  request_body(content = ListNodes),
  responses(
    (status = 200, description = "List of filesystem nodes", body = ListNodesResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_nodes() {}

/// List filesystem nodes. Response: [ListNodesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListNodesResponse)]
#[error(mogh_error::Error)]
pub struct ListNodes {
  /// Filesystem id
  pub filesystem: FilesystemId,
  /// parent inode number. Default: `1` (the root node)
  #[cfg_attr(feature = "utoipa", schema(minimum = 1))]
  #[serde(default = "default_parent")]
  pub parent: U64,
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [NodeSortBy::Name].
  #[serde(default)]
  pub sort_by: NodeSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [NodeSortBy]).
  pub sort_desc: Option<bool>,
}

fn default_parent() -> u64 {
  1
}

impl ListNodes {
  /// Every node directly under `parent` (`limit: 0` disables
  /// pagination), unfiltered, in the default order.
  pub fn all(filesystem: FilesystemId, parent: u64) -> ListNodes {
    ListNodes {
      filesystem,
      parent,
      terms: Vec::new(),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
  }
}

/// Response for [ListNodes].
#[typeshare]
pub type ListNodesResponse = Vec<NodeListItem>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetNode",
  description = "Get a folder or file by id",
  request_body(content = GetNode),
  responses(
    (status = 200, description = "The filesystem node", body = GetNodeResponse),
    (status = 404, description = "Failed to find node with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_node() {}

/// Get a node. Response: [NodeEntity].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetNodeResponse)]
#[error(mogh_error::Error)]
pub struct GetNode {
  /// The node id
  pub id: NodeId,
  /// Whether to interpolate secrets into file contents
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order.
  /// On name collisions, later environments win.
  /// The client must be granted every environment by policy.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [GetNode].
#[typeshare]
pub type GetNodeResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/FindNode",
  description = "Find a node by filesystem + inode OR filesystem + parent inode + name",
  request_body(content = FindNode),
  responses(
    (status = 200, description = "The filesystem node", body = FindNodeResponse),
    (status = 404, description = "Failed to find node with given parameters", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_node() {}

/// Find a node. Response: [NodeEntity].
///
/// Query using either:
/// - inode number (ino)
/// - name (parent inode number defaults to 1)
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(FindNodeResponse)]
#[error(mogh_error::Error)]
pub struct FindNode {
  /// Filesystem id
  pub filesystem: FilesystemId,
  /// The node inode number
  #[cfg_attr(feature = "utoipa", schema(minimum = "1"))]
  pub inode: Option<U64>,
  /// The node parent inode number.
  /// Default: 1 (the root node).
  #[cfg_attr(feature = "utoipa", schema(minimum = "1"))]
  pub parent: Option<U64>,
  /// file name
  pub name: Option<String>,
  /// Whether to interpolate secrets into file contents
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order.
  /// On name collisions, later environments win.
  /// The client must be granted every environment by policy.
  #[serde(default)]
  pub environments: Vec<String>,
}

impl FindNode {
  pub fn with_inode(
    filesystem: FilesystemId,
    inode: u64,
    interpolated: bool,
    environments: Vec<String>,
  ) -> FindNode {
    FindNode {
      filesystem,
      inode: inode.into(),
      parent: None,
      name: None,
      interpolated,
      environments,
    }
  }

  pub fn with_parent_name(
    filesystem: FilesystemId,
    parent: u64,
    name: impl Into<String>,
    interpolated: bool,
    environments: Vec<String>,
  ) -> FindNode {
    FindNode {
      filesystem,
      parent: parent.into(),
      name: name.into().into(),
      inode: None,
      interpolated,
      environments,
    }
  }
}

/// Response for [FindNode].
#[typeshare]
pub type FindNodeResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/FindNodeMetadata",
  description = "Find a node's metadata (no contents) by filesystem + inode OR filesystem + parent inode + name",
  request_body(content = FindNodeMetadata),
  responses(
    (status = 200, description = "The filesystem node's metadata", body = FindNodeMetadataResponse),
    (status = 404, description = "Failed to find node with given parameters", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_node_metadata() {}

/// Find a node's metadata, without its contents.
/// Response: [NodeListItem].
///
/// The same lookup as [FindNode] (inode, or parent inode + name),
/// for attribute reads that need the file's size but not its data
/// (a FUSE `stat`). With `interpolated`, a file's `size` is the
/// byte length of its contents *after* secret interpolation: the
/// server decrypts and interpolates to measure, and returns only
/// the length — so a mount serving interpolated contents reports
/// truthful sizes. Otherwise `size` is the stored plaintext length,
/// read without decrypting. Reveals no contents, so it is not
/// audited like the content reads are.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(FindNodeMetadataResponse)]
#[error(mogh_error::Error)]
pub struct FindNodeMetadata {
  /// Filesystem id
  pub filesystem: FilesystemId,
  /// The node inode number
  #[cfg_attr(feature = "utoipa", schema(minimum = "1"))]
  pub inode: Option<U64>,
  /// The node parent inode number.
  /// Default: 1 (the root node).
  #[cfg_attr(feature = "utoipa", schema(minimum = "1"))]
  pub parent: Option<U64>,
  /// file name
  pub name: Option<String>,
  /// Whether `size` measures the file contents after secret
  /// interpolation (see the request docs).
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order.
  /// On name collisions, later environments win.
  /// The client must be granted every environment by policy.
  #[serde(default)]
  pub environments: Vec<String>,
}

impl FindNodeMetadata {
  pub fn with_inode(
    filesystem: FilesystemId,
    inode: u64,
    interpolated: bool,
    environments: Vec<String>,
  ) -> FindNodeMetadata {
    FindNodeMetadata {
      filesystem,
      inode: inode.into(),
      parent: None,
      name: None,
      interpolated,
      environments,
    }
  }

  pub fn with_parent_name(
    filesystem: FilesystemId,
    parent: u64,
    name: impl Into<String>,
    interpolated: bool,
    environments: Vec<String>,
  ) -> FindNodeMetadata {
    FindNodeMetadata {
      filesystem,
      parent: parent.into(),
      name: name.into().into(),
      inode: None,
      interpolated,
      environments,
    }
  }

  /// The equivalent [FindNode] lookup (the server resolves both
  /// through the same query).
  pub fn into_find_node(self) -> FindNode {
    FindNode {
      filesystem: self.filesystem,
      inode: self.inode,
      parent: self.parent,
      name: self.name,
      interpolated: self.interpolated,
      environments: self.environments,
    }
  }
}

/// Response for [FindNodeMetadata].
#[typeshare]
pub type FindNodeMetadataResponse = NodeListItem;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/FindNodeWithPath",
  description = "Get a folder or file by filesystem and path",
  request_body(content = FindNodeWithPath),
  responses(
    (status = 200, description = "The filesystem node", body = FindNodeWithPathResponse),
    (status = 404, description = "Failed to find node with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_node_with_path() {}

/// Find a node using the path. Response: [NodeEntity].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(FindNodeWithPathResponse)]
#[error(mogh_error::Error)]
pub struct FindNodeWithPath {
  /// Filesystem id
  pub filesystem: FilesystemId,
  /// The path to the node. `/path/to/node`
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub path: PathBuf,
  /// Whether to interpolate secrets into file contents
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order.
  /// On name collisions, later environments win.
  /// The client must be granted every environment by policy.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [FindNodeWithPath].
#[typeshare]
pub type FindNodeWithPathResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedNodes",
  description = "List archived folders and files.",
  request_body(content = ListArchivedNodes),
  responses(
    (status = 200, description = "List of archived filesystem nodes", body = ListArchivedNodesResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_nodes() {}

/// List nodes in the archive (deleted once, not yet restored or
/// fully deleted). Only the roots of archived subtrees are listed:
/// restoring / deleting a root applies to all its descendants.
/// Nodes on archived filesystems are not listed (the filesystem
/// itself appears in the filesystem archive).
/// Response: [ListArchivedNodesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedNodesResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedNodes {
  /// Only list archived nodes on this filesystem.
  pub filesystem: Option<FilesystemId>,
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListArchivedNodes].
#[typeshare]
pub type ListArchivedNodesResponse = Vec<ArchivedNodeListItem>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetFilesystemFiles",
  description = "Get every file under a filesystem folder, with contents",
  request_body(content = GetFilesystemFiles),
  responses(
    (status = 200, description = "The folder's files", body = GetFilesystemFilesResponse),
    (status = 404, description = "Failed to find the filesystem or folder", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_filesystem_files() {}

/// Get every file under a filesystem folder, with its raw
/// (un-interpolated) contents, in one request — the read side of
/// [SyncFilesystemFiles](crate::api::write::SyncFilesystemFiles).
/// Response: [GetFilesystemFilesResponse].
///
/// The whole subtree is walked, entries sorted by path. Contents
/// decrypt strictly: any file whose encryption key is not
/// initialized fails the request rather than silently dropping
/// out. The response carries every file's contents, so the read is
/// audited like the other content reads (one record, targeting the
/// filesystem).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetFilesystemFilesResponse)]
#[error(mogh_error::Error)]
pub struct GetFilesystemFiles {
  /// Filesystem id
  pub filesystem: FilesystemId,
  /// The folder to list, as a slash-joined path relative to the
  /// filesystem root. Empty (the default): the root itself, ie.
  /// every file on the filesystem. A path naming a file, or
  /// nothing at all, is a 404.
  #[serde(default)]
  pub path: String,
}

/// One file of a [GetFilesystemFilesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemFileEntry {
  /// The file's path relative to the request's folder,
  /// slash-joined.
  pub path: String,
  /// The file's raw contents (no secret interpolation).
  pub data: String,
  /// The file permission integer, when explicitly set (null: the
  /// file default, 0o644).
  pub perm: Option<u16>,
  /// The file's interpolation mode.
  pub interpolation: InterpolationMode,
}

/// Response for [GetFilesystemFiles].
#[typeshare]
pub type GetFilesystemFilesResponse = Vec<FilesystemFileEntry>;
