use std::path::PathBuf;

use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    U64,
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
