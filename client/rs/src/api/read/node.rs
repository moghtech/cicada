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
    (status = 200, description = "List of filesystem nodes", body = [NodeListItem]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Needs file:list in the filesystem, at or below the folder", body = mogh_error::Serror),
    (status = 404, description = "Failed to find an active filesystem with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_nodes() {}

/// List filesystem nodes. Response: [ListNodesResponse].
///
/// Needs `file:list` somewhere in the filesystem (403). Through a
/// path entry of the filesystem scope, the children it covers and
/// the folders on the way down to a covered path are listed, nothing
/// else; a folder nothing is held at or below is a 403.
///
/// The filesystem must be active: an archived filesystem's nodes
/// are served by none of the node reads (404) until it is restored.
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
    (status = 400, description = "More than 64 environments, or one over 4096 bytes", body = mogh_error::Serror),
    (status = 403, description = "The filesystem (or an interpolated environment) is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find node with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 409, description = "The file's encryption key awaits initialization (or is archived): its contents cannot be read until it is initialized", body = mogh_error::Serror),
    (status = 503, description = "The file's encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_node() {}

/// Get a node. Response: [NodeEntity].
///
/// A node of an archived filesystem is a 404, like a missing one.
/// An archived node (on an active filesystem) is served to admins
/// only: to anyone else it is the same 404.
///
/// A file whose encryption key awaits initialization is a 409
/// naming the key and the file, never a file without `data`, which
/// could be taken for an empty one (so are [FindNode] and
/// [FindNodeWithPath]); [FindNodeMetadata] and [GetNodeInfo] serve
/// it as usual.
/// Needs `file:read` on the node (403). A path entry does not
/// cover the folders on the way down to it: those are found by
/// their metadata ([FindNodeMetadata], [FindNodeMetadataWithPath],
/// [GetNodeInfo]), which needs `file:list`.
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
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  /// At most 64, of at most 4096 bytes each: more is a 400.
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
  path = "/read/GetNodeInfo",
  description = "Get a folder's or file's list info by id, without its contents",
  request_body(content = GetNodeInfo),
  responses(
    (status = 200, description = "The node info", body = GetNodeInfoResponse),
    (status = 403, description = "The filesystem is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find node with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_node_info() {}

/// Get a node's list info (filesystem, inode and parent, name,
/// kind, stored size, archive stamp) by id, without fetching or
/// decrypting its contents, for rendering references cheaply (a
/// link to a file from an audit log record or a notification).
/// FORBIDDEN unless the client may read the node's filesystem, as
/// for [FindNodeMetadata]. Reveals no contents, so it is not audited
/// like the content reads are. As on [GetNode], a node of an
/// archived filesystem is a 404 like a missing one, and an archived
/// node is served to admins only. Response: [GetNodeInfoResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetNodeInfoResponse)]
#[error(mogh_error::Error)]
pub struct GetNodeInfo {
  /// The node id
  pub id: NodeId,
}

/// Response for [GetNodeInfo].
#[typeshare]
pub type GetNodeInfoResponse = NodeListItem;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/FindNode",
  description = "Find a node by filesystem + inode OR filesystem + parent inode + name",
  request_body(content = FindNode),
  responses(
    (status = 200, description = "The filesystem node", body = FindNodeResponse),
    (status = 400, description = "Neither an inode nor a name given", body = mogh_error::Serror),
    (status = 403, description = "Needs file:read on the node", body = mogh_error::Serror),
    (status = 404, description = "Failed to find node with given parameters", body = mogh_error::Serror),
    (status = 409, description = "The file's encryption key awaits initialization (or is archived): its contents cannot be read until it is initialized", body = mogh_error::Serror),
    (status = 503, description = "The file's encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_node() {}

/// Find a node. Response: [NodeEntity].
///
/// Query using either:
/// - inode number (ino)
/// - name (parent inode number defaults to 1)
///
/// Any other field given must match as well. A request with
/// neither an inode nor a name is a 400. Only active nodes of an
/// active filesystem are found (404 otherwise). A file whose
/// encryption key awaits initialization is a 409, as on [GetNode].
/// Needs `file:read` on the node (403). A path entry does not
/// cover the folders on the way down to it: those are found by
/// their metadata ([FindNodeMetadata], [FindNodeMetadataWithPath],
/// [GetNodeInfo]), which needs `file:list`.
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
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  /// At most 64, of at most 4096 bytes each: more is a 400.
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
    (status = 400, description = "Neither an inode nor a name given", body = mogh_error::Serror),
    (status = 403, description = "Needs file:list on the node (with interpolated, a file: file:read)", body = mogh_error::Serror),
    (status = 404, description = "Failed to find node with given parameters", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_node_metadata() {}

/// Find a node's metadata, without its contents.
/// Response: [NodeListItem].
///
/// The same lookup as [FindNode] (inode, or parent inode + name;
/// by path: [FindNodeMetadataWithPath]), for attribute reads that
/// need the file's size but not its data (a FUSE `stat`). With
/// `interpolated`, a file's `size` is the
/// byte length of its contents *after* secret interpolation: the
/// server decrypts and interpolates to measure, and returns only
/// the length — so a mount serving interpolated contents reports
/// truthful sizes. That size depends on the contents, so it needs
/// `file:read` on the file (403); a folder, or a read without
/// `interpolated`, needs `file:list` on the node (or on the way to
/// a path the client holds). Otherwise `size` is the stored
/// plaintext length, read without decrypting. Reveals no contents,
/// so it is not audited like the content reads are.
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
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  /// At most 64, of at most 4096 bytes each: more is a 400.
  #[serde(default)]
  pub environments: Vec<String>,
}

impl FindNodeMetadata {
  /// [FindNode::with_inode], for the metadata.
  pub fn with_inode(
    filesystem: FilesystemId,
    inode: u64,
    interpolated: bool,
    environments: Vec<String>,
  ) -> FindNodeMetadata {
    FindNode::with_inode(
      filesystem,
      inode,
      interpolated,
      environments,
    )
    .into()
  }

  /// [FindNode::with_parent_name], for the metadata.
  pub fn with_parent_name(
    filesystem: FilesystemId,
    parent: u64,
    name: impl Into<String>,
    interpolated: bool,
    environments: Vec<String>,
  ) -> FindNodeMetadata {
    FindNode::with_parent_name(
      filesystem,
      parent,
      name,
      interpolated,
      environments,
    )
    .into()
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

/// The same lookup, for the metadata.
impl From<FindNode> for FindNodeMetadata {
  fn from(find: FindNode) -> FindNodeMetadata {
    FindNodeMetadata {
      filesystem: find.filesystem,
      inode: find.inode,
      parent: find.parent,
      name: find.name,
      interpolated: find.interpolated,
      environments: find.environments,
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
    (status = 400, description = "More than 64 environments, or one over 4096 bytes", body = mogh_error::Serror),
    (status = 403, description = "Needs file:read on the node", body = mogh_error::Serror),
    (status = 404, description = "Failed to find a node at the given path", body = mogh_error::Serror),
    (status = 409, description = "The file's encryption key awaits initialization (or is archived): its contents cannot be read until it is initialized", body = mogh_error::Serror),
    (status = 503, description = "The file's encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_node_with_path() {}

/// Find a node using the path. Response: [NodeEntity].
///
/// Only active nodes of an active filesystem are found (404
/// otherwise). A file whose encryption key awaits initialization
/// is a 409, as on [GetNode].
/// Needs `file:read` on the node (403). A path entry does not
/// cover the folders on the way down to it: those are found by
/// their metadata ([FindNodeMetadata], [FindNodeMetadataWithPath],
/// [GetNodeInfo]), which needs `file:list`.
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
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  /// At most 64, of at most 4096 bytes each: more is a 400.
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
  path = "/read/FindNodeMetadataWithPath",
  description = "Find a node's metadata (no contents) by filesystem and path",
  request_body(content = FindNodeMetadataWithPath),
  responses(
    (status = 200, description = "The filesystem node's metadata", body = FindNodeMetadataWithPathResponse),
    (status = 400, description = "The path names no node (empty, or with '..'), more than 64 environments, or one over 4096 bytes", body = mogh_error::Serror),
    (status = 403, description = "Needs file:list on the node (with interpolated, a file: file:read)", body = mogh_error::Serror),
    (status = 404, description = "Failed to find a node at the given path", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_node_metadata_with_path() {}

/// Find a node's metadata using the path, without its contents.
/// Response: [NodeListItem].
///
/// The lookup of [FindNodeWithPath], served as [FindNodeMetadata]
/// serves its own: it needs `file:list` on the node, or on the way
/// down to a path the client holds (403). The holder of `certs/*`
/// finds the folder `certs` with it, in one request, where
/// [FindNodeWithPath] is refused (the entry does not cover the
/// folder). A path the client does not list is a 403 whether or not
/// a node is there. With `interpolated`, a file's `size` is
/// measured after secret interpolation, which needs `file:read` on
/// the file. Only active nodes of an active filesystem are found
/// (404 otherwise). Reveals no contents, so it is not audited like
/// the content reads are.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(FindNodeMetadataWithPathResponse)]
#[error(mogh_error::Error)]
pub struct FindNodeMetadataWithPath {
  /// Filesystem id
  pub filesystem: FilesystemId,
  /// The path to the node. `/path/to/node`
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub path: PathBuf,
  /// Whether `size` measures the file contents after secret
  /// interpolation (see [FindNodeMetadata]).
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  /// At most 64, of at most 4096 bytes each: more is a 400.
  #[serde(default)]
  pub environments: Vec<String>,
}

impl FindNodeMetadataWithPath {
  /// The metadata of the node at `path`, its stored size: nothing
  /// is interpolated.
  pub fn new(
    filesystem: FilesystemId,
    path: impl Into<PathBuf>,
  ) -> FindNodeMetadataWithPath {
    FindNodeMetadataWithPath {
      filesystem,
      path: path.into(),
      interpolated: false,
      environments: Vec::new(),
    }
  }

  /// The equivalent [FindNodeWithPath] lookup (the server resolves
  /// both through the same walk).
  pub fn into_find_node_with_path(self) -> FindNodeWithPath {
    FindNodeWithPath {
      filesystem: self.filesystem,
      path: self.path,
      interpolated: self.interpolated,
      environments: self.environments,
    }
  }
}

/// Response for [FindNodeMetadataWithPath].
#[typeshare]
pub type FindNodeMetadataWithPathResponse = NodeListItem;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedNodes",
  description = "List archived folders and files.",
  request_body(content = ListArchivedNodes),
  responses(
    (status = 200, description = "List of archived filesystem nodes", body = [ArchivedNodeListItem]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "With `filesystem`: needs file:list in that filesystem", body = mogh_error::Serror),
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
    (status = 200, description = "The folder's files", body = [FilesystemFileEntry]),
    (status = 403, description = "Needs file:read in the filesystem", body = mogh_error::Serror),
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
/// The whole subtree is walked, entries sorted by path. Needs
/// `file:read` somewhere in the filesystem (403); through a path
/// entry, the files it covers under the folder alone are returned.
/// Contents decrypt strictly: any file whose encryption key is not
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
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemFileEntry {
  /// The file's path relative to the request's folder,
  /// slash-joined.
  pub path: String,
  /// The file's raw contents (no secret interpolation).
  pub data: String,
  /// The file permission integer, when explicitly set (null: the
  /// file default, delivered 0o600 by tmpfs mounts).
  pub perm: Option<u16>,
  /// The file's interpolation mode.
  pub interpolation: InterpolationMode,
}

crate::redact::debug_redacting!(FilesystemFileEntry {
  path,
  data: secret,
  perm,
  interpolation,
});

/// Response for [GetFilesystemFiles].
#[typeshare]
pub type GetFilesystemFilesResponse = Vec<FilesystemFileEntry>;

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;

  /// The two lookups and their conversion: by inode, or by parent
  /// inode + name, the other fields left unset.
  #[test]
  fn find_node_lookups() {
    let filesystem = FilesystemId(String::from("fs_test"));
    let environments = vec![String::from("prod")];
    let by_inode = json!({
      "filesystem": "fs_test",
      "inode": 7,
      "parent": null,
      "name": null,
      "interpolated": true,
      "environments": ["prod"],
    });
    let by_name = json!({
      "filesystem": "fs_test",
      "inode": null,
      "parent": 3,
      "name": "app.toml",
      "interpolated": false,
      "environments": [],
    });
    fn json(value: &impl Serialize) -> serde_json::Value {
      serde_json::to_value(value).unwrap()
    }
    let find = FindNode::with_inode(
      filesystem.clone(),
      7,
      true,
      environments.clone(),
    );
    assert_eq!(json(&find), by_inode);
    let metadata = FindNodeMetadata::with_inode(
      filesystem.clone(),
      7,
      true,
      environments,
    );
    assert_eq!(json(&metadata), by_inode);
    assert_eq!(json(&metadata.into_find_node()), by_inode);
    let find = FindNode::with_parent_name(
      filesystem.clone(),
      3,
      "app.toml",
      false,
      Vec::new(),
    );
    assert_eq!(json(&find), by_name);
    let metadata = FindNodeMetadata::with_parent_name(
      filesystem,
      3,
      "app.toml",
      false,
      Vec::new(),
    );
    assert_eq!(json(&metadata), by_name);
    assert_eq!(json(&metadata.into_find_node()), by_name);
  }

  /// The lookup by path, for the metadata and for the contents: the
  /// same fields, the one converting into the other.
  #[test]
  fn find_node_with_path_lookups() {
    let filesystem = FilesystemId(String::from("fs_test"));
    let by_path = json!({
      "filesystem": "fs_test",
      "path": "certs/ca.pem",
      "interpolated": false,
      "environments": [],
    });
    let metadata = FindNodeMetadataWithPath::new(
      filesystem.clone(),
      "certs/ca.pem",
    );
    assert_eq!(serde_json::to_value(&metadata).unwrap(), by_path);
    let find = metadata.into_find_node_with_path();
    assert_eq!(serde_json::to_value(&find).unwrap(), by_path);
    let interpolated = FindNodeMetadataWithPath {
      filesystem,
      path: PathBuf::from("/app/config.yaml"),
      interpolated: true,
      environments: vec![String::from("prod")],
    };
    let expected = serde_json::to_value(&interpolated).unwrap();
    assert_eq!(
      serde_json::to_value(interpolated.into_find_node_with_path())
        .unwrap(),
      expected
    );
    // `interpolated` and `environments` may be left out.
    let short: FindNodeMetadataWithPath = serde_json::from_value(
      json!({ "filesystem": "fs_test", "path": "certs" }),
    )
    .unwrap();
    assert!(!short.interpolated && short.environments.is_empty());
    assert_eq!(short.path, PathBuf::from("certs"));
  }
}
