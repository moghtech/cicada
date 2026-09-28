use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  CheckpointingMode, EncryptedData, InterpolationMode,
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
  filesystem::FilesystemId,
};

#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NodeListItem {
  /// The unique node id
  pub id: NodeId,
  /// Filesystem ID
  pub filesystem: FilesystemId,
  /// The inode number
  pub inode: U64,
  /// The parent node ID
  pub parent: U64,
  /// The name of the node
  pub name: String,
  /// The file permission integer.
  /// Usually represented as octet like 0o644.
  /// If not provided, will use defaults:
  /// - Folder: 0o755
  /// - File: 0o644
  pub perm: Option<u16>,
  /// The kind of node.
  /// - Folder,
  /// - File,
  pub kind: NodeKind,
  /// The file checkpointing mode
  /// - `"Inherit"` (default)
  /// - `"Enabled"`
  /// - `"Disabled"`
  pub checkpointing: CheckpointingMode,
  /// The interpolation mode
  pub interpolation: InterpolationMode,
  /// The encryption key the node's data is currently under.
  /// Read-only: the in-use key is filesystem-wide (managed on the
  /// filesystem); it is kept per node only to track — and finish —
  /// partial filesystem key rotations. A key differing from the
  /// filesystem's marks the filesystem unhealthy (see
  /// [crate::entities::filesystem::FilesystemRecord::unrotated_nodes]).
  pub encryption_key: Option<EncryptionKeyId>,
  /// The source version marker of this node's data, when the
  /// filesystem is populated by a filesystem provider (the git blob
  /// id, or a remote Cicada node version). Equal markers mean
  /// equal content. Null on hand-managed nodes.
  pub synced_oid: Option<String>,
  /// The byte length of the file's (plaintext) contents, 0 for
  /// folders. Maintained on every data write, so listings size
  /// files without decrypting them.
  pub size: U64,
  /// When the node was archived (moved to the archive by a delete),
  /// as ISO8601 timestamp. Null for active nodes.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Nodes over the API, with unencrypted data
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NodeEntity {
  /// The unique node id
  pub id: NodeId,
  /// Filesystem ID
  pub filesystem: FilesystemId,
  /// The inode number
  pub inode: U64,
  /// The parent inode number
  pub parent: U64,
  /// The name of the node
  pub name: String,
  /// The file permission integer.
  /// Usually represented as octet like 0o644.
  /// If not provided, will use defaults:
  /// - Folder: 0o755
  /// - File: 0o644
  pub perm: Option<u16>,
  /// The kind of node.
  /// - Folder,
  /// - File,
  pub kind: NodeKind,
  /// The file checkpointing mode
  /// - `"Inherit"` (default)
  /// - `"Enabled"`
  /// - `"Disabled"`
  pub checkpointing: CheckpointingMode,
  /// The interpolation mode
  pub interpolation: InterpolationMode,
  /// The master encryption key for the data.
  /// If this is not null while data is, it means
  /// the encryption key is not initialized.
  /// Read-only: the in-use key is filesystem-wide (managed on the
  /// filesystem), kept per node only to track — and finish —
  /// partial filesystem key rotations.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The source version marker of this node's data, when the
  /// filesystem is populated by a filesystem provider (the git blob
  /// id, or a remote Cicada node version). Equal markers mean
  /// equal content. Null on hand-managed nodes.
  pub synced_oid: Option<String>,
  /// Data associated with the node.
  /// For files, this contains the file contents.
  pub data: Option<String>,
  /// When the node was archived (moved to the archive by a delete),
  /// as ISO8601 timestamp. Null for active nodes.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Nodes stored on the database, with encrypted data. Core's
/// own row type: no api request returns it (they return
/// [NodeEntity] and the list items), so it is neither
/// typeshared nor in the OpenAPI schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
  /// The unique node id
  pub id: NodeId,
  /// Filesystem ID
  pub filesystem: FilesystemId,
  /// The inode number
  pub inode: U64,
  /// The parent inode number
  pub parent: U64,
  /// The name of the node
  pub name: String,
  /// The file permission integer.
  /// Usually represented as octet like 0o644.
  /// If not provided, will use defaults:
  /// - Folder: 0o755
  /// - File: 0o644
  pub perm: Option<u16>,
  /// The kind of node.
  /// - Folder,
  /// - File,
  pub kind: NodeKind,
  /// The file checkpointing mode
  /// - `"Inherit"` (default)
  /// - `"Enabled"`
  /// - `"Disabled"`
  pub checkpointing: CheckpointingMode,
  /// The interpolation mode
  pub interpolation: InterpolationMode,
  /// The encryption key used with data
  pub encryption_key: Option<EncryptionKeyId>,
  /// The source version marker of this node's data, when the
  /// filesystem is populated by a filesystem provider (the git blob
  /// id, or a remote Cicada node version). Equal markers mean
  /// equal content. Null on hand-managed nodes.
  pub synced_oid: Option<String>,
  /// The byte length of `data`'s plaintext, 0 for folders. See
  /// [NodeListItem::size].
  pub size: U64,
  /// Data associated with the node.
  /// For files, this contains the file contents.
  pub data: Option<EncryptedData>,
  /// When the node was archived (moved to the archive by a delete),
  /// as ISO8601 timestamp. Null for active nodes.
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  pub updated_at: Iso8601Timestamp,
}

impl NodeRecord {
  /// The record's metadata, without the data envelope.
  pub fn to_list_item(&self) -> NodeListItem {
    NodeListItem {
      id: self.id.clone(),
      filesystem: self.filesystem.clone(),
      inode: self.inode,
      parent: self.parent,
      name: self.name.clone(),
      perm: self.perm,
      kind: self.kind,
      checkpointing: self.checkpointing,
      interpolation: self.interpolation,
      encryption_key: self.encryption_key.clone(),
      synced_oid: self.synced_oid.clone(),
      size: self.size,
      archived: self.archived,
      created_at: self.created_at,
      updated_at: self.updated_at,
    }
  }

  pub fn into_entity(self, data: Option<String>) -> NodeEntity {
    NodeEntity {
      id: self.id,
      filesystem: self.filesystem,
      inode: self.inode,
      parent: self.parent,
      name: self.name,
      perm: self.perm,
      kind: self.kind,
      checkpointing: self.checkpointing,
      interpolation: self.interpolation,
      archived: self.archived,
      created_at: self.created_at,
      updated_at: self.updated_at,
      encryption_key: self.encryption_key,
      synced_oid: self.synced_oid,
      data,
    }
  }
}

/// An archived subtree root in the archive listing, with counts of
/// the archived descendants that restore / delete along with it.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ArchivedNodeListItem {
  /// The root node of the archived subtree.
  pub node: NodeListItem,
  /// The name of the owning filesystem.
  pub filesystem_name: String,
  /// The name of the folder containing the root,
  /// or None when it sits at the filesystem root.
  pub parent_name: Option<String>,
  /// Archived folders underneath the root.
  pub folders: U64,
  /// Archived files underneath the root.
  pub files: U64,
}

/// Nodes can be either folders or files.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Default,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum NodeKind {
  #[default]
  Folder,
  File,
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NodeId(pub String);

crate::resource_id!(NodeId, "node");

/// The sortable [crate::api::read::ListNodes] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum NodeSortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  /// Folders group before files, as with every other sort.
  #[default]
  Name,
  /// Sort by kind. This is the one sort controlling the
  /// folders-before-files grouping: descending (the
  /// default) groups folders first, ascending files first.
  Kind,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
  /// Sort by file size (plaintext bytes), largest first.
  /// Folders (size 0) group before files, as with every other sort.
  Size,
}
