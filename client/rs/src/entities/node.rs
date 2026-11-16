use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  CheckpointingMode, InterpolationMode, Iso8601Timestamp, U64,
  encryption_key::EncryptionKeyId, filesystem::FilesystemId,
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
  /// The parent inode number
  pub parent: U64,
  /// The name of the node
  pub name: String,
  /// The file permission integer.
  /// Usually represented as octet like 0o644.
  /// If not provided, tmpfs mounts deliver the node private to
  /// their owner (FUSE mounts show 0o755 / 0o644, and let in only
  /// their own uids):
  /// - Folder: 0o700
  /// - File: 0o600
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
  /// How many unnamed checkpoints the file keeps: writing a new
  /// checkpoint of it removes its older unnamed ones beyond this
  /// many (each as DeleteCheckpoint would, so the others keep their
  /// version numbers). On a folder, the value of the files below it
  /// that set none. Null inherits the nearest folder above with a
  /// value, else the filesystem's, else Cicada's
  /// `default_checkpoint_retention`. `0` keeps every checkpoint.
  /// Named checkpoints are never removed this way and do not count,
  /// and the newest checkpoint always stays.
  #[serde(default)]
  pub checkpoint_retention: Option<u32>,
  /// The interpolation mode
  pub interpolation: InterpolationMode,
  /// The encryption key the node's data is currently under.
  /// Read-only: the in-use key is filesystem-wide (managed on the
  /// filesystem); it is kept per node only to track — and finish —
  /// partial filesystem key rotations. A key differing from the
  /// filesystem's marks the filesystem unhealthy (see
  /// [crate::entities::filesystem::FilesystemRecord::unrotated_nodes]).
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one. Derived,
  /// read-only, following renames.
  #[serde(default)]
  pub encryption_key_name: Option<String>,
  /// The source version marker of this node's data, when the
  /// filesystem is populated by a provider (the git blob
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
#[derive(Clone, Serialize, Deserialize)]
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
  /// If not provided, tmpfs mounts deliver the node private to
  /// their owner (FUSE mounts show 0o755 / 0o644, and let in only
  /// their own uids):
  /// - Folder: 0o700
  /// - File: 0o600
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
  /// How many unnamed checkpoints the file keeps: writing a new
  /// checkpoint of it removes its older unnamed ones beyond this
  /// many (each as DeleteCheckpoint would, so the others keep their
  /// version numbers). On a folder, the value of the files below it
  /// that set none. Null inherits the nearest folder above with a
  /// value, else the filesystem's, else Cicada's
  /// `default_checkpoint_retention`. `0` keeps every checkpoint.
  /// Named checkpoints are never removed this way and do not count,
  /// and the newest checkpoint always stays.
  #[serde(default)]
  pub checkpoint_retention: Option<u32>,
  /// The interpolation mode
  pub interpolation: InterpolationMode,
  /// The master encryption key for the data.
  /// If this is not null while data is, it means
  /// the encryption key is not initialized.
  /// Read-only: the in-use key is filesystem-wide (managed on the
  /// filesystem), kept per node only to track — and finish —
  /// partial filesystem key rotations.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one. Derived,
  /// read-only, following renames.
  #[serde(default)]
  pub encryption_key_name: Option<String>,
  /// The source version marker of this node's data, when the
  /// filesystem is populated by a provider (the git blob
  /// id, or a remote Cicada node version). Equal markers mean
  /// equal content. Null on hand-managed nodes.
  pub synced_oid: Option<String>,
  /// Data associated with the node.
  /// For files, this contains the file contents. Null for a folder
  /// or a file holding no data. A read serving the contents
  /// ([GetNode](crate::api::read::GetNode), `FindNode`,
  /// `FindNodeWithPath`) answers 409 for a file whose encryption key
  /// awaits initialization; a write's answer carries null then, and
  /// to a client that does not hold `file:read` on the filesystem
  /// (writing does not grant reading).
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

crate::redact::debug_redacting!(NodeEntity {
  id,
  filesystem,
  inode,
  parent,
  name,
  perm,
  kind,
  checkpointing,
  checkpoint_retention,
  interpolation,
  encryption_key,
  encryption_key_name,
  synced_oid,
  data: secret,
  archived,
  created_at,
  updated_at,
});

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
  /// The path the root had, and comes back to on a restore: what a
  /// path entry of the filesystem scope is matched against.
  pub path: String,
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

/// The longest node name Core stores, in bytes: a node is one
/// directory entry on a device, and most filesystems cap a name at
/// 255 bytes (`NAME_MAX`).
pub const MAX_NODE_NAME_BYTES: usize = 255;

/// The longest path of a node in its filesystem, in bytes: its
/// name and its folders' names joined with `/` (`certs/sub/ca.pem`).
/// Linux's `PATH_MAX`, so a device can address every node it
/// mounts; it also bounds what Core holds of a tree's paths at
/// once. Core refuses (400) a create, a rename, a move, a copy or a
/// restore that lands a node beyond it, a node below a folder
/// included (the folder's deepest path counts). A node already
/// beyond it keeps working: it is read, written, deleted, and moved
/// to a path within the limit.
pub const MAX_NODE_PATH_BYTES: usize = 4096;

/// Whether `name` is a node name as it is: one Core stores for a
/// file or folder unchanged. Core trims a name (one with
/// surrounding whitespace is stored without it), and refuses (400)
/// an empty one, `.` or `..`, one holding a `/` or a control
/// character (a NUL, a line break, a tab, an escape: they would
/// reach Core's text log raw), one over [MAX_NODE_NAME_BYTES], and
/// `*` (in a policy's path entry a trailing `*` is everything below
/// a folder). Core's `validate_node_name` is pinned to agree by a
/// test of its own. What a writer creating nodes from local names
/// (Periphery's rw sync) leaves local rather than have it refused,
/// or renamed.
pub fn is_node_name(name: &str) -> bool {
  name == name.trim()
    && !name.is_empty()
    && name.len() <= MAX_NODE_NAME_BYTES
    && !matches!(name, "." | ".." | "*")
    && !name.contains('/')
    && !name.chars().any(char::is_control)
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
