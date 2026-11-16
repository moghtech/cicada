use cicada_client::entities::{
  CheckpointingMode, EncryptedData, InterpolationMode,
  Iso8601Timestamp, U64,
  encryption_key::EncryptionKeyId,
  filesystem::FilesystemId,
  node::{NodeEntity, NodeId, NodeKind, NodeListItem},
};
use serde::{Deserialize, Serialize};

/// Nodes stored on the database, with encrypted data. No api
/// request returns it: they return [NodeEntity] and the list
/// items.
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
  /// The node's own checkpoint retention, see
  /// [NodeListItem::checkpoint_retention].
  pub checkpoint_retention: Option<u32>,
  /// The interpolation mode
  pub interpolation: InterpolationMode,
  /// The encryption key used with data
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one.
  pub encryption_key_name: Option<String>,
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
      checkpoint_retention: self.checkpoint_retention,
      interpolation: self.interpolation,
      encryption_key: self.encryption_key.clone(),
      encryption_key_name: self.encryption_key_name.clone(),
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
      checkpoint_retention: self.checkpoint_retention,
      interpolation: self.interpolation,
      archived: self.archived,
      created_at: self.created_at,
      updated_at: self.updated_at,
      encryption_key: self.encryption_key,
      encryption_key_name: self.encryption_key_name,
      synced_oid: self.synced_oid,
      data,
    }
  }
}
