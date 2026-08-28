use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  CheckpointingMode, InterpolationMode, Iso8601Timestamp, U64,
  encryption_key::EncryptionKeyId,
  filesystem_provider::FilesystemProviderId,
};

#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemRecord {
  /// The unique filesystem id
  pub id: FilesystemId,
  /// The name of the filesystem. Must be unique.
  pub name: String,
  /// The default checkpointing mode for the filesystem
  pub checkpointing: CheckpointingMode,
  /// The default interpolation mode for the filesystem
  pub interpolation: InterpolationMode,
  /// The filesystem default encryption key.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The filesystem provider claiming (and populating) this
  /// filesystem, if any. Node-tree writes are rejected while
  /// claimed; filesystem-level settings stay editable.
  pub provider: Option<FilesystemProviderId>,
  /// When the filesystem was archived (moved to the archive by a
  /// delete), as ISO8601 timestamp. Null for active filesystems.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// An archived filesystem in the archive listing, with counts of
/// the nodes on it. Unlike node archive counts, these cover all
/// nodes on the filesystem (archived or not): all of them come back
/// on restore, and all of them are deleted on a permanent delete.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ArchivedFilesystemListItem {
  /// The archived filesystem.
  pub filesystem: FilesystemRecord,
  /// Folders on the filesystem.
  pub folders: U64,
  /// Files on the filesystem.
  pub files: U64,
}

#[typeshare(serialized_as = "string")]
#[derive(
  Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemId(pub String);

crate::resource_id!(FilesystemId, "fs");
