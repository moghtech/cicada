use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, encryption_key::EncryptionKeyId, node::NodeId,
  secret::SecretId,
};

/// The largest `checkpoint_retention` a secret, an environment, a
/// node or a filesystem can set (400 above; the schema refuses it
/// too). `0`, every checkpoint kept, is the setting for more.
pub const MAX_CHECKPOINT_RETENTION: u32 = 100_000;

/// Checkpoints queryable as a list
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CheckpointListItem {
  /// The unique checkpoint id
  pub id: CheckpointId,
  /// The associated node or secret
  pub target: CheckpointTarget,
  /// The optional name of the checkpoint
  pub name: String,
  /// The optional description for the checkpoint
  pub description: String,
  /// The encryption key used with data
  pub encryption_key: EncryptionKeyId,
  /// The name of `encryption_key`. Derived, read-only, following
  /// renames; queries that skip the lookup yield an empty string.
  #[serde(default)]
  pub encryption_key_name: String,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Checkpoints over the API, with unencrypted data
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CheckpointEntity {
  /// The unique checkpoint id
  pub id: CheckpointId,
  /// The associated node or secret
  pub target: CheckpointTarget,
  /// The optional name of the checkpoint
  pub name: String,
  /// The optional description for the checkpoint
  pub description: String,
  /// The master encryption key for the data.
  /// If data is null, it means
  /// the encryption key is not initialized.
  pub encryption_key: EncryptionKeyId,
  /// The name of `encryption_key`. Derived, read-only, following
  /// renames; queries that skip the lookup yield an empty string.
  #[serde(default)]
  pub encryption_key_name: String,
  /// Data associated with the checkpoint. A write answers without
  /// it (null) to a client lacking `file:read` / `secret:read` on
  /// the target's filesystem / environment.
  pub data: Option<String>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

crate::redact::debug_redacting!(CheckpointEntity {
  id,
  target,
  name,
  description,
  encryption_key,
  encryption_key_name,
  data: secret,
  created_at,
  updated_at,
});

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CheckpointId(pub String);

crate::resource_id!(CheckpointId, "ckpt");

#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(tag = "type", content = "id")]
pub enum CheckpointTarget {
  Node(NodeId),
  Secret(SecretId),
}

/// The sortable [crate::api::read::ListCheckpoints] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum CheckpointSortBy {
  /// Sort by creation time, newest first. Default.
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by description (case insensitive), A to Z.
  Description,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
