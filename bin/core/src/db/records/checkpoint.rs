use cicada_client::entities::{
  EncryptedData, Iso8601Timestamp,
  checkpoint::{CheckpointId, CheckpointTarget},
  encryption_key::EncryptionKeyId,
};
use serde::{Deserialize, Serialize};

/// Checkpoints stored on the database, with encrypted data. No
/// api request returns it: they return
/// [CheckpointEntity](cicada_client::entities::checkpoint::CheckpointEntity)
/// and the list items.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
  /// The unique checkpoint id
  pub id: CheckpointId,
  /// The associated node or secret
  pub target: CheckpointTarget,
  /// The optional name of the checkpoint
  pub name: String,
  /// The optional description for the checkpoint
  pub description: String,
  /// The master encryption key for this secret, if set.
  /// If this is not null while data is, it means
  /// the encryption key is not initialized.
  pub encryption_key: EncryptionKeyId,
  /// The name of `encryption_key`.
  pub encryption_key_name: String,
  /// Data associated with the checkpoint, encrypted on its own
  /// with the checkpoint's id (not its target's) as associated
  /// data.
  pub data: EncryptedData,
  /// Created at as ISO8601 timestamp.
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  pub updated_at: Iso8601Timestamp,
}
