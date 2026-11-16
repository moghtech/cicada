use cicada_client::entities::{
  EncryptedData, Iso8601Timestamp,
  encryption_key::EncryptionKeyId,
  environment::EnvironmentId,
  secret::{SecretEntity, SecretId},
};
use serde::{Deserialize, Serialize};

/// Secrets stored on the database, with encrypted data. No api
/// request returns it: they return [SecretEntity] and the list
/// items.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRecord {
  /// The unique secret id.
  pub id: SecretId,
  /// The name of the secret.
  pub name: String,
  /// The environment the secret belongs to.
  /// A secret name must be unique within an environment.
  pub environment: EnvironmentId,
  /// The environment's path (`app/prod`: its ancestors' names
  /// and its own, joined by `/`). Derived, read-only, following
  /// renames and reparenting; queries that skip the lookup yield an
  /// empty string.
  #[serde(default)]
  pub environment_name: String,
  /// Optional description for the secret.
  pub description: String,
  /// The secret's own checkpoint retention, see
  /// [SecretEntity::checkpoint_retention].
  pub checkpoint_retention: Option<u32>,
  /// The key the secret's data is currently wrapped under — the
  /// environment's key, except mid key-rotation.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one.
  pub encryption_key_name: Option<String>,
  /// Data associated with the secret.
  pub data: Option<EncryptedData>,
  /// When the secret was archived (moved to the archive by a
  /// delete), as ISO8601 timestamp. Null for active secrets.
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  pub updated_at: Iso8601Timestamp,
}

impl SecretRecord {
  pub fn into_entity(self, data: Option<String>) -> SecretEntity {
    SecretEntity {
      id: self.id,
      name: self.name,
      environment: self.environment,
      environment_name: self.environment_name,
      description: self.description,
      checkpoint_retention: self.checkpoint_retention,
      encryption_key: self.encryption_key,
      encryption_key_name: self.encryption_key_name,
      archived: self.archived,
      created_at: self.created_at,
      updated_at: self.updated_at,
      data,
    }
  }
}
