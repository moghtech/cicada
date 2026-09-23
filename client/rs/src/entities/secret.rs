use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  EncryptedData, Iso8601Timestamp, encryption_key::EncryptionKeyId,
  environment::EnvironmentId,
};

#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretListItem {
  /// The unique secret id
  pub id: SecretId,
  /// The name of the secret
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
  /// An optional description for the secret
  pub description: String,
  /// The key the secret's data is currently wrapped under — the
  /// environment's key, except mid key-rotation. Not directly
  /// settable; set the environment's key instead.
  pub encryption_key: Option<EncryptionKeyId>,
  /// When the secret was archived (moved to the archive by a
  /// delete), as ISO8601 timestamp. Null for active secrets.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Secrets over the API, with unencrypted data
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretEntity {
  /// The unique secret id
  pub id: SecretId,
  /// The name of the secret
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
  /// An optional description for the secret
  pub description: String,
  /// The key the secret's data is currently wrapped under — the
  /// environment's key, except mid key-rotation. If data is null,
  /// it means the encryption key is not initialized.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Data associated with the secret.
  pub data: Option<String>,
  /// When the secret was archived (moved to the archive by a
  /// delete), as ISO8601 timestamp. Null for active secrets.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Secrets stored on the database, with encrypted data. Core's
/// own row type: no api request returns it (they return
/// [SecretEntity] and the list items), so it is neither
/// typeshared nor in the OpenAPI schema.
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
  /// The key the secret's data is currently wrapped under — the
  /// environment's key, except mid key-rotation.
  pub encryption_key: Option<EncryptionKeyId>,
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
      encryption_key: self.encryption_key,
      archived: self.archived,
      created_at: self.created_at,
      updated_at: self.updated_at,
      data,
    }
  }
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretId(pub String);

crate::resource_id!(SecretId, "secret");

/// The sortable [crate::api::read::ListSecrets] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum SecretSortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by environment path (case insensitive), A to Z.
  Environment,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
