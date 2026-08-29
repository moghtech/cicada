use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  EncryptedData, Iso8601Timestamp, encryption_key::EncryptionKeyId,
  policy::PolicyId, secret_mapping::SecretMappingId,
  secret_provider::SecretProviderId,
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
  pub environment: String,
  /// An optional description for the secret
  pub description: String,
  /// The master encryption key for this secret.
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
  pub environment: String,
  /// An optional description for the secret
  pub description: String,
  /// The master encryption key for the data.
  /// If data is null, it means
  /// the encryption key is not initialized.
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

/// Secrets stored on the database, with encrypted data
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretRecord {
  /// The unique secret id.
  pub id: SecretId,
  /// The name of the secret.
  pub name: String,
  /// The environment the secret belongs to.
  /// A secret name must be unique within an environment.
  pub environment: String,
  /// Optional description for the secret.
  pub description: String,
  /// The master encryption key for the data.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Data associated with the secret.
  pub data: Option<EncryptedData>,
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

impl SecretRecord {
  pub fn into_entity(self, data: Option<String>) -> SecretEntity {
    SecretEntity {
      id: self.id,
      name: self.name,
      environment: self.environment,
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

/// A secret environment, with the secrets and policies referencing it.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EnvironmentEntity {
  /// The name of the environment
  pub name: String,
  /// The secrets in the environment
  pub secrets: Vec<SecretId>,
  /// The policies granting access to the environment
  pub policies: Vec<PolicyId>,
  /// The secret mapping claiming the environment, if any.
  /// Names not matched by a local secret in the environment
  /// resolve through it during interpolation.
  pub mapping: Option<SecretMappingId>,
  /// The secret provider the claiming mapping resolves through,
  /// if any (derived from `mapping`).
  pub provider: Option<SecretProviderId>,
  /// Whether the requesting client can read secrets in the environment
  /// (granted the environment by policy, or admin).
  pub read: bool,
  /// Whether the requesting client can create / update / delete
  /// secrets in the environment (`secret_write` policy, or admin).
  pub write: bool,
}
