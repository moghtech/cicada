use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, encryption_key::EncryptionKeyId,
  environment::EnvironmentId, secret_mapping::SecretMappingId,
};

/// A secret as the listings show it: a stored secret, or (in
/// [ListSecrets](crate::api::read::ListSecrets) only) a name one of
/// the environment's secret mappings serves (`mapped`).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretListItem {
  /// The unique secret id. Empty for a mapped name, which is no
  /// stored secret: no id to address it by (GetSecret and
  /// GetSecretInfo address stored secrets only), no description,
  /// key, retention or archive of its own.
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
  /// The name of `encryption_key`, null without one. Derived,
  /// read-only, following renames.
  #[serde(default)]
  pub encryption_key_name: Option<String>,
  /// How many unnamed checkpoints the secret keeps: writing a new
  /// checkpoint of it removes its older unnamed ones beyond this
  /// many (each as DeleteCheckpoint would, so the others keep their
  /// version numbers). Null inherits the environment's, else
  /// Cicada's `default_checkpoint_retention`. `0` keeps every
  /// checkpoint. Named checkpoints are never removed this way and do
  /// not count, and the newest checkpoint always stays.
  #[serde(default)]
  pub checkpoint_retention: Option<u32>,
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
  /// Whether the row is a name one of the environment's secret
  /// mappings serves (read-only here: the value lives in the
  /// remote store) rather than a stored secret. Its timestamps are
  /// the mapping's. A stored secret of the same name outranks it,
  /// as in the env file export, so such a name is listed once, as
  /// the stored secret.
  #[serde(default)]
  pub mapped: bool,
  /// The secret mapping serving a mapped name (the lowest position
  /// holding it, as in the env file export). Null for a stored
  /// secret.
  #[serde(default)]
  pub mapping: Option<SecretMappingId>,
  /// The name of `mapping`. Null for a stored secret.
  #[serde(default)]
  pub mapping_name: Option<String>,
}

/// Secrets over the API, with unencrypted data
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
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
  /// environment's key, except mid key-rotation.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one. Derived,
  /// read-only, following renames.
  #[serde(default)]
  pub encryption_key_name: Option<String>,
  /// Data associated with the secret. A read serving the value
  /// ([GetSecret](crate::api::read::GetSecret), `FindSecret`)
  /// answers 409 for a secret whose encryption key awaits
  /// initialization; a write's answer carries null then, and to a
  /// client that does not hold `secret:read` in the environment
  /// (writing does not grant reading).
  pub data: Option<String>,
  /// How many unnamed checkpoints the secret keeps: writing a new
  /// checkpoint of it removes its older unnamed ones beyond this
  /// many (each as DeleteCheckpoint would, so the others keep their
  /// version numbers). Null inherits the environment's, else
  /// Cicada's `default_checkpoint_retention`. `0` keeps every
  /// checkpoint. Named checkpoints are never removed this way and do
  /// not count, and the newest checkpoint always stays.
  #[serde(default)]
  pub checkpoint_retention: Option<u32>,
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

crate::redact::debug_redacting!(SecretEntity {
  id,
  name,
  environment,
  environment_name,
  description,
  encryption_key,
  encryption_key_name,
  checkpoint_retention,
  data: secret,
  archived,
  created_at,
  updated_at,
});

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
