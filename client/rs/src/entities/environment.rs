use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
};

/// A secret environment: the container secrets live in — to
/// secrets what filesystems are to nodes. The environment holds
/// the environment-wide encryption key and the secret mappings its
/// unresolved names fall back to.
///
/// A read layers the requested environments (later ones win) into
/// the secret map; within one environment, local secrets resolve
/// first, then its mappings in position order (first match wins).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EnvironmentRecord {
  /// The unique environment id
  pub id: EnvironmentId,
  /// The name of the environment. Must be unique. Interpolation
  /// requests and the Vault compatible API address environments by
  /// name, so renaming changes those paths.
  pub name: String,
  /// An optional description for the environment
  pub description: String,
  /// The environment-wide encryption key: every secret in the
  /// environment encrypts under this key. Resolved to the global
  /// default at creation when not chosen. Changing it (via
  /// UpdateEnvironment) rotates every secret in the environment
  /// onto the new key; `unrotated_secrets` tracks stragglers.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The number of secrets (archived included) whose data is still
  /// encrypted under a key other than `encryption_key`. Nonzero
  /// marks an unhealthy environment: an unfinished / failed key
  /// rotation, resolved by saving the environment's encryption key
  /// again. Derived, read-only; queries that skip the computation
  /// yield 0.
  #[serde(default)]
  pub unrotated_secrets: U64,
  /// Whether the requesting client can read secrets in the
  /// environment (granted the environment by policy, or admin).
  /// Derived per client, read-only.
  #[serde(default)]
  pub read: bool,
  /// Whether the requesting client can create / update / delete
  /// secrets in the environment (`secret_write` policy, or admin).
  /// Derived per client, read-only.
  #[serde(default)]
  pub write: bool,
  /// When the environment was archived (moved to the archive by a
  /// delete), as ISO8601 timestamp. Null for active environments.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// An archived environment in the archive listing, with counts of
/// the secrets in it. The counts cover all secrets in the
/// environment (archived or not): all of them come back on restore,
/// and all of them are deleted on a permanent delete.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ArchivedEnvironmentListItem {
  /// The archived environment.
  pub environment: EnvironmentRecord,
  /// Secrets in the environment.
  pub secrets: U64,
}

#[typeshare(serialized_as = "string")]
#[derive(
  Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EnvironmentId(pub String);

crate::resource_id!(EnvironmentId, "env");

/// The sortable [crate::api::read::ListEnvironments] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum EnvironmentSortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by creation time, most recent first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
