use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, capability::Capability,
  encryption_key::EncryptionKeyId,
};

/// A secret environment: the container secrets live in — to
/// secrets what filesystems are to nodes. The environment holds
/// the environment-wide encryption key and the secret mappings its
/// unresolved names fall back to.
///
/// Environments form a tree. A child inherits its ancestors: a
/// read of `app/prod` layers `app` first, then `app/prod` (later
/// wins), so the shared secrets live in the parent and the child
/// overrides. Grants flow up, never down: a grant of `app/prod`
/// reads what it inherits, one of `app` does not reach `app/prod`.
/// A group reads the environment whose path is its name without a
/// policy (implied group access, read only): group `app/prod`
/// reads `app/prod`, group `app` reads `app` alone.
///
/// A read layers the requested environments (each expanded to its
/// ancestor chain, root first, each environment kept once where it
/// first appears; later ones win, so a child always wins over its
/// ancestors) into the secret map; within one environment, local
/// secrets resolve first, then its mappings in position order
/// (first match wins).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EnvironmentRecord {
  /// The unique environment id
  pub id: EnvironmentId,
  /// The leaf name of the environment, unique among its siblings
  /// (the active environments sharing its parent). Not empty, not
  /// `.` / `..`, no `/`.
  pub name: String,
  /// The parent environment, if any. A child inherits the parent's
  /// secrets (and the parent's own inheritance) beneath its own.
  #[serde(default)]
  pub parent: Option<EnvironmentId>,
  /// The ancestor names joined by `/`, root first (`app/prod`; a
  /// root's path is its name). Derived, read-only. Interpolation
  /// requests, mounts and the Vault compatible API address
  /// environments by path, so renaming or reparenting an
  /// environment changes those paths, for its whole subtree.
  pub path: String,
  /// An optional description for the environment
  pub description: String,
  /// The environment-wide encryption key: every secret in the
  /// environment encrypts under this key. Resolved to the global
  /// default at creation when not chosen. Changing it (via
  /// UpdateEnvironment) rotates every secret in the environment
  /// onto the new key; `unrotated_secrets` tracks stragglers.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one. Derived,
  /// read-only, following renames.
  #[serde(default)]
  pub encryption_key_name: Option<String>,
  /// How many unnamed checkpoints each secret of the environment
  /// keeps where the secret sets none of its own (see
  /// [crate::entities::secret::SecretEntity::checkpoint_retention]).
  /// Null takes Cicada's `default_checkpoint_retention` (a parent
  /// environment's is not inherited). `0` keeps every checkpoint.
  #[serde(default)]
  pub checkpoint_retention: Option<u32>,
  /// The number of secrets (archived included) whose data is still
  /// encrypted under a key other than `encryption_key`. Nonzero
  /// marks an unhealthy environment: an unfinished / failed key
  /// rotation, resolved by saving the environment's encryption key
  /// again. Derived, read-only; queries that skip the computation
  /// yield 0.
  #[serde(default)]
  pub unrotated_secrets: U64,
  /// The capabilities the requesting client holds on the
  /// environment: on its secrets, its mappings, its checkpoints and
  /// itself (by policy, in a group of the environment's path, or
  /// admin), in catalog order. Derived per client, read-only.
  #[serde(default)]
  pub capabilities: Vec<Capability>,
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
  /// Sort by path (case insensitive), A to Z, so a listing reads
  /// as a tree with each parent right above its children. Default.
  #[default]
  Name,
  /// Sort by creation time, most recent first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
