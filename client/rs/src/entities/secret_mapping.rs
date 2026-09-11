use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, environment::EnvironmentId,
  secret_provider::SecretProviderId,
};

/// One resolution rule on a secret provider: which remote
/// location (mode + path) serves an environment.
///
/// The provider carries the connection (endpoint + credential);
/// mappings carry the instance-level config, so one credential
/// serves any number of paths on the same store. A captured
/// variable resolves per requested environment in the usual order
/// (later environments win); within an environment, local secrets
/// resolve first, then its mappings in ascending `position` order
/// — the first mapping holding the name wins.
///
/// Mappings delete directly (no archive). Archiving the provider
/// suspends resolution for its mappings; purging the provider or
/// the environment deletes them.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretMappingRecord {
  /// The unique secret mapping id
  pub id: SecretMappingId,
  /// The name of the secret mapping.
  /// Must be unique within its environment.
  pub name: String,
  /// The environment this mapping serves.
  pub environment: EnvironmentId,
  /// The environment's name. Derived, read-only; queries that
  /// skip the lookup yield an empty string.
  #[serde(default)]
  pub environment_name: String,
  /// The secret provider the mapping resolves through — it
  /// carries the store endpoint and credential.
  pub provider: SecretProviderId,
  /// The mapping's place in the environment's fallback chain:
  /// local secrets first, then mappings by ascending position
  /// (creation order breaks ties), first match wins.
  #[serde(default)]
  pub position: U64,
  /// How variable names map onto the remote store.
  /// - Map: one remote secret holds all the names as a key ->
  ///   value map.
  /// - Path: each name is its own remote secret under `path`.
  pub mode: SecretMappingMode,
  /// For Vault providers, the KV v2 location: `mount/sub/path`.
  /// In Map mode the secret at `sub/path` holds the map; in Path
  /// mode each name is read at `sub/path/{name}` (`sub/path` may
  /// be omitted to read names directly under the mount).
  /// For Barbican providers, the name of the secret holding the
  /// map (Map mode), or the prefix prepended to each name
  /// (Path mode, may be empty).
  /// For Bitwarden providers, the vault item holding the map (Map
  /// mode: its exact name, or `id:<uuid>`), or the folder /
  /// collection each name is looked up in as an item name (Path
  /// mode: its exact full name, prefixed `folder:` / `collection:`
  /// when both exist; empty for the whole vault).
  ///
  /// Vault Path mode names stay under this location: a name whose
  /// `/`-separated components are not all non-empty and other than
  /// `.` / `..`, or that contains `%`, `?` or `#`, is never
  /// requested and resolves as a missing secret (so
  /// `${../other-team/password}` cannot read outside the mapping).
  pub path: String,
  /// Path mode, Vault providers: the key within each fetched KV
  /// secret holding the value. Default: `value`.
  /// Bitwarden providers: in Map mode the map source, `fields`
  /// (the item's custom fields, default) or `notes` (the item's
  /// notes as a JSON object or `KEY=VALUE` lines); in Path mode
  /// the item attribute holding the value, `password` (default),
  /// `username`, `totp`, `notes`, `uri` or `field:<custom field>`.
  /// Not used by Barbican providers.
  pub field: Option<String>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretMappingId(pub String);

crate::resource_id!(SecretMappingId, "secmap");

/// How a secret mapping maps variable names onto the provider's
/// store.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Default,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum SecretMappingMode {
  /// One remote secret holds every name as a key -> value map
  /// (Vault: the KV secret's data; Barbican: a JSON object or
  /// `KEY=VALUE` lines payload; Bitwarden: one vault item's custom
  /// fields, or its notes). One fetch per TTL serves all names,
  /// including misses.
  #[default]
  Map,
  /// Each name is its own remote secret under `path` (Vault: the
  /// KV secret at `path/{name}`, reading `field`; Barbican: the
  /// payload of the secret named `{path}{name}`; Bitwarden: the
  /// item named `{name}` in the folder / collection `path`,
  /// reading the attribute `field`).
  Path,
}

/// The sortable [crate::api::read::ListSecretMappings] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum SecretMappingSortBy {
  /// Sort by the interpolation precedence: grouped by
  /// environment, position chain order within it. Default
  /// (the previous fixed ordering of this listing).
  #[default]
  Position,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by mode (Map / Path).
  Mode,
  /// Sort by provider path, A to Z.
  Path,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
