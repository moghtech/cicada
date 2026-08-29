use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, secret_provider::SecretProviderId,
};

/// One resolution rule on a secret provider: which remote
/// location (mode + path) serves which secret environments.
///
/// The provider carries the connection (endpoint + credential);
/// mappings carry the instance-level config, so one credential
/// serves any number of paths on the same store. A captured
/// variable resolves per requested environment in the usual order
/// (later environments win), with local secrets in an environment
/// taking precedence over the mapping claiming it. An environment
/// can be claimed by at most one mapping, so the resolution order
/// is always unambiguous.
///
/// Mappings delete directly (no archive); deleting one frees its
/// environments. Archiving the provider suspends resolution for
/// its mappings without releasing their claims; purging the
/// provider deletes them.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretMappingRecord {
  /// The unique secret mapping id
  pub id: SecretMappingId,
  /// The name of the secret mapping. Must be unique.
  pub name: String,
  /// The secret provider the mapping resolves through — it
  /// carries the store endpoint and credential.
  pub provider: SecretProviderId,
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
  pub path: String,
  /// Path mode, Vault providers only:
  /// The key within each fetched KV secret holding the value.
  /// Default: `value`.
  pub field: Option<String>,
  /// The secret environments this mapping serves. An environment
  /// can be claimed by at most one mapping.
  pub environments: Vec<String>,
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
  /// `KEY=VALUE` lines payload). One fetch per TTL serves all
  /// names, including misses.
  #[default]
  Map,
  /// Each name is its own remote secret under `path` (Vault: the
  /// KV secret at `path/{name}`, reading `field`; Barbican: the
  /// payload of the secret named `{path}{name}`).
  Path,
}
