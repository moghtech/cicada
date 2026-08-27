use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
};

/// An external secret manager resolved during file interpolation.
///
/// A provider claims one or more secret environments; a captured
/// variable resolves per requested environment in the usual order
/// (later environments win), with local secrets in an environment
/// taking precedence over the provider claiming it. An environment
/// can be claimed by at most one provider, so the resolution order
/// is always unambiguous.
///
/// The provider credential is either stored on the database,
/// envelope encrypted under an encryption key (the default), or
/// kept on the Core host as a file referenced by `token_path`
/// (allowing external rotation, eg. a Vault agent sidecar or a
/// mounted Kubernetes secret). Inline credentials are write-only
/// over the API: records only expose `credential_set`.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretProviderRecord {
  /// The unique secret provider id
  pub id: SecretProviderId,
  /// The name of the secret provider. Must be unique.
  pub name: String,
  /// The kind of secret provider.
  /// - Vault (also OpenBao)
  /// - Barbican
  pub kind: SecretProviderKind,
  /// How variable names map onto the remote store.
  /// - Map: one remote secret holds all the names as a key ->
  ///   value map.
  /// - Path: each name is its own remote secret under `path`.
  pub mode: SecretProviderMode,
  /// The secret environments this provider serves. An environment
  /// can be claimed by at most one active provider.
  pub environments: Vec<String>,
  /// For Vault providers, the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Barbican providers, the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  pub endpoint: String,
  /// For Barbican providers:
  /// The Keystone identity endpoint used to authenticate,
  /// eg. `https://keystone.example.com:5000`.
  pub auth_endpoint: Option<String>,
  /// For Vault providers (optional):
  /// The AppRole role id. When set, the provider logs in through
  /// `auth/approle/login` instead of using a static token, and
  /// `token_path` holds the secret id.
  /// For Barbican providers:
  /// The Keystone application credential id (UUID).
  pub credential_id: Option<String>,
  /// Whether an inline credential is stored (encrypted) on the
  /// database. The credential itself is write-only and never
  /// returned. When false, the credential is read from the file
  /// at `token_path` instead.
  pub credential_set: bool,
  /// The encryption key the inline credential is encrypted
  /// under. Null when the provider uses `token_path`.
  pub encryption_key: Option<EncryptionKeyId>,
  /// For Vault providers, path to a file on the Core host
  /// containing the Vault token, or the AppRole secret id when
  /// `credential_id` is set.
  /// For Barbican providers, path to a file on the Core host
  /// containing the application credential secret.
  /// Null when an inline credential is stored instead.
  pub token_path: Option<String>,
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
  /// How long fetched values are served from the Core memory
  /// cache before being fetched again, in seconds.
  pub cache_ttl_secs: U64,
  /// When the secret provider was archived (moved to the archive
  /// by a delete), as ISO8601 timestamp. Null for active
  /// providers. Archived providers release their environment
  /// claims and are not used for interpolation until restored.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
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
pub struct SecretProviderId(pub String);

crate::resource_id!(SecretProviderId, "secprov");

/// The available kinds of external secret providers.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum SecretProviderKind {
  /// HashiCorp Vault or OpenBao (identical API), reading from a
  /// KV version 2 secrets engine, authenticated with a token
  /// (stored inline encrypted, or in a file on the Core host),
  /// or via AppRole login when a role id is configured.
  Vault,
  /// OpenStack Key Manager (Barbican), reading secret payloads
  /// by name, authenticated against Keystone with an application
  /// credential.
  Barbican,
}

/// How a secret provider maps variable names onto its store.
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
pub enum SecretProviderMode {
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
