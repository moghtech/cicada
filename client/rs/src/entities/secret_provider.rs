use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
  secret_mapping::SecretMappingMode,
};

/// An external secret manager resolved during file interpolation.
///
/// The provider is the connection: the store endpoint and one
/// credential. Which remote locations serve which secret
/// environments is configured per
/// [crate::entities::secret_mapping::SecretMappingRecord], so one
/// credential serves any number of paths on the same store.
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
  /// - Bitwarden (also Vaultwarden)
  pub kind: SecretProviderKind,
  /// For Vault providers, the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Barbican providers, the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Bitwarden providers, the server base address, serving
  /// `/api` and `/identity`: the Vaultwarden address, or
  /// `https://vault.bitwarden.com` / `https://vault.bitwarden.eu`.
  pub endpoint: String,
  /// For Barbican providers:
  /// The Keystone identity endpoint used to authenticate,
  /// eg. `https://keystone.example.com:5000`.
  /// For Bitwarden providers (optional):
  /// The identity server base address when it differs from
  /// `{endpoint}/identity`, eg. `https://identity.bitwarden.com`.
  pub auth_endpoint: Option<String>,
  /// For Vault providers (optional):
  /// The AppRole role id. When set, the provider logs in through
  /// `auth/approle/login` instead of using a static token, and
  /// `token_path` holds the secret id.
  /// For Barbican providers:
  /// The Keystone application credential id (UUID).
  /// For Bitwarden providers:
  /// The personal API key client id (`user.<uuid>`).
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
  /// For Bitwarden providers, path to a JSON file on the Core host
  /// holding both parts of the credential:
  /// `{"client_secret": "...", "password": "..."}`.
  /// Null when an inline credential is stored instead.
  pub token_path: Option<String>,
  /// How long fetched values are served from the Core memory
  /// cache before being fetched again, in seconds.
  pub cache_ttl_secs: U64,
  /// When the secret provider was archived (moved to the archive
  /// by a delete), as ISO8601 timestamp. Null for active
  /// providers. Archived providers are not used for
  /// interpolation until restored; their mappings keep their
  /// environment claims.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

impl SecretProviderRecord {
  /// Strip the connection config for non-admin readers, keeping
  /// identity and status (id, name, kind, credential_set,
  /// encryption key linkage): everything the UI needs to resolve
  /// references and render selectors. `endpoint` becomes an empty
  /// string (kept a plain String for a stable wire shape). Full
  /// records are admin-only. New fields must be classified here
  /// deliberately.
  pub fn redact_config(&mut self) {
    self.endpoint = String::new();
    self.auth_endpoint = None;
    self.credential_id = None;
    self.token_path = None;
  }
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
  /// Bitwarden or Vaultwarden (identical API) Password Manager
  /// vault, reading login / secure note items. The vault is end to
  /// end encrypted, so Core decrypts it: authenticated with a
  /// personal API key (client id + secret) plus the account master
  /// password.
  Bitwarden,
}

impl SecretProviderKind {
  /// Whether the kind authenticates against a separate identity
  /// endpoint (`auth_endpoint`): required for Barbican (Keystone),
  /// optional for the Bitwarden kinds (identity server override).
  pub fn uses_auth_endpoint(&self) -> bool {
    matches!(self, Self::Barbican | Self::Bitwarden)
  }

  /// Whether a mapping on this kind of provider can carry `field`
  /// in the given mode: Vault reads a KV field in Path mode,
  /// Bitwarden picks an item attribute (Path) or the map source
  /// (Map). Barbican secrets have one value, nothing to pick.
  pub fn field_applies(&self, mode: SecretMappingMode) -> bool {
    match self {
      Self::Vault => matches!(mode, SecretMappingMode::Path),
      Self::Bitwarden => true,
      Self::Barbican => false,
    }
  }
}

/// The sortable [crate::api::read::ListSecretProviders] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum SecretProviderSortBy {
  /// Sort by creation time, oldest first. Default
  /// (the previous fixed ordering of this listing).
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by kind (Barbican / Bitwarden / Vault).
  Kind,
  /// Sort by endpoint, A to Z.
  Endpoint,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
