use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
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
  /// - Cicada (another Cicada Core)
  pub kind: SecretProviderKind,
  /// For Vault providers, the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Barbican providers, the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Cicada providers, the remote Core's address,
  /// eg. `https://cicada.example.com`.
  pub endpoint: String,
  /// For Barbican providers:
  /// The Keystone identity endpoint used to authenticate,
  /// eg. `https://keystone.example.com:5000`.
  pub auth_endpoint: Option<String>,
  /// For Barbican providers, the Keystone application credential
  /// id (UUID).
  /// For Vault providers (optional), the AppRole role id. The
  /// provider then logs in through `auth/approle/login` and the
  /// credential holds the secret id.
  /// For Cicada providers (optional), the remote api key
  /// (`K_…_K`); the credential then holds its secret (`S_…_S`),
  /// exchanged for short-lived api tokens. When null, the
  /// credential is the private key of a signing key of the remote
  /// user, and every request is signed, or (with `jwt_path`) the
  /// workload identity token is exchanged at the remote.
  pub credential_id: Option<String>,
  /// For Vault providers (optional): the Vault namespace the
  /// provider works in, sent as `X-Vault-Namespace` with every
  /// request, the AppRole login included: eg. `admin` on HCP Vault
  /// Dedicated, or a nested one such as `admin/team-a` (Vault
  /// Enterprise). Null: the root namespace.
  pub namespace: Option<String>,
  /// For Vault providers (optional): the path the KV v2 secrets
  /// engine is mounted at, for a mount at a nested path, eg.
  /// `teams/a`: a mapping's `path` is then the location under it.
  /// Null: the first segment of a mapping's `path` names the mount
  /// (`secret/app`: the location `app` of the mount `secret`).
  pub kv_mount: Option<String>,
  /// For Vault providers (optional): the path the auth method is
  /// mounted at, `auth/` included, of the AppRole login (with
  /// `credential_id`) or the JWT login (with `jwt_path`): Core
  /// logs in at `{auth_mount}/login`, eg. `auth/team-approle`.
  /// Null: `auth/approle` for AppRole, `auth/kubernetes` for a
  /// JWT.
  pub auth_mount: Option<String>,
  /// For Vault providers with `jwt_path`: the role of the JWT
  /// login.
  pub role: Option<String>,
  /// Whether an inline credential is stored (encrypted) on the
  /// database. The credential itself is write-only and never
  /// returned. When false, the credential is read from the file
  /// at `token_path` instead, or the provider authenticates with
  /// its workload identity (`jwt_path`).
  pub credential_set: bool,
  /// The encryption key the inline credential is encrypted
  /// under. Null when the provider uses `token_path`.
  pub encryption_key: Option<EncryptionKeyId>,
  /// For Vault providers, path to a file on the Core host
  /// containing the Vault token, or the AppRole secret id when
  /// `credential_id` is set.
  /// For Barbican providers, path to a file on the Core host
  /// containing the application credential secret.
  /// For Cicada providers, path to a file on the Core host
  /// containing the api secret, or the signing key's private key
  /// when `credential_id` is null.
  /// Null when an inline credential is stored instead, or the
  /// provider authenticates with its workload identity. Only a
  /// super admin sets it.
  pub token_path: Option<String>,
  /// For Barbican providers with `jwt_path`: the identity provider
  /// id of Keystone's federated login the token is presented
  /// under (`/v3/OS-FEDERATION/identity_providers/{idp}`).
  pub federation_idp: Option<String>,
  /// For Barbican providers with `jwt_path`: the federation
  /// protocol id. Null: `openid`.
  pub federation_protocol: Option<String>,
  /// For Barbican providers with `jwt_path`: the project (UUID)
  /// the Keystone token is scoped to.
  pub project_id: Option<String>,
  /// The workload identity token file on the Core host: a JWT the
  /// platform issues and rotates, such as a projected Kubernetes
  /// service account token, read on use. Vault providers log in
  /// with it at `auth_mount` as `role`, Cicada providers exchange
  /// it at the remote Core's `/auth/token` (a trusted issuer rule
  /// there names the workload user), Barbican providers present it
  /// to Keystone's federated login. The provider then holds no
  /// credential: null when one is stored or read from a file. Only
  /// a super admin sets it, like `token_path`.
  pub jwt_path: Option<String>,
  /// How long fetched values are served from the Core memory
  /// cache before being fetched again, in seconds. At most
  /// `9223372036854775807` (the largest signed 64 bit integer).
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
    self.namespace = None;
    self.kv_mount = None;
    self.auth_mount = None;
    self.role = None;
    self.federation_idp = None;
    self.federation_protocol = None;
    self.project_id = None;
    self.token_path = None;
    self.jwt_path = None;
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
  /// Another Cicada Core, serving the full resolved secrets of a
  /// remote environment (Map mode mappings only), authenticated as
  /// a user of that Core with an api key or a signing key.
  Cicada,
}

/// The sortable [crate::api::read::ListSecretProviders] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum SecretProviderSortBy {
  /// Sort by creation time, oldest first. Default.
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by kind (Barbican / Cicada / Vault).
  Kind,
  /// Sort by endpoint, A to Z.
  Endpoint,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
