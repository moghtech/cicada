use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
};

/// The connection to an external system: an endpoint and one
/// credential. The provider's `kind` decides which systems it
/// talks to and what it can serve (`serves`):
///
/// - `Vault` (also OpenBao) serves encryption keys (held as KV v2
///   secrets) and secrets (read from a KV v2 engine).
/// - `Barbican` (OpenStack Key Manager) serves encryption keys
///   (held as secrets) and secrets (read by name).
/// - `Cicada` (another Cicada Core) serves encryption keys (wrapped
///   by a remote key flagged `kms`), secrets (a remote environment's
///   resolved secrets) and filesystems (a remote filesystem).
/// - `OvhKms` (an OVHcloud KMS domain) serves encryption keys.
/// - `Git` (a git host) serves filesystems.
///
/// What is reached through the provider is configured per
/// resource: an External
/// [encryption key](crate::entities::encryption_key::EncryptionKeyRecord)
/// names its location on the provider, a
/// [secret mapping](crate::entities::secret_mapping::SecretMappingRecord)
/// the remote location serving an environment, a
/// [filesystem](crate::entities::filesystem::FilesystemRecord) the
/// repository or remote filesystem it syncs from. One credential
/// serves any number of them, on any of the resource types the kind
/// serves: a Cicada provider can hold the keys, secrets and
/// filesystems sourced from one remote Core, with one remote user.
///
/// The credential is stored one of three ways: inline on the
/// database, envelope encrypted under a **bootstrap key**
/// (`encryption_key`, any kind; an External one chains the
/// provider behind another provider, and a chain looping back to
/// the provider is refused); as files on the Core host referenced
/// by `token_path` / `certificate_path` (allowing external
/// rotation); or not at all, the provider logging in with a
/// workload identity (`jwt_path`). Inline credentials are
/// write-only over the API: records only expose `credential_set`.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProviderRecord {
  /// The unique provider id
  pub id: ProviderId,
  /// The name of the provider. Must be unique.
  pub name: String,
  /// The kind of provider.
  /// - OvhKms
  /// - Barbican
  /// - Vault (also OpenBao)
  /// - Cicada (another Cicada Core)
  /// - Git (a git host)
  pub kind: ProviderKind,
  /// What the provider can serve, decided by its kind: the
  /// resource types that may be linked to it. Derived, never
  /// written.
  pub serves: Vec<ProviderResource>,
  /// For OvhKms providers, the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican providers, the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault providers, the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Cicada providers, the remote Core's address,
  /// eg. `https://cicada.example.com`.
  /// For Git providers, the base https URL repository paths are
  /// appended to, eg. `https://github.com`.
  pub endpoint: String,
  /// For Barbican providers:
  /// The Keystone identity endpoint used to authenticate,
  /// eg. `https://keystone.example.com:5000`.
  /// For OvhKms providers (optional, with `credential_id`): the
  /// OAuth2 token endpoint the service account logs in at. Null:
  /// `https://www.ovh.com/auth/oauth2/token` (the EU region;
  /// `https://ca.ovh.com/auth/oauth2/token` and
  /// `https://us.ovhcloud.com/auth/oauth2/token` for the others).
  pub auth_endpoint: Option<String>,
  /// For OvhKms providers:
  /// The KMS (okms) domain id (UUID). Fixed at creation.
  pub kms_id: Option<String>,
  /// For Barbican providers, the Keystone application credential
  /// id (UUID).
  /// For Vault providers (optional), the AppRole role id. The
  /// provider then logs in through `auth/approle/login` and the
  /// credential holds the secret id.
  /// For OvhKms providers (optional), the OAuth2 client id of a
  /// service account: the credential then holds its client secret,
  /// exchanged at `auth_endpoint` for short-lived access tokens.
  /// For Cicada providers (optional), the remote api key
  /// (`K_…_K`); the credential then holds its secret (`S_…_S`),
  /// exchanged for short-lived api tokens. When null, the
  /// credential is the private key of a signing key of the remote
  /// user, and every request is signed, or (with `jwt_path`) the
  /// workload identity token is exchanged at the remote.
  /// Always null for Git providers.
  pub credential_id: Option<String>,
  /// For Vault providers (optional): the Vault namespace the
  /// provider works in, sent as `X-Vault-Namespace` with every
  /// request, the login included: eg. `admin` on HCP Vault
  /// Dedicated, or a nested one such as `admin/team-a` (Vault
  /// Enterprise). Null: the root namespace.
  pub namespace: Option<String>,
  /// For Vault providers (optional): the path the KV v2 secrets
  /// engine is mounted at, for a mount at a nested path, eg.
  /// `teams/a`: a Vault key's `path` and a mapping's `path` are
  /// then the location under it. Null: the first segment of the
  /// `path` names the mount (`secret/app`: the location `app` of
  /// the mount `secret`).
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
  /// returned. When false, the credential is read from the files
  /// at `token_path` / `certificate_path` instead, the provider
  /// authenticates with its workload identity (`jwt_path`), or
  /// (Git only) the repositories are accessed anonymously.
  pub credential_set: bool,
  /// The bootstrap key the inline credential is encrypted under.
  /// Null when the provider holds no inline credential.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one. Derived,
  /// read-only, following renames.
  #[serde(default)]
  pub encryption_key_name: Option<String>,
  /// Path to a file on the Core host containing the credential,
  /// read on use so it can be rotated externally: for OvhKms a
  /// bearer token (Personal Access Token or service account access
  /// token), or the service account's client secret when
  /// `credential_id` is set; for Barbican the application
  /// credential secret; for Vault the Vault token, or the AppRole
  /// secret id when `credential_id` is set; for Cicada the api
  /// secret, or the signing key's private key when `credential_id`
  /// is null; for Git the https token.
  /// Null when an inline credential is stored instead, or the
  /// provider authenticates with its workload identity.
  /// The credential file paths (this, `certificate_path`,
  /// `certificate_key_path`) are set only by an admin.
  pub token_path: Option<String>,
  /// For OvhKms providers:
  /// Path to a PEM file on the Core host containing the mTLS
  /// access certificate. May also hold the private key (combined
  /// PEM) when `certificate_key_path` is not set.
  pub certificate_path: Option<String>,
  /// For OvhKms providers:
  /// Path to a PEM file on the Core host containing the private
  /// key for the mTLS access certificate.
  pub certificate_key_path: Option<String>,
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
  /// credential: null when one is stored or read from files. Only
  /// an admin sets it, like the credential file paths. Never
  /// set on OvhKms and Git providers.
  pub jwt_path: Option<String>,
  /// Secrets served through the provider: how long fetched values
  /// are served from the Core memory cache before being fetched
  /// again, in seconds. At most `9223372036854775807` (the largest
  /// signed 64 bit integer). Unused by kinds that serve no
  /// secrets.
  pub cache_ttl_secs: U64,
  /// Filesystems synced from the provider: seconds between
  /// automatic syncs. 0 = manual Refresh only. At most
  /// `3153600000` (100 years). Unused by kinds that serve no
  /// filesystems.
  pub poll_interval_secs: U64,
  /// When the provider's sourced filesystems last synced, as
  /// ISO8601 timestamp. Drives the automatic sync schedule;
  /// per-filesystem outcomes live on the filesystems.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub last_sync: Option<Iso8601Timestamp>,
  /// When the provider was archived (moved to the archive by a
  /// delete), as ISO8601 timestamp. Null for active providers.
  /// A provider can only be archived while no active encryption
  /// key lives on it; archived keys stay unrestorable until it is
  /// restored, and block its permanent deletion. While archived,
  /// its mappings stop resolving but keep their environment
  /// claims, and its filesystems stop syncing but keep their
  /// sources.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

impl ProviderRecord {
  /// Strip the connection config for readers without
  /// `provider:read` on the provider, keeping identity and status
  /// (id, name, kind, what it serves, credential_set, bootstrap
  /// encryption key linkage, last_sync, the cache and poll
  /// intervals): everything the UI needs to resolve references and
  /// render selectors. `endpoint` becomes an empty string (kept a
  /// plain String for a stable wire shape). Full records need
  /// `provider:read`. New fields must be classified here
  /// deliberately.
  pub fn redact_config(&mut self) {
    self.endpoint = String::new();
    self.auth_endpoint = None;
    self.kms_id = None;
    self.credential_id = None;
    self.namespace = None;
    self.kv_mount = None;
    self.auth_mount = None;
    self.role = None;
    self.federation_idp = None;
    self.federation_protocol = None;
    self.project_id = None;
    self.token_path = None;
    self.certificate_path = None;
    self.certificate_key_path = None;
    self.jwt_path = None;
  }
}

#[typeshare(serialized_as = "string")]
#[derive(
  Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProviderId(pub String);

crate::resource_id!(ProviderId, "prov");

/// The available kinds of providers.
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
pub enum ProviderKind {
  /// An OVHcloud KMS domain, serving encryption keys: they are
  /// generated by, and wrapped with, a service key held in the
  /// KMS; only the wrapped blob is stored. Authenticates with a
  /// service account, a bearer token or an mTLS access
  /// certificate.
  OvhKms,
  /// An OpenStack Key Manager (Barbican), serving encryption keys
  /// (stored as secrets in the Key Manager; only their secret ref
  /// is stored) and secrets (payloads read by name). Authenticates
  /// against Keystone with an application credential, or a
  /// workload identity through its federated login.
  Barbican,
  /// A HashiCorp Vault or OpenBao (identical API), serving
  /// encryption keys (stored as KV version 2 secrets; only their
  /// KV location is stored) and secrets (read from a KV version 2
  /// engine). Authenticates with a token, via AppRole login when a
  /// role id is configured, or with a workload identity through
  /// the JWT login.
  Vault,
  /// Another Cicada Core, serving encryption keys (wrapped under a
  /// remote encryption key flagged `kms` through its WrapKey /
  /// UnwrapKey api; only the wrapped blob is stored), secrets (the
  /// full resolved secrets of a remote environment, Map mode
  /// mappings only) and filesystems (a remote filesystem, read
  /// through its API). Authenticates as a user of that Core with
  /// an api key, a signing key or a workload identity.
  Cicada,
  /// A git host, serving filesystems: repositories fetched over
  /// https (authenticated with an optional token) or from a local
  /// path.
  Git,
}

/// A resource type a provider can serve, decided by its kind.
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
pub enum ProviderResource {
  /// External encryption keys live on the provider's KMS.
  EncryptionKeys,
  /// Secret mappings resolve secrets through the provider.
  Secrets,
  /// Filesystems sync their content from the provider.
  Filesystems,
}

impl ProviderKind {
  /// Every kind.
  pub const ALL: [ProviderKind; 5] = [
    ProviderKind::OvhKms,
    ProviderKind::Barbican,
    ProviderKind::Vault,
    ProviderKind::Cicada,
    ProviderKind::Git,
  ];

  /// The resource types a provider of the kind can serve: what may
  /// be linked to it.
  pub fn serves(self) -> &'static [ProviderResource] {
    use ProviderResource::{EncryptionKeys, Filesystems, Secrets};
    match self {
      ProviderKind::OvhKms => &[EncryptionKeys],
      ProviderKind::Barbican | ProviderKind::Vault => {
        &[EncryptionKeys, Secrets]
      }
      ProviderKind::Cicada => &[EncryptionKeys, Secrets, Filesystems],
      ProviderKind::Git => &[Filesystems],
    }
  }

  /// Whether a provider of the kind serves the resource type.
  pub fn serves_resource(self, resource: ProviderResource) -> bool {
    self.serves().contains(&resource)
  }

  /// The kinds serving the resource type.
  pub fn serving(resource: ProviderResource) -> Vec<ProviderKind> {
    ProviderKind::ALL
      .into_iter()
      .filter(|kind| kind.serves_resource(resource))
      .collect()
  }
}

impl ProviderResource {
  /// The resource type, as messages name it ("encryption keys").
  pub fn noun(self) -> &'static str {
    match self {
      ProviderResource::EncryptionKeys => "encryption keys",
      ProviderResource::Secrets => "secrets",
      ProviderResource::Filesystems => "filesystems",
    }
  }
}

/// The sortable [crate::api::read::ListProviders] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum ProviderSortBy {
  /// Sort by creation time, oldest first. Default.
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by kind (Barbican / Cicada / Git / OvhKms / Vault).
  Kind,
  /// Sort by endpoint, A to Z.
  Endpoint,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Every kind serves at least one resource type, and the
  /// resource filter picks the kinds serving it.
  #[test]
  fn kinds_serve_resources() {
    for kind in ProviderKind::ALL {
      assert!(!kind.serves().is_empty(), "{kind}");
    }
    assert_eq!(
      ProviderKind::serving(ProviderResource::Filesystems),
      vec![ProviderKind::Cicada, ProviderKind::Git]
    );
    assert_eq!(
      ProviderKind::serving(ProviderResource::Secrets),
      vec![
        ProviderKind::Barbican,
        ProviderKind::Vault,
        ProviderKind::Cicada
      ]
    );
    assert!(
      !ProviderKind::Git.serves_resource(ProviderResource::Secrets)
    );
    assert!(
      ProviderKind::OvhKms
        .serves_resource(ProviderResource::EncryptionKeys)
    );
  }
}
