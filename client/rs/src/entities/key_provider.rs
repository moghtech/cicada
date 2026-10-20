use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, encryption_key::EncryptionKeyId,
};

/// The connection to an external KMS / secret manager that remote
/// encryption keys live in: the endpoint and one credential.
///
/// Which keys live on the provider (and where) is configured per
/// [crate::entities::encryption_key::EncryptionKeyRecord], so one
/// credential serves any number of keys on the same KMS — a
/// rotation that creates a new key against the same KMS, or a
/// credential rotation, touches one row.
///
/// The provider credential is stored one of two ways: inline on
/// the database, envelope encrypted under a **bootstrap key**
/// (`encryption_key`, any kind; an External one chains the
/// provider behind another provider, and a chain looping back to
/// the provider is refused), or as files on the Core host
/// referenced by `token_path` / `certificate_path` (allowing
/// external rotation). Inline
/// credentials are write-only over the API: records only expose
/// `credential_set`.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct KeyProviderRecord {
  /// The unique key provider id
  pub id: KeyProviderId,
  /// The name of the key provider. Must be unique.
  pub name: String,
  /// The kind of key provider.
  /// - OvhKms
  /// - Barbican
  /// - Vault (also OpenBao)
  /// - Cicada (another Cicada Core acting as the KMS)
  pub kind: KeyProviderKind,
  /// For OvhKms providers, the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican providers, the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault providers, the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Cicada providers, the remote Core's address,
  /// eg. `https://cicada.example.com`.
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
  pub credential_id: Option<String>,
  /// For Vault providers (optional): the Vault namespace the
  /// provider works in, sent as `X-Vault-Namespace` with every
  /// request, the AppRole login included: eg. `admin` on HCP Vault
  /// Dedicated, or a nested one such as `admin/team-a` (Vault
  /// Enterprise). Null: the root namespace.
  pub namespace: Option<String>,
  /// For Vault providers (optional): the path the KV v2 secrets
  /// engine is mounted at, for a mount at a nested path, eg.
  /// `teams/a`: a Vault key's `path` is then the location under it.
  /// Null: the first segment of a Vault key's `path` names the mount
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
  /// returned. When false, the credential is read from the files
  /// at `token_path` / `certificate_path` instead, or the provider
  /// authenticates with its workload identity (`jwt_path`).
  pub credential_set: bool,
  /// The bootstrap key the inline credential is encrypted under.
  /// Null when the provider uses
  /// credential files on the Core host.
  pub encryption_key: Option<EncryptionKeyId>,
  /// For OvhKms providers, path to a file on the Core host
  /// containing a bearer token (Personal Access Token or service
  /// account access token), or the service account's client secret
  /// when `credential_id` is set.
  /// For Barbican providers, path to a file on the Core host
  /// containing the application credential secret.
  /// For Vault providers, path to a file on the Core host
  /// containing the Vault token, or the AppRole secret id when
  /// `credential_id` is set.
  /// For Cicada providers, path to a file on the Core host
  /// containing the api secret, or the signing key's private key
  /// when `credential_id` is null.
  /// Null when an inline credential is stored instead, or the
  /// provider authenticates with its workload identity.
  /// The credential file paths (this, `certificate_path`,
  /// `certificate_key_path`) are set only by a super admin.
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
  /// a super admin sets it, like the credential file paths.
  pub jwt_path: Option<String>,
  /// When the key provider was archived (moved to the archive by
  /// a delete), as ISO8601 timestamp. Null for active providers.
  /// A provider can only be archived while no active encryption
  /// key lives on it; archived keys stay unrestorable until it is
  /// restored, and block its permanent deletion.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

impl KeyProviderRecord {
  /// Strip the connection config for non-admin readers, keeping
  /// identity and status (id, name, kind, credential_set,
  /// bootstrap encryption key linkage): everything the UI needs
  /// to resolve references and render selectors. `endpoint`
  /// becomes an empty string (kept a plain String for a stable
  /// wire shape). Full records are admin-only. New fields must be
  /// classified here deliberately.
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
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct KeyProviderId(pub String);

crate::resource_id!(KeyProviderId, "keyprov");

/// The available kinds of external key providers.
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
pub enum KeyProviderKind {
  /// An OVHcloud KMS domain. Keys are generated by, and wrapped
  /// with, a service key held in the KMS; only the wrapped blob
  /// is stored. Authenticates with a bearer token or an mTLS
  /// access certificate.
  OvhKms,
  /// An OpenStack Key Manager (Barbican). Keys are stored as
  /// secrets in the Key Manager; only their secret ref is stored.
  /// Authenticates against Keystone with an application
  /// credential.
  Barbican,
  /// A HashiCorp Vault or OpenBao (identical API). Keys are
  /// stored as KV version 2 secrets; only their KV location is
  /// stored. Authenticates with a token, or via AppRole login
  /// when a role id is configured.
  Vault,
  /// Another Cicada Core acting as the KMS through its WrapKey /
  /// UnwrapKey api: keys are wrapped under a remote encryption key
  /// flagged `kms` there, and only the wrapped blob is stored.
  /// Authenticates as a user of that Core with an api key or a
  /// signing key.
  Cicada,
}

/// The sortable [crate::api::read::ListKeyProviders] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum KeyProviderSortBy {
  /// Sort by creation time, oldest first. Default.
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by kind (Barbican / Cicada / OvhKms / Vault).
  Kind,
  /// Sort by endpoint, A to Z.
  Endpoint,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
