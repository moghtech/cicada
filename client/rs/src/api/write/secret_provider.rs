use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    encryption_key::EncryptionKeyId,
    secret_provider::{
      SecretProviderId, SecretProviderKind, SecretProviderRecord,
    },
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateSecretProvider",
  description = "Create a new secret provider",
  request_body(content = CreateSecretProvider),
  responses(
    (status = 200, description = "The created secret provider", body = CreateSecretProviderResponse),
    (status = 400, description = "Invalid config (eg. a Vault namespace / mount on another kind, or written with surrounding slashes; a workload identity `jwt_path` combined with a credential, or without its kind's companions), or the verification failed", body = mogh_error::Serror),
    (status = 403, description = "Admin only (`token_path` and `jwt_path` take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_secret_provider() {}

/// Create a secret provider: the connection (endpoint +
/// credential) secret mappings resolve through. The credentials
/// are verified against the remote store before the provider is
/// created; add mappings afterwards with
/// [crate::api::write::CreateSecretMapping].
/// Admin only; `token_path` takes a super admin.
///
/// A `Cicada` provider is another Cicada Core. It is verified at
/// create like the other kinds (the credential must authenticate
/// as an enabled remote user, and the endpoint must not be this
/// Core itself), else 400.
/// Response: [CreateSecretProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct CreateSecretProvider {
  /// The name of the secret provider: trimmed, and not empty (400).
  pub name: String,
  /// The kind of secret provider
  pub kind: SecretProviderKind,
  /// For Vault kind (required), the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Barbican kind (required), the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Cicada kind, the remote Core's address,
  /// eg. `https://cicada.example.com` (`http://` is allowed, like
  /// for Vault, but then the secret values travel unencrypted, and
  /// in api key mode the api secret too).
  ///
  /// Endpoints must not carry URL userinfo
  /// (`scheme://user:password@host`): 400. The credential belongs
  /// in `credential` / `token_path`. An endpoint is far less
  /// guarded (it reaches error messages and non-admin reads).
  pub endpoint: String,
  /// Barbican kind only (required). The Keystone identity endpoint
  /// used to authenticate, eg. `https://keystone.example.com:5000`.
  /// No URL userinfo, like `endpoint`.
  pub auth_endpoint: Option<String>,
  /// For Vault kind (optional), the AppRole role id. The
  /// provider then logs in through `auth/approle/login` and the
  /// credential (`credential` or the file at `token_path`) holds
  /// the secret id.
  /// For Barbican kind (required), the Keystone application
  /// credential id (UUID).
  /// For Cicada kind (optional), the remote api key (`K_…_K`),
  /// selecting api key auth: the credential then holds its secret
  /// (`S_…_S`), exchanged for short-lived api tokens. Omit it to
  /// authenticate with a signing key: the credential then holds the
  /// private key of a signing key of the remote user (base64 PKCS#8
  /// or PEM), and every request is signed.
  pub credential_id: Option<String>,
  /// Vault kind only (optional; 400 on other kinds): the Vault
  /// namespace the provider works in, sent as `X-Vault-Namespace`
  /// with every request, the AppRole login included: eg. `admin`
  /// on HCP Vault Dedicated, or `admin/team-a`. Absent or empty:
  /// the root namespace.
  ///
  /// Like `kv_mount` and `auth_mount`: written without
  /// surrounding slashes or whitespace, each segment plain (no `.`,
  /// `..` or empty segment, no `%`, `?`, `#`, `\` or control
  /// characters; the namespace in printable ASCII), else 400.
  pub namespace: Option<String>,
  /// Vault kind only (optional): the path the KV v2 secrets engine is
  /// mounted at, for a mount at a nested path, eg. `teams/a`: each
  /// mapping's `path` is then the location under it. Absent or empty:
  /// the first segment of each mapping's `path` names the mount
  /// (`secret/app`).
  pub kv_mount: Option<String>,
  /// Vault kind only (optional): the path the auth method is
  /// mounted at, starting with `auth/` (400 otherwise), of the
  /// AppRole login (with `credential_id`) or the JWT login (with
  /// `jwt_path`): Core logs in at `{auth_mount}/login`, eg.
  /// `auth/team-approle`. Absent or empty: `auth/approle` for
  /// AppRole, `auth/kubernetes` for a JWT.
  pub auth_mount: Option<String>,
  /// Vault kind only, with `jwt_path` (required then, 400
  /// otherwise): the role of the JWT login.
  pub role: Option<String>,
  /// The provider credential, stored on the database encrypted
  /// under `encryption_key`: the Vault token (or AppRole secret
  /// id when `credential_id` is set), the Barbican application
  /// credential secret, or the Cicada api secret / signing key
  /// private key. Write-only: never returned by reads.
  /// Exactly one of `credential` / `token_path` is required.
  pub credential: Option<String>,
  /// The encryption key for `credential`. Defaults to the instance
  /// default key. Only valid with `credential`.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Path to a file on the Core host holding the credential
  /// `credential` would hold inline, read on use (so the file can
  /// be rotated externally). Exactly one of `credential` /
  /// `token_path` is required.
  ///
  /// Super admin only (403 for other admins): Core reads the file
  /// and sends its contents to `endpoint` (the Vault token header,
  /// the Barbican authentication body), so the path could
  /// otherwise pass on any file Core can read, such as its own
  /// JWT secret, database password or Disk key files.
  pub token_path: Option<String>,
  /// Barbican kind only, with `jwt_path` (required then): the
  /// identity provider id of Keystone's federated login.
  pub federation_idp: Option<String>,
  /// Barbican kind only, with `jwt_path`: the federation protocol
  /// id. Absent or empty: `openid`.
  pub federation_protocol: Option<String>,
  /// Barbican kind only, with `jwt_path` (required then): the
  /// project id the Keystone token is scoped to.
  pub project_id: Option<String>,
  /// Authenticate with a workload identity instead of a
  /// credential: the path of a file on the Core host holding a JWT
  /// the platform issues and rotates (a projected Kubernetes
  /// service account token, a SPIFFE JWT-SVID), read on use.
  /// Vault kind: the provider logs in at `auth_mount`
  /// (`auth/kubernetes` by default) as `role` (required). Cicada
  /// kind: the token is exchanged at the remote Core's
  /// `/auth/token`, where a trusted issuer rule names the workload
  /// user (`credential_id` must be absent). Barbican kind: the
  /// token is presented to Keystone's federated login
  /// (`federation_idp` and `project_id` required, `credential_id`
  /// absent). Cannot be combined with `credential` or
  /// `token_path`: the provider
  /// holds no credential. Super admin only (403), like the
  /// credential file paths: Core sends the file's contents to the
  /// endpoint.
  pub jwt_path: Option<String>,
  /// How long fetched values are served from the Core memory
  /// cache before being fetched again, in seconds.
  /// Default: `120`. At most `9223372036854775807` (the largest
  /// signed 64 bit integer), else 400.
  pub cache_ttl_secs: Option<U64>,
}

crate::redact::debug_redacting!(CreateSecretProvider {
  name,
  kind,
  endpoint,
  auth_endpoint,
  credential_id,
  namespace,
  kv_mount,
  auth_mount,
  role,
  credential: secret,
  encryption_key,
  token_path,
  federation_idp,
  federation_protocol,
  project_id,
  jwt_path,
  cache_ttl_secs,
});

/// Response for [CreateSecretProvider].
#[typeshare]
pub type CreateSecretProviderResponse = SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateSecretProvider",
  description = "Update a secret provider",
  request_body(content = UpdateSecretProvider),
  responses(
    (status = 200, description = "The updated secret provider", body = UpdateSecretProviderResponse),
    (status = 400, description = "Invalid config (eg. a Vault namespace / mount on another kind, or written with surrounding slashes; a workload identity `jwt_path` combined with a credential, or cleared without one), or a new endpoint without the credential", body = mogh_error::Serror),
    (status = 403, description = "Admin only (some changes take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret_provider() {}

/// Update a secret provider. Fields left null are unchanged.
/// Updating drops the cached values of the provider's mappings.
/// Admin only; setting `token_path` takes a super admin.
///
/// Changing `endpoint`, or a Barbican provider's `auth_endpoint`
/// (the application credential secret is sent there), needs the
/// credential again in the same request, since the stored one is
/// never sent to a new endpoint (it could otherwise be pointed at
/// a server that collects it): a non-empty `credential`, or from a
/// super admin `token_path`, even unchanged. Otherwise the update
/// is refused (400). A plain admin cannot send a path, so
/// re-enters the credential inline. Sending the stored endpoint
/// back (compared trimmed) is no change and needs nothing.
///
/// Cicada providers: changing `credential_id` (another remote api
/// key, or the auth mode: setting it on a signing key provider,
/// clearing it with `""` on an api key provider) needs the
/// credential again in the same way, else 400: the stored one
/// belongs to the old key or mode. A Cicada provider whose
/// endpoint or credential changes is verified against the remote
/// before the update is stored, like at create.
/// Response: [UpdateSecretProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct UpdateSecretProvider {
  /// The secret provider ID
  pub id: SecretProviderId,
  /// The name of the secret provider
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Update the remote store endpoint. No URL userinfo
  /// (`scheme://user:password@host`): 400, the credential belongs
  /// in `credential` / `token_path`.
  ///
  /// A new value (compared trimmed; the stored value sent back is
  /// no change) needs `credential`, or from a super admin
  /// `token_path` (even unchanged), in the same request, else 400:
  /// the stored credential is never sent to a new endpoint.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Barbican kind only. Update the Keystone identity endpoint.
  /// No URL userinfo, like `endpoint`. The application credential
  /// secret is sent here, so a new value needs the credential
  /// again in the same request too, like `endpoint`, else 400.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub auth_endpoint: Option<String>,
  /// Update the Vault AppRole role id / Keystone application
  /// credential id / Cicada remote api key. An empty string clears
  /// it (Vault, and Cicada, switching to signing key auth —
  /// Barbican requires one); an absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential_id: Option<String>,
  /// Vault kind only: update the namespace (see
  /// [CreateSecretProvider::namespace]'s rules). An empty string
  /// clears it (the root namespace); an absent field leaves it
  /// unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub namespace: Option<String>,
  /// Vault kind only: update the KV v2 mount path, which each
  /// mapping's `path` is read under. An empty string clears it (the
  /// first segment of each mapping's `path` names the mount); an
  /// absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub kv_mount: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  /// Vault kind only: update the auth method's mount path (`auth/`
  /// included) of the AppRole or JWT login. An empty string clears
  /// it (`auth/approle` or `auth/kubernetes`); an absent field
  /// leaves it unchanged.
  pub auth_mount: Option<String>,
  /// Vault kind only: update the role of the JWT login. An empty
  /// string clears it (refused while `jwt_path` stays set); an
  /// absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub role: Option<String>,
  /// Store an inline credential on the database (encrypted under
  /// `encryption_key` when given, else the provider's current
  /// key, else the instance default key), switching the
  /// provider off `token_path`. Cannot be combined with `token_path`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential: Option<String>,
  /// The encryption key for `credential`. Only valid alongside
  /// `credential`; use [UpdateSecretProviderEncryptionKey] to
  /// move a stored credential to another key.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
  /// Update the path to the credential file on the Core host,
  /// switching the provider off (and clearing) any stored inline
  /// credential. Cannot be combined with `credential`. Super
  /// admin only (403 for other admins), like at create; storing an
  /// inline `credential` instead clears it for any admin. Sent
  /// unchanged by a super admin alongside a new `endpoint` /
  /// `auth_endpoint`, it re-confirms the credential file for the
  /// new endpoint; a plain admin may send the stored path back
  /// (no change), but it does not count.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub token_path: Option<String>,
  /// Barbican kind only: update the federated login's identity
  /// provider id. An empty string clears it (refused while
  /// `jwt_path` stays set); an absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub federation_idp: Option<String>,
  /// Barbican kind only: update the federation protocol id. An
  /// empty string clears it (`openid`); an absent field leaves it
  /// unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub federation_protocol: Option<String>,
  /// Barbican kind only: update the project the Keystone token is
  /// scoped to. An empty string clears it (refused while
  /// `jwt_path` stays set); an absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub project_id: Option<String>,
  /// Switch the provider to a workload identity (see
  /// [CreateSecretProvider::jwt_path]), clearing a stored inline
  /// credential, `token_path` and `credential_id`; its companions
  /// (`role`, `federation_idp`, `project_id`) must be set or kept.
  /// An empty string clears it: the request must then store a
  /// credential or set `token_path`. Setting or changing
  /// it takes a super admin (403); any admin may clear it. A new
  /// endpoint on a provider holding one needs it sent again, like
  /// a credential.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub jwt_path: Option<String>,
  /// Update how long fetched values are served from the Core
  /// memory cache, in seconds. At most `9223372036854775807`
  /// (the largest signed 64 bit integer), else 400.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cache_ttl_secs: Option<U64>,
}

crate::redact::debug_redacting!(UpdateSecretProvider {
  id,
  name,
  endpoint,
  auth_endpoint,
  credential_id,
  namespace,
  kv_mount,
  auth_mount,
  role,
  credential: secret,
  encryption_key,
  token_path,
  federation_idp,
  federation_protocol,
  project_id,
  jwt_path,
  cache_ttl_secs,
});

/// Response for [UpdateSecretProvider].
#[typeshare]
pub type UpdateSecretProviderResponse = SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateSecretProviderEncryptionKey",
  description = "Update the encryption key of a secret provider's inline credential",
  request_body(content = UpdateSecretProviderEncryptionKey),
  responses(
    (status = 200, description = "The updated secret provider", body = UpdateSecretProviderEncryptionKeyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret_provider_encryption_key() {}

/// Move a secret provider's stored inline credential onto another
/// encryption key, re-encrypting its envelope key with the new
/// master key. No-op for providers using `token_path`. The key must
/// exist and be active (400 for an archived one). Admin only.
///
/// Compare-and-swap on the credential it read: an
/// [UpdateSecretProvider] storing a fresh credential in between
/// makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [UpdateSecretProviderEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateSecretProviderEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateSecretProviderEncryptionKey {
  /// The secret provider ID
  pub id: SecretProviderId,
  /// The new encryption key ID
  pub encryption_key: EncryptionKeyId,
}

/// Response for [UpdateSecretProviderEncryptionKey].
#[typeshare]
pub type UpdateSecretProviderEncryptionKeyResponse =
  SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateSecretProviderEnvelopeKey",
  description = "Rotate the envelope key of a secret provider's inline credential",
  request_body(content = RotateSecretProviderEnvelopeKey),
  responses(
    (status = 200, description = "The updated secret provider", body = RotateSecretProviderEnvelopeKeyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_secret_provider_envelope_key() {}

/// Re-encrypt a secret provider's stored inline credential with a
/// freshly generated envelope key. No-op for providers using
/// `token_path`. Admin only.
///
/// Compare-and-swap on the credential it read: an
/// [UpdateSecretProvider] storing a fresh credential in between
/// makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [RotateSecretProviderEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateSecretProviderEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateSecretProviderEnvelopeKey {
  /// The secret provider ID
  pub id: SecretProviderId,
}

/// Response for [RotateSecretProviderEnvelopeKey].
#[typeshare]
pub type RotateSecretProviderEnvelopeKeyResponse =
  SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestSecretProvider",
  description = "Test a secret provider against its remote store",
  request_body(content = TestSecretProvider),
  responses(
    (status = 200, description = "The test result", body = TestSecretProviderResponse),
    (status = 400, description = "The verification failed: the remote refused, or could not be reached", body = mogh_error::Serror),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 409, description = "The stored credential rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_secret_provider() {}

/// Test a secret provider against its remote store: verifies the
/// endpoint and credential authenticate. Use
/// [crate::api::write::TestSecretMapping] to test a mapping's
/// remote location. A failed verification is a 400 (the remote
/// refused, or could not be reached), a stored credential under an
/// encryption key awaiting initialization a 409. Admin only.
/// Response: [TestSecretProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct TestSecretProvider {
  /// The secret provider ID
  pub id: SecretProviderId,
}

/// Response for [TestSecretProvider]: the probe succeeded if the
/// request did.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestSecretProviderResponse {}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteSecretProvider",
  description = "Delete a secret provider",
  request_body(content = DeleteSecretProvider),
  responses(
    (status = 200, description = "The deleted secret provider", body = DeleteSecretProviderResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Secret provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_secret_provider() {}

/// Delete a secret provider. Response: [DeleteSecretProviderResponse].
///
/// An active secret provider is moved to the archive, from which
/// it can be restored ([RestoreSecretProvider]) or deleted again.
/// While archived, its mappings stop resolving but keep their
/// environment claims. Deleting an already archived provider
/// removes it permanently, deleting its mappings (and freeing
/// their environments). Admin only.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct DeleteSecretProvider {
  /// The secret provider id
  pub id: SecretProviderId,
}

/// Response for [DeleteSecretProvider].
#[typeshare]
pub type DeleteSecretProviderResponse = SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteSecretProviders",
  description = "Batch delete many secret providers.",
  request_body(content = BatchDeleteSecretProviders),
  responses(
    (status = 200, description = "The deleted secret providers", body = [SecretProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_secret_providers() {}

/// Batch delete secret providers, with the same
/// archive-before-delete semantics as [DeleteSecretProvider]
/// applied to each provider. Admin only.
/// Response: [BatchDeleteSecretProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteSecretProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteSecretProviders {
  /// The secret provider IDs
  pub ids: Vec<SecretProviderId>,
}

/// Response for [BatchDeleteSecretProviders].
#[typeshare]
pub type BatchDeleteSecretProvidersResponse =
  Vec<SecretProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreSecretProvider",
  description = "Restore an archived secret provider",
  request_body(content = RestoreSecretProvider),
  responses(
    (status = 200, description = "The restored secret provider", body = RestoreSecretProviderResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Secret provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_secret_provider() {}

/// Restore an archived secret provider: its mappings resolve
/// again (they kept their environment claims through the
/// archive). If an active provider took the name, the restored
/// provider is renamed with a ` (restored)` suffix.
/// Admin only. Response: [RestoreSecretProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct RestoreSecretProvider {
  /// The secret provider id
  pub id: SecretProviderId,
}

/// Response for [RestoreSecretProvider].
#[typeshare]
pub type RestoreSecretProviderResponse = SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreSecretProviders",
  description = "Batch restore many archived secret providers.",
  request_body(content = BatchRestoreSecretProviders),
  responses(
    (status = 200, description = "The restored secret providers", body = [SecretProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_secret_providers() {}

/// Batch restore archived secret providers. Admin only.
/// Response: [BatchRestoreSecretProvidersResponse].
///
/// Restores apply per id in order (see [RestoreSecretProvider]),
/// all or nothing: any failure rolls back the whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreSecretProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreSecretProviders {
  /// The secret provider IDs
  pub ids: Vec<SecretProviderId>,
}

/// Response for [BatchRestoreSecretProviders].
#[typeshare]
pub type BatchRestoreSecretProvidersResponse =
  Vec<SecretProviderRecord>;
