use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    encryption_key::EncryptionKeyId,
    key_provider::{
      KeyProviderId, KeyProviderKind, KeyProviderRecord,
    },
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateKeyProvider",
  description = "Create a new key provider",
  request_body(content = CreateKeyProvider),
  responses(
    (status = 200, description = "The created key provider", body = CreateKeyProviderResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_key_provider() {}

/// Create a key provider: the connection (endpoint + credential)
/// remote encryption keys are reached through. Vault / Barbican /
/// Bitwarden credentials are verified against the KMS before the provider is created (OvhKms has no permission-free probe:
/// creating the first key exercises the KMS); create keys on it
/// afterwards with [crate::api::write::CreateEncryptionKey].
/// Admin only. Response: [CreateKeyProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct CreateKeyProvider {
  /// The name of the key provider
  pub name: String,
  /// The kind of key provider
  pub kind: KeyProviderKind,
  /// For OvhKms kind (required), the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican kind (required), the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault kind (required), the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Bitwarden kind (required), the server base address
  /// serving `/api` and `/identity`: the Vaultwarden address, or
  /// `https://vault.bitwarden.com` / `https://vault.bitwarden.eu`.
  ///
  /// Endpoints must not carry URL userinfo
  /// (`scheme://user:password@host`): 400. The credential belongs
  /// in `credential` / `token_path`. An endpoint is far less
  /// guarded (it reaches error messages and non-admin reads).
  pub endpoint: String,
  /// Barbican kind (required): the Keystone identity endpoint
  /// used to authenticate, eg. `https://keystone.example.com:5000`.
  /// Bitwarden kind (optional): the identity server base address
  /// when it differs from
  /// `{endpoint}/identity`, eg. `https://identity.bitwarden.com`.
  /// No URL userinfo, like `endpoint`.
  pub auth_endpoint: Option<String>,
  /// OvhKms kind only (required). The KMS (okms) domain id (UUID).
  /// Fixed at creation: the wrapped keys are bound to the domain.
  pub kms_id: Option<String>,
  /// For Barbican kind (required), the Keystone application
  /// credential id (UUID).
  /// For Vault kind (optional), the AppRole role id. The provider
  /// then logs in through `auth/approle/login` and the credential
  /// holds the secret id.
  /// For Bitwarden kind (required), the personal API key client
  /// id (`user.<uuid>`).
  pub credential_id: Option<String>,
  /// The provider credential, stored on the database encrypted
  /// under `encryption_key`: for OvhKms, the bearer token; for
  /// Barbican, the application credential secret; for Vault, the
  /// token, or the AppRole secret id when `credential_id` is set;
  /// for Bitwarden, the API key client secret (with the master
  /// password in `password`).
  /// Write-only: never returned by reads. Cannot be combined with
  /// the credential file path fields.
  pub credential: Option<String>,
  /// Bitwarden kind only (required alongside `credential`): the
  /// account master password, stored encrypted together with
  /// `credential`. The vault is end to end encrypted, so the API
  /// key alone cannot read it. Write-only. Not used with
  /// `token_path` (the file carries both parts).
  pub password: Option<String>,
  /// OvhKms kind only: the mTLS access certificate PEM, stored on
  /// the database encrypted under `encryption_key`. May also hold
  /// the private key (combined PEM) when `certificate_key` is not
  /// passed. Write-only. Cannot be combined with the credential
  /// file path fields.
  pub certificate: Option<String>,
  /// OvhKms kind only: the private key PEM for `certificate`,
  /// when it is not combined into it. Write-only.
  pub certificate_key: Option<String>,
  /// The local bootstrap key the inline credential is encrypted
  /// under. Must be a Disk or Memory kind key. Required alongside
  /// `credential` / `certificate`: the choice of bootstrap key is
  /// a security decision, so there is no default.
  pub encryption_key: Option<EncryptionKeyId>,
  /// For OvhKms kind (one of `token_path` / `certificate_path`
  /// required), path to a file on the Core host containing a bearer
  /// token (Personal Access Token or service account access token).
  /// For Barbican kind (required), path to a file on the Core host
  /// containing the application credential secret.
  /// For Vault kind (required), path to a file on the Core host
  /// containing the Vault token, or the AppRole secret id when
  /// `credential_id` is set.
  /// For Bitwarden kind (required), path to a JSON file on the
  /// Core host holding both parts of the credential:
  /// `{"client_secret": "...", "password": "..."}`.
  /// Alternatively store the credential inline: see `credential`.
  pub token_path: Option<String>,
  /// OvhKms kind only (one of `token_path` / `certificate_path`
  /// required). Path to a PEM file on the Core host containing the
  /// mTLS access certificate. May also hold the private key
  /// (combined PEM) when `certificate_key_path` is not set.
  pub certificate_path: Option<String>,
  /// OvhKms kind only (optional). Path to a PEM file on the Core
  /// host containing the private key for the mTLS access
  /// certificate, when it is not combined into `certificate_path`.
  pub certificate_key_path: Option<String>,
}

/// Response for [CreateKeyProvider].
#[typeshare]
pub type CreateKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateKeyProvider",
  description = "Update a key provider",
  request_body(content = UpdateKeyProvider),
  responses(
    (status = 200, description = "The updated key provider", body = UpdateKeyProviderResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_key_provider() {}

/// Update a key provider. Fields left null are unchanged. Changes
/// apply the next time a key on the provider loads (keys already
/// loaded stay cached; Uninitialize one to force a reload).
/// Admin only.
/// Response: [UpdateKeyProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct UpdateKeyProvider {
  /// The key provider ID
  pub id: KeyProviderId,
  /// The name of the key provider
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Update the KMS endpoint. No URL userinfo
  /// (`scheme://user:password@host`): 400, the credential belongs
  /// in `credential` / `token_path`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Barbican / Bitwarden kinds only.
  /// Update the Keystone identity endpoint / the Bitwarden
  /// identity server override (an empty string clears the
  /// override). No URL userinfo, like `endpoint`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub auth_endpoint: Option<String>,
  /// Update the Keystone application credential id / Vault AppRole
  /// role id / Bitwarden API key client id. An empty string clears
  /// it (Vault only — Barbican and Bitwarden require one); an
  /// absent field leaves it unchanged. Not used by OvhKms kind.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential_id: Option<String>,
  /// Store the KMS credential inline on the database (encrypted
  /// under `encryption_key` when given, else the provider's
  /// current bootstrap key), switching the provider off (and
  /// clearing) its credential file paths. Cannot be combined with
  /// the file path fields. Conversely, updating a file path field
  /// on a provider holding an inline credential switches it back
  /// to files, clearing the stored credential.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential: Option<String>,
  /// OvhKms kind only. Store the mTLS access certificate PEM
  /// inline, alongside (or instead of) `credential`. May hold the
  /// private key combined, or pass it via `certificate_key`. A
  /// partial update (only `credential` or only `certificate`)
  /// keeps the other stored part.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate: Option<String>,
  /// OvhKms kind only. The private key PEM for `certificate`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_key: Option<String>,
  /// Bitwarden kind only. Store the account master password
  /// inline, alongside (or instead of) `credential`. A partial
  /// update (only `credential` or only `password`) keeps the other
  /// stored part; a provider on `token_path` needs both.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub password: Option<String>,
  /// The local bootstrap key (Disk or Memory kind) for the inline
  /// credential. Only valid alongside `credential` /
  /// `certificate`; use [UpdateKeyProviderEncryptionKey] to move
  /// a stored credential to another bootstrap key.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
  /// Update the path to the bearer token / application credential
  /// secret / Vault token / Bitwarden credential JSON file on the
  /// Core host.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub token_path: Option<String>,
  /// OvhKms kind only. Update the path to the mTLS access
  /// certificate PEM file on the Core host.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_path: Option<String>,
  /// OvhKms kind only. Update the path to the mTLS access
  /// certificate's private key PEM file on the Core host.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_key_path: Option<String>,
}

/// Response for [UpdateKeyProvider].
#[typeshare]
pub type UpdateKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateKeyProviderEncryptionKey",
  description = "Update the bootstrap key of a key provider's inline credential",
  request_body(content = UpdateKeyProviderEncryptionKey),
  responses(
    (status = 200, description = "The updated key provider", body = UpdateKeyProviderEncryptionKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_key_provider_encryption_key() {}

/// Move a key provider's stored inline credential onto another
/// local bootstrap key (Disk or Memory kind), re-encrypting its
/// envelope key with the new master key. No-op for providers
/// using credential files. Admin only.
///
/// Compare-and-swap on the credential it read: an
/// [UpdateKeyProvider] storing a fresh credential in between
/// makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [UpdateKeyProviderEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateKeyProviderEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateKeyProviderEncryptionKey {
  /// The key provider ID
  pub id: KeyProviderId,
  /// The new bootstrap key ID (Disk or Memory kind)
  pub encryption_key: EncryptionKeyId,
}

/// Response for [UpdateKeyProviderEncryptionKey].
#[typeshare]
pub type UpdateKeyProviderEncryptionKeyResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateKeyProviderEnvelopeKey",
  description = "Rotate the envelope key of a key provider's inline credential",
  request_body(content = RotateKeyProviderEnvelopeKey),
  responses(
    (status = 200, description = "The updated key provider", body = RotateKeyProviderEnvelopeKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_key_provider_envelope_key() {}

/// Re-encrypt a key provider's stored inline credential with a
/// freshly generated envelope key. No-op for providers using
/// credential files. Admin only.
///
/// Compare-and-swap on the credential it read: an
/// [UpdateKeyProvider] storing a fresh credential in between
/// makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [RotateKeyProviderEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateKeyProviderEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateKeyProviderEnvelopeKey {
  /// The key provider ID
  pub id: KeyProviderId,
}

/// Response for [RotateKeyProviderEnvelopeKey].
#[typeshare]
pub type RotateKeyProviderEnvelopeKeyResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestKeyProvider",
  description = "Test a key provider against its KMS",
  request_body(content = TestKeyProvider),
  responses(
    (status = 200, description = "The test result", body = TestKeyProviderResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_key_provider() {}

/// Test a key provider against its KMS: verifies the endpoint and
/// credential authenticate. Vault / Barbican probe the auth
/// endpoint; Bitwarden logs in and unlocks the vault (so the
/// master password is checked too); OvhKms unwraps one of the
/// provider's keys (the call key loading makes, needing only
/// `unwrapKey`), so it requires a key on the provider. Admin only.
/// Response: [TestKeyProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct TestKeyProvider {
  /// The key provider ID
  pub id: KeyProviderId,
}

/// Response for [TestKeyProvider]: the probe succeeded if the
/// request did.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestKeyProviderResponse {}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteKeyProvider",
  description = "Delete a key provider",
  request_body(content = DeleteKeyProvider),
  responses(
    (status = 200, description = "The deleted key provider", body = DeleteKeyProviderResponse),
    (status = 404, description = "Key provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_key_provider() {}

/// Delete a key provider. Response: [DeleteKeyProviderResponse].
///
/// An active key provider is moved to the archive, from which it
/// can be restored ([RestoreKeyProvider]) or deleted again.
/// Deleting an already archived provider removes it permanently.
///
/// A provider can only be archived while no active encryption key
/// lives on it (delete the keys first); archived keys keep pinning
/// it, so the permanent delete is refused until they are purged
/// too. Admin only.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct DeleteKeyProvider {
  /// The key provider id
  pub id: KeyProviderId,
}

/// Response for [DeleteKeyProvider].
#[typeshare]
pub type DeleteKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteKeyProviders",
  description = "Batch delete many key providers.",
  request_body(content = BatchDeleteKeyProviders),
  responses(
    (status = 200, description = "The deleted key providers", body = BatchDeleteKeyProvidersResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_key_providers() {}

/// Batch delete key providers, with the same
/// archive-before-delete semantics as [DeleteKeyProvider]
/// applied to each provider. Admin only.
/// Response: [BatchDeleteKeyProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteKeyProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteKeyProviders {
  /// The key provider IDs
  pub ids: Vec<KeyProviderId>,
}

/// Response for [BatchDeleteKeyProviders].
#[typeshare]
pub type BatchDeleteKeyProvidersResponse = Vec<KeyProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreKeyProvider",
  description = "Restore an archived key provider",
  request_body(content = RestoreKeyProvider),
  responses(
    (status = 200, description = "The restored key provider", body = RestoreKeyProviderResponse),
    (status = 404, description = "Key provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_key_provider() {}

/// Restore an archived key provider (archived keys on it can be
/// restored afterwards). If an active provider took the name, the
/// restored provider is renamed with a ` (restored)` suffix.
/// Admin only. Response: [RestoreKeyProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct RestoreKeyProvider {
  /// The key provider id
  pub id: KeyProviderId,
}

/// Response for [RestoreKeyProvider].
#[typeshare]
pub type RestoreKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreKeyProviders",
  description = "Batch restore many archived key providers.",
  request_body(content = BatchRestoreKeyProviders),
  responses(
    (status = 200, description = "The restored key providers", body = BatchRestoreKeyProvidersResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_key_providers() {}

/// Batch restore archived key providers. Admin only.
/// Response: [BatchRestoreKeyProvidersResponse].
///
/// Restores apply per id in order (see [RestoreKeyProvider]), all
/// or nothing: any failure rolls back the whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreKeyProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreKeyProviders {
  /// The key provider IDs
  pub ids: Vec<KeyProviderId>,
}

/// Response for [BatchRestoreKeyProviders].
#[typeshare]
pub type BatchRestoreKeyProvidersResponse = Vec<KeyProviderRecord>;
