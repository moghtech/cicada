use mogh_auth_client::api::NoData;
use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::encryption_key::{
    EncryptionKeyEntity, EncryptionKeyId, EncryptionKeyKind,
    EncryptionKeyRecord,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateEncryptionKey",
  description = "Create a new encryption key",
  request_body(content = CreateEncryptionKey),
  responses(
    (status = 200, description = "The created encryption key", body = CreateEncryptionKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_encryption_key() {}

/// Create an encryption key. Response: [CreateEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct CreateEncryptionKey {
  /// The name of the encryption key
  pub name: String,
  /// The kind of encryption key
  pub kind: EncryptionKeyKind,
  /// Optional pre-existing base64url encoded key.
  /// If not provided, one will be generated.
  /// For Disk kind, only used when the file at `path`
  /// does not exist yet (it is written there).
  /// For Vault kind, only used when no secret exists at `path`
  /// yet (it is written there).
  /// Not supported for OvhKms kind, which generates its
  /// key inside the KMS.
  pub key: Option<String>,
  /// For Disk kind (required), path to the base64 encoded
  /// key file on the Core host's local disk. If the file exists,
  /// the key is loaded from it, otherwise the key is written to it.
  /// For Vault kind (required), the KV v2 location
  /// (`mount/sub/path`) to hold the key. If a secret with a `key`
  /// field already exists there, the key is loaded from it,
  /// otherwise the key is written to it.
  pub path: Option<String>,
  /// For OvhKms kind (required), the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican kind (required), the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault kind (required), the server address,
  /// eg. `https://vault.example.com:8200`.
  pub endpoint: Option<String>,
  /// Barbican kind only (required). The Keystone identity endpoint
  /// used to authenticate, eg. `https://keystone.example.com:5000`.
  pub auth_endpoint: Option<String>,
  /// For OvhKms kind (required), the KMS (okms) domain id (UUID).
  /// For Barbican kind (required), the Keystone application
  /// credential id (UUID).
  /// For Vault kind (optional), the AppRole role id. The key
  /// then logs in through `auth/approle/login` and `token_path`
  /// holds the secret id.
  pub kms_id: Option<String>,
  /// OvhKms kind only (required). The remote service key id (UUID)
  /// used to wrap the master key.
  pub key_id: Option<String>,
  /// For OvhKms kind (one of `token_path` / `certificate_path`
  /// required), path to a file on the Core host containing a bearer
  /// token (Personal Access Token or service account access token).
  /// For Barbican kind (required), path to a file on the Core host
  /// containing the application credential secret.
  /// For Vault kind (required), path to a file on the Core host
  /// containing the Vault token, or the AppRole secret id when
  /// `kms_id` is set.
  /// Remote kinds may store the credential inline instead: see
  /// `credential` / `certificate`.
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
  /// Remote kinds only: the KMS credential, stored on the
  /// database encrypted under `credential_encryption_key` instead
  /// of a file on the Core host. For OvhKms, the bearer token;
  /// for Barbican, the application credential secret; for Vault,
  /// the token, or the AppRole secret id when `kms_id` is set.
  /// Write-only: never returned by reads. Cannot be combined with
  /// the credential file path fields.
  pub credential: Option<String>,
  /// OvhKms kind only: the mTLS access certificate PEM, stored on
  /// the database encrypted under `credential_encryption_key`.
  /// May also hold the private key (combined PEM) when
  /// `certificate_key` is not passed. Write-only. Cannot be
  /// combined with the credential file path fields.
  pub certificate: Option<String>,
  /// OvhKms kind only: the private key PEM for `certificate`,
  /// when it is not combined into it. Write-only.
  pub certificate_key: Option<String>,
  /// The local bootstrap key the inline credential is encrypted
  /// under. Must be a Disk or Memory kind key. Required alongside
  /// `credential` / `certificate`: the choice of bootstrap key is
  /// a security decision, so there is no default.
  pub credential_encryption_key: Option<EncryptionKeyId>,
  /// Create the key as the explicit default for newly encrypted
  /// data when no key is picked, taking the flag off any key
  /// currently holding it. When no key is marked default, the most
  /// recently created active key is used.
  #[serde(default)]
  pub default: bool,
}

/// Response for [CreateEncryptionKey].
#[typeshare]
pub type CreateEncryptionKeyResponse = EncryptionKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateEncryptionKey",
  description = "Update a encryption key",
  request_body(content = UpdateEncryptionKey),
  responses(
    (status = 200, description = "The updated encryption key", body = UpdateEncryptionKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_encryption_key() {}

/// Update an encryption key. Response: [UpdateEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateEncryptionKey {
  /// The encryption key ID
  pub id: EncryptionKeyId,
  /// The name of the encryption key
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Disk kind only. Update the path to the key file
  /// on the Core host's local disk.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// OvhKms / Barbican / Vault kinds only. Update the KMS endpoint.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Barbican kind only. Update the Keystone identity endpoint.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub auth_endpoint: Option<String>,
  /// OvhKms / Barbican / Vault kinds only. Update the path to the
  /// bearer token / application credential secret / Vault token
  /// file on the Core host.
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
  /// Remote kinds only. Store the KMS credential inline on the
  /// database (encrypted under `credential_encryption_key` when
  /// given, else the key's current bootstrap key), switching the
  /// key off (and clearing) its credential file paths. Cannot be
  /// combined with the file path fields. Conversely, updating a
  /// file path field on a key holding an inline credential
  /// switches the key back to files, clearing the stored
  /// credential.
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
  /// The local bootstrap key (Disk or Memory kind) for the inline
  /// credential. Only valid alongside `credential` /
  /// `certificate`; use [UpdateEncryptionKeyCredentialKey] to
  /// move a stored credential to another bootstrap key.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential_encryption_key: Option<EncryptionKeyId>,
  /// `true` makes this key the explicit default for newly
  /// encrypted data when no key is picked, taking the flag off any
  /// key currently holding it. `false` unsets it, going back to
  /// the most-recently-created fallback.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub default: Option<bool>,
}

/// Response for [UpdateEncryptionKey].
#[typeshare]
pub type UpdateEncryptionKeyResponse = EncryptionKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateEncryptionKeyCredentialKey",
  description = "Update the bootstrap key of an encryption key's inline credential",
  request_body(content = UpdateEncryptionKeyCredentialKey),
  responses(
    (status = 200, description = "The updated encryption key", body = UpdateEncryptionKeyCredentialKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_encryption_key_credential_key() {}

/// Move an encryption key's stored inline credential onto another
/// local bootstrap key (Disk or Memory kind), re-encrypting its
/// envelope key with the new master key. No-op for keys using
/// credential files. Admin only.
/// Response: [UpdateEncryptionKeyCredentialKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateEncryptionKeyCredentialKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateEncryptionKeyCredentialKey {
  /// The encryption key ID
  pub id: EncryptionKeyId,
  /// The new bootstrap key ID (Disk or Memory kind)
  pub credential_encryption_key: EncryptionKeyId,
}

/// Response for [UpdateEncryptionKeyCredentialKey].
#[typeshare]
pub type UpdateEncryptionKeyCredentialKeyResponse =
  EncryptionKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/InitializeEncryptionKey",
  description = "Initialize a encryption key",
  request_body(content = InitializeEncryptionKey),
  responses(
    (status = 200, description = "Encryption key initialized", body = InitializeEncryptionKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn initialize_encryption_key() {}

/// Initialize an encryption key by submitting its key material,
/// verified against the verification blob before use.
/// For Memory keys, required after every Core startup.
/// For OvhKms keys, a manual override: submit the backed up key
/// from the create response when the KMS is unreachable or gone.
/// Response: [InitializeEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(InitializeEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct InitializeEncryptionKey {
  /// The encryption key ID
  pub id: EncryptionKeyId,
  /// base64url encoded master key
  pub key: String,
}

/// Response for [InitializeEncryptionKey].
#[typeshare]
pub type InitializeEncryptionKeyResponse = NoData;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UninitializeEncryptionKey",
  description = "Uninitialize a encryption key",
  request_body(content = UninitializeEncryptionKey),
  responses(
    (status = 200, description = "Encryption key uninitialized", body = UninitializeEncryptionKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn uninitialize_encryption_key() {}

/// Uninitialize an in-memory encryption key after it has been initialized.
/// Response: [UninitializeEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UninitializeEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UninitializeEncryptionKey {
  /// The encryption key ID
  pub id: EncryptionKeyId,
}

/// Response for [UninitializeEncryptionKey].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UninitializeEncryptionKeyResponse {
  /// Whether an initialized encryption key was removed.
  /// It may be `false` because:
  /// - The encryption key was not initialized.
  /// - There is no encryption key at id.
  pub removed: bool,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateEncryptionKey",
  description = "Move everything encrypted with one key onto another key",
  request_body(content = RotateEncryptionKey),
  responses(
    (status = 200, description = "Counts of moved items", body = RotateEncryptionKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_encryption_key() {}

/// Move everything encrypted with the `from` key onto the `to` key:
/// nodes, secrets, checkpoints, secret provider credentials, and
/// the inline KMS credentials of keys bootstrapped by `from` have
/// their envelope keys re-encrypted under the new master (the data
/// itself is not re-encrypted, so this is cheap), and filesystems
/// and environments pointing at `from` as their default key are
/// re-pointed. Both
/// keys must be usable (initialized), and moving bootstrapped key
/// credentials requires `to` to be a Disk or Memory kind key.
/// Archived items are included, so nothing is left pinning the
/// old key.
/// Admin only. Response: [RotateEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateEncryptionKey {
  /// The encryption key to move items off of.
  pub from: EncryptionKeyId,
  /// The encryption key to move items onto.
  pub to: EncryptionKeyId,
}

/// Response for [RotateEncryptionKey].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RotateEncryptionKeyResponse {
  /// Number of filesystems re-pointed to the target key.
  pub filesystems: u32,
  /// Number of environments re-pointed to the target key.
  pub environments: u32,
  /// Number of nodes moved to the target key.
  pub nodes: u32,
  /// Number of secrets moved to the target key.
  pub secrets: u32,
  /// Number of checkpoints moved to the target key.
  pub checkpoints: u32,
  /// Number of secret provider credentials moved to the target key.
  pub secret_providers: u32,
  /// Number of filesystem provider credentials moved to the
  /// target key.
  pub filesystem_providers: u32,
  /// Number of encryption key inline credentials moved to the
  /// target key. Requires the target to be a Disk or Memory kind
  /// key when nonzero.
  pub encryption_keys: u32,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteEncryptionKey",
  description = "Delete an encryption key",
  request_body(content = DeleteEncryptionKey),
  responses(
    (status = 200, description = "The deleted encryption key", body = EncryptionKeyEntity),
    (status = 404, description = "Encryption Key not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_encryption_key() {}

/// Delete an encryption key. Response: [DeleteEncryptionKeyResponse].
///
/// An active encryption key is moved to the archive, from which it
/// can be restored ([RestoreEncryptionKey]) or deleted again.
/// Deleting an already archived key removes it permanently.
///
/// An active key can only be archived while nothing references it;
/// move everything off of it ([RotateEncryptionKey]) first. Archived
/// keys are hidden from listings and not loaded until restored.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct DeleteEncryptionKey {
  /// The encryption key id
  pub id: EncryptionKeyId,
}

/// Response for [DeleteEncryptionKey].
#[typeshare]
pub type DeleteEncryptionKeyResponse = EncryptionKeyEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteEncryptionKeys",
  description = "Batch delete many encryption keys.",
  request_body(content = BatchDeleteEncryptionKeys),
  responses(
    (status = 200, description = "The deleted encryption keys", body = BatchDeleteEncryptionKeysResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_encryption_keys() {}

/// Batch delete encryption keys, with the same archive-before-delete
/// semantics as [DeleteEncryptionKey] applied to each key.
/// Response: [BatchDeleteEncryptionKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteEncryptionKeysResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteEncryptionKeys {
  /// The encryption key IDs
  pub ids: Vec<EncryptionKeyId>,
}

/// Response for [BatchDeleteEncryptionKeys].
#[typeshare]
pub type BatchDeleteEncryptionKeysResponse = Vec<EncryptionKeyEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreEncryptionKey",
  description = "Restore an archived encryption key",
  request_body(content = RestoreEncryptionKey),
  responses(
    (status = 200, description = "The restored encryption key", body = RestoreEncryptionKeyResponse),
    (status = 404, description = "Encryption Key not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_encryption_key() {}

/// Restore an archived encryption key.
/// Response: [RestoreEncryptionKeyResponse].
///
/// If an active key took the name in the meantime, the restored key
/// is renamed with a ` (restored)` suffix.
///
/// Self-loading kinds (everything except Memory) are initialized
/// as part of the restore. If that fails (eg. unreachable KMS),
/// the restore still succeeds (check `initialized` on the
/// response) and the key retries on first use, or can be
/// manually initialized with the backed up key.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct RestoreEncryptionKey {
  /// The encryption key id
  pub id: EncryptionKeyId,
}

/// Response for [RestoreEncryptionKey].
#[typeshare]
pub type RestoreEncryptionKeyResponse = EncryptionKeyEntity;
