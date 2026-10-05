use mogh_auth_client::api::NoData;
use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    encryption_key::{
      EncryptionKeyCipher, EncryptionKeyEntity, EncryptionKeyId,
      EncryptionKeyKind, EncryptionKeyRecord,
    },
    key_provider::KeyProviderId,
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

/// Create an encryption key. External keys are created on a key
/// provider, which holds the KMS connection and credential and
/// whose kind (OvhKms / Barbican / Vault / Cicada) decides where
/// the key lives.
/// Response: [CreateEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct CreateEncryptionKey {
  /// The name of the encryption key
  pub name: String,
  /// The kind of encryption key. For External keys the
  /// `provider`'s kind decides which KMS holds the key, and what
  /// `key`, `path` and `key_id` mean.
  pub kind: EncryptionKeyKind,
  /// Optional pre-existing base64url encoded key.
  /// If not provided, one will be generated.
  /// For Disk kind, only used when the file at `path`
  /// does not exist yet (it is written there).
  /// For External keys on a Vault provider, only used when no
  /// secret exists at `path` yet (it is written there).
  /// Not supported on an OvhKms provider, which generates the
  /// key inside the KMS.
  pub key: Option<String>,
  /// For Disk kind (required), path to the base64 encoded
  /// key file on the Core host's local disk. If the file exists,
  /// the key is loaded from it, otherwise the key is written to it.
  /// For External keys on a Vault provider (required), the KV v2
  /// location (`mount/sub/path`) to hold the key. If a secret with
  /// a `key` field already exists there, the key is loaded from
  /// it, otherwise the key is written to it.
  /// Refused (400) for Memory / Database keys and for External
  /// keys on OvhKms / Barbican / Cicada providers, which have no
  /// location to name.
  ///
  /// A Disk key's path is super admin only (403 for other
  /// admins), so creating a Disk key takes a super admin: Core
  /// reads (or writes) the file at the path, which could
  /// otherwise name any file on the Core host. (A Vault
  /// provider's KV location is not a host path: any admin.)
  pub path: Option<String>,
  /// External kind (required): the key provider holding the KMS
  /// connection and credential the key is reached through. Its
  /// kind (OvhKms / Barbican / Vault / Cicada) decides where the
  /// key lives.
  pub provider: Option<KeyProviderId>,
  /// External keys on an OvhKms or Cicada provider only
  /// (required).
  /// OvhKms: the remote service key id (UUID) used to wrap the
  /// master key. Use a symmetric (AES 256) key with the wrapKey /
  /// unwrapKey operations enabled.
  /// Cicada: the remote encryption key (id or name) to wrap the
  /// master key under. It must hold the `kms` flag on the remote.
  /// Prefer the id: a name re-resolves at every load, so a rename
  /// on the remote could silently retarget it.
  pub key_id: Option<String>,
  /// Create the key with the `kms` flag: this Core then wraps and
  /// unwraps other Cicada Cores' master keys under it through the
  /// [WrapKey](crate::api::read::WrapKey) /
  /// [UnwrapKey](crate::api::read::UnwrapKey) api, callable by any
  /// enabled user (each call audited). Super admin only.
  #[serde(default)]
  pub kms: bool,
  /// Create the key as the explicit default for newly encrypted
  /// data when no key is picked, taking the flag off any key
  /// currently holding it. When no key is marked default, the most
  /// recently created active key is used.
  #[serde(default)]
  pub default: bool,
  /// Create the key as the **app key** (any kind), taking the flag
  /// off any key currently holding it and moving every app secret
  /// (users' TOTP secrets, login providers' client secrets) onto
  /// it, as [UpdateEncryptionKey] `app: true` does. Super admin
  /// only.
  #[serde(default)]
  pub app: bool,
  /// The AEAD cipher data under the key is encrypted with.
  /// Default: XChaCha20-Poly1305. Changeable later with
  /// [UpdateEncryptionKey].
  #[serde(default)]
  pub cipher: Option<EncryptionKeyCipher>,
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

/// Update an encryption key. An archived key cannot be made the
/// default or the app key (400), and a `default` / `app` flag
/// change racing the key's archive fails with 409: the archive
/// won, and an archived key holds neither flag.
/// Response: [UpdateEncryptionKeyResponse].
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
  ///
  /// The file must already exist and hold this key's material
  /// (it is read and verified against the key's verification
  /// blob, like a pre-existing file at create time), else 400.
  /// A typo would otherwise only surface at the next restart as
  /// a key that no longer loads.
  ///
  /// Super admin only (403 for other admins), like at create: it
  /// names a file on the Core host.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// External kind only. Move the key onto another key provider
  /// of the same kind as its current one (eg. the same Vault
  /// reached through a different connection / credential). The
  /// key's location on the KMS (`key`, `key_id`)
  /// is unchanged; a loaded key stays cached until uninitialized
  /// or the next restart, when it loads through the new provider
  /// and is verified as usual. A Cicada key's wrapped blob only
  /// unwraps at the remote key that wrapped it, so the new
  /// provider must reach the same remote Core. Refused (400) when the new
  /// provider's credential loads through this key (a loop).
  ///
  /// Super admin only (403 for other admins) when the key guards
  /// the login providers' client secrets: the app key, a key a
  /// client secret rests under, or a key on either's load chain.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<KeyProviderId>,
  /// `true` makes this key the explicit default for newly
  /// encrypted data when no key is picked, taking the flag off any
  /// key currently holding it. `false` unsets it, going back to
  /// the most-recently-created fallback.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub default: Option<bool>,
  /// `true` makes this key the **app key**, the one every app
  /// secret rests under (users' TOTP secrets and login providers'
  /// client secrets: the secrets a login reads), taking the flag
  /// off any key currently holding it. Any kind will do; a Memory
  /// key leaves them unreadable after every restart until it is
  /// initialized (TOTP then only passes with a recovery code, and
  /// stored login providers show as disabled).
  ///
  /// Every app secret under another key then moves onto it (only
  /// the wrapped data keys are re-encrypted). The key must be
  /// loaded first (409 while it awaits initialization). A move
  /// that fails part way keeps the flag, leaves the remainder on
  /// their previous keys (counted by the entity's
  /// `unrotated_app_secrets`) and errors; sending `true` again
  /// moves the rest.
  ///
  /// `false` unsets it and moves nothing: new TOTP secrets then go
  /// under the default key if it loads by itself (no Memory key on
  /// its provider chain), else the most recently created key which
  /// does. A login provider's client secret never takes that
  /// fallback: storing one is refused (409) until an app key is
  /// chosen again.
  ///
  /// Super admin only whenever it changes the flag or moves
  /// secrets (`true`, or `false` on the app key).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub app: Option<bool>,
  /// `true` flags the key for the
  /// [WrapKey](crate::api::read::WrapKey) /
  /// [UnwrapKey](crate::api::read::UnwrapKey) api: this Core then
  /// acts as other Cicada Cores' KMS through it, and any enabled
  /// user may call the api naming it (each call audited). `false`
  /// unsets it, cutting those Cores off (their keys stop loading).
  /// Any number of keys may hold the flag. Super admin only
  /// whenever it changes the flag (`true`, or `false` on a key
  /// holding it).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub kms: Option<bool>,
  /// Switch the cipher new data under the key is encrypted with.
  /// Existing data keeps its cipher (recorded on each ciphertext)
  /// and still decrypts; the envelope key rotations re-encrypt
  /// it under the new cipher.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cipher: Option<EncryptionKeyCipher>,
}

/// Response for [UpdateEncryptionKey].
#[typeshare]
pub type UpdateEncryptionKeyResponse = EncryptionKeyEntity;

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
/// For remote KMS keys, a manual override: submit the backed up
/// key from the create response when the KMS is unreachable or
/// gone.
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
/// Admin only; the app key takes a super admin, as unloading it
/// takes every app secret with it (TOTP logins, stored login
/// providers) until it is initialized again. So does a key a login
/// provider's client secret still rests under, and any key on the
/// load chain of either (a bootstrap key of a key provider they
/// load through): their providers show as disabled until it loads
/// again.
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
/// nodes, secrets, checkpoints, secret / filesystem provider
/// credentials, the KMS credentials of key providers bootstrapped
/// by `from`, login provider client secrets and users' TOTP secrets
/// have their envelope keys re-encrypted under the new master (the
/// data itself is not re-encrypted, so this is cheap), and
/// filesystems and environments pointing at `from` as their default
/// key are re-pointed. Both keys must be usable (initialized).
/// Moving key provider credentials requires `to` not to load
/// through any of those providers (an External `to` on one of
/// them, or on a provider chained behind one, would load through
/// itself), otherwise the rotation is refused (400) before
/// anything moves. Archived items are included, so nothing is left
/// pinning the old key. The default flag stays on `from`; the app
/// flag moves to `to` with the app secrets (every app secret
/// follows the app key). Super admin only when `from` is the app
/// key, holds any login provider's client secret, or is on the
/// load chain of either (it bootstraps a key provider they load
/// through). Checked again at the write: a plain admin's rotation
/// never moves a client secret, nor a TOTP secret off what became
/// the app key meanwhile; those stay under `from` and the rotation
/// answers 403 once everything else moved.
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
  /// Number of key provider inline credentials moved to the
  /// target key.
  pub key_providers: u32,
  /// Number of login provider client secrets moved to the target
  /// key.
  pub login_providers: u32,
  /// Number of users' TOTP secrets moved to the target key.
  pub users: u32,
  /// Whether the supporter key set in the UI moved to the target
  /// key (0 or 1).
  pub supporter_key: u32,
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
/// An active key can only be archived while no active item
/// references it (400 otherwise); move them off of it
/// ([RotateEncryptionKey]) first. Archived items keep referencing
/// it: they cannot be restored until the key is (409), and they
/// block its permanent deletion (400) until purged. Archived keys
/// are hidden from listings and not loaded until restored.
/// The check and the archive share one transaction with the key
/// row locked, so a write pinning the key cannot slip between
/// them. It either lands first (and the delete is refused) or
/// waits for the archive.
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
    (status = 200, description = "The deleted encryption keys", body = [EncryptionKeyEntity]),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_encryption_keys() {}

/// Batch delete encryption keys, with the same archive-before-delete
/// semantics as [DeleteEncryptionKey] applied to each key. Admin
/// only. Response: [BatchDeleteEncryptionKeysResponse].
///
/// One transaction over the whole batch. A key still in use by
/// active items (or an unknown id) refuses the request, leaving
/// every key in it untouched. Archived items do not count: they
/// cannot be restored until their key is (409), and they block
/// its permanent deletion (400) until purged.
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
/// A remote key's provider must be active (restore it first).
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

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreEncryptionKeys",
  description = "Batch restore many archived encryption keys.",
  request_body(content = BatchRestoreEncryptionKeys),
  responses(
    (status = 200, description = "The restored encryption keys", body = [EncryptionKeyEntity]),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_encryption_keys() {}

/// Batch restore archived encryption keys. Admin only.
/// Response: [BatchRestoreEncryptionKeysResponse].
///
/// Restores apply per id in order (see [RestoreEncryptionKey],
/// including the provider-must-be-active rule and best-effort
/// initialization), all or nothing: any failure rolls back the
/// whole batch, and the restored keys initialize only once it
/// committed.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreEncryptionKeysResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreEncryptionKeys {
  /// The encryption key IDs
  pub ids: Vec<EncryptionKeyId>,
}

/// Response for [BatchRestoreEncryptionKeys].
#[typeshare]
pub type BatchRestoreEncryptionKeysResponse =
  Vec<EncryptionKeyEntity>;
