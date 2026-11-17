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
    provider::ProviderId,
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
    (status = 400, description = "An invalid name, path, location or part, or an existing key file or secret holding another key", body = mogh_error::Serror),
    (status = 403, description = "Needs encryption_key:create, provider:attach on the provider, and encryption_key:attach on each part (an absolute Disk path, adopting a Vault location's key and the app flag take an admin; the kms flag takes encryption_key:custody on every key)", body = mogh_error::Serror),
    (status = 409, description = "A part awaits initialization, a key secret that may not be written over, or a key file adopted by a non-admin", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
    (status = 503, description = "A part fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
  ),
)]
pub fn create_encryption_key() {}

/// Create an encryption key. External keys are created on a key
/// provider, which holds the KMS connection and credential and
/// whose kind (OvhKms / Barbican / Vault / Cicada) decides where
/// the key lives. Split keys are split across `parts`. Needs
/// `encryption_key:create`, `provider:attach` on an External key's
/// provider, and `encryption_key:attach` on each part. An absolute
/// Disk `path`, adopting a key that already exists, and the `app`
/// flag take an admin, the `kms` flag `encryption_key:custody` on
/// every key (see `path`, `app`, `kms`).
/// Response: [CreateEncryptionKeyResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct CreateEncryptionKey {
  /// The name of the encryption key: trimmed, and not empty (400).
  pub name: String,
  /// The kind of encryption key. For External keys the
  /// `provider`'s kind decides which KMS holds the key, and what
  /// `key`, `path` and `key_id` mean. Split keys take `parts`.
  pub kind: EncryptionKeyKind,
  /// Optional pre-existing base64url encoded key.
  /// If not provided, one will be generated.
  /// For Split kind, whoever provides the key holds the whole key:
  /// leave it out so that no one does (the response never returns a
  /// Split key's material).
  /// For Disk kind, written to `path` when no file exists there
  /// yet; an existing file must hold this same key (400
  /// otherwise). For External keys on a Vault provider likewise:
  /// written to `path` when no secret exists there yet, and a key
  /// secret already there must hold this same key (400
  /// otherwise).
  /// Not supported on an OvhKms provider, which generates the
  /// key inside the KMS.
  pub key: Option<String>,
  /// For Disk kind, the path to the base64 encoded key file on the
  /// Core host's local disk: relative to the `key_directory` (no
  /// `..`, 400), or absolute. Default: `<name>.ec` in the key
  /// directory. If the file exists, the key is loaded from it,
  /// otherwise the key is written to it.
  /// For External keys on a Vault provider (required), the KV v2
  /// location (`mount/sub/path`) to hold the key. If a secret with
  /// a `key` field already exists there, the key is loaded from
  /// it, otherwise the key is written to it, create-only (KV v2
  /// check-and-set): of two creates racing for one location, the
  /// second loads the first's key. A secret without a `key` field,
  /// or one whose current version is deleted or destroyed, is
  /// never written over (409). A location with an empty, `.` or
  /// `..` component, `%`, `?` or `#` is refused (400): it must stay
  /// under its mount.
  /// Refused (400) for Memory / Database keys and for External
  /// keys on OvhKms / Barbican / Cicada providers, which have no
  /// location to name.
  ///
  /// A Disk key's absolute path takes an admin (403 otherwise):
  /// Core reads (or writes) the file at the path, which could
  /// otherwise name any file on the Core host. A relative one stays
  /// in the `key_directory`. Adopting a key file that already
  /// exists takes an admin too (409 for anyone else). A Vault
  /// provider's KV location is not a host path: a key on a location
  /// holding nothing yet needs no admin, but adopting the key a
  /// location already holds (a lost race included) is admin only
  /// (403 before any key material is returned), since the response
  /// carries the material of a key that already exists.
  pub path: Option<String>,
  /// External kind (required): the provider holding the KMS
  /// connection and credential the key is reached through. Its
  /// kind (OvhKms / Barbican / Vault / Cicada) decides where the
  /// key lives.
  pub provider: Option<ProviderId>,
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
  /// Split kind only (required): the parts, two to eight distinct
  /// active encryption keys of any kind, each loaded (409 while one
  /// awaits initialization, 503 while one fails to load). The master
  /// key is split into one share per part, each stored envelope
  /// encrypted under its part, so the key loads only when every part
  /// does. A part loading through the new key is refused (400).
  /// Needs `encryption_key:attach` on each part (403 otherwise).
  #[serde(default)]
  pub parts: Vec<EncryptionKeyId>,
  /// Create the key with the `kms` flag: this Core then wraps and
  /// unwraps other Cicada Cores' master keys under it through the
  /// [WrapKey](crate::api::read::WrapKey) /
  /// [UnwrapKey](crate::api::read::UnwrapKey) api, callable by the
  /// users holding `encryption_key:wrap` on it (each call audited).
  /// Needs `encryption_key:custody` on every key, as the new key
  /// is in no scope yet: otherwise create the key, then flag it.
  #[serde(default)]
  pub kms: bool,
  /// Create the key as the explicit default for newly encrypted
  /// data when no key is picked, taking the flag off any key
  /// currently holding it. When no key is marked default, the
  /// oldest active key is used (creating a key never moves it). Needs
  /// `encryption_key:update` on every key: the default key is the
  /// instance's.
  #[serde(default)]
  pub default: bool,
  /// Create the key as the **app key** (any kind), taking the flag
  /// off any key currently holding it and moving every app secret
  /// (users' TOTP secrets, login providers' client secrets) onto
  /// it, as [UpdateEncryptionKey] `app: true` does. Admin
  /// only.
  #[serde(default)]
  pub app: bool,
  /// The AEAD cipher data under the key is encrypted with.
  /// Default: XChaCha20-Poly1305. Changeable later with
  /// [UpdateEncryptionKey].
  #[serde(default)]
  pub cipher: Option<EncryptionKeyCipher>,
}

crate::redact::debug_redacting!(CreateEncryptionKey {
  name,
  kind,
  key: secret,
  path,
  provider,
  key_id,
  parts,
  kms,
  default,
  app,
  cipher,
});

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
    (status = 400, description = "An archived key flagged default or app, an invalid path, provider or part, or a load loop", body = mogh_error::Serror),
    (status = 403, description = "Needs encryption_key:update (a new name: encryption_key:rename; a provider move: encryption_key:custody and provider:attach; new parts: encryption_key:custody and encryption_key:attach on each added part; an absolute Disk path and the app flag take an admin; the kms flag takes encryption_key:custody)", body = mogh_error::Serror),
    (status = 409, description = "The key or a new part awaits initialization, or a flag change raced the key's archive", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
    (status = 503, description = "The key or a new part fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
  ),
)]
pub fn update_encryption_key() {}

/// Update an encryption key. An archived key cannot be made the
/// default or the app key (400), and a `default` / `app` flag
/// change racing the key's archive fails with 409: the archive
/// won, and an archived key holds neither flag. Each field needs its
/// capability on the key: the settings (`path`, `default`, `app`,
/// `kms`, `cipher`) `encryption_key:update`, a move to another
/// provider and new parts `encryption_key:custody`, a new name
/// `encryption_key:rename`. The request needs one of its fields'
/// capabilities (403 otherwise); a name, provider or set of parts
/// sent unchanged needs nothing more. Some fields need more (see
/// `name`, `path`, `provider`, `parts`, `app`, `kms`).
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
  /// The name of the encryption key. A rename needs
  /// `encryption_key:rename`.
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
  /// A new absolute path takes an admin (403 otherwise), like at
  /// create: it names any file on the Core host. A relative one
  /// stays in the `key_directory`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// External kind only. Move the key onto another provider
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
  /// Needs `encryption_key:custody` on the key, and
  /// `provider:attach` on the new provider (403 otherwise): every
  /// load of the key goes through its provider, which is handed the
  /// key's location on the KMS (a Cicada provider: the wrapped key
  /// blob). Re-sending the current provider is no move, and needs
  /// neither along with another field (sent alone, the request
  /// opens with custody).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<ProviderId>,
  /// Split kind only. Split the key across these parts instead: two
  /// to eight distinct active encryption keys of any kind, as at
  /// create. Every part gets a fresh share of the same master key,
  /// so nothing encrypted under the key changes. The key must be
  /// loaded (409 while it awaits initialization, 503 while it fails
  /// to load), and so must each new part; an archived key is
  /// refused (400), and so is a part loading through the key (400).
  ///
  /// Needs `encryption_key:custody` on the key, and
  /// `encryption_key:attach` on each added part (403 otherwise):
  /// the parts decide who can load the key. An admin's for a key
  /// the app secrets load through. The same parts in any order are
  /// no change, and need neither along with another field (sent
  /// alone, the request opens with custody).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub parts: Option<Vec<EncryptionKeyId>>,
  /// `true` makes this key the explicit default for newly
  /// encrypted data when no key is picked, taking the flag off any
  /// key currently holding it. `false` unsets it, going back to
  /// the most-recently-created fallback. Either move of the flag
  /// needs `encryption_key:update` on every key (the default key is
  /// the instance's); `true` on the key holding it and `false` on
  /// any other key change nothing.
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
  /// loaded first (409 while it awaits initialization, 503 while
  /// it fails to load). A move
  /// that fails part way keeps the flag, leaves the remainder on
  /// their previous keys (counted by the entity's
  /// `unrotated_app_secrets`) and errors; sending `true` again
  /// moves the rest.
  ///
  /// `false` unsets it and moves nothing: new TOTP secrets then go
  /// under the default key if it loads by itself (no Memory key on
  /// its provider chain), else the oldest active key which does. A
  /// login provider's client secret never takes that fallback: a
  /// login provider write storing one is refused until an app key
  /// is chosen again.
  ///
  /// Admin only whenever it changes the flag or moves
  /// secrets (`true`, or `false` on the app key).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub app: Option<bool>,
  /// `true` flags the key for the
  /// [WrapKey](crate::api::read::WrapKey) /
  /// [UnwrapKey](crate::api::read::UnwrapKey) api: this Core then
  /// acts as other Cicada Cores' KMS through it, and the users
  /// holding `encryption_key:wrap` on it may call the api naming it
  /// (each call audited). `false` unsets it, cutting those Cores
  /// off (their keys stop loading). Any number of keys may hold the
  /// flag. Needs `encryption_key:custody` on the key whenever it
  /// changes the flag (`true`, or `false` on a key holding it), and
  /// so do uninitializing, archiving and permanently deleting a key
  /// holding it.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub kms: Option<bool>,
  /// Switch the cipher the key encrypts with, and re-encrypt
  /// everything under the key with it: files, secrets and
  /// checkpoints, the provider credentials it bootstraps and the app
  /// secrets resting under it, archived items included. Both layers
  /// of every envelope are encrypted again (a fresh data key), which
  /// reads and writes back all the ciphertext under the key, unlike
  /// a key rotation. The contents are unchanged, so the items keep
  /// their `updated_at`: devices do not fetch them again. The key's
  /// own verification blob (what every load checks the key material
  /// against) is encrypted again first: the loaded key must verify
  /// against the stored blob, and the new blob against the key,
  /// before it replaces the stored one. A failed check stops the run
  /// before any item.
  ///
  /// The key must be loaded (409 while it awaits initialization,
  /// 503 while it fails to load). An item that fails keeps its
  /// previous cipher (it still decrypts) and the call errors once
  /// the rest are done, the cipher changed either way: the entity's
  /// `unconverted_items` counts the remainder, and sending the
  /// key's cipher again (the same one) re-encrypts it. An item
  /// written meanwhile is encrypted with the new cipher by its
  /// writer.
  ///
  /// Sending the key's current cipher does nothing otherwise (no
  /// scan of the key's data, no load of the key), so clients may
  /// send it with every update.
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
    (status = 403, description = "Needs encryption_key:initialize", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn initialize_encryption_key() {}

/// Initialize an encryption key by submitting its key material,
/// verified against the verification blob before use.
/// For Memory keys, required after every Core startup.
/// For remote KMS keys, a manual override: submit the backed up
/// key from the create response when the KMS is unreachable or
/// gone. For Split keys, a manual override too: the combined key,
/// which only exists outside Cicada when it was provided at
/// create; a Split key otherwise loads once each of its parts
/// does. Once initialized, the keys that load through this one
/// (Split keys it is a part of, External keys behind a provider it
/// bootstraps) are loaded too, best effort.
/// Needs `encryption_key:initialize` on the key.
/// Response: [InitializeEncryptionKeyResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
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

crate::redact::debug_redacting!(InitializeEncryptionKey {
  id,
  key: secret,
});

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
    (status = 400, description = "Malformed encryption key id", body = mogh_error::Serror),
    (status = 403, description = "Needs encryption_key:uninitialize (the app key, a key app secrets rest under or load through, take an admin; a kms key, or one a kms key loads through, encryption_key:custody on the kms key)", body = mogh_error::Serror),
    (status = 404, description = "Encryption Key not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn uninitialize_encryption_key() {}

/// Uninitialize an encryption key: drop its material from Core's
/// memory, along with every loaded key that loads through it (its
/// `dependents`: Split keys it is a part of, External keys behind a
/// provider it bootstraps, and so on down the chain). A Memory key
/// then awaits initialization again; any other kind loads again on
/// next use (from its file, row, KMS or parts), and so do the
/// dependents, which can only load once it does.
/// Needs `encryption_key:uninitialize` on the key. The app key
/// takes an admin, as unloading it takes every app secret with it
/// (TOTP logins, stored login providers) until it is initialized
/// again. So does a key a login provider's client secret still
/// rests under, and any key on the load chain of either (a
/// bootstrap key of a provider they load through, a part): their
/// providers show as disabled until it loads again. A key holding
/// the `kms` flag, or one such a key loads through, takes
/// `encryption_key:custody` on the flagged key: the Cores wrapped
/// under it cannot load their keys until it loads again. An id
/// naming no key is a 404.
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
  /// Whether loaded key material was removed. It is `false` when
  /// the encryption key was not loaded (a Memory key awaiting
  /// initialization, or any key not used since startup).
  pub removed: bool,
  /// The other keys unloaded with it: the loaded keys that load
  /// through it (Split keys it is a part of, External keys behind a
  /// provider it bootstraps, and so on down the chain), those the
  /// client lists.
  #[serde(default)]
  pub dependents: Vec<EncryptionKeyId>,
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
    (status = 400, description = "An archived to, or a to loading through what moves", body = mogh_error::Serror),
    (status = 403, description = "Needs encryption_key:rotate on from, and encryption_key:attach on to (moving app secrets takes an admin; moving the shares of the Split keys from is a part of, encryption_key:custody on each)", body = mogh_error::Serror),
    (status = 409, description = "The encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 503, description = "The encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_encryption_key() {}

/// Move everything encrypted with the `from` key onto the `to` key:
/// nodes, secrets, checkpoints, the credentials of providers bootstrapped
/// by `from`, the shares of the Split keys `from` is a part of
/// (`to` takes its place as the part), login provider client
/// secrets, users' TOTP secrets and the supporter key have their
/// envelope keys re-encrypted
/// under the new master (the data itself is not re-encrypted, so
/// this is cheap, and it keeps the cipher it was written with),
/// and
/// filesystems and environments pointing at `from` as their default
/// key are re-pointed. Both keys must be usable (409 for one
/// awaiting initialization or an archived `from`, 503 for one
/// failing to load: its KMS / provider cannot be reached), and
/// `to` active: an archived `to` is refused (400; 409 when it is
/// archived while the rotation runs, before the re-point).
/// Moving provider credentials requires `to` not to load
/// through any of those providers (an External `to` on one of
/// them, or on a provider chained behind one, would load through
/// itself), otherwise the rotation is refused (400) before
/// anything moves. Moving shares likewise requires `to` not to be
/// another part of one of those Split keys (one key would hold two
/// of its shares), nor to load through one of them (a loop),
/// otherwise the rotation is refused (400) before anything moves.
/// It changes their parts, so it needs `encryption_key:custody` on
/// each of those Split keys too (403 before anything moves; a share
/// of a Split key `from` became a part of since stays, and fails the
/// rotation with 403 once everything else moved).
/// Archived items are included, so nothing is left
/// pinning the old key. The default flag stays on `from`; the app
/// flag moves to `to` with the app secrets (every app secret
/// follows the app key).
///
/// Needs `encryption_key:rotate` on `from`, and
/// `encryption_key:attach` on `to`. It takes an admin when `from`
/// is the app key, holds any login provider's client secret, or is
/// on the load chain of either (it bootstraps a provider they load
/// through). Checked again at the write: anyone else's rotation
/// never moves a client secret, nor a TOTP secret off what became
/// the app key meanwhile; those stay under `from` and the rotation
/// answers 403 once everything else moved.
/// Response: [RotateEncryptionKeyResponse].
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
  /// Number of provider inline credentials moved to the target
  /// key.
  pub providers: u32,
  /// Number of login provider client secrets moved to the target
  /// key.
  pub login_providers: u32,
  /// Number of trusted issuer reviewer credentials moved to the
  /// target key.
  #[serde(default)]
  pub trusted_issuers: u32,
  /// Number of users' TOTP secrets moved to the target key.
  pub users: u32,
  /// Whether the supporter key set in the UI moved to the target
  /// key (0 or 1).
  pub supporter_key: u32,
  /// Number of Split key shares moved to the target key (one per
  /// Split key the source key was a part of).
  #[serde(default)]
  pub split_keys: u32,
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
    (status = 400, description = "Active items reference the key, or archived ones block its permanent deletion", body = mogh_error::Serror),
    (status = 403, description = "Needs encryption_key:delete (an archived key: encryption_key:purge; the app key takes an admin, a kms key encryption_key:custody)", body = mogh_error::Serror),
    (status = 404, description = "Encryption Key not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_encryption_key() {}

/// Delete an encryption key. Needs `encryption_key:delete` on an
/// active one. Response: [DeleteEncryptionKeyResponse].
///
/// An active encryption key is moved to the archive, from which it
/// can be restored ([RestoreEncryptionKey]) or deleted again.
/// Deleting an already archived key removes it permanently, which
/// needs `encryption_key:purge` on it (403 otherwise).
///
/// An active key can only be archived while no active item
/// references it (400 otherwise), an active Split key using it as a
/// part included; move them off of it ([RotateEncryptionKey])
/// first. Archived items keep referencing
/// it: their restores are refused until the key is restored, and
/// they block its permanent deletion (400) until purged. Archived keys
/// are hidden from listings and not loaded until restored.
/// The check and the archive share one transaction with the key
/// row locked, so a write pinning the key cannot slip between
/// them. It either lands first (and the delete is refused) or
/// waits for the archive.
///
/// Archiving the app key takes an admin (403 otherwise), and
/// archiving and permanently deleting a key holding the `kms` flag
/// (it survives the archive) `encryption_key:custody` on it: the
/// Cores wrapped under it pause until the key is restored, and lose
/// their keys for good once it is purged.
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
    (status = 400, description = "Active items reference a key, or archived ones block its permanent deletion", body = mogh_error::Serror),
    (status = 403, description = "Needs encryption_key:delete or encryption_key:purge (the app key takes an admin, a kms key encryption_key:custody)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_encryption_keys() {}

/// Batch delete encryption keys, with the same archive-before-delete
/// semantics as [DeleteEncryptionKey] applied to each key. Needs
/// `encryption_key:delete` or `encryption_key:purge` (403 when
/// neither is held anywhere): active ids without
/// `encryption_key:delete` are left out, and so are archived ones
/// without `encryption_key:purge`.
/// Response: [BatchDeleteEncryptionKeysResponse].
///
/// One transaction over the whole batch. A key still in use by
/// active items (or an unknown id) refuses the request, leaving
/// every key in it untouched, and so does a key the client may not
/// delete (403: the app key without an admin, a key holding the
/// `kms` flag without `encryption_key:custody` on it).
/// Archived items do not count: their restores are refused until
/// their key is restored, and they block its permanent deletion
/// (400) until purged.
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
    (status = 403, description = "Needs encryption_key:restore", body = mogh_error::Serror),
    (status = 404, description = "Encryption Key not found", body = mogh_error::Serror),
    (status = 409, description = "Its provider or a Split key's part is archived", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_encryption_key() {}

/// Restore an archived encryption key. Needs `encryption_key:restore`
/// on it.
/// Response: [RestoreEncryptionKeyResponse].
///
/// If an active key took the name in the meantime, the restored key
/// is renamed with a ` (restored)` suffix.
///
/// A restored key comes back without the default and app flags.
/// While no key holds the default flag, the oldest active key is the
/// default (and the oldest one loading by itself takes new app
/// secrets while no key is the app key): a restore that would make
/// the key one of these also needs `encryption_key:update` on every
/// key, as setting the default flag does (403 otherwise).
///
/// A remote key's provider must be active (restore it first), and
/// so must a Split key's parts (409 naming the archived ones).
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
    (status = 403, description = "Needs encryption_key:restore", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_encryption_keys() {}

/// Batch restore archived encryption keys. Needs
/// `encryption_key:restore` (403 when it is held nowhere): the ids
/// without it are left out, and so are the keys whose restore would
/// make them the default key or the key of new app secrets (see
/// [RestoreEncryptionKey]) without `encryption_key:update` on every
/// key.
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
