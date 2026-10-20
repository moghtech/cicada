use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    checkpoint::CheckpointListItem,
    encryption_key::{
      EncryptionKeyEntity, EncryptionKeyId, EncryptionKeySortBy,
    },
    environment::EnvironmentRecord,
    filesystem::FilesystemRecord,
    filesystem_provider::FilesystemProviderRecord,
    key_provider::{KeyProviderId, KeyProviderRecord},
    login_provider::LoginProviderRecord,
    node::NodeListItem,
    secret::SecretListItem,
    secret_provider::SecretProviderRecord,
    user::UserListItem,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListEncryptionKeys",
  description = "List available encryption keys.",
  request_body(content = ListEncryptionKeys),
  responses(
    (status = 200, description = "List of encryption keys", body = [EncryptionKeyEntity]),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_encryption_keys() {}

/// List encryption keys. Users only (devices are refused).
/// Response: [ListEncryptionKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListEncryptionKeysResponse)]
#[error(mogh_error::Error)]
pub struct ListEncryptionKeys {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list remote keys on this key provider.
  /// Default: no provider filter.
  #[serde(default)]
  pub provider: Option<KeyProviderId>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [EncryptionKeySortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: EncryptionKeySortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [EncryptionKeySortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListEncryptionKeys].
#[typeshare]
pub type ListEncryptionKeysResponse = Vec<EncryptionKeyEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedEncryptionKeys",
  description = "List encryption keys in the archive.",
  request_body(content = ListArchivedEncryptionKeys),
  responses(
    (status = 200, description = "List of archived encryption keys", body = [EncryptionKeyEntity]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_encryption_keys() {}

/// List encryption keys in the archive (deleted once, not yet
/// restored or fully deleted). Admin only.
/// Response: [ListArchivedEncryptionKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedEncryptionKeysResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedEncryptionKeys {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListArchivedEncryptionKeys].
#[typeshare]
pub type ListArchivedEncryptionKeysResponse =
  Vec<EncryptionKeyEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEncryptionKey",
  description = "Get an encryption key by id",
  request_body(content = GetEncryptionKey),
  responses(
    (status = 200, description = "The encryption key", body = GetEncryptionKeyResponse),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 404, description = "Failed to find encryption key with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_encryption_key() {}

/// Get an encryption key. Users only (devices are refused).
/// An archived key is served to admins only: to anyone else it is
/// the 404 of a missing one. Response: [EncryptionKeyEntity].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct GetEncryptionKey {
  /// The encryption key id
  pub id: EncryptionKeyId,
}

/// Response for [GetEncryptionKey].
#[typeshare]
pub type GetEncryptionKeyResponse = EncryptionKeyEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEncryptionKeyUsage",
  description = "Get everything encrypted with an encryption key",
  request_body(content = GetEncryptionKeyUsage),
  responses(
    (status = 200, description = "The encryption key usage", body = GetEncryptionKeyUsageResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Failed to find encryption key with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_encryption_key_usage() {}

/// Get everything encrypted with an encryption key,
/// including archived items still holding encrypted data.
/// Admin only. Response: [GetEncryptionKeyUsageResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEncryptionKeyUsageResponse)]
#[error(mogh_error::Error)]
pub struct GetEncryptionKeyUsage {
  /// The encryption key id
  pub id: EncryptionKeyId,
}

/// Response for [GetEncryptionKeyUsage].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetEncryptionKeyUsageResponse {
  /// Filesystems using this key as their default encryption key.
  pub filesystems: Vec<FilesystemRecord>,
  /// Nodes whose data is encrypted with this key.
  pub nodes: Vec<NodeListItem>,
  /// Environments using this key as their environment-wide
  /// encryption key.
  pub environments: Vec<EnvironmentRecord>,
  /// Secrets whose data is encrypted with this key.
  pub secrets: Vec<SecretListItem>,
  /// Checkpoints whose data is encrypted with this key.
  pub checkpoints: Vec<CheckpointListItem>,
  /// Secret providers whose inline credential is encrypted with
  /// this key.
  pub secret_providers: Vec<SecretProviderRecord>,
  /// Filesystem providers whose inline credential is encrypted
  /// with this key.
  pub filesystem_providers: Vec<FilesystemProviderRecord>,
  /// Key providers whose inline KMS credential is encrypted with
  /// this key (as their bootstrap key).
  pub key_providers: Vec<KeyProviderRecord>,
  /// Login providers whose client secret is encrypted with this
  /// key.
  pub login_providers: Vec<LoginProviderRecord>,
  /// Users whose TOTP secret is encrypted with this key.
  pub users: Vec<UserListItem>,
  /// Whether the supporter key set in the UI (`mogh_supporter`) is
  /// encrypted with this key.
  pub supporter_key: bool,
  /// Whether any active item references the key. The lists above
  /// include archived items, which do not count: an active key can
  /// be archived exactly when this is false.
  pub in_use: bool,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/WrapKey",
  description = "Wrap key material under a kms-flagged encryption key",
  request_body(content = WrapKey),
  responses(
    (status = 200, description = "The wrapped blob", body = WrapKeyResponse),
    (status = 403, description = "Not a user client, or the key does not hold the kms flag", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn wrap_key() {}

/// Wrap key material under an encryption key holding the `kms`
/// flag: this Core acting as another Cicada Core's KMS (its Cicada
/// key providers wrap their External keys' master keys here; only
/// their wrapped blobs rest on the caller). The plaintext never
/// rests on this Core, and the blob is only usable through
/// [UnwrapKey] with the same key.
///
/// A user granted the key may call this naming a flagged key: an
/// admin, a user whose policy lists the key (or grants every key
/// with `all_encryption_keys`), or a member of a group of the
/// key's name (implied access). Devices are refused (403), and so
/// is a user without a grant (403, the same answer as for a key
/// that does not exist); a key without the flag is refused (403),
/// an archived one too (409 by id; names address active keys, so
/// its name is that 403, or 404 to an admin or a user granted
/// every key — either way wrap / unwrap resume on restore).
/// Every call is audited against the key.
/// Response: [WrapKeyResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(WrapKeyResponse)]
#[error(mogh_error::Error)]
pub struct WrapKey {
  /// The encryption key to wrap under, by id or name. It must
  /// hold the `kms` flag.
  pub key: String,
  /// The key material to wrap, standard base64: at most 512 bytes
  /// decoded (400 over it — this is a key-wrapping api, not bulk
  /// encryption).
  pub plaintext: String,
  /// Associated data bound into the blob: [UnwrapKey] must present
  /// the same value, byte for byte, or the unwrap fails. At most
  /// 256 bytes. Optional.
  #[serde(default)]
  pub context: String,
}

crate::redact::debug_redacting!(WrapKey {
  key,
  plaintext: secret,
  context,
});

/// Response for [WrapKey].
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WrapKeyResponse {
  /// The wrapped blob, an opaque string. Store it whole: only
  /// [UnwrapKey] with the same key (and `context`) turns it back
  /// into the plaintext.
  pub blob: String,
}

crate::redact::debug_redacting!(WrapKeyResponse { blob: secret });

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/UnwrapKey",
  description = "Unwrap a blob wrapped by WrapKey",
  request_body(content = UnwrapKey),
  responses(
    (status = 200, description = "The unwrapped key material", body = UnwrapKeyResponse),
    (status = 403, description = "Not a user client, or the key does not hold the kms flag", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn unwrap_key() {}

/// Unwrap a [WrapKey] blob back into the key material, under the
/// same encryption key (and `context`) that wrapped it. The same
/// gates as [WrapKey]: a user granted the key (no device), the
/// `kms` flag, active key, every call audited against the key.
/// Response: [UnwrapKeyResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(UnwrapKeyResponse)]
#[error(mogh_error::Error)]
pub struct UnwrapKey {
  /// The encryption key that wrapped the blob, by id or name.
  pub key: String,
  /// The blob [WrapKey] returned.
  pub blob: String,
  /// The `context` the blob was wrapped with (empty when none
  /// was).
  #[serde(default)]
  pub context: String,
}

crate::redact::debug_redacting!(UnwrapKey {
  key,
  blob: secret,
  context,
});

/// Response for [UnwrapKey].
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UnwrapKeyResponse {
  /// The unwrapped key material, standard base64 (the [WrapKey]
  /// `plaintext`).
  pub plaintext: String,
}

crate::redact::debug_redacting!(UnwrapKeyResponse {
  plaintext: secret,
});
