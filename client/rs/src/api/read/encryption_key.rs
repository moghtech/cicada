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
    (status = 200, description = "List of encryption keys", body = ListEncryptionKeysResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_encryption_keys() {}

/// List encryption keys. Response: [ListEncryptionKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListEncryptionKeysResponse)]
#[error(mogh_error::Error)]
pub struct ListEncryptionKeys {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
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
    (status = 200, description = "List of archived encryption keys", body = ListArchivedEncryptionKeysResponse),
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
    (status = 404, description = "Failed to find encryption key with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_encryption_key() {}

/// Get an encryption key. Response: [EncryptionKeyEntity].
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
  /// Whether any active item references the key. The lists above
  /// include archived items, which do not count: an active key can
  /// be archived exactly when this is false.
  pub in_use: bool,
}
