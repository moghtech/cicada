use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    encryption_key::EncryptionKeyEntity,
    environment::ArchivedEnvironmentListItem,
    filesystem::ArchivedFilesystemListItem,
    filesystem_provider::FilesystemProviderRecord,
    key_provider::KeyProviderRecord, node::ArchivedNodeListItem,
    secret::SecretListItem, secret_provider::SecretProviderRecord,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchive",
  description = "List the whole archive across resource kinds",
  request_body(content = ListArchive),
  responses(
    (status = 200, description = "The archive listing", body = [ArchiveItem]),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archive() {}

/// List the whole archive in one request: every archived resource
/// the client may see, across kinds, most recently archived first.
/// Response: [ListArchiveResponse].
///
/// User clients only — devices are rejected, like the other
/// cross-kind aggregate reads (Search, GetCounts). Each kind keeps
/// the permission rules of its ListArchived* request: filesystems /
/// nodes / environments / secrets narrow to the client's policies,
/// while the provider and encryption key sections are included only
/// for admins (omitted for everyone else, not an error).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchiveResponse)]
#[error(mogh_error::Error)]
pub struct ListArchive {}

/// One row of the unified archive listing, tagged by kind.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(tag = "type", content = "item")]
pub enum ArchiveItem {
  Filesystem(ArchivedFilesystemListItem),
  Node(ArchivedNodeListItem),
  Environment(ArchivedEnvironmentListItem),
  Secret(SecretListItem),
  SecretProvider(SecretProviderRecord),
  FilesystemProvider(FilesystemProviderRecord),
  KeyProvider(KeyProviderRecord),
  EncryptionKey(EncryptionKeyEntity),
}

/// Response for [ListArchive].
#[typeshare]
pub type ListArchiveResponse = Vec<ArchiveItem>;
