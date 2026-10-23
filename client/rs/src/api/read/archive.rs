use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    encryption_key::EncryptionKeyEntity,
    environment::ArchivedEnvironmentListItem,
    filesystem::ArchivedFilesystemListItem,
    node::ArchivedNodeListItem, provider::ProviderRecord,
    secret::SecretListItem,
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
    (status = 403, description = "Needs archive:list (users only)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archive() {}

/// List the whole archive in one request: every archived resource
/// the client may see, across kinds, most recently archived first.
/// Response: [ListArchiveResponse].
///
/// Needs `archive:list`. User clients only — devices are rejected,
/// like the other cross-kind aggregate reads (Search, GetCounts).
/// Each kind keeps the permission rules of its ListArchived*
/// request: filesystems / nodes / environments / secrets narrow to
/// the client's grants, and the provider and encryption key
/// sections to the ones it holds `provider:read` /
/// `encryption_key:read` on (omitted without it, not an error).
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
  Provider(ProviderRecord),
  EncryptionKey(EncryptionKeyEntity),
}

/// Response for [ListArchive].
#[typeshare]
pub type ListArchiveResponse = Vec<ArchiveItem>;
