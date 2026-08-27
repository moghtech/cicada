use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    CheckpointingMode, InterpolationMode,
    encryption_key::EncryptionKeyId,
    filesystem::{FilesystemId, FilesystemRecord},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateFilesystem",
  description = "Create a new filesystem",
  request_body(content = CreateFilesystem),
  responses(
    (status = 200, description = "The created filesystem", body = CreateFilesystemResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_filesystem() {}

/// Create a filesystem. Response: [CreateFilesystemResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct CreateFilesystem {
  /// The name of the filesystem
  pub name: String,
  /// The default checkpointing mode
  /// - `"Enabled"`
  /// - `"Disabled"`
  pub checkpointing: Option<CheckpointingMode>,
  /// The default interpolation mode
  /// - `"Brackets"` (`[[SECRET]]`)
  /// - `"CurlyBrackets"` (`{{SECRET}}`)
  /// - `"EnvVar"` (`${SECRET}`)
  /// - `"Disabled"`
  pub interpolation: Option<InterpolationMode>,
  /// Choose a specific encryption key.
  /// Otherwise uses the current global default.
  pub encryption_key: Option<EncryptionKeyId>,
}

/// Response for [CreateFilesystem].
#[typeshare]
pub type CreateFilesystemResponse = FilesystemRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateFilesystem",
  description = "Update a filesystem",
  request_body(content = UpdateFilesystem),
  responses(
    (status = 200, description = "The updated filesystem", body = UpdateFilesystemResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_filesystem() {}

/// Update a filesystem. Response: [UpdateFilesystemResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct UpdateFilesystem {
  /// The filesystem ID
  pub id: FilesystemId,
  /// The name of the filesystem
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// The default checkpointing mode
  /// - `"Enabled"`
  /// - `"Disabled"`
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpointing: Option<CheckpointingMode>,
  /// The default interpolation mode
  /// - `"Brackets"` (`[[SECRET]]`)
  /// - `"CurlyBrackets"` (`{{SECRET}}`)
  /// - `"EnvVar"` (`${SECRET}`)
  /// - `"Disabled"`
  #[serde(skip_serializing_if = "Option::is_none")]
  pub interpolation: Option<InterpolationMode>,
  /// The default encryption key
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
}

/// Response for [UpdateFilesystem].
#[typeshare]
pub type UpdateFilesystemResponse = FilesystemRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteFilesystem",
  description = "Delete a filesystem",
  request_body(content = DeleteFilesystem),
  responses(
    (status = 200, description = "The deleted filesystem", body = DeleteFilesystemResponse),
    (status = 404, description = "Filesystem not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_filesystem() {}

/// Delete a filesystem. Response: [DeleteFilesystemResponse].
///
/// An active filesystem is moved to the archive, from which it can
/// be restored ([RestoreFilesystem]) or deleted again. Deleting an
/// already archived filesystem removes it permanently.
///
/// WARNING. Permanent deletion also deletes all nodes on the
/// filesystem, including archived ones.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct DeleteFilesystem {
  /// The filesystem ID
  pub id: FilesystemId,
}

/// Response for [DeleteFilesystem].
#[typeshare]
pub type DeleteFilesystemResponse = FilesystemRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteFilesystems",
  description = "Batch delete many filesystems.",
  request_body(content = BatchDeleteFilesystems),
  responses(
    (status = 200, description = "The deleted filesystems", body = BatchDeleteFilesystemsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_filesystems() {}

/// Batch delete filesystems. Response: [BatchDeleteFilesystemsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteFilesystemsResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteFilesystems {
  /// The onboarding_key ID
  pub ids: Vec<FilesystemId>,
}

/// Response for [BatchDeleteFilesystems].
#[typeshare]
pub type BatchDeleteFilesystemsResponse = Vec<FilesystemRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreFilesystem",
  description = "Restore an archived filesystem",
  request_body(content = RestoreFilesystem),
  responses(
    (status = 200, description = "The restored filesystem", body = RestoreFilesystemResponse),
    (status = 404, description = "Filesystem not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_filesystem() {}

/// Restore an archived filesystem. Response: [RestoreFilesystemResponse].
///
/// If an active filesystem took the name in the meantime, the
/// restored filesystem is renamed with a ` (restored)` suffix.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct RestoreFilesystem {
  /// The filesystem ID
  pub id: FilesystemId,
}

/// Response for [RestoreFilesystem].
#[typeshare]
pub type RestoreFilesystemResponse = FilesystemRecord;
