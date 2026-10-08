use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    encryption_key::EncryptionKeyId,
    environment::{EnvironmentId, EnvironmentRecord},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateEnvironment",
  description = "Create a new secret environment",
  request_body(content = CreateEnvironment),
  responses(
    (status = 200, description = "The created environment", body = CreateEnvironmentResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 409, description = "The encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 503, description = "The encryption key fails to load (its KMS / key provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_environment() {}

/// Create a secret environment. Admin only.
/// Response: [CreateEnvironmentResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateEnvironmentResponse)]
#[error(mogh_error::Error)]
pub struct CreateEnvironment {
  /// The leaf name of the environment, unique among the active
  /// environments sharing its parent. Trimmed, not empty, not `.`
  /// / `..`, no `/` or NUL, and none of `+ , & | ; ? =` or a line
  /// break: the separators of the environment lists and specs of
  /// mount specs (`env=`), `CICADA_ENVIRONMENTS` and
  /// `cicada://…?env=` paths, which have no escape (400). At most
  /// 255 bytes (400).
  pub name: String,
  /// The parent environment (id or path). The new environment
  /// inherits it, and lives at `<parent path>/<name>`. Omitted: a
  /// root environment.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub parent: Option<EnvironmentId>,
  /// An optional description for the environment
  #[serde(default)]
  pub description: String,
  /// The environment-wide encryption key for secret data.
  /// Default: the current global default key, resolved and stored
  /// at creation. It must be usable, else nothing is created: 409
  /// for an archived key or one awaiting initialization, 503 for
  /// one failing to load (its KMS / key provider cannot be reached,
  /// a Disk key file is missing), the reason in the message; 400
  /// for a key that does not exist.
  pub encryption_key: Option<EncryptionKeyId>,
}

/// Response for [CreateEnvironment].
#[typeshare]
pub type CreateEnvironmentResponse = EnvironmentRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateEnvironment",
  description = "Update a secret environment",
  request_body(content = UpdateEnvironment),
  responses(
    (status = 200, description = "The updated environment", body = UpdateEnvironmentResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 409, description = "The encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 503, description = "The encryption key fails to load (its KMS / key provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_environment() {}

/// Update a secret environment. Admin only.
/// Response: [UpdateEnvironmentResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateEnvironmentResponse)]
#[error(mogh_error::Error)]
pub struct UpdateEnvironment {
  /// The environment ID
  pub id: EnvironmentId,
  /// The leaf name of the environment. Interpolation requests,
  /// mounts and the Vault compatible API address environments by
  /// path, so renaming changes the paths of the environment and
  /// its whole subtree. The [CreateEnvironment] name rule applies
  /// (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Move the environment under another parent (id or path), or
  /// to the root with an empty string. The subtree moves along,
  /// and every path in it changes. Refused under the environment
  /// itself or one of its descendants (400), under an archived
  /// parent (409), or where the parent's active secrets already
  /// use the name as a `/` folder (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub parent: Option<EnvironmentId>,
  /// A description for the environment
  #[serde(skip_serializing_if = "Option::is_none")]
  pub description: Option<String>,
  /// Set the environment-wide encryption key. Every secret in the
  /// environment (archived included, checkpoints too) is rotated
  /// onto the key. A failure part way leaves the remaining secrets
  /// on their previous keys — surfaced by the record's
  /// `unrotated_secrets` count — and sending the key again (even
  /// unchanged) rotates the remainder. It must be usable first, as
  /// at [CreateEnvironment] (409 / 503).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
}

/// Response for [UpdateEnvironment].
#[typeshare]
pub type UpdateEnvironmentResponse = EnvironmentRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteEnvironment",
  description = "Delete a secret environment",
  request_body(content = DeleteEnvironment),
  responses(
    (status = 200, description = "The deleted environment", body = DeleteEnvironmentResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Environment not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_environment() {}

/// Delete a secret environment. Admin only.
/// Response: [DeleteEnvironmentResponse].
///
/// An active environment is moved to the archive, from which it
/// can be restored ([RestoreEnvironment]) or deleted again. While
/// archived it stops resolving (interpolation and the Vault API
/// skip it); its secrets stay put. Deleting an already archived
/// environment removes it permanently.
///
/// An environment with active children is not archived (409):
/// archive the children first (or in the same batch). Likewise a
/// permanent delete is refused while any child environment
/// remains.
///
/// WARNING. Permanent deletion also deletes all secrets in the
/// environment (archived ones included) and its secret mappings.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteEnvironmentResponse)]
#[error(mogh_error::Error)]
pub struct DeleteEnvironment {
  /// The environment ID
  pub id: EnvironmentId,
}

/// Response for [DeleteEnvironment].
#[typeshare]
pub type DeleteEnvironmentResponse = EnvironmentRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteEnvironments",
  description = "Batch delete many secret environments.",
  request_body(content = BatchDeleteEnvironments),
  responses(
    (status = 200, description = "The deleted environments", body = [EnvironmentRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_environments() {}

/// Batch delete environments. Admin only.
/// Response: [BatchDeleteEnvironmentsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteEnvironmentsResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteEnvironments {
  /// The environment IDs
  pub ids: Vec<EnvironmentId>,
}

/// Response for [BatchDeleteEnvironments].
#[typeshare]
pub type BatchDeleteEnvironmentsResponse = Vec<EnvironmentRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreEnvironment",
  description = "Restore an archived secret environment",
  request_body(content = RestoreEnvironment),
  responses(
    (status = 200, description = "The restored environment", body = RestoreEnvironmentResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Environment not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_environment() {}

/// Restore an archived environment. Admin only.
/// Response: [RestoreEnvironmentResponse].
///
/// If an active sibling took the name in the meantime, the
/// restored environment is renamed with a ` (restored)` suffix
/// (its subtree's paths follow). Refused while the parent is
/// archived (409): restore the parent first.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreEnvironmentResponse)]
#[error(mogh_error::Error)]
pub struct RestoreEnvironment {
  /// The environment ID
  pub id: EnvironmentId,
}

/// Response for [RestoreEnvironment].
#[typeshare]
pub type RestoreEnvironmentResponse = EnvironmentRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreEnvironments",
  description = "Batch restore many archived environments.",
  request_body(content = BatchRestoreEnvironments),
  responses(
    (status = 200, description = "The restored environments", body = [EnvironmentRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_environments() {}

/// Batch restore archived environments. Admin only.
/// Response: [BatchRestoreEnvironmentsResponse].
///
/// Restores apply parents first (see [RestoreEnvironment]: a child
/// only restores under an active parent), so a child and its
/// parent restore together in any request order; the response
/// keeps request order. All or nothing: any failure rolls back the
/// whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreEnvironmentsResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreEnvironments {
  /// The environment IDs
  pub ids: Vec<EnvironmentId>,
}

/// Response for [BatchRestoreEnvironments].
#[typeshare]
pub type BatchRestoreEnvironmentsResponse = Vec<EnvironmentRecord>;
