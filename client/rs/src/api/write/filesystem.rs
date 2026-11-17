use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    CheckpointingMode, InterpolationMode,
    encryption_key::EncryptionKeyId,
    filesystem::{FilesystemId, FilesystemRecord},
    provider::ProviderId,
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
    (status = 400, description = "An invalid name, mode, source field or retention", body = mogh_error::Serror),
    (status = 403, description = "Needs filesystem:create, encryption_key:attach on a chosen key, provider:attach on a source's provider; a checkpoint retention other than 0: checkpoint:delete on every filesystem", body = mogh_error::Serror),
    (status = 409, description = "The encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 503, description = "The encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_filesystem() {}

/// Create a filesystem. Needs `filesystem:create`, with
/// `encryption_key:attach` on a chosen key and `provider:attach` on
/// a source's provider: the first source comes with the create, so
/// no `filesystem:source` (which changes the source of an existing
/// filesystem). While implied group access is on, a group of its
/// name reads it, its source's files included.
/// Response: [CreateFilesystemResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct CreateFilesystem {
  /// The name of the filesystem. Devices mount it at
  /// `<mount_root>/<name>`, so it is trimmed and must be a single
  /// ordinary path component. So not empty, not `.` or `..`, and
  /// without `/` or NUL characters (400). None of `, | ; ?` or a
  /// line break either: they separate mount specs, their
  /// parameters and hook selectors, and start the query of a
  /// `cicada://` path (400). At most 255 bytes (400).
  pub name: String,
  /// The default checkpointing mode
  /// - `"Enabled"`
  /// - `"Disabled"`
  ///
  /// `"Inherit"` is refused (400): the filesystem is where its
  /// nodes inherit from.
  pub checkpointing: Option<CheckpointingMode>,
  /// The default interpolation mode
  /// - `"Brackets"` (`[[SECRET]]`)
  /// - `"CurlyBrackets"` (`{{SECRET}}`)
  /// - `"EnvVar"` (`${SECRET}`)
  /// - `"Disabled"`
  ///
  /// `"Inherit"` is refused (400), like for `checkpointing`.
  pub interpolation: Option<InterpolationMode>,
  /// The filesystem-wide encryption key for file data.
  /// Default: the current global default key, resolved and stored
  /// at creation. It must be usable, as at
  /// [CreateEnvironment](crate::api::write::CreateEnvironment),
  /// else nothing is created: 409 for an archived key or one
  /// awaiting initialization, 503 for one failing to load (its KMS
  /// / provider cannot be reached), the reason in the message.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Populate the filesystem from a source on this provider
  /// (requires `repo` too): a git repository, or a
  /// filesystem on a remote Cicada Core. The source is verified
  /// against the remote, and the filesystem syncs immediately after
  /// the create. While sourced, node-tree writes are rejected — the
  /// source is the source of truth.
  pub provider: Option<ProviderId>,
  /// The source on the provider. Required with `provider`.
  /// Git: the repository path, eg. `org/configs`. Cicada: the
  /// remote filesystem, by id (`fs_…`, recommended) or name.
  pub repo: Option<String>,
  /// Git only (400 for Cicada): the branch / tag to sync from.
  /// Default: the remote HEAD.
  pub git_ref: Option<String>,
  /// The source subfolder — or single file — to materialize.
  /// Default: the source root.
  pub subpath: Option<String>,
  /// Cicada sources only (400 for Git): the remote environments
  /// (ids `env_…` or paths, in order, later wins, at most 32, no
  /// duplicates) the remote Core renders the files with. The
  /// remote user needs secret read on each (verified at create).
  /// Absent or empty = raw: files sync as stored templates and
  /// interpolate locally. Rendered files hold the resolved remote
  /// secrets, so anyone who can read this filesystem can read them,
  /// and their interpolation mode is `Disabled`. With a Cicada
  /// source and no `interpolation`, the filesystem's interpolation
  /// defaults to the remote filesystem's.
  pub source_environments: Option<Vec<String>>,
  /// How many unnamed checkpoints each file of the
  /// filesystem keeps (see
  /// [crate::entities::filesystem::FilesystemRecord::checkpoint_retention]). Unset
  /// inherits Cicada's `default_checkpoint_retention`. `0` keeps every checkpoint. At most
  /// `100000` (400). A value other than `0` removes checkpoints, so
  /// it also needs `checkpoint:delete` on every filesystem (403).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_retention: Option<u32>,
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
    (status = 400, description = "An invalid name, mode or retention", body = mogh_error::Serror),
    (status = 403, description = "Needs filesystem:update (the source fields: filesystem:source and provider:attach; a new key: encryption_key:attach; a new name: filesystem:rename, and while implied group access is on every capability it hands out on the filesystem: the reader role's file:list, file:read and filesystem:list; a checkpoint retention other than 0, or its clear: checkpoint:delete on the whole filesystem)", body = mogh_error::Serror),
    (status = 409, description = "The encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 503, description = "The encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_filesystem() {}

/// Update a filesystem. Each part needs its capability on the
/// filesystem: the settings (`checkpointing`, `interpolation`,
/// `encryption_key`) `filesystem:update`, the source fields and
/// `clear_source` `filesystem:source`, a new name
/// `filesystem:rename`. The request needs one of its parts'
/// capabilities (403 otherwise); a name sent unchanged needs
/// nothing more. The source fields also need `provider:attach` on
/// the source's provider, a new `encryption_key`
/// `encryption_key:attach` on it, and a rename what the naming rule
/// takes while implied group access is on (see `name`).
/// Response: [UpdateFilesystemResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct UpdateFilesystem {
  /// The filesystem ID
  pub id: FilesystemId,
  /// The name of the filesystem. Trimmed; it must be a single
  /// ordinary path component: not empty, not `.` or `..`, and
  /// without `/` or NUL characters (400) — devices mount it at
  /// `<mount_root>/<name>`. None of `, | ; ?` or a line break
  /// either: they separate mount specs, their parameters and hook
  /// selectors, and start the query of a `cicada://` path (400).
  /// At most 255 bytes (400).
  ///
  /// Devices mount the filesystem by name, so a rename moves the
  /// mount on every device. A rename needs `filesystem:rename`, and
  /// while implied group access is on every capability that access
  /// hands out on the filesystem too (the naming rule, 403
  /// otherwise): a group of its name reads it. Those are the
  /// `reader` role's capabilities of a filesystem (`file:list`,
  /// `file:read`, `filesystem:list`), all of which apply to devices
  /// too. Re-sending the current name is no rename.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// The default checkpointing mode
  /// - `"Enabled"`
  /// - `"Disabled"`
  ///
  /// `"Inherit"` is refused (400): the filesystem is where its
  /// nodes inherit from.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpointing: Option<CheckpointingMode>,
  /// The default interpolation mode
  /// - `"Brackets"` (`[[SECRET]]`)
  /// - `"CurlyBrackets"` (`{{SECRET}}`)
  /// - `"EnvVar"` (`${SECRET}`)
  /// - `"Disabled"`
  ///
  /// `"Inherit"` is refused (400), like for `checkpointing`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub interpolation: Option<InterpolationMode>,
  /// Set the filesystem-wide encryption key. Every node on the
  /// filesystem (archived included, checkpoints too) is rotated
  /// onto the key. A failure part way leaves the remaining nodes
  /// on their previous keys — surfaced by the record's
  /// `unrotated_nodes` count — and sending the key again (even
  /// unchanged) rotates the remainder. A new key needs
  /// `encryption_key:attach` on it, like the environment-wide key.
  /// It must be usable first, as at [CreateFilesystem] (409 / 503).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
  /// Move the source onto this provider (or, together
  /// with `repo`, set a source on a local filesystem). Source
  /// fields left null keep their current values; the merged
  /// source is verified against the remote and the filesystem
  /// syncs immediately after the update. An update that leaves
  /// the source unchanged skips both. A source kept with an
  /// unchanged provider / repo / ref / subpath keeps its sync
  /// status. Like every source field, it needs `filesystem:source`,
  /// and `provider:attach` on the source's provider.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<ProviderId>,
  /// Update the source on the provider (Git: the repository path;
  /// Cicada: the remote filesystem id or name). Needs
  /// `filesystem:source`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub repo: Option<String>,
  /// Git only: update the branch / tag synced from. An empty
  /// string clears it (back to the remote HEAD). Needs
  /// `filesystem:source`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub git_ref: Option<String>,
  /// Update the source subfolder — or single file — to
  /// materialize. An empty string resets to the source root.
  /// Needs `filesystem:source`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub subpath: Option<String>,
  /// Cicada sources only: update the remote environments the
  /// remote Core renders the files with (see
  /// [CreateFilesystem::source_environments]). An empty list resets
  /// to raw contents. A changed list re-verifies and re-syncs, but
  /// rewrites only files whose rendered bytes change. Needs
  /// `filesystem:source`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub source_environments: Option<Vec<String>>,
  /// Clear the source (provider, repo, ref, subpath, source
  /// environments and sync status), releasing the filesystem back
  /// to an ordinary hand-managed one with its current content.
  /// Cannot be combined with the source fields. Needs
  /// `filesystem:source`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub clear_source: Option<bool>,
  /// Set how many unnamed checkpoints each file of the
  /// filesystem keeps (see
  /// [crate::entities::filesystem::FilesystemRecord::checkpoint_retention]). `0`
  /// keeps every checkpoint. At most `100000` (400). A lowered value
  /// removes checkpoints at the next checkpoint of each secret or
  /// file it applies to, not at once. Needs `filesystem:update`; a
  /// value other than `0` the filesystem does not hold yet also
  /// needs `checkpoint:delete` on the whole filesystem (403), `0`
  /// does not.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_retention: Option<u32>,
  /// Clear the own `checkpoint_retention`, back to inheriting
  /// Cicada's
  /// `default_checkpoint_retention`. Cannot be combined with
  /// `checkpoint_retention` (400). Needs `filesystem:update`, and
  /// `checkpoint:delete` on the whole filesystem while it holds a
  /// value (403): the inherited one may be lower.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub clear_checkpoint_retention: Option<bool>,
}

/// Response for [UpdateFilesystem].
#[typeshare]
pub type UpdateFilesystemResponse = FilesystemRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RefreshFilesystem",
  description = "Sync a filesystem from its source now",
  request_body(content = RefreshFilesystem),
  responses(
    (status = 200, description = "The refreshed filesystem", body = RefreshFilesystemResponse),
    (status = 403, description = "Needs filesystem:source", body = mogh_error::Serror),
    (status = 409, description = "The filesystem's encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
    (status = 503, description = "The filesystem's encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
  ),
)]
pub fn refresh_filesystem() {}

/// Fetch the filesystem's source and sync now, instead
/// of waiting for the provider's next poll. Errors if the
/// filesystem has no source. The files encrypt under the
/// filesystem's key, which must be usable before anything changes
/// (409 / 503, as at [CreateFilesystem]). Needs `filesystem:source`
/// on it.
/// Response: [RefreshFilesystemResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RefreshFilesystemResponse)]
#[error(mogh_error::Error)]
pub struct RefreshFilesystem {
  /// The filesystem ID
  pub id: FilesystemId,
}

/// Response for [RefreshFilesystem].
#[typeshare]
pub type RefreshFilesystemResponse = FilesystemRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteFilesystem",
  description = "Delete a filesystem",
  request_body(content = DeleteFilesystem),
  responses(
    (status = 200, description = "The deleted filesystem", body = DeleteFilesystemResponse),
    (status = 403, description = "Needs filesystem:delete (an archived one: filesystem:purge)", body = mogh_error::Serror),
    (status = 404, description = "Filesystem not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_filesystem() {}

/// Delete a filesystem. Needs `filesystem:delete` on an active one.
/// Response: [DeleteFilesystemResponse].
///
/// An active filesystem is moved to the archive, from which it can
/// be restored ([RestoreFilesystem]) or deleted again. Deleting an
/// already archived filesystem removes it permanently, which needs
/// `filesystem:purge` on it (403 otherwise).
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
    (status = 200, description = "The deleted filesystems", body = [FilesystemRecord]),
    (status = 403, description = "Needs filesystem:delete or filesystem:purge", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_filesystems() {}

/// Batch delete filesystems, with the same archive-before-delete
/// semantics as [DeleteFilesystem] applied to each filesystem.
/// Response: [BatchDeleteFilesystemsResponse].
///
/// Needs `filesystem:delete` or `filesystem:purge` (403 when neither
/// is held anywhere). Active ids without `filesystem:delete` are
/// left out (check the response for what actually deleted), and so
/// are archived ids without `filesystem:purge`. Ids matching no
/// filesystem are ignored.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteFilesystemsResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteFilesystems {
  /// The filesystem IDs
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
    (status = 403, description = "Needs filesystem:restore on the filesystem, and while implied group access is on every capability it hands out there (the reader role's file:list, file:read and filesystem:list)", body = mogh_error::Serror),
    (status = 404, description = "Filesystem not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_filesystem() {}

/// Restore an archived filesystem. Needs `filesystem:restore` on
/// it, and while implied group access is on every capability that
/// access hands out on it (the naming rule, see
/// [UpdateFilesystem]'s `name`): a group of its name reads it
/// again.
/// Response: [RestoreFilesystemResponse].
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

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreFilesystems",
  description = "Batch restore many archived filesystems.",
  request_body(content = BatchRestoreFilesystems),
  responses(
    (status = 200, description = "The restored filesystems", body = [FilesystemRecord]),
    (status = 403, description = "Needs filesystem:restore somewhere (ids without it, or without what the naming rule takes, are left out)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_filesystems() {}

/// Batch restore archived filesystems.
/// Response: [BatchRestoreFilesystemsResponse].
///
/// Needs `filesystem:restore` (403 when it is held nowhere). Ids
/// without it are left out, and so are those lacking what the
/// naming rule takes while implied group access is on (see
/// [RestoreFilesystem]; check the response for what actually
/// restored). Restores then apply per id
/// in order (see
/// [RestoreFilesystem]), all or nothing: any failure — an unknown
/// id, or one that is not archived — rolls back the whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreFilesystemsResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreFilesystems {
  /// The filesystem IDs
  pub ids: Vec<FilesystemId>,
}

/// Response for [BatchRestoreFilesystems].
#[typeshare]
pub type BatchRestoreFilesystemsResponse = Vec<FilesystemRecord>;
