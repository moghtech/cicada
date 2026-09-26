use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
};

/// A git host (endpoint + credential) filesystems sync from.
///
/// The provider carries what its repositories share: the base URL
/// (eg. `https://github.com`) and the access token. Filesystems
/// name the repository themselves — a filesystem's source
/// (`repo` / `git_ref` / `subpath` on its
/// [FilesystemRecord](crate::entities::filesystem::FilesystemRecord))
/// maps a repo subfolder (at a branch / tag, or the remote HEAD)
/// onto the filesystem, and Core reconciles the git tree into
/// ordinary nodes — encrypted at rest and interpolation-eligible,
/// so devices see plain files. Git is the source of truth for
/// sourced filesystems: node-tree writes are rejected
/// (filesystem-level settings stay editable), deletions in git
/// archive nodes, and no checkpoints are written (git already is
/// the history).
///
/// The credential (an https token) is optional — public
/// repositories need none — and stored either inline on the
/// database (encrypted under `encryption_key`, the default) or as
/// a file on the Core host referenced by `token_path` (allowing
/// external rotation). Inline credentials are write-only over the
/// API: records only expose `credential_set`.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemProviderRecord {
  /// The unique filesystem provider id
  pub id: FilesystemProviderId,
  /// The name of the filesystem provider. Must be unique.
  pub name: String,
  /// The kind of filesystem provider.
  /// - Git
  pub kind: FilesystemProviderKind,
  /// The base https URL repository paths are appended to,
  /// eg. `https://github.com`.
  pub endpoint: String,
  /// Seconds between automatic syncs of the filesystems sourced
  /// from this provider. 0 = manual Refresh only. At most
  /// `3153600000` (100 years).
  pub poll_interval_secs: U64,
  /// Whether an inline credential is stored (encrypted) on the
  /// database. The credential itself is write-only and never
  /// returned. When false and `token_path` is also null, the
  /// repository is accessed anonymously.
  pub credential_set: bool,
  /// The encryption key the inline credential is encrypted
  /// under. Null when the provider uses `token_path` or no
  /// credential.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Path to a file on the Core host containing the https token,
  /// read on use so it can be rotated externally. Null when an
  /// inline credential is stored (or none is needed). Only a super
  /// admin sets it.
  pub token_path: Option<String>,
  /// When the provider's sourced filesystems last synced, as
  /// ISO8601 timestamp. Drives the automatic sync schedule;
  /// per-filesystem outcomes live on the filesystem sources.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub last_sync: Option<Iso8601Timestamp>,
  /// When the filesystem provider was archived (moved to the
  /// archive by a delete), as ISO8601 timestamp. Null for active
  /// providers. Archived providers stop syncing but keep their
  /// filesystem sources until restored or permanently deleted.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

impl FilesystemProviderRecord {
  /// Strip the connection config for non-admin readers, keeping
  /// identity and status (id, name, kind, credential_set,
  /// encryption key linkage, last_sync): everything the UI needs
  /// to resolve references and render selectors. `endpoint`
  /// becomes an empty string (kept a plain String for a stable
  /// wire shape). Full records are admin-only. New fields must be
  /// classified here deliberately.
  pub fn redact_config(&mut self) {
    self.endpoint = String::new();
    self.token_path = None;
  }
}

#[typeshare(serialized_as = "string")]
#[derive(
  Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemProviderId(pub String);

crate::resource_id!(FilesystemProviderId, "fsprov");

/// The available kinds of external filesystem providers.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum FilesystemProviderKind {
  /// A Git repository fetched over https (authenticated with an
  /// optional token) or from a local path.
  Git,
}

/// The sortable [crate::api::read::ListFilesystemProviders] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum FilesystemProviderSortBy {
  /// Sort by creation time, oldest first. Default
  /// (the previous fixed ordering of this listing).
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by endpoint, A to Z.
  Endpoint,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
