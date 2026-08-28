use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
  filesystem::FilesystemId,
};

/// An external source (a Git repository) populating whole
/// filesystems by materialized sync.
///
/// A provider claims one or more filesystems; each claim maps a
/// repo subfolder (at a branch / tag, or the remote HEAD) onto
/// one filesystem, and Core reconciles the git tree into ordinary
/// nodes — encrypted at rest and interpolation-eligible, so
/// devices see plain files. Git is the source of truth: node-tree
/// writes on claimed filesystems are rejected (filesystem-level
/// settings stay editable), deletions in git archive nodes, and
/// no checkpoints are written (git already is the history). A
/// filesystem can be claimed by at most one provider.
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
  /// The https clone URL,
  /// eg. `https://github.com/org/configs.git`.
  pub endpoint: String,
  /// The default branch / tag claims sync from.
  /// Null = the remote HEAD.
  pub git_ref: Option<String>,
  /// Seconds between automatic syncs. 0 = manual Refresh only.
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
  /// inline credential is stored (or none is needed).
  pub token_path: Option<String>,
  /// The filesystems this provider populates, each from its own
  /// repo subfolder.
  pub filesystems: Vec<FilesystemClaim>,
  /// When the repository was last fetched successfully, as
  /// ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub last_fetch: Option<Iso8601Timestamp>,
  /// The error of the last sync attempt, when it failed before
  /// reaching the claims (unreachable remote, bad credentials).
  /// Per-claim failures live on the claims instead.
  pub last_error: Option<String>,
  /// When the filesystem provider was archived (moved to the
  /// archive by a delete), as ISO8601 timestamp. Null for active
  /// providers. Archived providers stop syncing but keep their
  /// filesystem claims until restored or permanently deleted.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// One filesystem a provider populates: the repo subfolder it
/// materializes, an optional ref override, and its sync status.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemClaim {
  /// The claimed filesystem.
  pub filesystem: FilesystemId,
  /// The repo subfolder this filesystem materializes.
  /// Empty = the repo root.
  #[serde(default)]
  pub subpath: String,
  /// Branch / tag override for this claim.
  /// Null = the provider's `git_ref`.
  pub git_ref: Option<String>,
  /// The commit of the last successful sync.
  /// Read-only: ignored on writes.
  #[serde(default)]
  pub synced_commit: Option<String>,
  /// When this claim last synced successfully, as ISO8601
  /// timestamp. Read-only: ignored on writes.
  #[serde(default)]
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub last_sync: Option<Iso8601Timestamp>,
  /// The error of this claim's last sync attempt (missing
  /// subpath, unknown ref, archived filesystem). Read-only:
  /// ignored on writes.
  #[serde(default)]
  pub last_error: Option<String>,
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
