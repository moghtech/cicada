use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  CheckpointingMode, InterpolationMode, Iso8601Timestamp, U64,
  capability::Capability, encryption_key::EncryptionKeyId,
  provider::ProviderId,
};

/// A filesystem, optionally populated from an external source:
/// `provider` + `repo` (with optional `git_ref` / `subpath` /
/// `source_environments`) point at a git repository or a remote
/// Cicada filesystem on a provider, materialized by sync
/// (see
/// [crate::entities::provider::ProviderRecord]).
///
/// While `provider` is set, the source is the source of truth:
/// node-tree writes are rejected (filesystem-level settings stay
/// editable), deletions at the source archive nodes, and no
/// checkpoints are written (the source already is the history).
/// Clearing the source releases the filesystem back to an ordinary
/// hand-managed one with its current content.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemRecord {
  /// The unique filesystem id
  pub id: FilesystemId,
  /// The name of the filesystem. Must be unique.
  pub name: String,
  /// The default checkpointing mode for the filesystem
  pub checkpointing: CheckpointingMode,
  /// How many unnamed checkpoints each file of the filesystem keeps
  /// where neither the file nor a folder above it sets a value (see
  /// [crate::entities::node::NodeListItem::checkpoint_retention]).
  /// Null takes Cicada's `default_checkpoint_retention`. `0` keeps
  /// every checkpoint. A filesystem with a source writes no
  /// checkpoints: the value applies after its source is cleared.
  #[serde(default)]
  pub checkpoint_retention: Option<u32>,
  /// The default interpolation mode for the filesystem
  pub interpolation: InterpolationMode,
  /// The filesystem-wide encryption key: every file on the
  /// filesystem encrypts under this key. Resolved to the global
  /// default at creation when not chosen. Changing it (via
  /// UpdateFilesystem) rotates every node on the filesystem onto
  /// the new key; `unrotated_nodes` tracks stragglers.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The name of `encryption_key`, null without one. Derived,
  /// read-only, following renames.
  #[serde(default)]
  pub encryption_key_name: Option<String>,
  /// The number of nodes (archived included) whose data is still
  /// encrypted under a key other than `encryption_key`. Nonzero
  /// marks an unhealthy filesystem: an unfinished / failed key
  /// rotation, resolved by saving the filesystem's encryption key
  /// again. Derived, read-only; queries that skip the computation
  /// yield 0.
  #[serde(default)]
  pub unrotated_nodes: U64,
  /// The capabilities the requesting client holds on the
  /// filesystem: on its files, its checkpoints and itself (by
  /// policy, in a group of the filesystem's name, or admin), in
  /// catalog order. While `provider` is set, the node tree still
  /// refuses writes (the source is the source of truth). Derived per
  /// client, read-only.
  #[serde(default)]
  pub capabilities: Vec<Capability>,
  /// The provider this filesystem sources its content
  /// from — the provider carries the endpoint and credential.
  /// Null = a hand-managed (local) filesystem; set together with
  /// `repo`.
  pub provider: Option<ProviderId>,
  /// The name of `provider`, null without one. Derived, read-only,
  /// following renames.
  #[serde(default)]
  pub provider_name: Option<String>,
  /// The source on the provider. Git: the repository path,
  /// appended to the provider's endpoint to form the clone URL,
  /// eg. `org/configs` on `https://github.com`. Cicada: the remote
  /// filesystem, by id (`fs_…`, recommended: survives renames) or
  /// name. Set together with `provider`.
  pub repo: Option<String>,
  /// The full URL of the source (the provider's endpoint joined
  /// with `repo`), eg. `https://github.com/org/configs`, or the
  /// remote Cicada filesystem's page. Derived, read-only; null for
  /// local filesystems.
  pub link: Option<String>,
  /// Git: the branch / tag synced from. Null = the remote HEAD.
  /// Always null for Cicada sources.
  pub git_ref: Option<String>,
  /// The source subfolder this filesystem materializes
  /// (empty = the source root) — or a single file, which becomes
  /// the only file at the filesystem root.
  #[serde(default)]
  pub subpath: String,
  /// Cicada sources only: the remote environments (ids `env_…` or
  /// paths, in order, later wins) the remote Core renders the files
  /// with. Empty = raw: files sync as stored templates and
  /// interpolate locally like any file. Rendered files hold the
  /// resolved remote secrets (anyone who can read this filesystem
  /// can read them) and never interpolate locally (their
  /// interpolation mode is `Disabled`).
  #[serde(default)]
  pub source_environments: Vec<String>,
  /// The last successful sync. Git: the commit. Cicada: an opaque
  /// sync stamp (tree digest and remote filesystem id, plus the
  /// remote environments' fingerprint for rendered contents).
  /// While a sync writes, and after one that failed part-way, a
  /// placeholder matching no commit or stamp (git: the all-zero
  /// id), so the next sync reconciles in full. Read-only sync
  /// status.
  pub synced_commit: Option<String>,
  /// When this filesystem last synced successfully, as ISO8601
  /// timestamp. Read-only sync status.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub last_sync: Option<Iso8601Timestamp>,
  /// The error of the last sync attempt (unreachable remote, bad
  /// credentials, missing subpath, unknown ref). Read-only sync
  /// status.
  pub last_error: Option<String>,
  /// When the filesystem was archived (moved to the archive by a
  /// delete), as ISO8601 timestamp. Null for active filesystems.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// An archived filesystem in the archive listing, with counts of
/// the nodes on it. Unlike node archive counts, these cover all
/// nodes on the filesystem (archived or not): all of them come back
/// on restore, and all of them are deleted on a permanent delete.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ArchivedFilesystemListItem {
  /// The archived filesystem.
  pub filesystem: FilesystemRecord,
  /// Folders on the filesystem.
  pub folders: U64,
  /// Files on the filesystem.
  pub files: U64,
}

/// The sortable [crate::api::read::ListFilesystems] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum FilesystemSortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by source repository, A to Z with local (sourceless)
  /// filesystems last.
  Repo,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}

#[typeshare(serialized_as = "string")]
#[derive(
  Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FilesystemId(pub String);

crate::resource_id!(FilesystemId, "fs");
