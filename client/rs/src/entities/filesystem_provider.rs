use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, U64, encryption_key::EncryptionKeyId,
};

/// A source host (endpoint + credential) filesystems sync from:
/// a git host (`Git`), or another Cicada Core (`Cicada`).
///
/// The provider carries what its sources share: the base URL
/// (eg. `https://github.com`, or the remote Core's address) and the
/// credential. Filesystems name the source themselves — a
/// filesystem's source (`repo` / `git_ref` / `subpath` /
/// `source_environments` on its
/// [FilesystemRecord](crate::entities::filesystem::FilesystemRecord))
/// maps a repo subfolder (at a branch / tag, or the remote HEAD),
/// or a remote Cicada filesystem's folder, onto the filesystem, and
/// Core reconciles the source tree into ordinary nodes — encrypted
/// at rest and interpolation-eligible, so devices see plain files.
/// The source is the source of truth for sourced filesystems:
/// node-tree writes are rejected (filesystem-level settings stay
/// editable), deletions at the source archive nodes, and no
/// checkpoints are written (the source already is the history).
///
/// The credential is stored either inline on the database
/// (encrypted under `encryption_key`, the default) or as a file on
/// the Core host referenced by `token_path` (allowing external
/// rotation). Git: an https token, optional (public repositories
/// need none). Cicada: required, authenticating as a user of the
/// remote Core, either with an api key (`credential_id` = the key,
/// the credential = its secret) or with a signing key
/// (`credential_id` null, the credential = the signing key's
/// private key). Inline credentials are write-only over the API:
/// records only expose `credential_set`.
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
  /// - Cicada
  pub kind: FilesystemProviderKind,
  /// Git: the base https URL repository paths are appended to,
  /// eg. `https://github.com`. Cicada: the remote Core's address,
  /// eg. `https://cicada.example.com`.
  pub endpoint: String,
  /// Cicada providers: the remote api key (`K_…_K`); the
  /// credential then holds its secret (`S_…_S`), exchanged for
  /// short-lived api tokens. Null on a Cicada provider = the
  /// credential is the private key of a signing key of the remote
  /// user, and every request is signed, or (with `jwt_path`) the
  /// workload identity token is exchanged at the remote. Always
  /// null for Git.
  pub credential_id: Option<String>,
  /// Seconds between automatic syncs of the filesystems sourced
  /// from this provider. 0 = manual Refresh only. At most
  /// `3153600000` (100 years).
  pub poll_interval_secs: U64,
  /// Whether an inline credential is stored (encrypted) on the
  /// database. The credential itself is write-only and never
  /// returned. When false and `token_path` and `jwt_path` are also
  /// null, the repository is accessed anonymously (Git only: Cicada
  /// providers always hold a credential or a workload identity).
  pub credential_set: bool,
  /// The encryption key the inline credential is encrypted
  /// under. Null when the provider uses `token_path` or no
  /// credential.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Path to a file on the Core host containing the credential
  /// (Git: the https token; Cicada: the api secret or the signing
  /// key's private key), read on use so it can be rotated
  /// externally. Null when an inline credential is stored (or none
  /// is needed). Only a super admin sets it.
  pub token_path: Option<String>,
  /// Cicada providers: the workload identity token file on the
  /// Core host, a JWT the platform issues and rotates (a projected
  /// Kubernetes service account token), read on use and exchanged
  /// at the remote Core's `/auth/token`, where a trusted issuer
  /// rule names the workload user. The provider then holds no
  /// credential. Only a super admin sets it, like `token_path`.
  pub jwt_path: Option<String>,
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
    self.credential_id = None;
    self.token_path = None;
    self.jwt_path = None;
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
  /// A filesystem on another Cicada Core, read over its API as a
  /// user of that Core (authenticated with an api key or a signing
  /// key).
  Cicada,
}

/// The sortable [crate::api::read::ListFilesystemProviders] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum FilesystemProviderSortBy {
  /// Sort by creation time, oldest first. Default.
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by kind (Cicada / Git).
  Kind,
  /// Sort by endpoint, A to Z.
  Endpoint,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
