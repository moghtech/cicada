//! Materialized sync for sourced filesystems: fetch the source
//! trees of a provider, diff each source's subtree against its
//! filesystem's nodes, and apply through the ordinary query layer —
//! created / updated files are envelope encrypted like any other
//! node, and removals archive (never purge), so a bad push is
//! recoverable. No checkpoints are written: the source already is
//! the history.
//!
//! A provider is the host (endpoint + credential); the sources
//! come from the filesystems pointing at it. Each provider kind
//! fetches its source trees in its own module — [git] repositories,
//! filesystems on another [cicada] Core — and hands them to the
//! engine here: the plan ([reconcile]) and its application
//! ([apply_tree]), reading file contents through [Contents]. Syncs
//! run from the poll loop ([poll_loop]), from Refresh requests and
//! after source-changing writes; a per-provider mutex keeps them
//! from overlapping.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::http::StatusCode;
use cicada_client::entities::{
  encryption_key::EncryptionKeyId,
  filesystem::{FilesystemId, FilesystemRecord},
  filesystem_provider::{
    FilesystemProviderId, FilesystemProviderKind,
    FilesystemProviderRecord,
  },
  node::{NodeId, NodeKind, NodeListItem},
  typeid::ResourceId as _,
};
use dashmap::DashMap;
use mogh_encryption::Zeroizing;
use mogh_error::AddStatusCodeError;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::SecretString;

use crate::{
  clients::ProviderCredential,
  db::{
    query::{
      self,
      credential::ProviderTable,
      filesystem_source::Source,
      node::{CreateNodeData, NewNode, NewNodeParent, SyncDataWrite},
    },
    sql::new_id,
  },
  encryption::{
    encrypt_data, provider_credential, usable_encryption_key,
  },
};

pub mod cicada;
pub mod git;
// Also the folder sync's (api::write SyncFilesystemFiles) diff.
pub(crate) mod reconcile;

use reconcile::{SyncFile, SyncPlan};

/// Reject node-tree mutations on a filesystem populated from a
/// source — the source is the source of truth. Filesystem level
/// settings stay editable, as do per-node checkpointing modes,
/// key rotations and (git sources only: a Cicada source sets them)
/// per-node interpolation modes. The reconciler itself writes
/// through the query layer, underneath this guard.
pub async fn ensure_filesystem_not_managed(
  filesystem: &FilesystemId,
) -> mogh_error::Result<()> {
  if let Some((_, name, _)) =
    query::filesystem_source::source_provider(filesystem).await?
  {
    return Err(
      anyhow!(
        "Filesystem is sourced from filesystem provider '{name}'. \
        Its files change through the source, not the API."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// How often the poll loop looks for providers whose interval has
/// elapsed.
const POLL_TICK: Duration = Duration::from_secs(30);

/// One sync at a time per provider: Refresh, the poll loop, and
/// source-mutating writes serialize instead of racing. A lock of
/// the process: one Core serves a database (decision D11; several
/// would each sync every due provider at once). Entries are never
/// evicted — one `Arc<Mutex>` per provider ever synced is
/// negligible, and eviction would race lock acquisition.
pub fn sync_lock(provider_id: &str) -> Arc<tokio::sync::Mutex<()>> {
  static LOCKS: OnceLock<
    DashMap<String, Arc<tokio::sync::Mutex<()>>>,
  > = OnceLock::new();
  LOCKS
    .get_or_init(Default::default)
    .entry(provider_id.to_string())
    .or_default()
    .clone()
}

/// The [sync_lock]s of several providers, each taken once, in id
/// order: a request naming a provider twice cannot wait on itself,
/// and requests over the same providers queue up instead of
/// deadlocking.
pub async fn sync_locks<'a>(
  provider_ids: impl IntoIterator<Item = &'a str>,
) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
  let mut ids = provider_ids.into_iter().collect::<Vec<_>>();
  ids.sort_unstable();
  ids.dedup();
  let mut guards = Vec::with_capacity(ids.len());
  for id in ids {
    guards.push(sync_lock(id).lock_owned().await);
  }
  guards
}

/// The [sync_lock]s a key-wide rotation off one of `keys` holds:
/// those of the providers sourcing a filesystem on a key or holding
/// nodes under one ([source_providers_of_keys]), re-read inside the
/// locks until no other provider joined (a source set meanwhile on
/// such a filesystem). A sync writes its files under the keys it
/// read when it started, so one running beside the rotation would
/// put the files it writes afterwards back on the old key; held, the
/// rotation waits for a sync in flight and then moves what it
/// wrote, and a later sync reads the new keys.
///
/// [source_providers_of_keys]: query::filesystem_source::source_providers_of_keys
pub async fn key_sync_guard(
  keys: &[EncryptionKeyId],
) -> mogh_error::Result<Vec<tokio::sync::OwnedMutexGuard<()>>> {
  loop {
    let providers =
      query::filesystem_source::source_providers_of_keys(keys)
        .await?;
    let guards = sync_locks(
      providers.iter().map(|provider| provider.0.as_str()),
    )
    .await;
    let now =
      query::filesystem_source::source_providers_of_keys(keys)
        .await?;
    if now.iter().all(|provider| providers.contains(provider)) {
      return Ok(guards);
    }
  }
}

/// The provider's credential source (git: the https token, or a
/// GitHub App's private key; Cicada: the api secret or signing key,
/// or the workload identity token): the inline credential,
/// decrypted under the key it rests under now
/// ([provider_credential]: 409 while that key awaits
/// initialization), the token file, the workload identity token
/// file, or None (anonymous git).
pub async fn resolve_credential(
  provider: &FilesystemProviderRecord,
) -> mogh_error::Result<Option<ProviderCredential>> {
  if provider.credential_set {
    let token = provider_credential(
      ProviderTable::Filesystem,
      &provider.id,
    )
    .await
    .map_err(|e| {
      e.error
        .context(
          "Failed to read the filesystem provider's credential",
        )
        .status_code(e.status)
    })?
    .context(
      "Filesystem provider inline credential missing from database",
    )?;
    return Ok(Some(ProviderCredential::Inline(SecretString::from(
      token.trim().to_string(),
    ))));
  }
  if let Some(jwt_path) = &provider.jwt_path {
    return Ok(Some(ProviderCredential::Jwt(jwt_path.clone())));
  }
  Ok(provider.token_path.clone().map(ProviderCredential::File))
}

/// What git authenticates with at the provider's endpoint: the
/// credential's value, sent as the basic-auth password. A workload
/// identity token is no git credential (only a Cicada provider logs
/// in with one, and the write api refuses it on git providers).
pub async fn git_token(
  provider: &FilesystemProviderRecord,
  credential: Option<ProviderCredential>,
) -> mogh_error::Result<Option<SecretString>> {
  let Some(credential) = credential else {
    return Ok(None);
  };
  if credential.is_jwt() {
    return Err(
      anyhow!(
        "Filesystem provider '{}' holds a workload identity token, \
        which only a Cicada provider logs in with",
        provider.name
      )
      .into(),
    );
  }
  credential
    .value()
    .await
    .map(Some)
    .map_err(mogh_error::Error::from)
}

/// Whether a synced entry's name may become a node as it is: the
/// name the API would store (`validate_name`, trimmed, at most 255
/// bytes) is the name itself. Any other name could never be created
/// through the API, fail the node insert, or be held under another
/// name, so the source walks skip it.
pub(crate) fn valid_node_name(name: &str) -> bool {
  crate::names::validate_name("node", name).ok().as_deref()
    == Some(name)
}

/// Path-component rule shared by git repos and every kind's
/// subpaths: `.` / `..` components could escape a `file://`
/// endpoint's base directory, and empty components collapse in
/// URLs.
fn ensure_plain_components(
  value: &str,
  what: &str,
) -> mogh_error::Result<()> {
  if value
    .split('/')
    .any(|c| c.is_empty() || c == "." || c == "..")
  {
    return Err(
      anyhow!(
        "Invalid {what} '{value}': no empty, '.' or '..' components"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Normalize and validate a source subpath — a subfolder or a
/// single file: trimmed of surrounding whitespace / slashes
/// (empty = the source root), plain components.
pub fn validate_subpath(subpath: &str) -> mogh_error::Result<String> {
  let subpath = subpath.trim().trim_matches('/').to_string();
  if !subpath.is_empty() {
    ensure_plain_components(&subpath, "subpath")?;
  }
  Ok(subpath)
}

/// Sync every filesystem sourced from the provider. Failures are
/// recorded on the source statuses and summarized in the returned
/// error; the provider's `last_sync` is stamped either way, so a
/// failing remote retries at the poll interval.
///
/// The provider record and its sources are (re)read inside the
/// per-provider lock: a sync queued behind an update / purge must
/// see the new state, never a stale snapshot. A provider that was
/// purged or archived while waiting is a no-op.
pub async fn sync_provider(
  provider_id: &FilesystemProviderId,
) -> mogh_error::Result<()> {
  let guard = sync_lock(&provider_id.0).lock_owned().await;
  sync_provider_locked(provider_id, guard).await
}

/// [sync_provider] with the provider's sync lock already held: the
/// poll loop takes it with `try_lock` so a provider still syncing
/// is skipped rather than queued.
async fn sync_provider_locked(
  provider_id: &FilesystemProviderId,
  _guard: tokio::sync::OwnedMutexGuard<()>,
) -> mogh_error::Result<()> {
  let provider =
    match query::filesystem_provider::get_filesystem_provider(
      &provider_id.0,
    )
    .await
    {
      Ok(provider) => provider,
      // Purged while waiting for the lock. Only NOT_FOUND means
      // that: a transient database error must surface, not report
      // a successful sync that never ran.
      Err(e) if e.status == StatusCode::NOT_FOUND => return Ok(()),
      Err(e) => return Err(e),
    };
  if provider.archived.is_some() {
    return Ok(());
  }
  let sources =
    query::filesystem_source::list_provider_sources(&provider.id)
      .await?;

  let outcome = fetch_and_sync(&provider, &sources).await;
  query::filesystem_provider::mark_synced(&provider.id).await?;
  if let Err(e) = &outcome {
    warn!(
      "Filesystem provider '{}' sync failed | {:#}",
      provider.name, e.error
    );
  }
  outcome
}

/// Sync one filesystem from its source now (used by Refresh and
/// after source-changing filesystem writes). Errors if the
/// filesystem has no source or its provider is archived.
pub async fn sync_filesystem(
  filesystem: &FilesystemId,
) -> mogh_error::Result<()> {
  let no_source = || {
    anyhow!("Filesystem has no source to sync from")
      .status_code(StatusCode::BAD_REQUEST)
  };
  loop {
    let source = query::filesystem_source::get_source(filesystem)
      .await?
      .ok_or_else(no_source)?;
    let lock = sync_lock(&source.provider.0);
    let _guard = lock.lock().await;
    // Re-read inside the lock; if the source moved to another
    // provider while waiting, take that provider's lock instead.
    let current = query::filesystem_source::get_source(filesystem)
      .await?
      .ok_or_else(no_source)?;
    if current.provider.0 != source.provider.0 {
      continue;
    }
    let provider =
      query::filesystem_provider::get_filesystem_provider(
        &current.provider.0,
      )
      .await?;
    if provider.archived.is_some() {
      return Err(
        anyhow!(
          "Filesystem provider '{}' is archived. \
          Restore it to resume syncing.",
          provider.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let outcome = fetch_and_sync(&provider, &[current]).await;
    if let Err(e) = &outcome {
      warn!(
        "Filesystem '{}' sync failed | {:#}",
        filesystem.0, e.error
      );
    }
    return outcome;
  }
}

/// Sync the provider's sources through its kind's module: each
/// groups them by repo (remote filesystem), fetches each once and
/// reconciles every source against it. Per-source outcomes land on
/// the source statuses (a repo-level fetch failure stamps each of
/// its sources); the returned error carries the single failure's
/// message, or a summary when several failed.
async fn fetch_and_sync(
  provider: &FilesystemProviderRecord,
  sources: &[Source],
) -> mogh_error::Result<()> {
  if sources.is_empty() {
    return Ok(());
  }

  // A credential problem fails every source the same way.
  let fail_all = |e: mogh_error::Error| async move {
    let message = format!("{:#}", e.error);
    for source in sources {
      fail_source(provider, source, &message).await?;
    }
    Err(e)
  };
  let credential = match resolve_credential(provider).await {
    Ok(credential) => credential,
    Err(e) => return fail_all(e).await,
  };

  let failures = match provider.kind {
    FilesystemProviderKind::Git => {
      let token = match git_token(provider, credential).await {
        Ok(token) => token,
        Err(e) => return fail_all(e).await,
      };
      git::sync_sources(provider, token, sources).await?
    }
    FilesystemProviderKind::Cicada => {
      cicada::sync_sources(provider, credential, sources).await?
    }
  };

  match failures.len() {
    0 => Ok(()),
    1 => Err(anyhow!("{}", source_error(&failures[0])).into()),
    failed => Err(
      anyhow!(
        "{failed} of {} filesystem(s) failed to sync; \
        see the source statuses",
        sources.len()
      )
      .into(),
    ),
  }
}

/// How much of a source's sync error is kept: it is stored in
/// `filesystems.last_error` (served on every filesystem record, and
/// rewritten on every poll while the failure lasts), logged, and
/// returned by the request that synced. Errors naming files are
/// bounded where they are built (`cicada::failed_files`); this caps
/// every error, whatever it carries.
const MAX_SOURCE_ERROR_BYTES: usize = 4096;

/// A sync error as it is kept, see [MAX_SOURCE_ERROR_BYTES].
fn source_error(message: &str) -> String {
  crate::clients::truncate(
    message.to_string(),
    MAX_SOURCE_ERROR_BYTES,
  )
}

/// Record (and log) one source's sync failure, capped
/// ([source_error]).
async fn fail_source(
  provider: &FilesystemProviderRecord,
  source: &Source,
  message: &str,
) -> mogh_error::Result<()> {
  let message = source_error(message);
  warn!(
    "Filesystem provider '{}' failed to sync filesystem '{}' \
    | {message}",
    provider.name, source.filesystem.0
  );
  query::filesystem_source::update_source_status(
    source,
    Err(&message),
  )
  .await
}

/// The key a sync writes the filesystem's files under: the
/// filesystem-wide key. A keyless filesystem (created before any
/// key existed) is pinned to the default key first, like the api's
/// first file write pins it (`filesystem_write_key`): without the
/// pin its synced files each named some key, but never "the
/// filesystem's", and its `unrotated_nodes` never reached 0.
pub(crate) async fn sync_write_key(
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<EncryptionKeyId> {
  if let Some(id) = &filesystem.encryption_key {
    return Ok(id.clone());
  }
  let default =
    query::encryption_key::default_encryption_key().await?.id;
  query::filesystem::pin_encryption_key(&filesystem.id, &default)
    .await
}

/// Where a sync reads the content of the files it writes: each
/// provider kind's own source.
pub(crate) enum Contents<'a> {
  /// A git repository's blobs, see [git::GitContents].
  Git(git::GitContents<'a>),
  /// A remote Cicada Core's nodes, see [cicada::CicadaContents].
  Cicada(cicada::CicadaContents<'a>),
}

/// A file's fetched content, and the marker it is stored under.
pub(crate) struct Fetched {
  pub data: Zeroizing<String>,
  pub marker: String,
}

impl Contents<'_> {
  /// The content to write for the file. None skips it (git: a
  /// non-UTF-8 or oversized blob; Cicada: an oversized file): a
  /// create is left out, an update keeps the previous content.
  async fn fetch(
    &mut self,
    file: &SyncFile,
  ) -> mogh_error::Result<Option<Fetched>> {
    match self {
      Contents::Git(contents) => contents.fetch(file).await,
      Contents::Cicada(contents) => contents.fetch(file).await,
    }
  }

  /// Checks and prefetches before the plan writes anything.
  async fn before_writes(
    &mut self,
    plan: &SyncPlan,
  ) -> mogh_error::Result<()> {
    match self {
      Contents::Git(contents) => contents.before_writes().await,
      Contents::Cicada(contents) => {
        contents.before_writes(plan).await
      }
    }
  }

  /// Whether a file's failed fetch is recorded and skipped (the
  /// others still apply) rather than failing the sync.
  fn isolates_failures(&self) -> bool {
    matches!(self, Contents::Cicada(_))
  }
}

/// What a sync loads before it plans: the key the files encrypt
/// under (checked usable, so an unusable key fails the source
/// before any changes) and the filesystem's current nodes.
pub(crate) struct Prepared {
  encryption_key: EncryptionKeyId,
  nodes: Vec<NodeListItem>,
}

pub(crate) async fn prepare(
  source: &Source,
) -> mogh_error::Result<Prepared> {
  // Excludes archived filesystems: the provider sync never lists
  // them, and an explicit refresh of one surfaces a source error.
  let filesystem =
    query::filesystem::get_filesystem(source.filesystem.0.clone())
      .await
      .map_err(|e| {
        e.error
          .context("Filesystem is archived or no longer exists")
      })?;
  let encryption_key = sync_write_key(&filesystem).await?;
  usable_encryption_key(&encryption_key.0).await?;
  let nodes =
    query::node::list_filesystem_nodes(&source.filesystem).await?;
  Ok(Prepared {
    encryption_key,
    nodes,
  })
}

/// Reconcile the filesystem's nodes (as [prepare]d) against the
/// desired tree, written in chunks of a transaction each
/// ([SYNC_CHUNK_NODES]). Returns the files whose content could not
/// be fetched (Cicada: each skipped, keeping its previous content,
/// while the others apply); git fails the sync instead, keeping
/// what it wrote before.
pub(crate) async fn apply_tree(
  source: &Source,
  prepared: Prepared,
  desired: Vec<SyncFile>,
  contents: &mut Contents<'_>,
) -> mogh_error::Result<Vec<String>> {
  let filesystem_id = &source.filesystem;
  let Prepared {
    encryption_key,
    nodes,
  } = prepared;
  // A partially rotated filesystem key survives content updates:
  // each updated file re-encrypts under its own current key, and
  // the filesystem-wide rotation converges the stragglers.
  let key_by_node: HashMap<String, EncryptionKeyId> = nodes
    .iter()
    .filter_map(|node| {
      node
        .encryption_key
        .clone()
        .map(|key| (node.id.0.clone(), key))
    })
    .collect();
  let actual = reconcile::paths_by_node(&nodes);
  let plan = reconcile::plan(&actual, &desired)
    .map_err(mogh_error::Error::from)?;
  if plan.is_empty() {
    return Ok(Vec::new());
  }
  contents.before_writes(&plan).await?;
  let mut failures = Vec::new();
  let SyncPlan {
    archive,
    create_folders,
    create_files,
    update_files,
    update_meta,
  } = plan;

  // Archives first (freeing conflicting names), then folders
  // shallow-first, then files, each in chunks ([SYNC_CHUNK_NODES]).
  for chunk in archive.chunks(SYNC_CHUNK_NODES) {
    // Archive only: removals stay recoverable even when another
    // request archived a node since the listing.
    query::node::archive_nodes(chunk.to_vec(), filesystem_id).await?;
  }

  let mut creates =
    CreateBatch::new(filesystem_id, 1, surviving_folders(&actual));
  let queued = async {
    for path in create_folders {
      creates.folder(path).await?;
    }
    for file in create_files {
      // Read the content before creating the node: non-UTF-8 (or
      // oversized) files are skipped entirely.
      let fetched = match contents.fetch(&file).await {
        Ok(Some(fetched)) => fetched,
        Ok(None) => continue,
        Err(e) if contents.isolates_failures() => {
          failures.push(format!("'{}': {:#}", file.path, e.error));
          continue;
        }
        Err(e) => return Err(e),
      };
      // Encrypted before the row exists (the id is its associated
      // data) and inserted with it, so no reader ever sees the file
      // without its contents.
      let id = NodeId::from_u128(new_id().as_u128());
      let data = encrypt_data(
        &encryption_key.0,
        fetched.data.as_bytes(),
        &id.0,
      )
      .await?;
      creates
        .file(
          file.path,
          file.perm,
          file.interpolation,
          CreateNodeData {
            id,
            encryption_key: encryption_key.clone(),
            data,
            size: fetched.data.len() as u64,
            checkpoint: None,
            synced_oid: Some(fetched.marker),
          },
        )
        .await?;
    }
    Ok::<_, mogh_error::Error>(())
  }
  .await;
  // Whatever stopped the queue, what it queued before is written:
  // git fails the sync on the first file it cannot read, keeping
  // the files before it (the placeholder stamp keeps the sync from
  // being skipped later).
  let flushed = creates.flush().await;
  queued?;
  flushed?;

  let mut writes = Vec::new();
  let mut bytes = 0;
  let queued = async {
    for (id, file) in update_files {
      let fetched = match contents.fetch(&file).await {
        Ok(Some(fetched)) => fetched,
        // Became non-UTF-8 / oversized: keep the previous contents.
        Ok(None) => continue,
        Err(e) if contents.isolates_failures() => {
          failures.push(format!("'{}': {:#}", file.path, e.error));
          continue;
        }
        Err(e) => return Err(e),
      };
      let node_key =
        key_by_node.get(&id.0).unwrap_or(&encryption_key).clone();
      let data =
        encrypt_data(&node_key.0, fetched.data.as_bytes(), &id.0)
          .await?;
      let size = fetched.data.len() as u64;
      writes.push(SyncDataWrite {
        id,
        encryption_key: node_key,
        data,
        size,
        synced_oid: fetched.marker,
        perm: file.perm,
        interpolation: file.interpolation,
      });
      bytes += size;
      if writes.len() >= SYNC_CHUNK_NODES || bytes >= SYNC_CHUNK_BYTES
      {
        bytes = 0;
        query::node::update_nodes_from_sync(
          filesystem_id,
          std::mem::take(&mut writes),
        )
        .await?;
      }
    }
    Ok::<_, mogh_error::Error>(())
  }
  .await;
  let flushed =
    query::node::update_nodes_from_sync(filesystem_id, writes).await;
  queued?;
  flushed?;

  for chunk in update_meta.chunks(SYNC_CHUNK_NODES) {
    query::node::update_nodes_meta_from_sync(
      crate::db::pool(),
      filesystem_id,
      chunk
        .iter()
        .map(|(id, file)| (id.clone(), file.perm, file.interpolation))
        .collect(),
    )
    .await?;
  }

  crate::ws::events::publish(
    cicada_client::api::ws::ChangeEvent::FilesystemChanged {
      id: filesystem_id.clone(),
    },
  );

  Ok(failures)
}

/// How many nodes one transaction of a sync writes at most (the
/// provider syncs and the folder sync, SyncFilesystemFiles): their
/// creates, archives and writes go in chunks of this many, instead
/// of a transaction per node.
pub(crate) const SYNC_CHUNK_NODES: usize = 256;

/// How many bytes of file contents a chunk of creates or writes
/// holds at most before it is written, whatever its node count
/// ([SYNC_CHUNK_NODES]): a sync keeps one chunk in memory. A file
/// larger than this goes alone.
pub(crate) const SYNC_CHUNK_BYTES: u64 = 8 * 1024 * 1024;

/// The surviving folders of a sync's listing (path -> inode): where
/// the paths it creates resolve their parents.
pub(crate) fn surviving_folders(
  actual: &HashMap<String, reconcile::ActualNode>,
) -> HashMap<String, u64> {
  actual
    .iter()
    .filter(|(_, node)| matches!(node.kind, NodeKind::Folder))
    .map(|(path, node)| (path.clone(), node.inode))
    .collect()
}

/// A node a [CreateBatch] wrote.
pub(crate) struct CreatedNode {
  /// Its path, as queued.
  pub path: String,
  pub id: NodeId,
  /// A file, rather than a folder.
  pub file: bool,
}

/// The creates of a sync, queued shallow-first and written a chunk
/// at a time ([query::node::create_nodes], see [SYNC_CHUNK_NODES]):
/// a queued path finds its parent among the folders that exist or
/// were queued before it.
pub(crate) struct CreateBatch<'a> {
  filesystem: &'a FilesystemId,
  /// The parent of a top-level path: the root (1), or the folder
  /// sync's target folder.
  base: u64,
  /// Folder path -> inode, of the folders that exist.
  folders: HashMap<String, u64>,
  /// The queued nodes, by path.
  queued: Vec<(String, NewNode)>,
  /// Queued folder path -> its position in `queued`.
  queued_folders: HashMap<String, usize>,
  queued_bytes: u64,
}

impl<'a> CreateBatch<'a> {
  pub(crate) fn new(
    filesystem: &'a FilesystemId,
    base: u64,
    folders: HashMap<String, u64>,
  ) -> CreateBatch<'a> {
    CreateBatch {
      filesystem,
      base,
      folders,
      queued: Vec::new(),
      queued_folders: HashMap::new(),
      queued_bytes: 0,
    }
  }

  fn parent_of(
    &self,
    path: &str,
  ) -> mogh_error::Result<NewNodeParent> {
    let Some((parent, _)) = path.rsplit_once('/') else {
      return Ok(NewNodeParent::Inode(self.base));
    };
    if let Some(position) = self.queued_folders.get(parent) {
      return Ok(NewNodeParent::Batch(*position));
    }
    self
      .folders
      .get(parent)
      .copied()
      .map(NewNodeParent::Inode)
      .with_context(|| {
        format!("Missing synced parent folder '{parent}'")
      })
      .map_err(Into::into)
  }

  /// Queue a folder. Returns what a chunk written on the way
  /// created ([CreateBatch::flush]).
  pub(crate) async fn folder(
    &mut self,
    path: String,
  ) -> mogh_error::Result<Vec<CreatedNode>> {
    let parent = self.parent_of(&path)?;
    self.queued_folders.insert(path.clone(), self.queued.len());
    let name = path.rsplit('/').next().unwrap_or(&path).to_string();
    self.queued.push((
      path,
      NewNode {
        parent,
        name,
        perm: None,
        interpolation: None,
        file: None,
      },
    ));
    self.flush_if_full().await
  }

  /// Queue a file with its contents. Returns what a chunk written
  /// on the way created ([CreateBatch::flush]).
  pub(crate) async fn file(
    &mut self,
    path: String,
    perm: Option<u16>,
    interpolation: Option<cicada_client::entities::InterpolationMode>,
    data: CreateNodeData,
  ) -> mogh_error::Result<Vec<CreatedNode>> {
    let parent = self.parent_of(&path)?;
    let name = path.rsplit('/').next().unwrap_or(&path).to_string();
    self.queued_bytes += data.size;
    self.queued.push((
      path,
      NewNode {
        parent,
        name,
        perm,
        interpolation,
        file: Some(data),
      },
    ));
    self.flush_if_full().await
  }

  async fn flush_if_full(
    &mut self,
  ) -> mogh_error::Result<Vec<CreatedNode>> {
    if self.queued.len() >= SYNC_CHUNK_NODES
      || self.queued_bytes >= SYNC_CHUNK_BYTES
    {
      self.flush().await
    } else {
      Ok(Vec::new())
    }
  }

  /// Write the queued nodes, in one transaction: what they created.
  /// A failed chunk is dropped (its transaction rolled back).
  pub(crate) async fn flush(
    &mut self,
  ) -> mogh_error::Result<Vec<CreatedNode>> {
    if self.queued.is_empty() {
      return Ok(Vec::new());
    }
    self.queued_folders.clear();
    self.queued_bytes = 0;
    let (paths, nodes): (Vec<_>, Vec<_>) =
      std::mem::take(&mut self.queued).into_iter().unzip();
    let files = nodes
      .iter()
      .map(|node| node.file.is_some())
      .collect::<Vec<_>>();
    let created =
      query::node::create_nodes(self.filesystem, nodes).await?;
    let mut nodes = Vec::with_capacity(created.len());
    for ((path, file), (id, inode)) in
      paths.into_iter().zip(files).zip(created)
    {
      if !file {
        self.folders.insert(path.clone(), inode);
      }
      nodes.push(CreatedNode { path, id, file });
    }
    Ok(nodes)
  }
}

/// The background sync loop: every tick, sync the providers whose
/// poll interval has elapsed. Spawned once at Core startup. The
/// tick also drops the expired entries of the secret provider
/// cache ([ProviderCache::evict_expired]), so fetched values never
/// stay resident more than a tick past their TTL.
///
/// [ProviderCache::evict_expired]: crate::secret_providers::ProviderCache::evict_expired
pub async fn poll_loop() {
  loop {
    tokio::time::sleep(POLL_TICK).await;
    crate::secret_providers::provider_cache().evict_expired();
    let due =
      match query::filesystem_provider::list_filesystem_providers_to_sync()
        .await
      {
        Ok(due) => due,
        Err(e) => {
          warn!(
            "Failed to list filesystem providers to sync | {:#}",
            e.error
          );
          continue;
        }
      };
    // Each due provider syncs on its own task, so one slow remote
    // never delays the others (or the next tick). A provider whose
    // sync lock is held — a manual refresh, or its previous poll
    // still running — is skipped: it stays due until that sync
    // stamps `last_sync`, and the next tick picks it up.
    for provider in due {
      let Ok(guard) = sync_lock(&provider.id.0).try_lock_owned()
      else {
        debug!(
          "Filesystem provider '{}' sync already in flight, skipping",
          provider.name
        );
        continue;
      };
      tokio::spawn(async move {
        // Errors are recorded on the source statuses and already
        // logged.
        let _ = sync_provider_locked(&provider.id, guard).await;
      });
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Whatever a sync error carries, what is kept of it is bounded.
  #[test]
  fn source_errors_are_capped() {
    assert_eq!(source_error("short"), "short");
    let kept = source_error(&"é".repeat(MAX_SOURCE_ERROR_BYTES));
    assert!(kept.ends_with("... (truncated)"), "{kept}");
    assert!(
      kept.len() <= MAX_SOURCE_ERROR_BYTES + "... (truncated)".len(),
      "{}",
      kept.len()
    );
  }
}
