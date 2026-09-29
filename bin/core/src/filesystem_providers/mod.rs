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
      filesystem_source::Source,
      node::{CreateNodeData, CreateNodeQuery},
    },
    sql::new_id,
  },
  encryption::{decrypt_string, encrypt_data, encryption_keys},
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
/// source-mutating writes serialize instead of racing. Entries are
/// never evicted — one `Arc<Mutex>` per provider ever synced is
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

/// The provider's credential (git: the https token; Cicada: the
/// api secret or signing key): the decrypted inline credential,
/// the token file's contents, or None (anonymous git).
pub async fn resolve_token(
  provider: &FilesystemProviderRecord,
) -> mogh_error::Result<Option<SecretString>> {
  if provider.credential_set {
    let encryption_key = provider.encryption_key.as_ref().context(
      "Filesystem provider has an inline credential but no encryption key",
    )?;
    let data =
      query::filesystem_provider::get_filesystem_provider_credential(
        &provider.id,
      )
      .await?
      .context(
        "Filesystem provider inline credential missing from database",
      )?;
    let token =
      decrypt_string(&encryption_key.0, data, &provider.id.0)
        .await?
        .context(
          "Filesystem provider credential encryption key is not initialized",
        )?;
    return Ok(Some(SecretString::from(token.trim().to_string())));
  }
  match &provider.token_path {
    Some(token_path) => Ok(Some(
      ProviderCredential::File(token_path.clone())
        .value()
        .await
        .map_err(mogh_error::Error::from)?,
    )),
    None => Ok(None),
  }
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
  let token = match resolve_token(provider).await {
    Ok(token) => token,
    Err(e) => {
      let message = format!("{:#}", e.error);
      for source in sources {
        fail_source(provider, source, &message).await?;
      }
      return Err(e);
    }
  };

  let failures = match provider.kind {
    FilesystemProviderKind::Git => {
      git::sync_sources(provider, token, sources).await?
    }
    FilesystemProviderKind::Cicada => {
      cicada::sync_sources(provider, token, sources).await?
    }
  };

  match failures.len() {
    0 => Ok(()),
    1 => Err(anyhow!("{}", failures[0]).into()),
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

/// Record (and log) one source's sync failure.
async fn fail_source(
  provider: &FilesystemProviderRecord,
  source: &Source,
  message: &str,
) -> mogh_error::Result<()> {
  warn!(
    "Filesystem provider '{}' failed to sync filesystem '{}' \
    | {message}",
    provider.name, source.filesystem.0
  );
  query::filesystem_source::update_source_status(source, Err(message))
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
      Contents::Git(_) => Ok(()),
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
  encryption_keys()
    .get_or_insert(&encryption_key.0)
    .await
    .map_err(|e| e.error.context("Encryption key is not usable"))?;
  let nodes =
    query::node::list_filesystem_nodes(&source.filesystem).await?;
  Ok(Prepared {
    encryption_key,
    nodes,
  })
}

/// Reconcile the filesystem's nodes (as [prepare]d) against the
/// desired tree. Returns the files whose content could not be
/// fetched (Cicada: each skipped, keeping its previous content,
/// while the others apply); git fails the sync instead.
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

  // Archives first (freeing conflicting names), then folders
  // shallow-first, then files.
  for id in plan.archive {
    query::node::delete_node(id, filesystem_id, None).await?;
  }

  // Folder path -> inode, for parent resolution. Seeded from the
  // surviving folders, extended as folders are created.
  let mut folder_inodes: HashMap<String, u64> = actual
    .iter()
    .filter(|(_, node)| matches!(node.kind, NodeKind::Folder))
    .map(|(path, node)| (path.clone(), node.inode))
    .collect();
  let parent_of = |folder_inodes: &HashMap<String, u64>,
                   path: &str|
   -> mogh_error::Result<u64> {
    match path.rsplit_once('/') {
      None => Ok(1),
      Some((parent, _)) => folder_inodes
        .get(parent)
        .copied()
        .with_context(|| {
          format!("Missing synced parent folder '{parent}'")
        })
        .map_err(Into::into),
    }
  };

  for path in plan.create_folders {
    let parent = parent_of(&folder_inodes, &path)?;
    let name = path.rsplit('/').next().unwrap_or(&path).to_string();
    let node = query::node::create_node(CreateNodeQuery {
      filesystem: filesystem_id.clone(),
      parent,
      name,
      kind: NodeKind::Folder,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await?;
    folder_inodes.insert(path, node.inode);
  }

  for file in plan.create_files {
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
    let parent = parent_of(&folder_inodes, &file.path)?;
    let name = file
      .path
      .rsplit('/')
      .next()
      .unwrap_or(&file.path)
      .to_string();
    // Encrypted before the row exists (the id is its associated
    // data) and inserted with it, so no reader ever sees the file
    // without its contents.
    let id = NodeId::from_u128(new_id().as_u128());
    let data =
      encrypt_data(&encryption_key.0, fetched.data.as_bytes(), &id.0)
        .await?;
    query::node::create_file_node(
      CreateNodeQuery {
        filesystem: filesystem_id.clone(),
        parent,
        name,
        kind: NodeKind::File,
        perm: file.perm,
        checkpointing: None,
        interpolation: file.interpolation,
      },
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

  for (id, file) in plan.update_files {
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
    query::node::update_node_from_sync(
      id,
      node_key,
      data,
      fetched.data.len() as u64,
      &fetched.marker,
      file.perm,
      file.interpolation,
    )
    .await?;
  }

  for (id, file) in plan.update_meta {
    query::node::update_node_meta_from_sync(
      id,
      filesystem_id,
      file.perm,
      file.interpolation,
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

/// The background sync loop: every tick, sync the providers whose
/// poll interval has elapsed. Spawned once at Core startup.
pub async fn poll_loop() {
  loop {
    tokio::time::sleep(POLL_TICK).await;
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
