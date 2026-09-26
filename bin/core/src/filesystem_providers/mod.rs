//! Materialized sync for sourced filesystems: fetch the git
//! repositories of a provider, diff each source's subtree against
//! its filesystem's nodes, and apply through the ordinary query
//! layer — created / updated files are envelope encrypted like
//! any other node, and removals archive (never purge), so a bad
//! push is recoverable. No checkpoints are written: git already
//! is the history.
//!
//! A provider is the host (endpoint + credential); the
//! repositories come from the filesystem sources pointing at it,
//! and each distinct repository keeps its own bare cache under
//! the provider's cache directory. Syncs run from the poll loop
//! ([poll_loop]), from Refresh requests and after source-changing
//! writes; a per-provider mutex keeps them from overlapping.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::http::StatusCode;
use cicada_client::entities::{
  encryption_key::EncryptionKeyId,
  filesystem::{FilesystemId, FilesystemRecord},
  filesystem_provider::{
    FilesystemProviderId, FilesystemProviderRecord,
  },
  node::{NodeId, NodeKind},
  typeid::ResourceId as _,
};
use dashmap::DashMap;
use mogh_error::AddStatusCodeError;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::SecretString;

use crate::{
  clients::{
    ProviderCredential,
    git::{Git, GitRef},
  },
  config::core_config,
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

mod reconcile;

/// Reject node-tree mutations on a filesystem populated from a
/// source — git is the source of truth. Filesystem level settings
/// stay editable, as do per-node interpolation / checkpointing
/// modes and key rotations. The reconciler itself writes through
/// the query layer, underneath this guard.
pub async fn ensure_filesystem_not_managed(
  filesystem: &FilesystemId,
) -> mogh_error::Result<()> {
  if let Some((_, name, _)) =
    query::filesystem_source::source_provider(filesystem).await?
  {
    return Err(
      anyhow!(
        "Filesystem is sourced from filesystem provider '{name}'. \
        Its files change through the repository, not the API."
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

/// The provider's https token: the decrypted inline credential,
/// the token file's contents, or None (anonymous).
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

/// The provider's cache directory, holding one bare repository
/// per distinct repo sourced from it.
pub fn cache_dir(provider_id: &str) -> std::path::PathBuf {
  std::path::PathBuf::from(&core_config().repo_cache_path)
    .join(provider_id)
}

/// Best-effort removal of a provider's cache directory: on purge,
/// the fetched repo contents — possibly private repositories —
/// should not linger on disk.
pub async fn remove_cache(provider_id: &str) {
  let dir = cache_dir(provider_id);
  if let Err(e) = tokio::fs::remove_dir_all(&dir).await
    && e.kind() != std::io::ErrorKind::NotFound
  {
    warn!("Failed to remove the repository cache at {dir:?} | {e:#}");
  }
}

/// A filesystem-safe directory name for a repo's bare cache: the
/// sanitized tail for readability, plus a stable hash so repos
/// that sanitize alike ('a/b' vs 'a_b') cannot share a cache.
fn repo_slug(repo: &str) -> String {
  // FNV-1a: tiny, dependency-free, stable across runs (the cache
  // is disposable anyway — a changed slug just re-clones).
  let hash =
    repo.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
      (hash ^ byte as u64).wrapping_mul(0x100000001b3)
    });
  let safe: String = repo
    .chars()
    .map(|c| {
      if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
        c
      } else {
        '_'
      }
    })
    .collect();
  let tail: String = safe
    .chars()
    .skip(safe.chars().count().saturating_sub(40))
    .collect();
  format!("{tail}-{hash:016x}")
}

/// The clone URL of a repo on the provider: the repository path
/// appended to the base endpoint. Also derives the records'
/// read-only `link` field (row::filesystem_record).
pub(crate) fn repo_url(endpoint: &str, repo: &str) -> String {
  // Trim trailing slashes without eating into the scheme
  // separator: a degenerate `file://` base must yield
  // `file:///x`, not `file:/x`.
  let mut base = endpoint.trim();
  while base.ends_with('/') && !base.ends_with("://") {
    base = &base[..base.len() - 1];
  }
  format!("{base}/{}", repo.trim_matches('/'))
}

/// Path-component rule shared by source repos and subpaths: `.` /
/// `..` components could escape a `file://` endpoint's base
/// directory, and empty components collapse in URLs.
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

/// Normalize and validate a repository path for [repo_url]:
/// trimmed of surrounding whitespace / slashes, non-empty, plain
/// components, and none of the characters that would change the
/// clone URL's meaning.
pub fn validate_repo(repo: &str) -> mogh_error::Result<String> {
  let repo = repo.trim().trim_matches('/').to_string();
  if repo.is_empty() {
    return Err(
      anyhow!("A repository path on the provider is required")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  ensure_plain_components(&repo, "repo")?;
  if repo.chars().any(|c| {
    c.is_whitespace()
      || c.is_control()
      || matches!(c, '?' | '#' | '\\')
  }) {
    return Err(
      anyhow!(
        "Invalid repo '{repo}': no whitespace or '?', '#', '\\'"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(repo)
}

/// Normalize and validate a source subpath — a repo subfolder or
/// a single file: trimmed of surrounding whitespace / slashes
/// (empty = the repo root), plain components.
pub fn validate_subpath(subpath: &str) -> mogh_error::Result<String> {
  let subpath = subpath.trim().trim_matches('/').to_string();
  if !subpath.is_empty() {
    ensure_plain_components(&subpath, "subpath")?;
  }
  Ok(subpath)
}

/// One repo's bare cache directory under the provider's cache
/// directory.
fn repo_cache_dir(
  provider_id: &str,
  repo: &str,
) -> std::path::PathBuf {
  cache_dir(provider_id).join(repo_slug(repo))
}

/// A git client for one repo on the provider, with its bare cache
/// under the provider's cache directory.
pub fn git_client(
  provider: &FilesystemProviderRecord,
  repo: &str,
  token: Option<SecretString>,
) -> Git {
  Git::new(
    &repo_url(&provider.endpoint, repo),
    token,
    repo_cache_dir(&provider.id.0, repo),
  )
}

/// List a repo's remote refs to verify the endpoint, credential
/// and repository (source verification, TestFilesystemProvider).
/// The probe initializes the repo's bare cache as a side effect;
/// when the repo had no cache yet, it is removed again — probed
/// repos that never sync (typos, one-off tests) must not
/// accumulate cache directories.
pub async fn probe_repo(
  provider: &FilesystemProviderRecord,
  repo: &str,
) -> mogh_error::Result<Vec<(String, String)>> {
  let token = resolve_token(provider).await?;
  // The existence check + removal must not race a sync fetching
  // into the same cache, so the probe holds the provider's sync
  // lock (no caller holds it: source verification and Test both
  // probe before any guards).
  let lock = sync_lock(&provider.id.0);
  let _guard = lock.lock().await;
  let cache = repo_cache_dir(&provider.id.0, repo);
  let existed = tokio::fs::try_exists(&cache).await.unwrap_or(false);
  let refs = git_client(provider, repo, token).ls_remote().await;
  if !existed
    && let Err(e) = tokio::fs::remove_dir_all(&cache).await
    && e.kind() != std::io::ErrorKind::NotFound
  {
    warn!("Failed to remove the probe cache at {cache:?} | {e:#}");
  }
  refs.map_err(mogh_error::Error::from)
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

/// Group the sources by repo, fetch each repo once, and reconcile
/// every source against its fetched commit. Per-source outcomes
/// land on the source statuses (a repo-level fetch failure stamps
/// each of its sources); the returned error carries the single
/// failure's message, or a summary when several failed.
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

  let mut by_repo: BTreeMap<&str, Vec<&Source>> = BTreeMap::new();
  for source in sources {
    by_repo
      .entry(source.repo.as_str())
      .or_default()
      .push(source);
  }

  // Distinct repos fetch concurrently (each keeps its own bare
  // cache), so one slow remote does not delay the provider's
  // other repos; sources within a repo reconcile sequentially.
  let groups = by_repo.into_iter().map(|(repo, group)| {
    sync_repo_group(provider, repo, token.clone(), group)
  });
  let mut failures: Vec<String> = Vec::new();
  for outcome in futures_util::future::join_all(groups).await {
    failures.extend(outcome?);
  }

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

/// Fetch one repo and reconcile every source pointing at it,
/// recording per-source outcomes. Returns the failure messages
/// (an unreachable repo fails each of its sources); errors only
/// on database failures.
async fn sync_repo_group(
  provider: &FilesystemProviderRecord,
  repo: &str,
  token: Option<SecretString>,
  group: Vec<&Source>,
) -> mogh_error::Result<Vec<String>> {
  let mut failures = Vec::new();
  let git = git_client(provider, repo, token);
  let refs = group
    .iter()
    .map(|source| GitRef::of(source.git_ref.as_deref()))
    .collect::<std::collections::HashSet<_>>()
    .into_iter()
    .collect::<Vec<_>>();
  let resolved = match git.fetch(refs).await {
    Ok(resolved) => resolved,
    Err(e) => {
      // An unreachable repo / bad credential fails only the
      // filesystems sourced from this repo.
      let message = format!("{e:#}");
      for source in group {
        fail_source(provider, source, &message).await?;
        failures.push(message.clone());
      }
      return Ok(failures);
    }
  };
  for source in group {
    let reference = GitRef::of(source.git_ref.as_deref());
    // A ref the remote no longer has fails only the sources that
    // need it; the others still sync.
    let outcome = match resolved.get(&reference) {
      Some(commit) => {
        sync_source(&git, source, commit).await.map(|()| commit)
      }
      None => Err(
        anyhow!(
          "The remote has no branch or tag named '{reference}'"
        )
        .into(),
      ),
    };
    match outcome {
      Ok(commit) => {
        query::filesystem_source::update_source_status(
          source,
          Ok(commit),
        )
        .await?;
      }
      Err(e) => {
        let message = format!("{:#}", e.error);
        fail_source(provider, source, &message).await?;
        failures.push(message);
      }
    }
  }
  Ok(failures)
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

/// Reconcile one sourced filesystem against the git tree at
/// `commit`.
async fn sync_source(
  git: &Git,
  source: &Source,
  commit: &str,
) -> mogh_error::Result<()> {
  if source.synced_commit.as_deref() == Some(commit) {
    return Ok(());
  }
  let filesystem_id = &source.filesystem;
  // Excludes archived filesystems: the provider sync never lists
  // them, and an explicit refresh of one surfaces a source error.
  let filesystem =
    query::filesystem::get_filesystem(filesystem_id.0.clone())
      .await
      .map_err(|e| {
        e.error
          .context("Filesystem is archived or no longer exists")
      })?;

  // The key every synced file encrypts under; loaded up front so
  // an unusable key fails the source before any changes.
  let encryption_key = sync_write_key(&filesystem).await?;
  encryption_keys()
    .get_or_insert(&encryption_key.0)
    .await
    .map_err(|e| e.error.context("Encryption key is not usable"))?;

  let desired = git
    .tree(commit.to_string(), source.subpath.clone())
    .await
    .map_err(mogh_error::Error::from)?;
  let nodes =
    query::node::list_filesystem_nodes(filesystem_id).await?;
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
  let plan = reconcile::plan(&actual, &desired);
  let changed = !plan.archive.is_empty()
    || !plan.create_folders.is_empty()
    || !plan.create_files.is_empty()
    || !plan.update_files.is_empty();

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
    // Read the blob before creating the node: non-UTF-8 (or
    // oversized) blobs are skipped entirely.
    let Some(contents) = git
      .blob(file.oid.clone())
      .await
      .map_err(mogh_error::Error::from)?
    else {
      continue;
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
      encrypt_data(&encryption_key.0, contents.as_bytes(), &id.0)
        .await?;
    query::node::create_file_node(
      CreateNodeQuery {
        filesystem: filesystem_id.clone(),
        parent,
        name,
        kind: NodeKind::File,
        perm: reconcile::desired_perm(&file),
        checkpointing: None,
        interpolation: None,
      },
      CreateNodeData {
        id,
        encryption_key: encryption_key.clone(),
        data,
        size: contents.len() as u64,
        checkpoint: None,
        synced_oid: Some(file.oid.clone()),
      },
    )
    .await?;
  }

  for (id, file) in plan.update_files {
    let Some(contents) = git
      .blob(file.oid.clone())
      .await
      .map_err(mogh_error::Error::from)?
    else {
      // The blob became non-UTF-8: keep the previous contents.
      continue;
    };
    let node_key =
      key_by_node.get(&id.0).unwrap_or(&encryption_key).clone();
    let data =
      encrypt_data(&node_key.0, contents.as_bytes(), &id.0).await?;
    query::node::update_node_from_sync(
      id,
      node_key,
      data,
      contents.len() as u64,
      &file.oid,
      reconcile::desired_perm(&file),
    )
    .await?;
  }

  if changed {
    crate::ws::events::publish(
      cicada_client::api::ws::ChangeEvent::FilesystemChanged {
        id: filesystem_id.clone(),
      },
    );
  }

  Ok(())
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
