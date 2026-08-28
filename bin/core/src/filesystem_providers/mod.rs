//! Materialized sync for filesystem providers: fetch the git
//! repository, diff each claim's subtree against its filesystem's
//! nodes, and apply through the ordinary query layer — created /
//! updated files are envelope encrypted like any other node, and
//! removals archive (never purge), so a bad push is recoverable.
//! No checkpoints are written: git already is the history.
//!
//! Syncs run from the poll loop ([poll_loop]) and from
//! RefreshFilesystemProvider; a per-provider mutex keeps the two
//! from overlapping.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::http::StatusCode;
use cicada_client::entities::{
  encryption_key::EncryptionKeyId,
  filesystem::FilesystemId,
  filesystem_provider::{
    FilesystemClaim, FilesystemProviderId, FilesystemProviderRecord,
  },
  node::NodeKind,
};
use dashmap::DashMap;
use mogh_error::AddStatusCodeError;
use mogh_error::anyhow::{Context as _, anyhow};

use crate::{
  clients::{
    ProviderCredential,
    git::{Git, GitRef},
  },
  config::core_config,
  db::query::{self, node::CreateNodeQuery},
  encryption::{decrypt_data, encrypt_data, encryption_keys},
};

mod reconcile;

/// Reject node-tree mutations on a filesystem populated by a
/// filesystem provider — git is the source of truth. Filesystem
/// level settings stay editable, as do per-node interpolation /
/// checkpointing modes and key rotations. The reconciler itself
/// writes through the query layer, underneath this guard.
pub async fn ensure_filesystem_not_managed(
  filesystem: &FilesystemId,
) -> mogh_error::Result<()> {
  if let Some((_, name, _)) =
    query::filesystem_provider::provider_claiming(filesystem).await?
  {
    return Err(
      anyhow!(
        "Filesystem is managed by filesystem provider '{name}'. \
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
/// claim-mutating writes serialize instead of racing. Entries are
/// never evicted — one Arc<Mutex> per provider ever synced is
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
) -> mogh_error::Result<Option<String>> {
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
    let token: String =
      decrypt_data(&encryption_key.0, data, &provider.id.0)
        .await?
        .context(
          "Filesystem provider credential encryption key is not initialized",
        )?;
    return Ok(Some(token.trim().to_string()));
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

/// The provider's bare repository cache directory.
pub fn cache_dir(provider_id: &str) -> std::path::PathBuf {
  std::path::PathBuf::from(&core_config().repo_cache_dir)
    .join(provider_id)
}

/// Best-effort removal of a provider's repository cache: on purge
/// (and on a failed create's probe), the fetched repo contents —
/// possibly a private repository — should not linger on disk.
pub async fn remove_cache(provider_id: &str) {
  let dir = cache_dir(provider_id);
  if let Err(e) = tokio::fs::remove_dir_all(&dir).await
    && e.kind() != std::io::ErrorKind::NotFound
  {
    warn!("Failed to remove the repository cache at {dir:?} | {e:#}");
  }
}

/// The provider's git client, with its bare repository cache
/// under the configured cache directory.
pub fn git_client(
  provider: &FilesystemProviderRecord,
  token: Option<String>,
) -> Git {
  Git::new(&provider.endpoint, token, cache_dir(&provider.id.0))
}

/// Fetch the repository and sync every claim. Fetch-level
/// failures (unreachable remote, bad credentials) are recorded on
/// the provider and returned; per-claim failures are recorded on
/// their claims, and summarized in the returned error.
///
/// The provider record is (re)read inside the per-provider lock:
/// a sync queued behind an update / purge must see the new claim
/// set, never a stale snapshot. A provider that was purged or
/// archived while waiting is a no-op.
pub async fn sync_provider(
  provider_id: &FilesystemProviderId,
) -> mogh_error::Result<()> {
  let lock = sync_lock(&provider_id.0);
  let _guard = lock.lock().await;

  let Ok(provider) =
    query::filesystem_provider::get_filesystem_provider(
      &provider_id.0,
    )
    .await
  else {
    // Purged while waiting for the lock.
    return Ok(());
  };
  if provider.archived.is_some() {
    return Ok(());
  }

  let outcome = fetch_and_sync(&provider).await;
  if let Err(e) = &outcome {
    warn!(
      "Filesystem provider '{}' sync failed | {:#}",
      provider.name, e.error
    );
  }
  outcome
}

async fn fetch_and_sync(
  provider: &FilesystemProviderRecord,
) -> mogh_error::Result<()> {
  let fetched = async {
    let token = resolve_token(provider).await?;
    let git = git_client(provider, token);
    let refs = provider
      .filesystems
      .iter()
      .map(|claim| {
        GitRef::of(
          claim.git_ref.as_deref().or(provider.git_ref.as_deref()),
        )
      })
      .collect::<std::collections::HashSet<_>>()
      .into_iter()
      .collect::<Vec<_>>();
    let resolved =
      git.fetch(refs).await.map_err(mogh_error::Error::from)?;
    Ok::<_, mogh_error::Error>((git, resolved))
  }
  .await;
  let (git, resolved) = match fetched {
    Ok(fetched) => fetched,
    Err(e) => {
      let message = format!("{:#}", e.error);
      query::filesystem_provider::update_fetch_status(
        &provider.id,
        Some(&message),
      )
      .await?;
      return Err(e);
    }
  };
  query::filesystem_provider::update_fetch_status(&provider.id, None)
    .await?;

  let mut failed = 0usize;
  for claim in &provider.filesystems {
    let reference = GitRef::of(
      claim.git_ref.as_deref().or(provider.git_ref.as_deref()),
    );
    // A ref the remote no longer has fails only the claims that
    // need it; the other claims still sync.
    let outcome = match resolved.get(&reference) {
      Some(commit) => {
        sync_claim(&git, claim, commit).await.map(|()| commit)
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
        query::filesystem_provider::update_claim_status(
          &claim.filesystem,
          Ok(commit),
        )
        .await?;
      }
      Err(e) => {
        failed += 1;
        let message = format!("{:#}", e.error);
        warn!(
          "Filesystem provider '{}' claim on '{}' failed to sync | {message}",
          provider.name, claim.filesystem.0
        );
        query::filesystem_provider::update_claim_status(
          &claim.filesystem,
          Err(&message),
        )
        .await?;
      }
    }
  }
  if failed > 0 {
    return Err(
      anyhow!(
        "{failed} of {} claim(s) failed to sync; see the claim statuses",
        provider.filesystems.len()
      )
      .into(),
    );
  }
  Ok(())
}

/// Reconcile one claim's filesystem against the git tree at
/// `commit`.
async fn sync_claim(
  git: &Git,
  claim: &FilesystemClaim,
  commit: &str,
) -> mogh_error::Result<()> {
  if claim.synced_commit.as_deref() == Some(commit) {
    return Ok(());
  }
  // Excludes archived filesystems, which therefore surface as a
  // claim error instead of syncing.
  let filesystem =
    query::filesystem::get_filesystem(claim.filesystem.0.clone())
      .await
      .map_err(|e| {
        e.error
          .context("Filesystem is archived or no longer exists")
      })?;

  // The key every synced file encrypts under; loaded up front so
  // an unusable key fails the claim before any changes.
  let encryption_key = match &filesystem.encryption_key {
    Some(id) => id.clone(),
    None => query::encryption_key::default_encryption_key().await?.id,
  };
  encryption_keys()
    .get_or_insert(&encryption_key.0)
    .await
    .map_err(|e| e.error.context("Encryption key is not usable"))?;

  let desired = git
    .tree(commit.to_string(), claim.subpath.clone())
    .await
    .map_err(mogh_error::Error::from)?;
  let nodes =
    query::node::list_filesystem_nodes(&claim.filesystem).await?;
  // A deliberate per-node key rotation (which stays allowed on
  // managed filesystems) survives content updates: each updated
  // file re-encrypts under its own current key.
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

  // Archives first (freeing conflicting names), then folders
  // shallow-first, then files.
  for id in plan.archive {
    query::node::delete_node(id, None).await?;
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
      filesystem: claim.filesystem.clone(),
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
    let node = query::node::create_node(CreateNodeQuery {
      filesystem: claim.filesystem.clone(),
      parent,
      name,
      kind: NodeKind::File,
      perm: reconcile::desired_perm(&file),
      checkpointing: None,
      interpolation: None,
    })
    .await?;
    let data = encrypt_data(
      &encryption_key.0,
      contents.as_bytes(),
      &node.id.0,
    )
    .await?;
    query::node::update_node_from_sync(
      node.id,
      encryption_key.clone(),
      data,
      &file.oid,
      reconcile::desired_perm(&file),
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
      &file.oid,
      reconcile::desired_perm(&file),
    )
    .await?;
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
    // Different providers sync concurrently; sync_provider's
    // per-provider lock covers overlap with manual refreshes.
    let syncs = due.iter().map(|provider| async {
      // Errors are recorded on the provider / claim statuses and
      // already logged.
      let _ = sync_provider(&provider.id).await;
    });
    futures_util::future::join_all(syncs).await;
  }
}
