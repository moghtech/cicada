//! Filesystems sourced from git repositories: fetch each distinct
//! repository once into its own bare cache under the provider's
//! cache directory, and reconcile every source pointing at it
//! against the git tree at its ref (a branch / tag, or the remote
//! HEAD).
//!
//! A file's marker (`nodes.synced_oid`) is its blob id, and the
//! source's sync stamp (`filesystems.synced_commit`) the commit it
//! synced: an unchanged commit skips the source, an unchanged blob
//! the file.

use std::collections::{BTreeMap, HashSet};

use axum::http::StatusCode;
use cicada_client::entities::filesystem_provider::FilesystemProviderRecord;
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::anyhow;
use mogh_error::{AddStatusCode as _, AddStatusCodeError as _};
use secrecy::SecretString;

use super::{
  Contents, Fetched, apply_tree, ensure_plain_components,
  fail_source, prepare, reconcile::SyncFile, resolve_token,
  sync_lock,
};
use crate::{
  clients::git::{Git, GitFile, GitRef},
  config::core_config,
  db::query::{self, filesystem_source::Source},
};

/// The perm written for executable blobs. Non-executables use the
/// node default (perm null -> 0644).
pub const EXECUTABLE_PERM: u16 = 0o755;

impl From<GitFile> for SyncFile {
  fn from(file: GitFile) -> SyncFile {
    SyncFile {
      perm: file.executable.then_some(EXECUTABLE_PERM),
      interpolation: None,
      locator: file.oid.clone(),
      size: None,
      path: file.path,
      oid: file.oid,
    }
  }
}

/// The provider's cache directory, holding one bare repository
/// per distinct repo sourced from it.
fn cache_dir(provider_id: &str) -> std::path::PathBuf {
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
fn git_client(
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

/// Prove a (normalized) git source against the remote: the ref
/// exists on the repository, which also verifies the endpoint and
/// credential reach it. 400 otherwise.
pub async fn verify_source(
  provider: &FilesystemProviderRecord,
  repo: &str,
  git_ref: Option<&str>,
) -> mogh_error::Result<()> {
  let remote_refs = probe_repo(provider, repo)
    .await
    .map_err(|e| {
      e.error.context(format!(
        "Failed to reach repository '{repo}' on filesystem \
        provider '{}'",
        provider.name
      ))
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  let reference = GitRef::of(git_ref);
  let exists = remote_refs
    .iter()
    .any(|(name, _)| reference.matches_remote(name));
  if !exists {
    return Err(
      anyhow!(
        "Repository '{repo}' has no branch or tag named \
        '{reference}'"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Sync the provider's sources, grouped by repo. Per-source
/// outcomes land on the source statuses; returns the failure
/// messages. Distinct repos fetch concurrently (each keeps its own
/// bare cache), so one slow remote does not delay the provider's
/// other repos; sources within a repo reconcile sequentially.
pub(super) async fn sync_sources(
  provider: &FilesystemProviderRecord,
  token: Option<SecretString>,
  sources: &[Source],
) -> mogh_error::Result<Vec<String>> {
  let mut by_repo: BTreeMap<&str, Vec<&Source>> = BTreeMap::new();
  for source in sources {
    by_repo
      .entry(source.repo.as_str())
      .or_default()
      .push(source);
  }
  let groups = by_repo.into_iter().map(|(repo, group)| {
    sync_repo_group(provider, repo, token.clone(), group)
  });
  let mut failures: Vec<String> = Vec::new();
  for outcome in futures_util::future::join_all(groups).await {
    failures.extend(outcome?);
  }
  Ok(failures)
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
    .collect::<HashSet<_>>()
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
  let prepared = prepare(source).await?;
  let desired = git
    .tree(commit.to_string(), source.subpath.clone())
    .await
    .map_err(mogh_error::Error::from)?
    .into_iter()
    .map(SyncFile::from)
    .collect();
  apply_tree(
    source,
    prepared,
    desired,
    &mut Contents::Git(GitContents(git)),
  )
  .await
  .map(|_| ())
}

/// Where a git sync reads the content of the files it writes: the
/// fetched repository's blobs, by oid (a file's locator and
/// marker).
pub(crate) struct GitContents<'a>(&'a Git);

impl GitContents<'_> {
  /// The blob. None skips it (non-UTF-8, or oversized).
  pub(super) async fn fetch(
    &self,
    file: &SyncFile,
  ) -> mogh_error::Result<Option<Fetched>> {
    Ok(
      self
        .0
        .blob(file.locator.clone())
        .await
        .map_err(mogh_error::Error::from)?
        .map(|data| Fetched {
          data: Zeroizing::new(data),
          marker: file.oid.clone(),
        }),
    )
  }
}
