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
use cicada_client::entities::{
  filesystem_provider::{
    FilesystemProviderId, FilesystemProviderKind,
    FilesystemProviderRecord,
  },
  typeid::ResourceId as _,
};
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::anyhow;
use mogh_error::{AddStatusCode as _, AddStatusCodeError as _};
use secrecy::SecretString;

use super::{
  Contents, Fetched, apply_tree, ensure_plain_components,
  fail_source, git_token, prepare, reconcile::SyncFile,
  resolve_credential, sync_lock, valid_node_name,
};
use crate::{
  clients::git::{Git, GitFile, GitRef},
  db::query::{self, filesystem_source::Source},
};

/// The perm written for executable blobs. Non-executables use the
/// node default (perm null -> 0644).
pub const EXECUTABLE_PERM: u16 = 0o755;

/// The sync stamp a source holds while a sync writes: git's null
/// object id, which no commit has (see [GitContents::before_writes]).
const PLACEHOLDER_COMMIT: &str =
  "0000000000000000000000000000000000000000";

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

/// The directory holding the repository caches: the configured
/// `repo_cache_directory`. The tests run without a config (the default
/// `/repo-cache` is outside their reach): a directory of their own
/// under the system temp dir.
pub(crate) fn cache_root() -> std::path::PathBuf {
  #[cfg(test)]
  return std::env::temp_dir()
    .join(format!("cicada-repo-cache-{}", std::process::id()));
  #[cfg(not(test))]
  std::path::PathBuf::from(
    &crate::config::core_config().repo_cache_directory,
  )
}

/// The provider's cache directory, holding one bare repository
/// per distinct repo sourced from it.
fn cache_dir(provider_id: &str) -> std::path::PathBuf {
  cache_root().join(provider_id)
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

/// Remove the provider's repository caches no source references
/// any more ([collect_caches_locked]), under the provider's sync
/// lock: a sync or probe using a cache finishes first.
pub async fn collect_caches(provider_id: &str) {
  let lock = sync_lock(provider_id);
  let _guard = lock.lock().await;
  collect_caches_locked(provider_id).await;
}

/// [collect_caches] with the provider's sync lock held by the
/// caller. A repo's cache stays while a filesystem names that
/// repo on the provider at its current endpoint (archived
/// filesystems included: their source resumes on restore); the
/// rest goes — the caches of repos a source change, a filesystem
/// purge or an endpoint change left behind, and every cache of a
/// provider that was purged (or is no git provider). Best effort:
/// failures are logged, and nothing is removed when the sources
/// cannot be read. Only entries named like caches are touched.
pub async fn collect_caches_locked(provider_id: &str) {
  let referenced = match referenced_caches(provider_id).await {
    Ok(referenced) => referenced,
    Err(e) => {
      warn!(
        "Failed to read the sources of filesystem provider \
        {provider_id}, keeping its repository caches | {:#}",
        e.error
      );
      return;
    }
  };
  let dir = cache_dir(provider_id);
  let mut entries = match tokio::fs::read_dir(&dir).await {
    Ok(entries) => entries,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
    Err(e) => {
      warn!(
        "Failed to list the repository caches at {dir:?} | {e:#}"
      );
      return;
    }
  };
  loop {
    let entry = match entries.next_entry().await {
      Ok(Some(entry)) => entry,
      Ok(None) => break,
      Err(e) => {
        warn!(
          "Failed to list the repository caches at {dir:?} | {e:#}"
        );
        return;
      }
    };
    let Some(name) = entry.file_name().to_str().map(String::from)
    else {
      continue;
    };
    if referenced.contains(&name)
      || !is_cache_slug(&name)
      || !entry.file_type().await.is_ok_and(|kind| kind.is_dir())
    {
      continue;
    }
    let path = entry.path();
    match tokio::fs::remove_dir_all(&path).await {
      Ok(()) => {
        info!("Removed the unused repository cache at {path:?}")
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => warn!(
        "Failed to remove the repository cache at {path:?} | {e:#}"
      ),
    }
  }
  if referenced.is_empty() {
    // Gone when nothing else is left in it.
    let _ = tokio::fs::remove_dir(&dir).await;
  }
}

/// The cache directory names (see [cache_slug]) of the repos the
/// provider's filesystems source, none for a purged provider or one
/// of another kind.
async fn referenced_caches(
  provider_id: &str,
) -> mogh_error::Result<HashSet<String>> {
  let provider =
    match query::filesystem_provider::get_filesystem_provider(
      provider_id,
    )
    .await
    {
      Ok(provider) => provider,
      Err(e) if e.status == StatusCode::NOT_FOUND => {
        return Ok(HashSet::new());
      }
      Err(e) => return Err(e),
    };
  if provider.kind != FilesystemProviderKind::Git {
    return Ok(HashSet::new());
  }
  Ok(
    query::filesystem_source::list_provider_repos(&provider.id)
      .await?
      .iter()
      .map(|repo| cache_slug(&provider.endpoint, repo))
      .collect(),
  )
}

/// Startup sweep of the cache directory: every provider's caches
/// no source references ([collect_caches]) — those of providers
/// purged while Core was down, and of repos left behind before.
/// Entries not named like a provider's cache directory are left
/// alone.
pub async fn sweep_caches() {
  let root = cache_root();
  let mut entries = match tokio::fs::read_dir(&root).await {
    Ok(entries) => entries,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
    Err(e) => {
      warn!(
        "Failed to list the repository cache directory {root:?} | \
        {e:#}"
      );
      return;
    }
  };
  let mut providers = Vec::new();
  while let Ok(Some(entry)) = entries.next_entry().await {
    if let Some(name) = entry.file_name().to_str()
      && FilesystemProviderId(name.to_string()).to_u128().is_ok()
      && entry.file_type().await.is_ok_and(|kind| kind.is_dir())
    {
      providers.push(name.to_string());
    }
  }
  for provider in providers {
    collect_caches(&provider).await;
  }
}

/// The directory name of a repo's bare cache: the sanitized tail of
/// its clone URL for readability, plus a stable hash of the whole
/// URL so URLs that sanitize alike ('a/b' vs 'a_b') cannot share a
/// cache. Keyed by the URL, so an endpoint change leaves the old
/// caches unreferenced ([collect_caches]).
fn cache_slug(endpoint: &str, repo: &str) -> String {
  let url = repo_url(endpoint, repo);
  // FNV-1a: tiny, dependency-free, stable across runs (the cache
  // is disposable anyway — a changed slug just re-clones).
  let hash = url.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
    (hash ^ byte as u64).wrapping_mul(0x100000001b3)
  });
  let safe: String = url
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

/// Whether a directory name is one [cache_slug] makes.
fn is_cache_slug(name: &str) -> bool {
  name.rsplit_once('-').is_some_and(|(tail, hash)| {
    hash.len() == 16
      && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
      && tail.chars().count() <= 40
      && tail.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
      })
  })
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
  // The url parser takes a `%2e` for a '.' when it resolves dot
  // segments, so `org/%2e%2e/x` would walk out of the endpoint's
  // base path all the same. Other escapes (a `%20` in a project
  // name) reach the server as they are.
  if repo.split('/').any(|component| {
    matches!(
      component.to_ascii_lowercase().replace("%2e", ".").as_str(),
      "." | ".."
    )
  }) {
    return Err(
      anyhow!(
        "Invalid repo '{repo}': no '.' or '..' components, \
        percent-encoded or not"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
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
pub(crate) fn repo_cache_dir(
  provider: &FilesystemProviderRecord,
  repo: &str,
) -> std::path::PathBuf {
  cache_dir(&provider.id.0).join(cache_slug(&provider.endpoint, repo))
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
    repo_cache_dir(provider, repo),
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
  let token =
    git_token(provider, resolve_credential(provider).await?).await?;
  // The existence check + removal must not race a sync fetching
  // into the same cache, so the probe holds the provider's sync
  // lock (no caller holds it: source verification and Test both
  // probe before any guards).
  let lock = sync_lock(&provider.id.0);
  let _guard = lock.lock().await;
  let cache = repo_cache_dir(provider, repo);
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
    .tree(commit.to_string(), source.subpath.clone(), valid_node_name)
    .await
    .map_err(mogh_error::Error::from)?
    .into_iter()
    .map(SyncFile::from)
    .collect();
  apply_tree(
    source,
    prepared,
    desired,
    &mut Contents::Git(GitContents::new(git, source)),
  )
  .await
  .map(|_| ())
}

/// Where a git sync reads the content of the files it writes: the
/// fetched repository's blobs, by oid (a file's locator and
/// marker), for one source.
pub(crate) struct GitContents<'a> {
  git: &'a Git,
  source: &'a Source,
}

impl<'a> GitContents<'a> {
  pub(crate) fn new(git: &'a Git, source: &'a Source) -> Self {
    GitContents { git, source }
  }
}

impl GitContents<'_> {
  /// The first write is next. Until the sync records its commit,
  /// the placeholder stands in: the previous commit must not vouch
  /// for a tree this sync may leave partly written (git fails the
  /// sync on the first file it cannot write), or the ref moving back
  /// to that commit would skip the sync as already done.
  pub(super) async fn before_writes(&self) -> mogh_error::Result<()> {
    query::filesystem_source::set_synced_commit(
      self.source,
      PLACEHOLDER_COMMIT,
    )
    .await
  }

  /// The blob. None skips it (non-UTF-8, or oversized).
  pub(super) async fn fetch(
    &self,
    file: &SyncFile,
  ) -> mogh_error::Result<Option<Fetched>> {
    Ok(
      self
        .git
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

#[cfg(test)]
mod tests {
  use super::*;

  /// A repo path stays below the endpoint's base path: no dot
  /// segment gets through, percent-encoded or not, and the clone
  /// url keeps every component.
  #[test]
  fn repo_paths_stay_under_the_endpoint() {
    for repo in [
      "org/%2e%2e/other",
      "%2E%2E",
      "org/.%2e/x",
      "org/%2e./x",
      "org/%2e",
      "../x",
      "org/./x",
      "org\\..\\x",
      "org/x?y",
      "org/x#y",
      "org/x y",
      "org/x\u{1}",
    ] {
      assert!(validate_repo(repo).is_err(), "{repo:?}");
    }
    let endpoint = "https://git.example.com/base";
    for repo in [
      "org/repo",
      "org/My%20Project/_git/repo",
      "org/%2e%2e%2e",
      "org/repo.git",
    ] {
      let repo = validate_repo(repo).unwrap();
      let url =
        reqwest::Url::parse(&repo_url(endpoint, &repo)).unwrap();
      assert_eq!(url.path(), format!("/base/{repo}"), "{repo:?}");
    }
  }
}
