//! Git client for `Git` kind filesystem providers, built on gix
//! (no `git` binary on the Core host). Each repository sourced
//! from a provider keeps a bare copy under the provider's cache
//! directory — purely a cache: it can be cleared (or live on a
//! tmpfs) and is refetched on the next sync. Transport is https
//! (or local paths, mainly for tests), authenticated with an
//! optional token sent as the basic-auth password (GitHub /
//! GitLab / Gitea all accept token-as-password).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};

/// A file in the synced tree: its path relative to the source
/// subpath (`/` joined), blob id, and executable bit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitFile {
  pub path: String,
  pub oid: String,
  pub executable: bool,
}

/// The requested ref of a fetch: a branch / tag name, or the
/// remote HEAD when the source leaves the ref unset.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GitRef {
  Head,
  Named(String),
}

impl GitRef {
  pub fn of(name: Option<&str>) -> GitRef {
    match name.map(str::trim).filter(|name| !name.is_empty()) {
      Some(name) => GitRef::Named(name.to_string()),
      None => GitRef::Head,
    }
  }

  /// Whether an advertised remote ref (full name: `HEAD`,
  /// `refs/heads/...`, `refs/tags/...`) satisfies this ref. The
  /// single source of truth for callers validating a ref against
  /// an `ls_remote` listing; [fetch_blocking] encodes the same
  /// rule (with branch-over-tag preference) when building
  /// refspecs and resolving commits.
  pub fn matches_remote(&self, advertised: &str) -> bool {
    match self {
      GitRef::Head => advertised == "HEAD",
      GitRef::Named(name) => {
        advertised.strip_prefix("refs/heads/") == Some(name)
          || advertised.strip_prefix("refs/tags/") == Some(name)
      }
    }
  }
}

impl std::fmt::Display for GitRef {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      GitRef::Head => write!(f, "HEAD"),
      GitRef::Named(name) => write!(f, "{name}"),
    }
  }
}

/// Skip blobs larger than this instead of materializing them as
/// nodes (matches the byte-write path's file size limit).
const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;

/// Hard ceiling on one network operation. A remote that stalls
/// mid-transfer would otherwise block its provider's sync lock
/// (and the poll loop awaiting it) forever: on expiry the fetch's
/// interrupt flag is raised and the caller gets a timeout error,
/// leaving the provider retryable on the next poll / Refresh.
///
/// Over https this is a safety net behind a tighter limit: the
/// gix reqwest transport builds its blocking client with reqwest's
/// default 30s total timeout per request (and never lifts it), so
/// a handshake or a pack download over https that takes longer
/// than 30s fails inside gix well before this ceiling. Raising
/// that limit needs the curl transport (`gix` feature
/// `blocking-http-transport-curl`, a native libcurl build
/// dependency), whose `low_speed` / `connect_timeout` options are
/// honored; it is not pulled in for now. Local-path remotes (the
/// tests) are only bound by this ceiling.
const FETCH_TIMEOUT: Duration = Duration::from_secs(300);

/// Ceiling on `ls_remote`, which backs the interactive source
/// verification and TestFilesystemProvider. Over https the 30s
/// transport limit above applies first.
const LS_REMOTE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Git {
  /// Clone URL: https, or a local path / `file://` URL.
  endpoint: String,
  /// Token sent as the basic-auth password, resolved by the
  /// caller from the provider's credential source. None for
  /// public repositories.
  token: Option<SecretString>,
  /// The repository's bare cache directory.
  cache_dir: PathBuf,
}

impl Git {
  pub fn new(
    endpoint: &str,
    token: Option<SecretString>,
    cache_dir: PathBuf,
  ) -> Git {
    Git {
      endpoint: endpoint.trim().to_string(),
      token,
      cache_dir,
    }
  }

  /// The remote's refs (full names) with their target commits,
  /// without fetching objects. Used to verify config /
  /// credentials at create and by TestFilesystemProvider.
  pub async fn ls_remote(
    &self,
  ) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
    let endpoint = self.endpoint.clone();
    let token = self.token.clone();
    let cache_dir = self.cache_dir.clone();
    let task = tokio::task::spawn_blocking(move || {
      ls_remote_blocking(&endpoint, token, &cache_dir)
    });
    match tokio::time::timeout(LS_REMOTE_TIMEOUT, task).await {
      Ok(joined) => joined.context("Git ls-remote task panicked")?,
      Err(_) => Err(anyhow!(
        "Listing the git remote's refs timed out after {}s",
        LS_REMOTE_TIMEOUT.as_secs()
      )),
    }
  }

  /// Fetch the refs into the bare cache repository (created on
  /// first use) and resolve each to its commit id. Refs the
  /// remote no longer has are absent from the result (the caller
  /// fails just the sources using them), so one deleted branch
  /// does not stop the repo's other sources from syncing.
  pub async fn fetch(
    &self,
    refs: Vec<GitRef>,
  ) -> mogh_error::anyhow::Result<HashMap<GitRef, String>> {
    if refs.is_empty() {
      // gix rejects a fetch with no refspecs.
      return Ok(HashMap::new());
    }
    let endpoint = self.endpoint.clone();
    let token = self.token.clone();
    let cache_dir = self.cache_dir.clone();
    let interrupt = Arc::new(AtomicBool::new(false));
    let flag = interrupt.clone();
    let task = tokio::task::spawn_blocking(move || {
      fetch_blocking(&endpoint, token, &cache_dir, refs, &flag)
    });
    match tokio::time::timeout(FETCH_TIMEOUT, task).await {
      Ok(joined) => joined.context("Git fetch task panicked")?,
      Err(_) => {
        // Stop the transfer so the blocking thread exits too.
        interrupt.store(true, Ordering::Relaxed);
        Err(anyhow!(
          "Fetching from the git remote timed out after {}s",
          FETCH_TIMEOUT.as_secs()
        ))
      }
    }
  }

  /// The files under `subpath` of the tree at `commit`, from the
  /// local cache (fetch first). A subpath naming a single file
  /// yields just that file, placed at the root. Symlinks,
  /// submodules and non-UTF-8 file names are skipped with a
  /// warning.
  pub async fn tree(
    &self,
    commit: String,
    subpath: String,
  ) -> mogh_error::anyhow::Result<Vec<GitFile>> {
    let cache_dir = self.cache_dir.clone();
    tokio::task::spawn_blocking(move || {
      tree_blocking(&cache_dir, &commit, &subpath)
    })
    .await
    .context("Git tree task panicked")?
  }

  /// A blob's contents from the local cache, or None when the
  /// blob is not valid UTF-8 (or oversized) and should be
  /// skipped.
  pub async fn blob(
    &self,
    oid: String,
  ) -> mogh_error::anyhow::Result<Option<String>> {
    let cache_dir = self.cache_dir.clone();
    tokio::task::spawn_blocking(move || {
      blob_blocking(&cache_dir, &oid)
    })
    .await
    .context("Git blob task panicked")?
  }
}

/// Render a gix error as an anyhow error without gix's call-site
/// locations. With gix's default `auto-chain-error` feature every
/// frame's plain Display appends `, at <cargo registry path>:<line>`,
/// which would otherwise reach source sync statuses and API errors
/// (build paths and crate versions); the alternate form omits the
/// location. The whole cause chain is kept, down to OS errors.
///
/// gix walks native sources including I/O payloads, so an
/// `io::Error` carrying a custom error shows up twice in a row: once
/// as the `io::Error` (whose Display is its payload's) and again as
/// the payload itself. Other wrappers repeat their source the same
/// way, so a segment whose text equals the one before it is dropped.
fn gix_error(
  error: impl Into<gix::Error>,
) -> mogh_error::anyhow::Error {
  let error: gix::Error = error.into();
  let mut segments = error
    .iter_errors_with_locations()
    .map(|source| format!("{source:#}"))
    .collect::<Vec<_>>();
  segments.dedup();
  mogh_error::anyhow::Error::msg(segments.join(": "))
}

/// `.context(..)` for gix results: gix 0.88 errors (`gix::Exn`) are
/// not `std::error::Error`, and `gix::Error`'s Display carries
/// call-site locations, so both go through [gix_error] first.
trait GixContext<T> {
  fn gix_context(
    self,
    context: &'static str,
  ) -> mogh_error::anyhow::Result<T>;
}

impl<T, E: Into<gix::Error>> GixContext<T> for Result<T, E> {
  fn gix_context(
    self,
    context: &'static str,
  ) -> mogh_error::anyhow::Result<T> {
    self.map_err(gix_error).context(context)
  }
}

/// Open the bare cache repository, initializing it on first use.
/// Opened isolated: the Core host's git configuration must not
/// influence syncs.
fn open_cache(
  cache_dir: &Path,
) -> mogh_error::anyhow::Result<gix::Repository> {
  let open = |dir: &Path| {
    gix::open_opts(dir, gix::open::Options::isolated())
      .gix_context("Failed to open the repository cache")
  };
  if cache_dir.join("HEAD").exists() {
    return open(cache_dir);
  }
  if let Some(parent) = cache_dir.parent() {
    std::fs::create_dir_all(parent)
      .context("Failed to create the repository cache directory")?;
  }
  gix::init_bare(cache_dir)
    .gix_context("Failed to initialize the repository cache")?;
  open(cache_dir)
}

/// The credentials callback: answer every `Get` with the token as
/// the basic-auth password (any username works for forge tokens).
fn credentials(
  token: Option<SecretString>,
) -> impl FnMut(
  gix::credentials::helper::Action,
) -> gix::credentials::protocol::Result {
  move |action| match action {
    gix::credentials::helper::Action::Get(context) => {
      Ok(token.as_ref().map(|token| {
        gix::credentials::protocol::Outcome {
          identity: gix::sec::identity::Account {
            username: String::from("cicada"),
            password: token.expose_secret().to_string(),
            oauth_refresh_token: None,
          },
          next: context.into(),
        }
      }))
    }
    gix::credentials::helper::Action::Store(_)
    | gix::credentials::helper::Action::Erase(_) => Ok(None),
  }
}

fn ls_remote_blocking(
  endpoint: &str,
  token: Option<SecretString>,
  cache_dir: &Path,
) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
  let repo = open_cache(cache_dir)?;
  let remote = repo
    .remote_at(endpoint)
    .gix_context("Invalid git endpoint URL")?;
  let connection = remote
    .connect(gix::remote::Direction::Fetch)
    .gix_context("Failed to connect to the git remote")?
    .with_credentials(credentials(token));
  let (ref_map, _) = connection
    .ref_map(
      gix::progress::Discard,
      gix::remote::ref_map::Options {
        // No refspecs are configured: list everything.
        prefix_from_spec_as_filter_on_remote: false,
        ..Default::default()
      },
    )
    .gix_context("Failed to list the git remote's refs")?;
  Ok(
    ref_map
      .remote_refs
      .iter()
      .map(|reference| {
        let (name, target, peeled) = reference.unpack();
        (
          name.to_string(),
          peeled
            .or(target)
            .map(|oid| oid.to_string())
            .unwrap_or_default(),
        )
      })
      .collect(),
  )
}

fn fetch_blocking(
  endpoint: &str,
  token: Option<SecretString>,
  cache_dir: &Path,
  refs: Vec<GitRef>,
  interrupt: &AtomicBool,
) -> mogh_error::anyhow::Result<HashMap<GitRef, String>> {
  let repo = open_cache(cache_dir)?;
  // Filter the requested refs against the remote's advertisement
  // first: gix rejects a fetch in which no refspec matches, and a
  // ref deleted upstream must fail only the sources that use it —
  // absent from the result, never an error for the whole fetch.
  let advertised: std::collections::HashSet<String> =
    ls_remote_blocking(endpoint, token.clone(), cache_dir)?
      .into_iter()
      .map(|(name, _)| name)
      .collect();
  let mut specs = Vec::new();
  for reference in &refs {
    match reference {
      GitRef::Head if advertised.contains("HEAD") => {
        specs.push(String::from("+HEAD:refs/cicada/HEAD"));
      }
      GitRef::Named(name)
        if advertised.contains(&format!("refs/heads/{name}")) =>
      {
        specs.push(format!("+refs/heads/{name}:refs/heads/{name}"));
      }
      GitRef::Named(name)
        if advertised.contains(&format!("refs/tags/{name}")) =>
      {
        specs.push(format!("+refs/tags/{name}:refs/tags/{name}"));
      }
      reference => {
        warn!("The remote has no branch or tag named '{reference}'");
      }
    }
  }
  if specs.is_empty() {
    return Ok(HashMap::new());
  }
  let remote = repo
    .remote_at(endpoint)
    .gix_context("Invalid git endpoint URL")?
    .with_fetch_tags(gix::remote::fetch::Tags::None)
    .with_refspecs(
      specs.iter().map(String::as_str),
      gix::remote::Direction::Fetch,
    )
    .gix_context("Invalid git refspec")?;
  let connection = remote
    .connect(gix::remote::Direction::Fetch)
    .gix_context("Failed to connect to the git remote")?
    .with_credentials(credentials(token));
  let outcome = connection
    .prepare_fetch(gix::progress::Discard, Default::default())
    .gix_context("Failed to negotiate the git fetch")?
    // History is never read: one commit per ref suffices, and
    // keeps the cache small for large repositories.
    .with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(
      1.try_into().expect("nonzero"),
    ))
    .receive(gix::progress::Discard, interrupt)
    .gix_context("Failed to fetch from the git remote")?;

  // Resolve each requested ref against the handshake's ref
  // listing (peeled ids so annotated tags resolve to commits).
  let mut remote_refs = HashMap::new();
  for reference in &outcome.ref_map.remote_refs {
    let (name, target, peeled) = reference.unpack();
    if let Some(oid) = peeled.or(target) {
      remote_refs.insert(name.to_string(), oid.to_string());
    }
  }
  let mut resolved = HashMap::new();
  for reference in refs {
    let commit = match &reference {
      GitRef::Head => remote_refs.get("HEAD"),
      GitRef::Named(name) => remote_refs
        .get(format!("refs/heads/{name}").as_str())
        .or_else(|| {
          remote_refs.get(format!("refs/tags/{name}").as_str())
        }),
    };
    match commit {
      Some(commit) => {
        resolved.insert(reference, commit.clone());
      }
      // Absent from the result: the caller errors just the
      // sources that need this ref.
      None => {
        warn!("The remote has no branch or tag named '{reference}'")
      }
    }
  }
  Ok(resolved)
}

fn tree_blocking(
  cache_dir: &Path,
  commit: &str,
  subpath: &str,
) -> mogh_error::anyhow::Result<Vec<GitFile>> {
  let repo = open_cache(cache_dir)?;
  let id = gix::ObjectId::from_hex(commit.as_bytes())
    .gix_context("Invalid commit id")?;
  let commit = repo
    .find_object(id)
    .gix_context("Synced commit missing from the repository cache")?
    .peel_to_kind(gix::object::Kind::Commit)
    .gix_context("Synced ref does not point at a commit")?
    .into_commit();
  let mut tree = commit
    .tree()
    .gix_context("Failed to read the commit tree")?;
  let subpath = subpath.trim_matches('/');
  if !subpath.is_empty() {
    let entry = tree
      .peel_to_entry_by_path(subpath)
      .gix_context("Failed to look up the subpath")?
      .with_context(|| {
        format!("The repository has no '{subpath}' at the synced ref")
      })?;
    use gix::object::tree::EntryKind;
    match entry.mode().kind() {
      // A subpath naming a single file materializes just that
      // file, as the only file at the filesystem root.
      EntryKind::Blob | EntryKind::BlobExecutable => {
        let name =
          subpath.rsplit('/').next().unwrap_or(subpath).to_string();
        return Ok(vec![GitFile {
          path: name,
          oid: entry.oid().to_string(),
          executable: matches!(
            entry.mode().kind(),
            EntryKind::BlobExecutable
          ),
        }]);
      }
      EntryKind::Link => {
        return Err(anyhow!(
          "The subpath '{subpath}' is a symlink (not supported)"
        ));
      }
      EntryKind::Commit => {
        return Err(anyhow!(
          "The subpath '{subpath}' is a submodule (not supported)"
        ));
      }
      EntryKind::Tree => {
        tree = entry
          .object()
          .gix_context("Failed to read the subpath object")?
          .try_into_tree()
          .map_err(|_| {
            anyhow!("The subpath '{subpath}' is not a folder")
          })?;
      }
    }
  }
  let mut files = Vec::new();
  walk_tree(&repo, &tree, String::new(), &mut files)?;
  Ok(files)
}

fn walk_tree(
  repo: &gix::Repository,
  tree: &gix::Tree<'_>,
  prefix: String,
  files: &mut Vec<GitFile>,
) -> mogh_error::anyhow::Result<()> {
  for entry in tree.iter() {
    let entry = entry.gix_context("Failed to read a tree entry")?;
    let Ok(name) = std::str::from_utf8(entry.filename()) else {
      warn!(
        "Skipping git entry with non UTF-8 name under '{prefix}'"
      );
      continue;
    };
    // A well-formed tree never holds these, but a crafted /
    // un-fscked repository can: such names would collide with
    // real paths in the planner or create junk nodes.
    if name.is_empty()
      || name == "."
      || name == ".."
      || name.contains(['/', '\\', '\0'])
    {
      warn!(
        "Skipping unsafe git entry name {name:?} under '{prefix}'"
      );
      continue;
    }
    let path = if prefix.is_empty() {
      name.to_string()
    } else {
      format!("{prefix}/{name}")
    };
    use gix::object::tree::EntryKind;
    match entry.mode().kind() {
      EntryKind::Tree => {
        let subtree = repo
          .find_object(entry.oid())
          .gix_context("Failed to read a subtree")?
          .try_into_tree()
          .map_err(|_| anyhow!("Tree entry is not a tree"))?;
        walk_tree(repo, &subtree, path, files)?;
      }
      EntryKind::Blob | EntryKind::BlobExecutable => {
        files.push(GitFile {
          path,
          oid: entry.oid().to_string(),
          executable: matches!(
            entry.mode().kind(),
            EntryKind::BlobExecutable
          ),
        });
      }
      EntryKind::Link => {
        warn!("Skipping git symlink '{path}' (not supported)");
      }
      EntryKind::Commit => {
        warn!("Skipping git submodule '{path}' (not supported)");
      }
    }
  }
  Ok(())
}

fn blob_blocking(
  cache_dir: &Path,
  oid: &str,
) -> mogh_error::anyhow::Result<Option<String>> {
  let repo = open_cache(cache_dir)?;
  let id = gix::ObjectId::from_hex(oid.as_bytes())
    .gix_context("Invalid blob id")?;
  // Size from the object header, so an oversized blob is skipped
  // without decompressing it into memory first.
  let header = repo
    .find_header(id)
    .gix_context("Blob missing from the repository cache")?;
  if header.size() > MAX_BLOB_BYTES {
    warn!("Skipping git blob {oid}: exceeds {MAX_BLOB_BYTES} bytes");
    return Ok(None);
  }
  let data = repo
    .find_object(id)
    .gix_context("Blob missing from the repository cache")?
    .detach()
    .data;
  Ok(String::from_utf8(data).ok())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sh(dir: &Path, args: &[&str]) {
    let ok = std::process::Command::new(args[0])
      .args(&args[1..])
      .current_dir(dir)
      .env("GIT_AUTHOR_NAME", "t")
      .env("GIT_AUTHOR_EMAIL", "t@t")
      .env("GIT_COMMITTER_NAME", "t")
      .env("GIT_COMMITTER_EMAIL", "t@t")
      .output()
      .unwrap();
    assert!(ok.status.success(), "{args:?}: {ok:?}");
  }

  /// Needs the `git` CLI on PATH: skipped (passing, with a
  /// message) when `git --version` does not run.
  #[tokio::test]
  async fn git_client_end_to_end() {
    let git_available = std::process::Command::new("git")
      .arg("--version")
      .output()
      .is_ok_and(|out| out.status.success());
    if !git_available {
      eprintln!(
        "SKIP git_client_end_to_end: `git --version` failed (git \
         CLI not on PATH)"
      );
      return;
    }
    let base = std::env::temp_dir()
      .join(format!("cicada-git-spike-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let work = base.join("work");
    std::fs::create_dir_all(work.join("configs/nested")).unwrap();
    sh(&work, &["git", "init", "-b", "main"]);
    std::fs::write(work.join("root.txt"), "at-root").unwrap();
    std::fs::write(work.join("configs/app.env"), "A=1\n").unwrap();
    std::fs::write(work.join("configs/nested/deep.txt"), "deep")
      .unwrap();
    std::fs::write(work.join("configs/blob.bin"), [0u8, 159, 146])
      .unwrap();
    std::fs::write(work.join("configs/run.sh"), "#!/bin/sh\n")
      .unwrap();
    sh(&work, &["chmod", "+x", "configs/run.sh"]);
    sh(&work, &["git", "add", "."]);
    sh(&work, &["git", "commit", "-m", "one"]);
    sh(&work, &["git", "tag", "v1"]);
    std::fs::write(work.join("configs/app.env"), "A=2\n").unwrap();
    sh(&work, &["git", "add", "."]);
    sh(&work, &["git", "commit", "-m", "two"]);
    sh(&work, &["git", "branch", "feature"]);

    let git =
      Git::new(work.to_str().unwrap(), None, base.join("cache"));

    // ls-remote sees HEAD, branches and the tag.
    let refs = git.ls_remote().await.unwrap();
    let names: Vec<_> =
      refs.iter().map(|(name, _)| name.as_str()).collect();
    assert!(names.contains(&"HEAD"), "{names:?}");
    assert!(names.contains(&"refs/heads/main"), "{names:?}");
    assert!(names.contains(&"refs/tags/v1"), "{names:?}");

    // Fetch HEAD + branch + tag, resolving each to a commit.
    let resolved = git
      .fetch(vec![
        GitRef::Head,
        GitRef::Named("feature".into()),
        GitRef::Named("v1".into()),
      ])
      .await
      .unwrap();
    let head = resolved[&GitRef::Head].clone();
    let v1 = resolved[&GitRef::Named("v1".into())].clone();
    assert_eq!(head, resolved[&GitRef::Named("feature".into())]);
    assert_ne!(head, v1);

    // A missing ref is simply absent from the result (the sync
    // layer errors the sources that need it), and an empty request
    // is a no-op.
    let missing =
      git.fetch(vec![GitRef::Named("nope".into())]).await.unwrap();
    assert!(missing.is_empty(), "{missing:?}");
    assert!(git.fetch(Vec::new()).await.unwrap().is_empty());

    // Tree at subpath: files with paths + exec bits, binary and
    // nested included, and the v1 tag shows the old contents.
    let mut tree =
      git.tree(head.clone(), "configs".into()).await.unwrap();
    tree.sort_by(|a, b| a.path.cmp(&b.path));
    let paths: Vec<_> =
      tree.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
      paths,
      ["app.env", "blob.bin", "nested/deep.txt", "run.sh"]
    );
    assert!(tree.iter().any(|f| f.path == "run.sh" && f.executable));
    let app =
      tree.iter().find(|f| f.path == "app.env").unwrap().clone();
    assert_eq!(
      git.blob(app.oid).await.unwrap().as_deref(),
      Some("A=2\n")
    );
    let bin =
      tree.iter().find(|f| f.path == "blob.bin").unwrap().clone();
    assert_eq!(git.blob(bin.oid).await.unwrap(), None);
    let old = git.tree(v1, "configs".into()).await.unwrap();
    let old_app =
      old.iter().find(|f| f.path == "app.env").unwrap().clone();
    assert_eq!(
      git.blob(old_app.oid).await.unwrap().as_deref(),
      Some("A=1\n")
    );

    // Root subpath + missing subpath.
    let root = git.tree(head.clone(), "".into()).await.unwrap();
    assert!(root.iter().any(|f| f.path == "root.txt"));
    assert!(git.tree(head.clone(), "missing".into()).await.is_err());

    // A subpath naming a single file yields just that file at the
    // root (basename only), keeping its exec bit.
    let single = git
      .tree(head.clone(), "configs/app.env".into())
      .await
      .unwrap();
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].path, "app.env");
    assert!(!single[0].executable);
    assert_eq!(
      git.blob(single[0].oid.clone()).await.unwrap().as_deref(),
      Some("A=2\n")
    );
    let script =
      git.tree(head, "configs/run.sh".into()).await.unwrap();
    assert_eq!(script[0].path, "run.sh");
    assert!(script[0].executable);

    // A new commit is picked up by a second fetch into the same
    // cache (incremental).
    std::fs::write(work.join("configs/app.env"), "A=3\n").unwrap();
    sh(&work, &["git", "add", "."]);
    sh(&work, &["git", "commit", "-m", "three"]);
    let resolved = git.fetch(vec![GitRef::Head]).await.unwrap();
    let head2 = resolved[&GitRef::Head].clone();
    let tree2 = git.tree(head2, "configs".into()).await.unwrap();
    let app2 =
      tree2.iter().find(|f| f.path == "app.env").unwrap().clone();
    assert_eq!(
      git.blob(app2.oid).await.unwrap().as_deref(),
      Some("A=3\n")
    );

    let _ = std::fs::remove_dir_all(&base);
  }

  /// gix 0.88 appends each frame's call site (a cargo registry
  /// path) to its plain Display: rendered errors must keep the
  /// message and the full cause chain but no location.
  #[tokio::test]
  async fn gix_errors_render_without_locations() {
    let base = std::env::temp_dir()
      .join(format!("cicada-git-errors-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let git = Git::new(
      base.join("no-such-remote").to_str().unwrap(),
      None,
      base.join("cache"),
    );
    let bad_id = format!(
      "{:#}",
      git.tree("zz".into(), String::new()).await.unwrap_err()
    );
    assert!(bad_id.starts_with("Invalid commit id: "), "{bad_id}");
    let connect = format!("{:#}", git.ls_remote().await.unwrap_err());
    assert!(
      connect.starts_with("Failed to connect to the git remote: "),
      "{connect}"
    );
    // A transport error: the io::Error and its payload must not
    // both be rendered.
    let http =
      Git::new("http://127.0.0.1:1/x.git", None, base.join("http"));
    let refused =
      format!("{:#}", http.ls_remote().await.unwrap_err());
    assert!(
      refused.starts_with("Failed to list the git remote's refs: ")
        && refused.contains("Connection refused"),
      "{refused}"
    );
    let segments = refused.split(": ").collect::<Vec<_>>();
    for (i, segment) in segments.iter().enumerate() {
      assert!(
        !segments[i + 1..].contains(segment),
        "segment {segment:?} repeats in {refused}"
      );
    }
    for text in [&bad_id, &connect, &refused] {
      assert!(!text.contains(", at "), "{text}");
      assert!(!text.contains(".rs:"), "{text}");
    }
    let _ = std::fs::remove_dir_all(&base);
  }
}
