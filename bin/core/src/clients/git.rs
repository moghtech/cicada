//! Git client for `Git` kind filesystem providers, built on gix
//! (no `git` binary on the Core host). Each repository sourced
//! from a provider keeps a bare copy under the provider's cache
//! directory — purely a cache: it can be cleared (or live on a
//! tmpfs) and is refetched on the next sync, and one that piled up
//! packs is re-cloned ([MAX_CACHE_PACKS]). Transport is https
//! (or local paths, mainly for tests), authenticated with an
//! optional token sent as the basic-auth password (GitHub /
//! GitLab / Gitea all accept token-as-password).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};

use crate::clients::{
  MAX_WALK_DEPTH, MAX_WALK_NODES, MAX_WALK_PATH_BYTES,
};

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

/// The largest commit (or annotated tag) object the sync inflates.
/// A commit holds its tree id, parents, signature and message: a
/// few KiB, rarely tens. zlib compresses one byte repeated about
/// 1000:1, so a pack far within [MAX_FETCH_BYTES] can carry a
/// commit of gigabytes, which anyone pushing to the synced branch
/// can make: its size is read from the object header first, and
/// one past this fails the sync before it is inflated.
const MAX_COMMIT_BYTES: u64 = 1 << 20;

/// The largest tree object the walk inflates, checked like
/// [MAX_COMMIT_BYTES]. An entry is its mode, its name and an object
/// id, so a tree of [MAX_WALK_NODES] entries named up to the node
/// name limit (255 bytes) takes about 30 MB: every tree the walk
/// could take whole fits.
const MAX_TREE_BYTES: u64 = 32 << 20;

/// The largest single allocation gix makes for object data of the
/// cache (`gitoxide.objects.allocLimit`): every object lookup, and
/// the fetch's pack indexing, which inflates each object received
/// to hash it (gix-pack 0.77 `cache/delta/traverse/resolve.rs`
/// checks the declared size of each base and delta result against
/// it, `index/write/mod.rs` hands it over, gix 0.90
/// `remote/connection/fetch/receive_pack.rs` sets it from the
/// repository's config). Without it a crafted object of gigabytes
/// is inflated by the fetch itself. A blob up to [MAX_BLOB_BYTES]
/// fits, with room to spare; a larger object fails the fetch
/// instead of being skipped once read.
const ALLOC_LIMIT: u64 = MAX_BLOB_BYTES + (16 << 20);

/// What the sync inflates at most: [ALLOC_LIMIT],
/// [MAX_COMMIT_BYTES], [MAX_TREE_BYTES] (lowered by the tests).
#[derive(Clone, Copy)]
struct ObjectLimits {
  alloc: u64,
  commit: u64,
  tree: u64,
}

impl ObjectLimits {
  const DEFAULT: ObjectLimits = ObjectLimits {
    alloc: ALLOC_LIMIT,
    commit: MAX_COMMIT_BYTES,
    tree: MAX_TREE_BYTES,
  };
}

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
/// verification and TestRepository. Over https the 30s
/// transport limit above applies first.
const LS_REMOTE_TIMEOUT: Duration = Duration::from_secs(60);

/// The most a fetch may receive: the pack the remote sends for the
/// refs' commits (depth 1, so every blob of their trees), whatever
/// the blob size limit later skips ([MAX_BLOB_BYTES] applies when a
/// blob is read back; the fetch itself refuses an object past
/// [ALLOC_LIMIT] once inflated). Past it the transfer is stopped and
/// the fetch fails before the pack lands in the cache, which may
/// live on a tmpfs: a ref holding multi-GB blobs would otherwise be
/// downloaded into it on every change.
const MAX_FETCH_BYTES: u64 = 2 << 30;

/// A repository cache holding more packs than this is re-cloned by
/// its next fetch. Every fetch that brings changes adds a pack, and
/// the objects of the commits it replaces stay behind in the older
/// ones (history is never read again); gix has no repack / gc. Past
/// the limit the fetch removes the cache and starts over as a fresh
/// shallow clone: one pack, holding only the commits synced now.
/// git's own `gc.autoPackLimit` defaults to the same 50.
const MAX_CACHE_PACKS: usize = 50;

pub struct Git {
  /// Clone URL: https, or a local path / `file://` URL.
  endpoint: String,
  /// Token sent as the basic-auth password, resolved by the
  /// caller from the provider's credential source. None for
  /// public repositories.
  token: Option<SecretString>,
  /// The repository's bare cache directory.
  cache_dir: PathBuf,
  /// See [MAX_CACHE_PACKS] (lowered by the tests).
  max_packs: usize,
  /// See [MAX_FETCH_BYTES] (lowered by the tests).
  max_fetch_bytes: u64,
  limits: ObjectLimits,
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
      max_packs: MAX_CACHE_PACKS,
      max_fetch_bytes: MAX_FETCH_BYTES,
      limits: ObjectLimits::DEFAULT,
    }
  }

  /// [Git::new] with other object limits than [ObjectLimits::DEFAULT].
  #[cfg(test)]
  fn with_limits(mut self, limits: ObjectLimits) -> Git {
    self.limits = limits;
    self
  }

  /// [Git::new] with another pack limit than [MAX_CACHE_PACKS].
  #[cfg(test)]
  fn with_max_packs(mut self, max_packs: usize) -> Git {
    self.max_packs = max_packs;
    self
  }

  /// [Git::new] with another fetch budget than [MAX_FETCH_BYTES].
  #[cfg(test)]
  fn with_max_fetch_bytes(mut self, max_fetch_bytes: u64) -> Git {
    self.max_fetch_bytes = max_fetch_bytes;
    self
  }

  /// The remote's refs (full names) with their target commits,
  /// without fetching objects. Used to verify config /
  /// credentials at create and by TestRepository.
  pub async fn ls_remote(
    &self,
  ) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
    let endpoint = self.endpoint.clone();
    let token = self.token.clone();
    let cache_dir = self.cache_dir.clone();
    let alloc = self.limits.alloc;
    let task = tokio::task::spawn_blocking(move || {
      let repo = open_cache(&cache_dir, alloc)?;
      ls_remote_blocking(&repo, &endpoint, token)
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
  /// first use, re-cloned past [MAX_CACHE_PACKS]) and resolve each
  /// to its commit id. Refs the remote no longer has are absent
  /// from the result (the caller fails just the sources using
  /// them), so one deleted branch does not stop the repo's other
  /// sources from syncing.
  ///
  /// The caller holds the lock its cache is used under (the
  /// provider's sync lock): a re-clone removes the cache first.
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
    let max_packs = self.max_packs;
    let alloc = self.limits.alloc;
    let interrupt = Arc::new(AtomicBool::new(false));
    let budget = FetchBudget::new(self.max_fetch_bytes, &interrupt);
    let flag = interrupt.clone();
    let task = tokio::task::spawn_blocking(move || {
      if pack_count(&cache_dir) > max_packs {
        // Removed whole: the fetch below starts over from the
        // remote, a fresh shallow clone (see [MAX_CACHE_PACKS]).
        info!(
          "Re-cloning the repository cache at {cache_dir:?}: it \
          holds more than {max_packs} packs"
        );
        std::fs::remove_dir_all(&cache_dir).with_context(|| {
          format!(
            "Failed to remove the repository cache at {cache_dir:?} \
            for a re-clone"
          )
        })?;
      }
      fetch_blocking(
        &endpoint, token, &cache_dir, alloc, refs, &flag, budget,
      )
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
  /// submodules, non-UTF-8 names and names `valid_name` refuses
  /// (the node name rule: a node the API could not create) are
  /// skipped with a warning, a folder's with its whole subtree. The
  /// walk is bounded ([MAX_WALK_NODES], [MAX_WALK_DEPTH],
  /// [MAX_WALK_PATH_BYTES]): a tree over a bound fails it.
  pub async fn tree(
    &self,
    commit: String,
    subpath: String,
    valid_name: fn(&str) -> bool,
  ) -> mogh_error::anyhow::Result<Vec<GitFile>> {
    let cache_dir = self.cache_dir.clone();
    let limits = self.limits;
    tokio::task::spawn_blocking(move || {
      tree_blocking(&cache_dir, limits, &commit, &subpath, valid_name)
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
    let alloc = self.limits.alloc;
    tokio::task::spawn_blocking(move || {
      blob_blocking(&cache_dir, alloc, &oid)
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
/// `io::Error` carrying a custom error shows up twice: once as the
/// `io::Error` (whose Display is its payload's) and again as the
/// payload itself. When the payload is itself a gix error (as the
/// http transport's are), its alternate Display already holds its
/// whole cause chain, which gix then walks again. A segment whose
/// text the segments after it already spell out is dropped.
///
/// Control characters are escaped: a server's `ERR` packet line is
/// rendered as the server sent it, and the text reaches the logs
/// and the sources' `last_error` (a raw line break would forge log
/// lines).
fn gix_error(
  error: impl Into<gix::Error>,
) -> mogh_error::anyhow::Error {
  let error: gix::Error = error.into();
  let segments = error
    .iter_errors_with_locations()
    .map(|source| format!("{source:#}"))
    .collect::<Vec<_>>();
  let segments = segments
    .iter()
    .enumerate()
    .filter(|(i, segment)| {
      let rest = segments[i + 1..].join(": ");
      rest != **segment && !rest.starts_with(&format!("{segment}: "))
    })
    .map(|(_, segment)| segment.as_str())
    .collect::<Vec<_>>();
  mogh_error::anyhow::Error::msg(super::escape_control(
    segments.join(": "),
  ))
}

/// `.context(..)` for gix results: gix errors (`gix::Exn`) are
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

/// How many packs the bare cache repository holds (0 when it does
/// not exist yet).
pub(crate) fn pack_count(cache_dir: &Path) -> usize {
  std::fs::read_dir(cache_dir.join("objects").join("pack"))
    .map(|entries| {
      entries
        .filter_map(Result::ok)
        .filter(|entry| {
          entry.path().extension().is_some_and(|ext| ext == "pack")
        })
        .count()
    })
    .unwrap_or(0)
}

/// Open the bare cache repository, initializing it on first use.
/// Opened isolated: the Core host's git configuration must not
/// influence syncs. Every allocation for object data is limited to
/// `alloc_limit` bytes ([ALLOC_LIMIT]): the cache belongs to Core,
/// so gix trusts it fully and would apply no limit of its own.
fn open_cache(
  cache_dir: &Path,
  alloc_limit: u64,
) -> mogh_error::anyhow::Result<gix::Repository> {
  let open = |dir: &Path| {
    gix::open_opts(
      dir,
      gix::open::Options::isolated().config_overrides([format!(
        "gitoxide.objects.allocLimit={alloc_limit}"
      )]),
    )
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

/// The credentials callback: answer a `Get` for the endpoint's own
/// scheme, host and port with the token as the basic-auth password
/// (any username works for forge tokens), and nothing for any other
/// url. gix follows the first redirect of a handshake and asks again
/// for the url it led to (dropping the credentials when the host
/// changed): the token must not follow it to another host.
fn credentials(
  endpoint: &str,
  token: Option<SecretString>,
) -> impl FnMut(
  gix::credentials::helper::Action,
)
  -> gix::Result<Option<gix::credentials::protocol::Outcome>> {
  let endpoint = origin(endpoint.into());
  move |action| match action {
    gix::credentials::helper::Action::Get(context) => {
      let same_origin = endpoint.is_some()
        && context.url.as_ref().and_then(|url| origin(url.as_ref()))
          == endpoint;
      if !same_origin {
        return Ok(None);
      }
      Ok(token.as_ref().map(|token| {
        gix::credentials::protocol::Outcome {
          credentials:
            gix::sec::identity::Credentials::UsernamePassword {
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

/// The scheme, host (lowercased) and port (or the scheme's default)
/// of a url; None without a host.
fn origin(
  url: &gix::bstr::BStr,
) -> Option<(gix::url::Scheme, String, Option<u16>)> {
  let url = gix::url::parse(url).ok()?;
  let host = url.host()?.to_ascii_lowercase();
  Some((url.scheme.clone(), host, url.port_or_default()))
}

fn ls_remote_blocking(
  repo: &gix::Repository,
  endpoint: &str,
  token: Option<SecretString>,
) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
  let remote = repo
    .remote_at(endpoint)
    .gix_context("Invalid git endpoint URL")?;
  let connection = remote
    .connect(gix::remote::Direction::Fetch)
    .gix_context("Failed to connect to the git remote")?
    .with_credentials(credentials(endpoint, token));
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
  alloc_limit: u64,
  refs: Vec<GitRef>,
  interrupt: &AtomicBool,
  budget: FetchBudget,
) -> mogh_error::anyhow::Result<HashMap<GitRef, String>> {
  let repo = open_cache(cache_dir, alloc_limit)?;
  // Filter the requested refs against the remote's advertisement
  // first: gix rejects a fetch in which no refspec matches, and a
  // ref deleted upstream must fail only the sources that use it —
  // absent from the result, never an error for the whole fetch.
  let advertised: std::collections::HashSet<String> =
    ls_remote_blocking(&repo, endpoint, token.clone())?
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
    .with_credentials(credentials(endpoint, token));
  let outcome = connection
    .prepare_fetch(gix::progress::Discard, Default::default())
    .gix_context("Failed to negotiate the git fetch")?
    // History is never read: one commit per ref suffices, and
    // keeps the cache small for large repositories.
    .with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(
      1.try_into().expect("nonzero"),
    ))
    .receive(budget.clone(), interrupt)
    .map_err(|e| {
      if budget.exceeded() {
        // Stopped by the budget, not failed: say so, rather than
        // the interruption's error.
        return anyhow!(
          "The fetch was stopped after {} bytes: the files at the \
          synced ref are too large to sync (the repository's tree is \
          fetched whole, whatever the subpath). Remove the large \
          files from the ref, or sync from a repository without them",
          budget.state.limit
        );
      }
      let error = gix_error(e);
      // gix-pack refusing an allocation past the limit ("Entry too
      // large to fit in memory"): an object it would have inflated
      // to index the pack.
      if error.to_string().contains("too large to fit in memory") {
        return anyhow!(
          "The fetch was stopped: an object at the synced ref is \
          larger than {alloc_limit} bytes once inflated (a file over \
          the size limit, or a crafted commit or tree), and is not \
          read. Remove it from the ref, or sync from a ref without it"
        );
      }
      error
    })
    .context("Failed to fetch from the git remote")?;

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

/// gix-pack's progress id of the pack bytes it reads
/// (`gix_pack::bundle::write::ProgressId::ReadPackBytes`): the
/// bytes a fetch receives.
const READ_PACK_BYTES: gix::progress::Id = *b"BWRB";

/// A fetch's progress, discarding everything but the count of the
/// pack bytes received: past [MAX_FETCH_BYTES] (the limit given) it
/// raises the fetch's interrupt flag, which gix checks on every
/// read of the pack, so the transfer stops and the fetch fails
/// before the pack is written into the cache (its temporary file
/// removed). Clones share the count.
#[derive(Clone)]
struct FetchBudget {
  state: Arc<BudgetState>,
  /// Whether this progress counts toward the budget: gix's "read
  /// pack" progress ([READ_PACK_BYTES]).
  counts: bool,
  /// This progress' own step, as the trait hands it out.
  step: gix::progress::StepShared,
}

struct BudgetState {
  limit: u64,
  received: AtomicU64,
  exceeded: AtomicBool,
  interrupt: Arc<AtomicBool>,
}

impl FetchBudget {
  fn new(limit: u64, interrupt: &Arc<AtomicBool>) -> FetchBudget {
    FetchBudget {
      state: Arc::new(BudgetState {
        limit,
        received: AtomicU64::new(0),
        exceeded: AtomicBool::new(false),
        interrupt: interrupt.clone(),
      }),
      counts: false,
      step: Default::default(),
    }
  }

  fn child(&self, counts: bool) -> FetchBudget {
    FetchBudget {
      state: self.state.clone(),
      counts,
      step: Default::default(),
    }
  }

  /// Whether the fetch was stopped for receiving too much.
  fn exceeded(&self) -> bool {
    self.state.exceeded.load(Ordering::Relaxed)
  }
}

impl gix::progress::Count for FetchBudget {
  fn set(&self, step: gix::progress::Step) {
    self.step.store(step, Ordering::Relaxed);
  }

  fn step(&self) -> gix::progress::Step {
    self.step.load(Ordering::Relaxed)
  }

  fn inc_by(&self, step: gix::progress::Step) {
    self.step.fetch_add(step, Ordering::Relaxed);
    if !self.counts {
      return;
    }
    let step = step as u64;
    let received =
      self.state.received.fetch_add(step, Ordering::Relaxed) + step;
    if received > self.state.limit {
      self.state.exceeded.store(true, Ordering::Relaxed);
      self.state.interrupt.store(true, Ordering::Relaxed);
    }
  }

  fn counter(&self) -> gix::progress::StepShared {
    self.step.clone()
  }
}

impl gix::progress::Progress for FetchBudget {
  fn init(
    &mut self,
    _max: Option<gix::progress::Step>,
    _unit: Option<gix::progress::Unit>,
  ) {
  }

  fn set_name(&mut self, _name: String) {}

  fn name(&self) -> Option<String> {
    None
  }

  fn id(&self) -> gix::progress::Id {
    if self.counts {
      READ_PACK_BYTES
    } else {
      gix::progress::UNKNOWN
    }
  }

  fn message(
    &self,
    _level: gix::progress::MessageLevel,
    _message: String,
  ) {
  }
}

impl gix::progress::NestedProgress for FetchBudget {
  type SubProgress = FetchBudget;

  fn add_child(&mut self, _name: impl Into<String>) -> FetchBudget {
    self.child(false)
  }

  fn add_child_with_id(
    &mut self,
    _name: impl Into<String>,
    id: gix::progress::Id,
  ) -> FetchBudget {
    self.child(id == READ_PACK_BYTES)
  }
}

/// The object, inflated only once its header says it takes at most
/// `max` bytes (see [MAX_COMMIT_BYTES]). `what` names it in the
/// refusal, `missing` is the context of a failed lookup.
fn find_bounded<'repo>(
  repo: &'repo gix::Repository,
  id: gix::ObjectId,
  max: u64,
  what: &str,
  missing: &'static str,
) -> mogh_error::anyhow::Result<gix::Object<'repo>> {
  let size = repo.find_header(id).gix_context(missing)?.size();
  if size > max {
    return Err(anyhow!(
      "The git {what} {id} takes {size} bytes, more than the {max} a \
      sync reads"
    ));
  }
  repo.find_object(id).gix_context(missing)
}

/// [find_bounded] for a tree.
fn find_tree<'repo>(
  repo: &'repo gix::Repository,
  id: gix::ObjectId,
  max: u64,
  missing: &'static str,
) -> mogh_error::anyhow::Result<gix::Tree<'repo>> {
  find_bounded(repo, id, max, "tree", missing)?
    .try_into_tree()
    .map_err(|_| anyhow!("Tree entry is not a tree"))
}

/// The most annotated tags followed from a synced id to its commit
/// (the ids are peeled already: a tag object is the exception).
const MAX_TAG_PEELS: usize = 8;

fn tree_blocking(
  cache_dir: &Path,
  limits: ObjectLimits,
  commit: &str,
  subpath: &str,
  valid_name: fn(&str) -> bool,
) -> mogh_error::anyhow::Result<Vec<GitFile>> {
  const MISSING: &str =
    "Synced commit missing from the repository cache";
  let repo = open_cache(cache_dir, limits.alloc)?;
  let id = gix::ObjectId::from_hex(commit.as_bytes())
    .gix_context("Invalid commit id")?;
  let mut object =
    find_bounded(&repo, id, limits.commit, "commit", MISSING)?;
  for _ in 0..MAX_TAG_PEELS {
    if object.kind != gix::object::Kind::Tag {
      break;
    }
    let target = object
      .into_tag()
      .target_id()
      .gix_context("Failed to read the synced tag")?
      .detach();
    object =
      find_bounded(&repo, target, limits.commit, "commit", MISSING)?;
  }
  if object.kind != gix::object::Kind::Commit {
    return Err(anyhow!("Synced ref does not point at a commit"));
  }
  let tree_id = object
    .into_commit()
    .tree_id()
    .gix_context("Failed to read the commit tree")?
    .detach();
  let mut tree = find_tree(
    &repo,
    tree_id,
    limits.tree,
    "Failed to read the commit tree",
  )?;
  let subpath = subpath.trim_matches('/');
  if !subpath.is_empty() {
    // Looked up one folder at a time, each tree read bounded.
    let components = subpath
      .split('/')
      .filter(|component| !component.is_empty() && *component != ".")
      .collect::<Vec<_>>();
    let missing = || {
      anyhow!("The repository has no '{subpath}' at the synced ref")
    };
    let (last, folders) =
      components.split_last().ok_or_else(missing)?;
    for folder in folders {
      let id = match tree.find_entry(*folder) {
        Some(entry) if entry.mode().is_tree() => {
          entry.oid().to_owned()
        }
        _ => return Err(missing()),
      };
      tree = find_tree(
        &repo,
        id,
        limits.tree,
        "Failed to look up the subpath",
      )?;
    }
    let (mode, oid) = tree
      .find_entry(*last)
      .map(|entry| (entry.mode(), entry.oid().to_owned()))
      .ok_or_else(missing)?;
    use gix::object::tree::EntryKind;
    match mode.kind() {
      // A subpath naming a single file materializes just that
      // file, as the only file at the filesystem root.
      EntryKind::Blob | EntryKind::BlobExecutable => {
        let name = last.to_string();
        if !valid_name(&name) {
          return Err(anyhow!(
            "The subpath's file name {name:?} is not a valid node \
            name"
          ));
        }
        return Ok(vec![GitFile {
          path: name,
          oid: oid.to_string(),
          executable: matches!(
            mode.kind(),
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
        tree = find_tree(
          &repo,
          oid,
          limits.tree,
          "Failed to read the subpath object",
        )?;
      }
    }
  }
  walk_tree(&repo, tree.id, limits.tree, valid_name)
}

/// The files of the tree, walked iteratively (an explicit stack, not
/// the blocking thread's) within the walk bounds, like the Cicada
/// walk: every entry counts, and an entry over a bound fails the
/// whole walk — an incomplete tree must never reach the plan, which
/// would archive everything missing from it.
fn walk_tree(
  repo: &gix::Repository,
  root: gix::ObjectId,
  max_tree_bytes: u64,
  valid_name: fn(&str) -> bool,
) -> mogh_error::anyhow::Result<Vec<GitFile>> {
  use gix::object::tree::EntryKind;
  let mut files = Vec::new();
  let mut walked = 0usize;
  let mut path_bytes = 0usize;
  let mut trees = vec![(root, String::new(), 0usize)];
  while let Some((id, prefix, depth)) = trees.pop() {
    // Bounded before it is inflated: the entry bounds below count
    // only once the whole tree object is in memory.
    let tree = find_tree(
      repo,
      id,
      max_tree_bytes,
      "Failed to read a subtree",
    )?;
    for entry in tree.iter() {
      let entry = entry.gix_context("Failed to read a tree entry")?;
      walked += 1;
      if walked > MAX_WALK_NODES {
        return Err(anyhow!(
          "The git tree holds more than {MAX_WALK_NODES} entries"
        ));
      }
      let Ok(name) = std::str::from_utf8(entry.filename()) else {
        warn!(
          "Skipping git entry with non UTF-8 name under '{prefix}'"
        );
        continue;
      };
      // A well-formed tree never holds most of these, but a crafted
      // / un-fscked repository can: such names would collide with
      // real paths in the planner, fail the node insert, or become
      // nodes the API could never create (the node name rule).
      if name.contains('\\') || !valid_name(name) {
        warn!(
          "Skipping git entry {name:?} under '{prefix}': not a \
          valid node name"
        );
        continue;
      }
      let path = if prefix.is_empty() {
        name.to_string()
      } else {
        format!("{prefix}/{name}")
      };
      path_bytes += path.len();
      if path_bytes > MAX_WALK_PATH_BYTES {
        return Err(anyhow!(
          "The git tree's paths exceed {MAX_WALK_PATH_BYTES} bytes"
        ));
      }
      match entry.mode().kind() {
        EntryKind::Tree => {
          if depth + 1 > MAX_WALK_DEPTH {
            return Err(anyhow!(
              "The git tree is deeper than {MAX_WALK_DEPTH} folders"
            ));
          }
          trees.push((entry.oid().to_owned(), path, depth + 1));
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
  }
  Ok(files)
}

fn blob_blocking(
  cache_dir: &Path,
  alloc_limit: u64,
  oid: &str,
) -> mogh_error::anyhow::Result<Option<String>> {
  let repo = open_cache(cache_dir, alloc_limit)?;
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
  use crate::filesystem_providers::valid_node_name;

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
    let mut tree = git
      .tree(head.clone(), "configs".into(), valid_node_name)
      .await
      .unwrap();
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
    let old = git
      .tree(v1, "configs".into(), valid_node_name)
      .await
      .unwrap();
    let old_app =
      old.iter().find(|f| f.path == "app.env").unwrap().clone();
    assert_eq!(
      git.blob(old_app.oid).await.unwrap().as_deref(),
      Some("A=1\n")
    );

    // Root subpath + missing subpath.
    let root = git
      .tree(head.clone(), "".into(), valid_node_name)
      .await
      .unwrap();
    assert!(root.iter().any(|f| f.path == "root.txt"));
    assert!(
      git
        .tree(head.clone(), "missing".into(), valid_node_name)
        .await
        .is_err()
    );

    // A subpath naming a single file yields just that file at the
    // root (basename only), keeping its exec bit.
    let single = git
      .tree(head.clone(), "configs/app.env".into(), valid_node_name)
      .await
      .unwrap();
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].path, "app.env");
    assert!(!single[0].executable);
    assert_eq!(
      git.blob(single[0].oid.clone()).await.unwrap().as_deref(),
      Some("A=2\n")
    );
    let script = git
      .tree(head, "configs/run.sh".into(), valid_node_name)
      .await
      .unwrap();
    assert_eq!(script[0].path, "run.sh");
    assert!(script[0].executable);

    // A new commit is picked up by a second fetch into the same
    // cache (incremental).
    std::fs::write(work.join("configs/app.env"), "A=3\n").unwrap();
    sh(&work, &["git", "add", "."]);
    sh(&work, &["git", "commit", "-m", "three"]);
    let resolved = git.fetch(vec![GitRef::Head]).await.unwrap();
    let head2 = resolved[&GitRef::Head].clone();
    let tree2 = git
      .tree(head2, "configs".into(), valid_node_name)
      .await
      .unwrap();
    let app2 =
      tree2.iter().find(|f| f.path == "app.env").unwrap().clone();
    assert_eq!(
      git.blob(app2.oid).await.unwrap().as_deref(),
      Some("A=3\n")
    );

    let _ = std::fs::remove_dir_all(&base);
  }

  /// Every fetch bringing changes adds a pack to the cache; past
  /// the limit the next fetch re-clones it: one pack again, holding
  /// only the commit synced now (the replaced commits are gone),
  /// with the synced tree intact.
  #[tokio::test]
  async fn caches_past_the_pack_limit_are_recloned() {
    if !std::process::Command::new("git")
      .arg("--version")
      .output()
      .is_ok_and(|out| out.status.success())
    {
      eprintln!("SKIP caches_past_the_pack_limit_are_recloned");
      return;
    }
    let base = std::env::temp_dir()
      .join(format!("cicada-git-packs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let work = base.join("work");
    std::fs::create_dir_all(&work).unwrap();
    sh(&work, &["git", "init", "-b", "main"]);
    let cache = base.join("cache");
    let git = Git::new(work.to_str().unwrap(), None, cache.clone())
      .with_max_packs(3);
    let mut commits = Vec::new();
    for i in 1..=4 {
      std::fs::write(work.join("app.env"), format!("A={i}\n"))
        .unwrap();
      sh(&work, &["git", "add", "."]);
      sh(&work, &["git", "commit", "-m", &format!("c{i}")]);
      commits.push(
        git.fetch(vec![GitRef::Head]).await.unwrap()[&GitRef::Head]
          .clone(),
      );
      assert_eq!(pack_count(&cache), i, "after fetch {i}");
    }
    // The first commit is still in the cache (an older pack).
    assert!(
      git
        .tree(commits[0].clone(), String::new(), valid_node_name)
        .await
        .is_ok()
    );

    // Past the limit (4 > 3): the next fetch re-clones.
    std::fs::write(work.join("app.env"), "A=5\n").unwrap();
    sh(&work, &["git", "add", "."]);
    sh(&work, &["git", "commit", "-m", "c5"]);
    let head = git.fetch(vec![GitRef::Head]).await.unwrap()
      [&GitRef::Head]
      .clone();
    assert_eq!(pack_count(&cache), 1);
    let tree = git
      .tree(head, String::new(), valid_node_name)
      .await
      .unwrap();
    assert_eq!(
      git.blob(tree[0].oid.clone()).await.unwrap().as_deref(),
      Some("A=5\n")
    );
    let error = format!(
      "{:#}",
      git
        .tree(commits[0].clone(), String::new(), valid_node_name)
        .await
        .unwrap_err()
    );
    assert!(error.contains("missing"), "{error}");

    // Under the limit again: fetches add packs as before.
    std::fs::write(work.join("app.env"), "A=6\n").unwrap();
    sh(&work, &["git", "add", "."]);
    sh(&work, &["git", "commit", "-m", "c6"]);
    git.fetch(vec![GitRef::Head]).await.unwrap();
    assert_eq!(pack_count(&cache), 2);
    let _ = std::fs::remove_dir_all(&base);
  }

  /// A fetch receiving more than its byte budget is stopped and
  /// fails, saying why, before the pack lands in the cache: none is
  /// left there (nor a temporary one), and the cache still works
  /// for a fetch within the budget.
  #[tokio::test]
  async fn fetches_past_the_byte_budget_are_stopped() {
    if !std::process::Command::new("git")
      .arg("--version")
      .output()
      .is_ok_and(|out| out.status.success())
    {
      eprintln!("SKIP fetches_past_the_byte_budget_are_stopped");
      return;
    }
    let base = std::env::temp_dir()
      .join(format!("cicada-git-budget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let work = base.join("work");
    std::fs::create_dir_all(&work).unwrap();
    sh(&work, &["git", "init", "-b", "main"]);
    // 1 MiB that does not compress (a pack holds it whole).
    let mut state = 0x2545f4914f6cdd1du64;
    let noise = (0..1 << 20)
      .map(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
      })
      .collect::<Vec<_>>();
    std::fs::write(work.join("large.bin"), &noise).unwrap();
    std::fs::write(work.join("app.env"), "A=1\n").unwrap();
    sh(&work, &["git", "add", "."]);
    sh(&work, &["git", "commit", "-m", "large"]);
    let cache = base.join("cache");

    let budget =
      Git::new(work.to_str().unwrap(), None, cache.clone())
        .with_max_fetch_bytes(256 << 10);
    let error = format!(
      "{:#}",
      budget.fetch(vec![GitRef::Head]).await.unwrap_err()
    );
    assert!(error.contains("stopped after"), "{error}");
    assert_eq!(pack_count(&cache), 0);
    let left = std::fs::read_dir(cache.join("objects").join("pack"))
      .map(|entries| entries.count())
      .unwrap_or(0);
    assert_eq!(left, 0, "nothing of the pack stays in the cache");

    let head = Git::new(work.to_str().unwrap(), None, cache.clone())
      .fetch(vec![GitRef::Head])
      .await
      .unwrap()[&GitRef::Head]
      .clone();
    assert_eq!(pack_count(&cache), 1);
    let tree = Git::new(work.to_str().unwrap(), None, cache.clone())
      .tree(head, String::new(), valid_node_name)
      .await
      .unwrap();
    assert_eq!(tree.len(), 2);
    let _ = std::fs::remove_dir_all(&base);
  }

  /// Runs `git` in `dir` with `input` on stdin: its trimmed stdout.
  fn git_with_input(
    dir: &Path,
    args: &[&str],
    input: &str,
  ) -> String {
    use std::io::Write as _;
    let mut child = std::process::Command::new("git")
      .args(args)
      .current_dir(dir)
      .stdin(std::process::Stdio::piped())
      .stdout(std::process::Stdio::piped())
      .env("GIT_AUTHOR_NAME", "t")
      .env("GIT_AUTHOR_EMAIL", "t@t")
      .env("GIT_COMMITTER_NAME", "t")
      .env("GIT_COMMITTER_EMAIL", "t@t")
      .spawn()
      .unwrap();
    child
      .stdin
      .take()
      .unwrap()
      .write_all(input.as_bytes())
      .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
  }

  /// A repository (under a fresh temp dir named after `test`) whose
  /// HEAD commit, with `message`, holds the tree `build` makes with
  /// `git mktree`: the git client of a cache for it (with `limits`),
  /// that commit and the temp dir. None (the test skips) without the
  /// `git` CLI.
  fn crafted_commit(
    test: &str,
    message: &str,
    limits: ObjectLimits,
    build: impl FnOnce(&dyn Fn(&str) -> String, &str) -> String,
  ) -> Option<(Git, String, PathBuf)> {
    if !std::process::Command::new("git")
      .arg("--version")
      .output()
      .is_ok_and(|out| out.status.success())
    {
      eprintln!("SKIP {test}: `git --version` failed");
      return None;
    }
    let base = std::env::temp_dir()
      .join(format!("cicada-git-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let work = base.join("work");
    std::fs::create_dir_all(&work).unwrap();
    sh(&work, &["git", "init", "-b", "main"]);
    let blob =
      git_with_input(&work, &["hash-object", "-w", "--stdin"], "x\n");
    let mktree = |entries: &str| {
      git_with_input(&work, &["mktree", "-z", "--missing"], entries)
    };
    let tree = build(&mktree, &blob);
    let commit = git_with_input(
      &work,
      &["commit-tree", &tree, "-F", "-"],
      message,
    );
    sh(&work, &["git", "update-ref", "refs/heads/main", &commit]);
    let git =
      Git::new(work.to_str().unwrap(), None, base.join("cache"))
        .with_limits(limits);
    Some((git, commit, base))
  }

  /// [crafted_commit] with the default limits, fetched into its
  /// cache.
  async fn crafted_repo(
    test: &str,
    build: impl FnOnce(&dyn Fn(&str) -> String, &str) -> String,
  ) -> Option<(Git, String, PathBuf)> {
    let (git, commit, base) =
      crafted_commit(test, "crafted", ObjectLimits::DEFAULT, build)?;
    let resolved = git.fetch(vec![GitRef::Head]).await.unwrap();
    assert_eq!(resolved[&GitRef::Head], commit);
    Some((git, commit, base))
  }

  /// A commit whose message alone is past [MAX_COMMIT_BYTES] (one
  /// byte repeated: a few KiB in the pack) is refused by its
  /// header, never inflated; and the fetch itself, which inflates
  /// every object it receives to index it, refuses an object past
  /// the allocation limit instead of inflating it.
  #[tokio::test]
  async fn oversize_commits_are_refused_uninflated() {
    let message = "x".repeat(2 << 20);
    let build = |mktree: &dyn Fn(&str) -> String, blob: &str| {
      mktree(&entries(&[("100644", blob, "a.txt")]))
    };
    let Some((git, commit, base)) = crafted_commit(
      "bigcommit",
      &message,
      ObjectLimits::DEFAULT,
      build,
    ) else {
      return;
    };
    git.fetch(vec![GitRef::Head]).await.unwrap();
    let error = format!(
      "{:#}",
      git
        .tree(commit, String::new(), valid_node_name)
        .await
        .unwrap_err()
    );
    assert!(error.contains("git commit"), "{error}");
    assert!(error.contains("more than the 1048576"), "{error}");
    let _ = std::fs::remove_dir_all(&base);

    let Some((git, _, base)) = crafted_commit(
      "bigcommit-alloc",
      &message,
      ObjectLimits {
        alloc: 1 << 20,
        ..ObjectLimits::DEFAULT
      },
      build,
    ) else {
      return;
    };
    let error = format!(
      "{:#}",
      git.fetch(vec![GitRef::Head]).await.unwrap_err()
    );
    assert!(error.contains("larger than 1048576 bytes"), "{error}");
    let _ = std::fs::remove_dir_all(&base);
  }

  /// A tree past the tree bound is refused by its header before it
  /// is inflated, at the root, on the way to a subpath and in the
  /// walk.
  #[tokio::test]
  async fn oversize_trees_are_refused_uninflated() {
    let limits = ObjectLimits {
      tree: 1024,
      ..ObjectLimits::DEFAULT
    };
    let Some((git, commit, base)) =
      crafted_commit("bigtree", "crafted", limits, |mktree, blob| {
        let names =
          (0..100).map(|i| format!("file-{i}")).collect::<Vec<_>>();
        let big = mktree(&entries(
          &names
            .iter()
            .map(|name| ("100644", blob, name.as_str()))
            .collect::<Vec<_>>(),
        ));
        let small = mktree(&entries(&[("100644", blob, "a.txt")]));
        mktree(&entries(&[
          ("040000", &big, "big"),
          ("040000", &small, "small"),
        ]))
      })
    else {
      return;
    };
    git.fetch(vec![GitRef::Head]).await.unwrap();
    for subpath in ["", "big", "big/file-1"] {
      let error = format!(
        "{:#}",
        git
          .tree(commit.clone(), subpath.to_string(), valid_node_name)
          .await
          .unwrap_err()
      );
      assert!(error.contains("git tree"), "{subpath}: {error}");
    }
    let files = git
      .tree(commit, String::from("small"), valid_node_name)
      .await
      .unwrap();
    assert_eq!(files.len(), 1);
    let _ = std::fs::remove_dir_all(&base);
  }

  /// `git mktree -z` input: NUL-terminated `mode type oid\tname`
  /// entries.
  fn entries(entries: &[(&str, &str, &str)]) -> String {
    entries
      .iter()
      .map(|(mode, oid, name)| {
        let kind = if *mode == "040000" { "tree" } else { "blob" };
        format!("{mode} {kind} {oid}\t{name}\0")
      })
      .collect()
  }

  /// Entries the API could never create as nodes (surrounding
  /// whitespace, over 255 bytes) are skipped, a folder's whole
  /// subtree with it, like the Cicada walk does: they would fail the
  /// node insert, or become nodes no device can materialize.
  #[tokio::test]
  async fn entry_names_follow_the_node_name_rule() {
    let long = "x".repeat(300);
    let Some((git, commit, base)) =
      crafted_repo("names", |mktree, blob| {
        let inner =
          mktree(&entries(&[("100644", blob, "inner.txt")]));
        mktree(&entries(&[
          ("100644", blob, "ok.txt"),
          ("100644", blob, "pad "),
          ("100644", blob, " lead"),
          ("100644", blob, &long),
          ("100644", blob, "back\\slash"),
          ("040000", &inner, " dir"),
          ("040000", &inner, "dir"),
        ]))
      })
      .await
    else {
      return;
    };
    let mut paths = git
      .tree(commit, String::new(), valid_node_name)
      .await
      .unwrap()
      .into_iter()
      .map(|file| file.path)
      .collect::<Vec<_>>();
    paths.sort();
    assert_eq!(paths, ["dir/inner.txt", "ok.txt"]);
    let _ = std::fs::remove_dir_all(&base);
  }

  /// The walk is bounded like the Cicada walk: a tree nested deeper
  /// than [MAX_WALK_DEPTH] folders fails the walk (instead of
  /// recursing on the blocking thread's stack).
  #[tokio::test]
  async fn deep_trees_are_refused() {
    let Some((git, commit, base)) =
      crafted_repo("deep", |mktree, blob| {
        let mut tree = mktree(&entries(&[("100644", blob, "f")]));
        for _ in 0..300 {
          tree = mktree(&entries(&[("040000", &tree, "d")]));
        }
        tree
      })
      .await
    else {
      return;
    };
    let error = format!(
      "{:#}",
      git
        .tree(commit, String::new(), valid_node_name)
        .await
        .unwrap_err()
    );
    assert!(error.contains("deeper than"), "{error}");
    let _ = std::fs::remove_dir_all(&base);
  }

  /// A tree whose entries add up to more than the walk takes (here
  /// a small repository fanning one subtree out 400 x 400 times) is
  /// refused instead of materialized.
  #[tokio::test]
  async fn huge_trees_are_refused() {
    let Some((git, commit, base)) =
      crafted_repo("huge", |mktree, blob| {
        let names =
          (0..400).map(|i| format!("e{i}")).collect::<Vec<_>>();
        let files = names
          .iter()
          .map(|name| ("100644", blob, name.as_str()))
          .collect::<Vec<_>>();
        let leaf = mktree(&entries(&files));
        let folders = names
          .iter()
          .map(|name| ("040000", leaf.as_str(), name.as_str()))
          .collect::<Vec<_>>();
        mktree(&entries(&folders))
      })
      .await
    else {
      return;
    };
    let error = format!(
      "{:#}",
      git
        .tree(commit, String::new(), valid_node_name)
        .await
        .unwrap_err()
    );
    assert!(error.contains("more than"), "{error}");
    let _ = std::fs::remove_dir_all(&base);
  }

  /// The token answers only for the endpoint's own scheme, host and
  /// port: gix asks again for the url a redirect led to, and the
  /// token must not follow it to another host.
  #[test]
  fn credentials_answer_only_for_the_endpoint() {
    use gix::credentials::helper::Action;
    let mut credentials = credentials(
      "https://git.example.com/org/repo.git",
      Some(SecretString::from(String::from("forge-token"))),
    );
    let mut ask = |url: Option<&str>| {
      credentials(Action::Get(gix::credentials::protocol::Context {
        url: url.map(Into::into),
        ..Default::default()
      }))
      .unwrap()
      .map(|outcome| match outcome.credentials {
        gix::sec::identity::Credentials::UsernamePassword {
          password,
          ..
        } => password,
        gix::sec::identity::Credentials::Encoded { .. } => {
          panic!("the token is not a basic-auth password")
        }
      })
    };
    for url in [
      "https://git.example.com/org/repo.git",
      "https://GIT.example.com:443/other/repo.git",
    ] {
      assert_eq!(
        ask(Some(url)).as_deref(),
        Some("forge-token"),
        "{url}"
      );
    }
    for url in [
      Some("https://evil.example.com/org/repo.git"),
      Some("https://git.example.com:8443/org/repo.git"),
      Some("http://git.example.com/org/repo.git"),
      Some("https://git.example.com.evil.example/org/repo.git"),
      Some("not a url"),
      None,
    ] {
      assert_eq!(ask(url), None, "{url:?}");
    }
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
      git
        .tree("zz".into(), String::new(), valid_node_name)
        .await
        .unwrap_err()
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
    // Nor a nested gix error's chain and the chain walked after it.
    for text in [&connect, &refused] {
      let segments = text.split(": ").collect::<Vec<_>>();
      for (i, segment) in segments.iter().enumerate() {
        assert!(
          !segments[i + 1..].contains(segment),
          "segment {segment:?} repeats in {text}"
        );
      }
    }
    for text in [&bad_id, &connect, &refused] {
      assert!(!text.contains(", at "), "{text}");
      assert!(!text.contains(".rs:"), "{text}");
    }
    let _ = std::fs::remove_dir_all(&base);
  }

  /// A server's `ERR` packet line is rendered as the server sent
  /// it: its control characters are escaped, so a line break in it
  /// never forges a log line or a line of `last_error`.
  #[tokio::test]
  async fn git_server_errors_are_control_escaped() {
    fn pkt_line(payload: &str) -> String {
      format!("{:04x}{payload}", payload.len() + 4)
    }
    let body = format!(
      "{}0000{}",
      pkt_line("# service=git-upload-pack\n"),
      pkt_line(
        "ERR repo gone\n2026-11-13T18:00:00Z  INFO ccore: forged"
      )
    );
    let app = axum::Router::new().fallback(move || {
      let body = body.clone();
      async move {
        (
          [(
            "content-type",
            "application/x-git-upload-pack-advertisement",
          )],
          body,
        )
      }
    });
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      axum::serve(listener, app).await.unwrap();
    });
    let base = std::env::temp_dir()
      .join(format!("cicada-git-err-line-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let git =
      Git::new(&format!("http://{addr}/x.git"), None, base.join("c"));
    let error = format!("{:#}", git.ls_remote().await.unwrap_err());
    assert!(error.contains("repo gone"), "{error}");
    assert!(error.contains("\\n2026-11-13"), "{error}");
    assert!(!error.contains('\n'), "{error}");
    let _ = std::fs::remove_dir_all(&base);
  }
}
