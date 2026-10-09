//! Filesystems sourced from another Cicada Core. The remote
//! filesystem's tree (or a folder / single file of it) mirrored
//! into a local filesystem.
//!
//! A sync walks the remote tree with listings the remote does not
//! audit (`GetFilesystem`, `ListNodes`), and fetches the content of
//! new or changed files only (`GetNode`, audited on the remote).
//! What changed is told by per-file markers (`nodes.synced_oid`)
//! and a per-source sync stamp (`filesystems.synced_commit`):
//!
//! - **Raw** contents (the default): the files as stored, templates
//!   interpolating locally. A file's marker is the remote node's own
//!   marker when it has one (passed through, so markers stay
//!   content addressed along chains: git → B → C), else
//!   `cicada:{remote node id}:{updated_at µs}`.
//! - **Rendered** contents (`source_environments` set): the remote
//!   interpolates the files against those remote environments. The
//!   marker is content addressed, `ci2:{marker key id}:{render
//!   input}:{keyed hash of the rendered bytes}` ([MarkerKey]), so a
//!   remote secret change refetches the files (the remote
//!   environments' fingerprint is in the stamp) but rewrites only
//!   those whose rendered bytes changed. The hash is keyed with a
//!   secret derived from the filesystem's encryption key: the
//!   rendered bytes hold the remote secrets, and a bare hash stored
//!   beside the envelope would let anyone holding a database dump
//!   test guesses of them offline.
//!
//! Every marker identifies its content (equal markers mean equal
//! content), which the kept-marker rule of source changes relies on.
//!
//! Mirroring: file perms (masked to 0777, so no setuid bits reach
//! devices) and per-node interpolation modes (the remote's own on
//! raw contents; `Disabled` on rendered ones, whose resolved
//! secrets must never interpolate again). Folders are derived from
//! the files (empty remote folders are not mirrored), like git.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use axum::http::StatusCode;
use cicada_client::entities::{
  InterpolationMode, filesystem_provider::FilesystemProviderRecord,
};
use futures_util::{StreamExt as _, stream};
use hkdf::{
  Hkdf,
  hmac::{Hmac, KeyInit as _, Mac as _},
};
use mogh_encryption::{Key, Zeroizing};
use mogh_error::AddStatusCodeError as _;
use mogh_error::anyhow::{self, Context as _, anyhow};
use secrecy::SecretString;
use sha2::{Digest as _, Sha256};

use super::{
  Contents, Fetched, apply_tree, prepare,
  reconcile::{SyncFile, SyncPlan, paths_by_node},
  valid_node_name,
};
use crate::{
  clients::{
    MAX_WALK_DEPTH, MAX_WALK_NODES, MAX_WALK_PATH_BYTES,
    ProviderCredential,
    cicada::{
      MAX_REMOTE_FILE_BYTES, RemoteCicada, RemoteFilesystem,
      RemoteNode,
    },
  },
  db::query::{self, filesystem_source::Source},
  encryption::usable_encryption_key,
  names::{
    normalize_environment_reference, validate_filesystem_name,
  },
};

/// The most remote environments a rendered source lists.
pub const MAX_SOURCE_ENVIRONMENTS: usize = 32;

/// How long resolving a remote filesystem, and walking one source,
/// may take; and one source's whole sync.
const WALK_TIMEOUT: Duration = Duration::from_secs(300);
const SOURCE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// The content fetched up front (before the first write, so a
/// remote failing mid-sync leaves the local tree as it was), by
/// listed size. Past it, files are fetched as they are written.
const PREFETCH_BUDGET: u64 = 64 << 20;

/// Concurrent content fetches.
const FETCH_CONCURRENCY: usize = 4;

/// The perm bits mirrored from a remote file: no setuid / setgid /
/// sticky bits reach devices.
const PERM_MASK: u16 = 0o777;

/// The marker prefix of rendered contents: `ci2:{marker key
/// id}:{render input}:{content id}`, see [MarkerKey].
const RENDERED_PREFIX: &str = "ci2:";

/// The prefix of the rendered markers from before they were keyed,
/// `ci1:{render input}:{sha256 of the rendered bytes}`. Still read
/// (the mode of a file kept as it is, the content id of a remote
/// Core still writing them) but never trusted to skip a fetch, so
/// the first sync after the upgrade replaces each one.
const LEGACY_RENDERED_PREFIX: &str = "ci1:";

/// The HKDF info of the marker keys (followed by the filesystem
/// id), and the input of a marker key's id.
const MARKER_KEY_INFO: &[u8] = b"cicada-rendered-marker-key/1\0";
const MARKER_KEY_ID_INPUT: &[u8] = b"cicada-rendered-marker-key-id/1";

// ================
//  VALIDATION
// ================

/// A Cicada source's `repo`: the remote filesystem, by id (`fs_…`)
/// or name (the filesystem name rule: spaces and `#` are legal).
pub fn validate_remote_filesystem(
  repo: &str,
) -> mogh_error::Result<String> {
  let repo = repo.trim();
  if repo.is_empty() {
    return Err(
      anyhow!(
        "A Cicada source requires 'repo': the remote filesystem, \
        by id (fs_…) or name"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  validate_filesystem_name(repo)
}

/// A rendered source's `source_environments`: at most
/// [MAX_SOURCE_ENVIRONMENTS], each an id or a path (see
/// [normalize_environment_reference]), no duplicates. Order is
/// kept: later environments win.
pub fn validate_source_environments(
  environments: Vec<String>,
) -> mogh_error::Result<Vec<String>> {
  if environments.len() > MAX_SOURCE_ENVIRONMENTS {
    return Err(
      anyhow!(
        "'source_environments' lists {} environments, at most \
        {MAX_SOURCE_ENVIRONMENTS} allowed",
        environments.len()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let mut seen = HashSet::new();
  let mut normalized = Vec::with_capacity(environments.len());
  for environment in environments {
    let environment = normalize_environment_reference(
      "source_environments",
      &environment,
    )?;
    if !seen.insert(environment.clone()) {
      return Err(
        anyhow!("'source_environments' lists '{environment}' twice")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    normalized.push(environment);
  }
  Ok(normalized)
}

/// The derived `link` of a Cicada sourced filesystem: the remote
/// filesystem's page on the remote Core.
pub(crate) fn link(endpoint: &str, repo: &str) -> Option<String> {
  let mut url = reqwest::Url::parse(endpoint.trim()).ok()?;
  url
    .path_segments_mut()
    .ok()?
    .pop_if_empty()
    .push("filesystems")
    .push(repo);
  Some(url.to_string())
}

/// The client of a Cicada filesystem provider's remote Core, with
/// its credential (the decrypted inline value or the token file's
/// contents).
fn remote_for(
  provider: &FilesystemProviderRecord,
  credential: SecretString,
) -> anyhow::Result<RemoteCicada> {
  RemoteCicada::for_provider(
    &provider.id.0,
    &provider.endpoint,
    provider.credential_id.as_deref(),
    ProviderCredential::Inline(credential),
  )
}

async fn stored_remote(
  provider: &FilesystemProviderRecord,
) -> mogh_error::Result<RemoteCicada> {
  let credential = super::resolve_token(provider)
    .await?
    .context("Cicada filesystem providers require a credential")?;
  Ok(remote_for(provider, credential)?)
}

/// Verify a Cicada provider's candidate config (create, and updates
/// moving the endpoint / credential): the endpoint is another
/// Cicada Core, and the credential authenticates there. Nothing
/// is cached for the candidate.
pub async fn probe_candidate(
  endpoint: &str,
  credential_id: Option<&str>,
  credential: ProviderCredential,
) -> mogh_error::Result<()> {
  RemoteCicada::candidate(endpoint, credential_id, credential)?
    .probe()
    .await?;
  Ok(())
}

/// TestFilesystemProvider: the connection and credential, and when
/// `repo` is given, that the remote filesystem is readable.
pub async fn test_provider(
  provider: &FilesystemProviderRecord,
  repo: &str,
) -> mogh_error::Result<()> {
  crate::clients::cicada::clear_backoff(&provider.id.0);
  let remote = stored_remote(provider).await?;
  remote.probe().await?;
  if !repo.trim().is_empty() {
    let repo = validate_remote_filesystem(repo)?;
    remote_filesystem(&remote, &repo).await?;
  }
  Ok(())
}

/// Verify a (normalized) Cicada source against the remote: the
/// filesystem and the subpath exist and are readable, and a
/// rendered source's environments are granted to the remote user.
/// Returns the remote filesystem's interpolation mode (the default
/// of a filesystem created with the source).
pub async fn verify_source(
  provider: &FilesystemProviderRecord,
  repo: &str,
  subpath: &str,
  environments: &[String],
) -> mogh_error::Result<Option<InterpolationMode>> {
  let remote = stored_remote(provider).await?;
  let fs = remote_filesystem(&remote, repo).await?;
  tokio::time::timeout(WALK_TIMEOUT, locate(&remote, &fs, subpath))
    .await
    .context("The remote Cicada Core did not answer in time")??;
  if !environments.is_empty() {
    let fingerprint = remote
      .environments_fingerprint(environments)
      .await
      .context(
        "The remote environments are not readable by the remote \
        user (it needs secret read on each)",
      )?;
    if fingerprint.volatile {
      warn!(
        "The remote environments of a rendered source report a \
        volatile fingerprint: every sync refetches every file"
      );
    }
  }
  Ok(
    fs.interpolation
      .as_deref()
      .and_then(|mode| mode.parse::<InterpolationMode>().ok())
      .filter(|mode| *mode != InterpolationMode::Inherit),
  )
}

/// The remote filesystem, ensured as non-archived.
async fn remote_filesystem(
  remote: &RemoteCicada,
  repo: &str,
) -> anyhow::Result<RemoteFilesystem> {
  let fs =
    tokio::time::timeout(WALK_TIMEOUT, remote.filesystem(repo))
      .await
      .context("The remote Cicada Core did not answer in time")?
      .with_context(|| format!("Remote filesystem '{repo}'"))?;
  if fs.archived.is_some() {
    return Err(anyhow!(
      "The remote filesystem '{repo}' is archived"
    ));
  }
  Ok(fs)
}

// ================
//  SYNC
// ================

/// Sync the provider's sources. Per-source outcomes land on the
/// source statuses; returns the failure messages. Remote
/// filesystems resolve and sync one after another (a remote Core's
/// database pool is small).
pub(super) async fn sync_sources(
  provider: &FilesystemProviderRecord,
  token: Option<SecretString>,
  sources: &[Source],
) -> mogh_error::Result<Vec<String>> {
  let mut failures = Vec::new();
  let remote = token
    .context("Cicada filesystem providers require a credential")
    .and_then(|token| remote_for(provider, token));
  let remote = match remote {
    Ok(remote) => remote,
    Err(e) => {
      let message = format!("{e:#}");
      for source in sources {
        super::fail_source(provider, source, &message).await?;
        failures.push(message.clone());
      }
      return Ok(failures);
    }
  };
  let mut by_repo: BTreeMap<&str, Vec<&Source>> = BTreeMap::new();
  for source in sources {
    by_repo
      .entry(source.repo.as_str())
      .or_default()
      .push(source);
  }
  for (repo, group) in by_repo {
    let fs = match remote_filesystem(&remote, repo).await {
      Ok(fs) => fs,
      Err(e) => {
        // The local trees are kept.
        let message = format!("{e:#}");
        for source in group {
          super::fail_source(provider, source, &message).await?;
          failures.push(message.clone());
        }
        continue;
      }
    };
    for source in group {
      let outcome = tokio::time::timeout(
        SOURCE_TIMEOUT,
        sync_source(&remote, &fs, source),
      )
      .await
      .unwrap_or_else(|_| {
        Err(
          anyhow!(
            "The sync did not finish within {}s; retrying next sync",
            SOURCE_TIMEOUT.as_secs()
          )
          .into(),
        )
      });
      match outcome {
        Ok(stamp) => {
          query::filesystem_source::update_source_status(
            source,
            Ok(&stamp),
          )
          .await?;
        }
        Err(e) => {
          let message = format!("{:#}", e.error);
          super::fail_source(provider, source, &message).await?;
          failures.push(message);
        }
      }
    }
  }
  Ok(failures)
}

/// Sync one source from its (resolved) remote filesystem, returning
/// the sync stamp to record.
async fn sync_source(
  remote: &RemoteCicada,
  fs: &RemoteFilesystem,
  source: &Source,
) -> mogh_error::Result<String> {
  let previous =
    source.synced_commit.as_deref().and_then(SyncStamp::parse);
  // A name that now resolves to another filesystem (the old one
  // renamed, the name reused) must not replace the tree silently.
  if let Some(previous) = &previous
    && previous.remote_fs != fs.id
  {
    return Err(
      anyhow!(
        "The remote filesystem '{}' now resolves to another \
        filesystem ({}): point the source at that id to confirm",
        source.repo,
        fs.id
      )
      .into(),
    );
  }
  let files = walk(remote, fs, &source.subpath).await?;
  if source.environments.is_empty() {
    sync_raw(remote, fs, source, files).await
  } else {
    sync_rendered(remote, fs, source, previous, files).await
  }
}

async fn sync_raw(
  remote: &RemoteCicada,
  fs: &RemoteFilesystem,
  source: &Source,
  files: Vec<RemoteFile>,
) -> mogh_error::Result<String> {
  let stamp = SyncStamp {
    digest: raw_digest(&files),
    remote_fs: fs.id.clone(),
    fingerprint: None,
  }
  .render();
  if source.synced_commit.as_deref() == Some(stamp.as_str()) {
    return Ok(stamp);
  }
  let prepared = prepare(source).await?;
  let paths = files.iter().map(|file| file.path.clone()).collect();
  let desired = files
    .into_iter()
    .map(|file| SyncFile {
      oid: file.base,
      perm: file.perm,
      interpolation: Some(file.own_mode),
      locator: file.locator,
      size: file.size,
      path: file.path,
    })
    .collect();
  let mut contents = Contents::Cicada(CicadaContents {
    remote,
    fs,
    source,
    render: None,
    first_paths: paths,
    prefetched: HashMap::new(),
  });
  let failures =
    apply_tree(source, prepared, desired, &mut contents).await?;
  failed_files(failures)?;
  Ok(stamp)
}

async fn sync_rendered(
  remote: &RemoteCicada,
  fs: &RemoteFilesystem,
  source: &Source,
  previous: Option<SyncStamp>,
  files: Vec<RemoteFile>,
) -> mogh_error::Result<String> {
  // Before any content: content fetched after a secret change then
  // carries a stamp with the older fingerprint, and the next sync
  // sees the move.
  let fingerprint = remote
    .environments_fingerprint(&source.environments)
    .await?;
  let current =
    (!fingerprint.volatile).then(|| fingerprint.fingerprint.clone());
  // Its id is in the stamp: after a key rotation every rendered
  // file is refetched once, its marker replaced by one under the
  // new key.
  let marker_key = MarkerKey::for_source(source).await?;
  let inputs = files
    .iter()
    .map(|file| render_input(&file.base, &file.effective_mode))
    .collect::<Vec<_>>();
  let stamp = SyncStamp {
    digest: rendered_digest(
      &source.environments,
      current.as_deref(),
      &marker_key.id,
      &files,
      &inputs,
    ),
    remote_fs: fs.id.clone(),
    fingerprint: current.clone(),
  }
  .render();
  if current.is_some()
    && source.synced_commit.as_deref() == Some(stamp.as_str())
  {
    return Ok(stamp);
  }
  // Skipping a fetch needs the previous sync to have rendered from
  // this remote filesystem; a secret-dependent file also needs the
  // secrets unchanged since.
  let pinned = previous
    .as_ref()
    .is_some_and(|previous| previous.remote_fs == fs.id);
  let fingerprint_current = pinned
    && current.is_some()
    && previous.as_ref().and_then(|p| p.fingerprint.as_ref())
      == current.as_ref();
  let prepared = prepare(source).await?;
  let actual = paths_by_node(&prepared.nodes);
  let first_paths =
    files.iter().map(|file| file.path.clone()).collect();

  let mut desired = Vec::with_capacity(files.len());
  let mut to_fetch = Vec::new();
  for (file, input) in files.into_iter().zip(inputs) {
    let local = actual
      .get(&file.path)
      .filter(|node| {
        matches!(
          node.kind,
          cicada_client::entities::node::NodeKind::File
        )
      })
      .and_then(|node| node.synced_oid.clone());
    let skip = pinned
      && local
        .as_deref()
        .is_some_and(|local| marker_key.vouches(local, &input))
      && (file.effective_mode == "Disabled" || fingerprint_current);
    if skip {
      // Unchanged rendered content.
      desired.push(file.into_sync_file(
        local.unwrap_or_default(),
        Some(InterpolationMode::Disabled),
      ));
    } else if file
      .size
      .is_some_and(|size| size > MAX_REMOTE_FILE_BYTES)
    {
      // Too large to render: kept as it is, mode included.
      let mode = kept_mode(local.as_deref());
      desired
        .push(file.into_sync_file(local.unwrap_or_default(), mode));
    } else {
      to_fetch.push((file, local));
    }
  }

  // Rendered content is fetched before the plan (its marker is its
  // hash), handled as it arrives: only changed content within the
  // budget is held for the writes, the rest is refetched then.
  let attempted = to_fetch.len();
  let marker_key = &marker_key;
  let mut fetches = stream::iter(to_fetch.into_iter().map(
    |(file, local)| async move {
      let result =
        fetch_rendered(remote, fs, source, marker_key, &file).await;
      (file, local, result)
    },
  ))
  .buffer_unordered(FETCH_CONCURRENCY);
  let mut failed = 0;
  let mut first_error = None;
  let mut failures = Vec::new();
  let mut prefetched = HashMap::new();
  let mut retained = 0u64;
  while let Some((file, local, result)) = fetches.next().await {
    match result {
      Ok(Some(content)) => {
        let unchanged =
          local.as_deref() == Some(content.marker.as_str());
        let size = content.data.len() as u64;
        let marker = content.marker.clone();
        if !unchanged && retained + size <= PREFETCH_BUDGET {
          retained += size;
          prefetched.insert(file.locator.clone(), Ok(content));
        }
        desired.push(
          file.into_sync_file(
            marker,
            Some(InterpolationMode::Disabled),
          ),
        );
      }
      Ok(None) => {
        let mode = kept_mode(local.as_deref());
        desired
          .push(file.into_sync_file(local.unwrap_or_default(), mode))
      }
      Err(e) => {
        let message = format!("{e:#}");
        failed += 1;
        first_error.get_or_insert_with(|| {
          format!("'{}': {message}", file.path)
        });
        // A file with no local copy is reported by its create.
        if local.is_some() {
          failures.push(format!("'{}': {message}", file.path));
        }
        prefetched.insert(file.locator.clone(), Err(message));
        // Keeps its previous content (and mode), if any.
        let mode = kept_mode(local.as_deref());
        desired
          .push(file.into_sync_file(local.unwrap_or_default(), mode));
      }
    }
  }
  drop(fetches);
  if attempted > 1 && failed == attempted {
    // Nothing rendered: a remote / credential problem, not one
    // file's. The local tree is kept as it is.
    return Err(
      anyhow!("{}", first_error.unwrap_or_default()).into(),
    );
  }
  let mut contents = Contents::Cicada(CicadaContents {
    remote,
    fs,
    source,
    render: Some(Render {
      environments: &source.environments,
      marker_key,
    }),
    first_paths,
    prefetched,
  });
  failures.extend(
    apply_tree(source, prepared, desired, &mut contents).await?,
  );
  failed_files(failures)?;
  Ok(stamp)
}

/// The mode a rendered source's file kept as it is (too large, or
/// its render failed) is written with: Disabled when it holds
/// rendered content already, else left alone (None) — its raw
/// content keeps its mode until rendered content replaces it.
fn kept_mode(local: Option<&str>) -> Option<InterpolationMode> {
  local
    .and_then(parse_rendered)
    .map(|_| InterpolationMode::Disabled)
}

/// How many failed files a sync error names; the rest are counted.
const MAX_NAMED_FAILURES: usize = 10;

/// Files that could not be fetched keep their previous content,
/// the others applied; the sync still fails (and retries), naming
/// them — the first [MAX_NAMED_FAILURES], counting the rest: the
/// error lands in `filesystems.last_error` on every poll, the logs
/// and the audit log.
fn failed_files(failures: Vec<String>) -> mogh_error::Result<()> {
  match failures.len() {
    0 => Ok(()),
    1 => Err(anyhow!("Failed to sync {}", failures[0]).into()),
    n => {
      let mut named =
        failures[..n.min(MAX_NAMED_FAILURES)].join(" | ");
      if n > MAX_NAMED_FAILURES {
        named.push_str(&format!(
          " | ... and {} more",
          n - MAX_NAMED_FAILURES
        ));
      }
      Err(
        anyhow!(
          "Failed to sync {n} files (they keep their previous \
          content): {named}"
        )
        .into(),
      )
    }
  }
}

/// What a rendered source renders with: the remote environments,
/// and the key its markers are computed under.
pub(crate) struct Render<'a> {
  environments: &'a [String],
  marker_key: &'a MarkerKey,
}

/// Where the sync reads remote content from, and what it checks
/// before writing.
pub(crate) struct CicadaContents<'a> {
  remote: &'a RemoteCicada,
  fs: &'a RemoteFilesystem,
  source: &'a Source,
  /// Rendered contents. None = raw.
  render: Option<Render<'a>>,
  /// The paths of the walk the plan was made from.
  first_paths: HashSet<String>,
  /// Content fetched ahead of the writes (or the fetch's failure),
  /// by remote node id.
  prefetched: HashMap<String, Result<Fetched, String>>,
}

impl CicadaContents<'_> {
  pub(super) async fn fetch(
    &mut self,
    file: &SyncFile,
  ) -> mogh_error::Result<Option<Fetched>> {
    if let Some(prefetched) = self.prefetched.remove(&file.locator) {
      return prefetched
        .map(Some)
        .map_err(|message| anyhow!("{message}").into());
    }
    if file.size.is_some_and(|size| size > MAX_REMOTE_FILE_BYTES) {
      warn!(
        "Skipping remote file '{}': exceeds {MAX_REMOTE_FILE_BYTES} \
        bytes",
        file.path
      );
      return Ok(None);
    }
    let content = self
      .remote
      .node_contents(
        &file.locator,
        &self.fs.id,
        file.size,
        self.render.as_ref().map(|render| render.environments),
      )
      .await?;
    let marker = match &self.render {
      None => base_marker(&content.node),
      Some(render) => render.marker_key.rendered_marker(
        &render_input(
          &base_marker(&content.node),
          &effective_mode(&content.node, self.fs),
        ),
        content.data.as_bytes(),
      ),
    };
    Ok(Some(Fetched {
      data: content.data,
      marker,
    }))
  }

  /// Before the first write: removals are confirmed by a second
  /// walk (a remote move between two folder listings of the first
  /// one would otherwise archive a live subtree), and raw content
  /// is prefetched within [PREFETCH_BUDGET] (a remote failing then
  /// leaves the local tree as it was).
  pub(super) async fn before_writes(
    &mut self,
    plan: &SyncPlan,
  ) -> mogh_error::Result<()> {
    self.confirm_and_prefetch(plan).await?;
    // The first write is next. Until the sync records its stamp, a
    // placeholder no computed stamp equals stands in: the previous
    // stamp must not vouch for a tree this sync may leave partly
    // written, while the remote filesystem stays pinned.
    let placeholder = SyncStamp {
      digest: "0".repeat(64),
      remote_fs: self.fs.id.clone(),
      fingerprint: None,
    }
    .render();
    query::filesystem_source::set_synced_commit(
      self.source,
      &placeholder,
    )
    .await
  }

  async fn confirm_and_prefetch(
    &mut self,
    plan: &SyncPlan,
  ) -> mogh_error::Result<()> {
    if !plan.archive.is_empty() {
      let again = walk(self.remote, self.fs, &self.source.subpath)
        .await?
        .into_iter()
        .map(|file| file.path)
        .collect::<HashSet<_>>();
      if again != self.first_paths {
        return Err(
          anyhow!(
            "The remote tree changed while syncing; retrying next \
            sync"
          )
          .into(),
        );
      }
    }
    if self.render.is_some() {
      // Rendered content was fetched before the plan.
      return Ok(());
    }
    let mut budget = PREFETCH_BUDGET;
    let files = plan
      .create_files
      .iter()
      .chain(plan.update_files.iter().map(|(_, file)| file))
      .filter(|file| {
        let size = file.size.unwrap_or(MAX_REMOTE_FILE_BYTES);
        if size > MAX_REMOTE_FILE_BYTES || size > budget {
          return false;
        }
        budget -= size;
        true
      })
      .cloned()
      .collect::<Vec<_>>();
    let remote = self.remote;
    let fs = self.fs;
    let fetched =
      stream::iter(files.into_iter().map(|file| async move {
        let result = remote
          .node_contents(&file.locator, &fs.id, file.size, None)
          .await
          .map(|content| Fetched {
            marker: base_marker(&content.node),
            data: content.data,
          });
        (file, result)
      }))
      .buffer_unordered(FETCH_CONCURRENCY)
      .collect::<Vec<_>>()
      .await;
    let attempted = fetched.len();
    let mut first_error = None;
    let mut failed = 0;
    for (file, result) in fetched {
      let result = result.map_err(|e| format!("{e:#}"));
      if let Err(message) = &result {
        failed += 1;
        first_error.get_or_insert_with(|| message.clone());
      }
      self.prefetched.insert(file.locator, result);
    }
    if attempted > 1 && failed == attempted {
      // Nothing fetched: a remote / credential problem, not one
      // file's. The local tree is kept as it is.
      return Err(
        anyhow!("{}", first_error.unwrap_or_default()).into(),
      );
    }
    Ok(())
  }
}

/// Fetch one file rendered, with its content addressed marker.
async fn fetch_rendered(
  remote: &RemoteCicada,
  fs: &RemoteFilesystem,
  source: &Source,
  marker_key: &MarkerKey,
  file: &RemoteFile,
) -> anyhow::Result<Option<Fetched>> {
  let content = remote
    .node_contents(
      &file.locator,
      &fs.id,
      file.size,
      Some(&source.environments),
    )
    .await
    .with_context(|| {
      format!("Rendering '{}' on the remote", file.path)
    })?;
  let marker = marker_key.rendered_marker(
    &render_input(
      &base_marker(&content.node),
      &effective_mode(&content.node, fs),
    ),
    content.data.as_bytes(),
  );
  Ok(Some(Fetched {
    data: content.data,
    marker,
  }))
}

// ================
//  WALK
// ================

/// One remote file of a walk: metadata only.
struct RemoteFile {
  /// Relative to the source subpath (single file mode: its name).
  path: String,
  /// Masked with [PERM_MASK].
  perm: Option<u16>,
  /// The remote node id.
  locator: String,
  size: Option<u64>,
  /// The remote node's marker, see [base_marker].
  base: String,
  /// The node's own mode (unknown = Inherit).
  own_mode: InterpolationMode,
  /// The mode the remote renders it with: its own, else the remote
  /// filesystem's.
  effective_mode: String,
}

impl RemoteFile {
  fn from_node(
    path: String,
    node: &RemoteNode,
    fs: &RemoteFilesystem,
  ) -> RemoteFile {
    RemoteFile {
      path,
      perm: node.perm.map(|perm| perm & PERM_MASK),
      locator: node.id.clone(),
      size: node.size,
      base: base_marker(node),
      own_mode: node
        .interpolation
        .as_deref()
        .and_then(|mode| mode.parse().ok())
        .unwrap_or(InterpolationMode::Inherit),
      effective_mode: effective_mode(node, fs),
    }
  }

  fn into_sync_file(
    self,
    oid: String,
    interpolation: Option<InterpolationMode>,
  ) -> SyncFile {
    SyncFile {
      path: self.path,
      oid,
      perm: self.perm,
      interpolation,
      locator: self.locator,
      size: self.size,
    }
  }
}

/// Where a subpath points on the remote filesystem.
enum Located {
  /// A folder, by inode (1 = the root).
  Folder(u64),
  /// A single file.
  File(RemoteNode),
}

/// Find the subpath on the remote filesystem, segment by segment.
async fn locate(
  remote: &RemoteCicada,
  fs: &RemoteFilesystem,
  subpath: &str,
) -> anyhow::Result<Located> {
  let mut parent = 1;
  let segments = subpath
    .split('/')
    .filter(|segment| !segment.is_empty())
    .collect::<Vec<_>>();
  for (index, segment) in segments.iter().enumerate() {
    let node = remote
      .list_nodes(&fs.id, parent, Some(segment), MAX_WALK_NODES)
      .await?
      .into_iter()
      .next()
      .with_context(|| {
        format!("The remote filesystem has no '{subpath}'")
      })?;
    match node.kind.as_str() {
      "Folder" => parent = node.inode,
      "File" if index + 1 == segments.len() => {
        return Ok(Located::File(node));
      }
      "File" => {
        return Err(anyhow!(
          "'{}' is not a folder on the remote filesystem",
          segments[..=index].join("/")
        ));
      }
      kind => {
        return Err(anyhow!(
          "'{}' is a remote node of unknown kind '{kind}'",
          segments[..=index].join("/")
        ));
      }
    }
  }
  Ok(Located::Folder(parent))
}

/// Walk the remote tree under the subpath: every file, with its
/// path relative to the subpath. Any listing error fails the walk:
/// an incomplete tree must never reach the plan, which would
/// archive everything missing from it.
async fn walk(
  remote: &RemoteCicada,
  fs: &RemoteFilesystem,
  subpath: &str,
) -> anyhow::Result<Vec<RemoteFile>> {
  tokio::time::timeout(WALK_TIMEOUT, walk_inner(remote, fs, subpath))
    .await
    .context("Walking the remote filesystem did not finish in time")?
}

async fn walk_inner(
  remote: &RemoteCicada,
  fs: &RemoteFilesystem,
  subpath: &str,
) -> anyhow::Result<Vec<RemoteFile>> {
  let root = match locate(remote, fs, subpath).await? {
    Located::File(node) => {
      // Single file mode: the file at the filesystem root.
      return Ok(vec![RemoteFile::from_node(
        node.name.clone(),
        &node,
        fs,
      )]);
    }
    Located::Folder(inode) => inode,
  };
  let mut files = Vec::new();
  let mut seen = HashSet::new();
  let mut listed = 0usize;
  let mut path_bytes = 0usize;
  // A folder listed twice (an inode pointing back up the tree)
  // would walk forever.
  let mut visited = HashSet::from([root]);
  let mut folders = vec![(root, String::new(), 0usize)];
  while let Some((inode, prefix, depth)) = folders.pop() {
    let budget = MAX_WALK_NODES.saturating_sub(listed);
    for node in remote.list_nodes(&fs.id, inode, None, budget).await?
    {
      listed += 1;
      if listed > MAX_WALK_NODES {
        return Err(anyhow!(
          "The remote tree holds more than {MAX_WALK_NODES} nodes"
        ));
      }
      // A name the local tree could not hold (or would hold under
      // another name) is skipped.
      if !valid_node_name(&node.name) {
        warn!(
          "Skipping remote node {:?}: not a valid local node name",
          node.name
        );
        continue;
      }
      let path = if prefix.is_empty() {
        node.name.clone()
      } else {
        format!("{prefix}/{}", node.name)
      };
      path_bytes += path.len();
      if path_bytes > MAX_WALK_PATH_BYTES {
        return Err(anyhow!(
          "The remote tree's paths exceed {MAX_WALK_PATH_BYTES} bytes"
        ));
      }
      if !seen.insert(path.clone()) {
        return Err(anyhow!(
          "The remote tree lists '{path}' twice (it changed while \
          syncing); retrying next sync"
        ));
      }
      match node.kind.as_str() {
        "Folder" => {
          if depth + 1 > MAX_WALK_DEPTH {
            return Err(anyhow!(
              "The remote tree is deeper than {MAX_WALK_DEPTH} folders"
            ));
          }
          if !visited.insert(node.inode) {
            return Err(anyhow!(
              "The remote tree lists folder '{path}' twice"
            ));
          }
          folders.push((node.inode, path, depth + 1));
        }
        "File" => files.push(RemoteFile::from_node(path, &node, fs)),
        kind => warn!(
          "Skipping remote node '{path}' of unknown kind '{kind}'"
        ),
      }
    }
  }
  Ok(files)
}

// ================
//  MARKERS
// ================

/// A raw file's marker: the remote node's own marker when it holds
/// a plausible one (passed through, keeping markers content
/// addressed along source chains), else its id and version.
fn base_marker(node: &RemoteNode) -> String {
  match node
    .synced_oid
    .as_deref()
    .filter(|marker| valid_passthrough(marker))
  {
    Some(marker) => marker.to_string(),
    None => format!(
      "cicada:{}:{}",
      node.id,
      node.updated_at.timestamp_micros()
    ),
  }
}

/// A remote marker is untrusted text written into the local
/// `synced_oid`: bounded, and of the marker charset.
fn valid_passthrough(marker: &str) -> bool {
  !marker.is_empty()
    && marker.len() <= 128
    && marker.bytes().all(|b| {
      b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-')
    })
}

/// What a remote file renders from: its content (for a rendered
/// remote node, the content id its marker carries, so two
/// filesystems rendering each other converge: the id is stable for
/// stable content on the remote's side) and the mode it renders
/// with. Excludes the environments: changing them rewrites only the
/// files whose output changed. Independent of the local marker key,
/// so the stamp's inputs survive a key rotation.
fn render_input(base: &str, effective_mode: &str) -> String {
  let content_id = match parse_rendered(base) {
    Some(Rendered {
      key_id: None,
      content,
      ..
    }) => format!("sha256:{content}"),
    Some(Rendered { content, .. }) => format!("keyed:{content}"),
    None => base.to_string(),
  };
  let digest = Sha256::digest(
    format!(
      "cicada-render-input/1\n{content_id:?} {effective_mode:?}\n"
    )
    .as_bytes(),
  );
  hex(&digest)[..32].to_string()
}

/// The key the content ids of a rendered source's markers are
/// computed under: HMAC-SHA256 keyed with a secret derived
/// (HKDF-SHA256) from the material of the filesystem's encryption
/// key and bound to the filesystem. A rendered file holds the
/// remote secrets resolved into it, and its marker rests unencrypted
/// in `nodes.synced_oid` (served in every node listing): keyed, the
/// marker is as opaque as the envelope beside it to whoever lacks
/// the key, where a bare hash would let a database dump test
/// guesses of the secrets offline. Deterministic per filesystem and
/// key, so equal markers still mean equal content (the kept-marker
/// rule, a mutual source's stable content id), and a key rotation
/// changes the markers once: the key's [id](MarkerKey::id) is in
/// every marker and in the stamp, so the next sync refetches each
/// rendered file and marks it under the new key.
pub(crate) struct MarkerKey {
  mac: Hmac<Sha256>,
  /// Names the key in the markers (16 hex of a keyed hash: tells
  /// keys apart, reveals nothing of them).
  id: String,
}

impl MarkerKey {
  /// The marker key of the source's filesystem: derived from the
  /// filesystem's encryption key, or the instance default for a
  /// filesystem not keyed yet (its first sync pins that key, see
  /// [sync_write_key](super::sync_write_key)). The key must be
  /// usable: a rendered source can neither write nor vouch for
  /// its files without it.
  async fn for_source(
    source: &Source,
  ) -> mogh_error::Result<MarkerKey> {
    let filesystem =
      query::filesystem::get_filesystem(source.filesystem.0.clone())
        .await
        .map_err(|e| {
          e.error
            .context("Filesystem is archived or no longer exists")
        })?;
    let key = match filesystem.encryption_key {
      Some(key) => key,
      None => {
        query::encryption_key::default_encryption_key().await?.id
      }
    };
    let master = usable_encryption_key(&key.0).await?;
    MarkerKey::derive(&master.key, &source.filesystem.0)
      .map_err(Into::into)
  }

  fn derive(
    master: &Key,
    filesystem: &str,
  ) -> anyhow::Result<MarkerKey> {
    let mut derived = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, master.as_bytes())
      .expand_multi_info(
        &[MARKER_KEY_INFO, filesystem.as_bytes()],
        &mut derived[..],
      )
      .map_err(|_| anyhow!("Failed to derive the marker key"))?;
    let mac = Hmac::<Sha256>::new_from_slice(&derived[..])
      .map_err(|_| anyhow!("Failed to key the marker hash"))?;
    let id = hex(
      &mac
        .clone()
        .chain_update(MARKER_KEY_ID_INPUT)
        .finalize()
        .into_bytes(),
    )[..16]
      .to_string();
    Ok(MarkerKey { mac, id })
  }

  /// The keyed hash of a rendered file's bytes.
  fn content_id(&self, data: &[u8]) -> String {
    hex(&self.mac.clone().chain_update(data).finalize().into_bytes())
  }

  /// A rendered file's marker: this key's id, the render input and
  /// the keyed hash of the rendered bytes.
  fn rendered_marker(&self, input: &str, data: &[u8]) -> String {
    format!(
      "{RENDERED_PREFIX}{}:{input}:{}",
      self.id,
      self.content_id(data)
    )
  }

  /// Whether a local marker vouches for the rendered content of
  /// `input` as is, so its fetch can be skipped: a marker of this
  /// key for the same render input. Never a legacy marker, nor one
  /// of another key (each is replaced by the next fetch).
  fn vouches(&self, marker: &str, input: &str) -> bool {
    parse_rendered(marker).is_some_and(|marker| {
      marker.key_id == Some(self.id.as_str()) && marker.input == input
    })
  }
}

/// A rendered marker's parts.
struct Rendered<'a> {
  /// The [MarkerKey] it was computed under; None for a legacy
  /// (`ci1:`, unkeyed) marker.
  key_id: Option<&'a str>,
  input: &'a str,
  content: &'a str,
}

/// `ci2:{16 hex}:{32 hex}:{64 hex}`, or the legacy
/// `ci1:{32 hex}:{64 hex}`, into its parts.
fn parse_rendered(marker: &str) -> Option<Rendered<'_>> {
  let is_hex = |value: &str, len: usize| {
    value.len() == len
      && value
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
  };
  if let Some(rest) = marker.strip_prefix(RENDERED_PREFIX) {
    let mut parts = rest.split(':');
    let (key_id, input, content) =
      (parts.next()?, parts.next()?, parts.next()?);
    return (parts.next().is_none()
      && is_hex(key_id, 16)
      && is_hex(input, 32)
      && is_hex(content, 64))
    .then_some(Rendered {
      key_id: Some(key_id),
      input,
      content,
    });
  }
  let (input, content) = marker
    .strip_prefix(LEGACY_RENDERED_PREFIX)?
    .split_once(':')?;
  (is_hex(input, 32) && is_hex(content, 64)).then_some(Rendered {
    key_id: None,
    input,
    content,
  })
}

/// The mode the remote renders the node with: its own, else the
/// remote filesystem's.
fn effective_mode(
  node: &RemoteNode,
  fs: &RemoteFilesystem,
) -> String {
  match node.interpolation.as_deref() {
    Some(mode) if mode != "Inherit" => mode.to_string(),
    _ => fs.interpolation.clone().unwrap_or_default(),
  }
}

/// The raw tree's digest: every file's path, marker, perm and mode.
fn raw_digest(files: &[RemoteFile]) -> String {
  let mut lines = files
    .iter()
    .map(|file| {
      format!(
        "{:?} {:?} {:?} {}\n",
        file.path,
        file.base,
        file.perm,
        file.own_mode.as_ref()
      )
    })
    .collect::<Vec<_>>();
  lines.sort();
  let mut hasher = Sha256::new();
  hasher.update(b"cicada-tree/1\n");
  for line in lines {
    hasher.update(line.as_bytes());
  }
  hex(&hasher.finalize())
}

/// The rendered tree's digest: the environments, their fingerprint
/// (or `volatile`), the marker key's id, and every file's path,
/// render input and perm.
fn rendered_digest(
  environments: &[String],
  fingerprint: Option<&str>,
  marker_key: &str,
  files: &[RemoteFile],
  inputs: &[String],
) -> String {
  let mut lines = files
    .iter()
    .zip(inputs)
    .map(|(file, input)| {
      format!("{:?} {input} {:?}\n", file.path, file.perm)
    })
    .collect::<Vec<_>>();
  lines.sort();
  let mut hasher = Sha256::new();
  hasher.update(b"cicada-rendered-tree/1\n");
  hasher
    .update(format!("environments {environments:?}\n").as_bytes());
  hasher.update(
    format!("fingerprint {}\n", fingerprint.unwrap_or("volatile"))
      .as_bytes(),
  );
  hasher.update(format!("marker key {marker_key}\n").as_bytes());
  for line in lines {
    hasher.update(line.as_bytes());
  }
  hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The sync stamp of a Cicada source (`synced_commit`):
/// `{digest}@{remote filesystem id}`, plus `#{fingerprint}` for
/// rendered sources whose remote fingerprint is stable. The digest
/// comes first, so the UI's short commit badge shows it.
#[derive(Debug, Clone, PartialEq)]
struct SyncStamp {
  digest: String,
  remote_fs: String,
  fingerprint: Option<String>,
}

impl SyncStamp {
  fn render(&self) -> String {
    match &self.fingerprint {
      Some(fingerprint) => {
        format!("{}@{}#{fingerprint}", self.digest, self.remote_fs)
      }
      None => format!("{}@{}", self.digest, self.remote_fs),
    }
  }

  /// None for anything else (a git commit, a cleared stamp).
  fn parse(stamp: &str) -> Option<SyncStamp> {
    let (digest, rest) = stamp.split_once('@')?;
    let (remote_fs, fingerprint) = match rest.split_once('#') {
      Some((remote_fs, fingerprint)) => {
        (remote_fs, Some(fingerprint.to_string()))
      }
      None => (rest, None),
    };
    (digest.len() == 64 && !remote_fs.is_empty()).then(|| SyncStamp {
      digest: digest.to_string(),
      remote_fs: remote_fs.to_string(),
      fingerprint,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// However many files fail, the error naming them stays bounded:
  /// it lands in `filesystems.last_error` on every poll (served on
  /// every filesystem record), the logs and the audit log.
  #[test]
  fn failed_files_are_named_within_bounds() {
    let failures = (0..1000)
      .map(|i| format!("'dir/file-{i}.env': could not decrypt it"))
      .collect::<Vec<_>>();
    let error =
      format!("{:#}", failed_files(failures).unwrap_err().error);
    assert!(
      error.starts_with("Failed to sync 1000 files"),
      "{error}"
    );
    assert!(error.contains("'dir/file-0.env'"), "{error}");
    assert!(error.contains("and 990 more"), "{error}");
    assert!(!error.contains("'dir/file-10.env'"), "{error}");
    assert!(error.len() < 1024, "{}", error.len());
    // A few are all named.
    let error = format!(
      "{:#}",
      failed_files(vec![
        String::from("'a': x"),
        String::from("'b': y")
      ])
      .unwrap_err()
      .error
    );
    assert!(error.ends_with("'a': x | 'b': y"), "{error}");
  }

  fn node(
    id: &str,
    synced_oid: Option<&str>,
    interpolation: Option<&str>,
  ) -> RemoteNode {
    serde_json::from_value(serde_json::json!({
      "id": id,
      "filesystem": "fs_x",
      "inode": 2,
      "name": "a.conf",
      "perm": 0o4755,
      "kind": "File",
      "interpolation": interpolation,
      "synced_oid": synced_oid,
      "size": 10,
      "updated_at": "2026-09-27T00:00:00.000001Z",
    }))
    .unwrap()
  }

  fn fs(interpolation: &str) -> RemoteFilesystem {
    serde_json::from_value(serde_json::json!({
      "id": "fs_x",
      "interpolation": interpolation,
    }))
    .unwrap()
  }

  #[test]
  fn markers_pass_through_plausible_remote_markers() {
    let passed = node("node_1", Some("0123abcd"), None);
    assert_eq!(base_marker(&passed), "0123abcd");
    let own = node("node_1", None, None);
    assert_eq!(base_marker(&own), "cicada:node_1:1790467200000001");
    for bad in ["", "has space", "a/b", &"x".repeat(129)] {
      let bad = node("node_1", Some(bad), None);
      assert!(base_marker(&bad).starts_with("cicada:node_1:"));
    }
  }

  #[test]
  fn perms_are_masked_and_modes_follow_the_remote() {
    let file = RemoteFile::from_node(
      String::from("a.conf"),
      &node("node_1", None, Some("Disabled")),
      &fs("Brackets"),
    );
    assert_eq!(file.perm, Some(0o755));
    assert_eq!(file.own_mode, InterpolationMode::Disabled);
    assert_eq!(file.effective_mode, "Disabled");
    let inherit = RemoteFile::from_node(
      String::from("a.conf"),
      &node("node_1", None, Some("Inherit")),
      &fs("CurlyBrackets"),
    );
    assert_eq!(inherit.own_mode, InterpolationMode::Inherit);
    assert_eq!(inherit.effective_mode, "CurlyBrackets");
    // An unknown mode of a newer remote is Inherit.
    let unknown = RemoteFile::from_node(
      String::from("a.conf"),
      &node("node_1", None, Some("Future")),
      &fs("Brackets"),
    );
    assert_eq!(unknown.own_mode, InterpolationMode::Inherit);
  }

  /// The marker key of a filesystem under a test master key.
  fn marker_key(byte: u8, filesystem: &str) -> MarkerKey {
    MarkerKey::derive(&Key::from_bytes(&mut [byte; 32]), filesystem)
      .unwrap()
  }

  #[test]
  fn rendered_markers_round_trip_and_pass_through() {
    let key = marker_key(1, "fs_a");
    let input = render_input("abc", "Brackets");
    assert_eq!(input.len(), 32);
    let marker = key.rendered_marker(&input, b"db=pw");
    let parsed = parse_rendered(&marker).unwrap();
    assert_eq!(parsed.key_id, Some(key.id.as_str()));
    assert_eq!(parsed.input, input);
    assert!(key.vouches(&marker, &input));
    assert!(valid_passthrough(&marker));
    assert!(marker.len() <= 128, "{}", marker.len());
    assert!(parse_rendered("ci2:short:sha:x").is_none());
    assert!(parse_rendered("0123abcd").is_none());
    // The input depends on the content and the mode only.
    assert_ne!(input, render_input("abd", "Brackets"));
    assert_ne!(input, render_input("abc", "Disabled"));
  }

  /// The content id is a keyed hash: deterministic for one
  /// filesystem and key (equal markers, equal content), different
  /// under another key or filesystem, and never the bare sha256 a
  /// database dump could test guesses against. A marker vouches
  /// for its input under its own key only: after a key rotation
  /// (or the upgrade from unkeyed `ci1:` markers) every file is
  /// fetched again once.
  #[test]
  fn rendered_markers_are_keyed() {
    let input = render_input("abc", "Brackets");
    let data = b"DB_PASSWORD=123456";
    let key = marker_key(1, "fs_a");
    let marker = key.rendered_marker(&input, data);
    assert_eq!(
      marker,
      marker_key(1, "fs_a").rendered_marker(&input, data)
    );
    let rotated = marker_key(2, "fs_a");
    let other_fs = marker_key(1, "fs_b");
    for other in [&rotated, &other_fs] {
      let other_marker = other.rendered_marker(&input, data);
      assert_ne!(
        parse_rendered(&other_marker).unwrap().content,
        parse_rendered(&marker).unwrap().content
      );
      assert_ne!(other.id, key.id);
      assert!(!other.vouches(&marker, &input));
    }
    assert!(!marker.contains(&hex(&Sha256::digest(data))));
    assert!(!key.vouches(&marker, &render_input("abd", "Brackets")));
    // A legacy marker is read (a kept file's mode, a remote's
    // content id) but never vouches.
    let legacy = format!(
      "{LEGACY_RENDERED_PREFIX}{input}:{}",
      hex(&Sha256::digest(data))
    );
    assert!(parse_rendered(&legacy).unwrap().key_id.is_none());
    assert_eq!(
      kept_mode(Some(&legacy)),
      Some(InterpolationMode::Disabled)
    );
    assert!(!key.vouches(&legacy, &input));
  }

  #[test]
  fn rendered_inputs_converge_between_mutual_sources() {
    // A renders B's file, B renders A's: each side's input hashes
    // the other's content id, not its whole marker, so a stable
    // content gives a stable input on both sides (each side's
    // content ids are stable under its own key).
    let b_key = marker_key(2, "fs_b");
    let b_marker =
      b_key.rendered_marker(&render_input("x", "Brackets"), b"b");
    let a_input = render_input(&b_marker, "Disabled");
    let b_marker_later =
      b_key.rendered_marker(&render_input("y", "Brackets"), b"b");
    assert_eq!(a_input, render_input(&b_marker_later, "Disabled"));
    // A remote still writing unkeyed markers converges too.
    let legacy = |input: &str| {
      format!(
        "{LEGACY_RENDERED_PREFIX}{input}:{}",
        hex(&Sha256::digest(b"b"))
      )
    };
    assert_eq!(
      render_input(
        &legacy(&render_input("x", "Brackets")),
        "Disabled"
      ),
      render_input(
        &legacy(&render_input("y", "Brackets")),
        "Disabled"
      )
    );
  }

  #[test]
  fn stamps_round_trip() {
    let digest = "a".repeat(64);
    for fingerprint in [None, Some(String::from("fp"))] {
      let stamp = SyncStamp {
        digest: digest.clone(),
        remote_fs: String::from("fs_x"),
        fingerprint,
      };
      assert_eq!(SyncStamp::parse(&stamp.render()), Some(stamp));
    }
    assert_eq!(
      SyncStamp::parse("0123456789abcdef0123456789abcdef01234567"),
      None
    );
  }

  #[test]
  fn digests_are_order_insensitive_and_change_sensitive() {
    let fs = fs("Brackets");
    let a = RemoteFile::from_node(
      String::from("a"),
      &node("node_a", Some("m1"), None),
      &fs,
    );
    let b = RemoteFile::from_node(
      String::from("b"),
      &node("node_b", Some("m2"), None),
      &fs,
    );
    let one = raw_digest(&[
      RemoteFile::from_node(
        String::from("a"),
        &node("node_a", Some("m1"), None),
        &fs,
      ),
      RemoteFile::from_node(
        String::from("b"),
        &node("node_b", Some("m2"), None),
        &fs,
      ),
    ]);
    assert_eq!(one, raw_digest(&[b, a]));
    let changed = raw_digest(&[
      RemoteFile::from_node(
        String::from("a"),
        &node("node_a", Some("m3"), None),
        &fs,
      ),
      RemoteFile::from_node(
        String::from("b"),
        &node("node_b", Some("m2"), None),
        &fs,
      ),
    ]);
    assert_ne!(one, changed);
    let files = [RemoteFile::from_node(
      String::from("a"),
      &node("node_a", Some("m1"), None),
      &fs,
    )];
    let inputs = [String::from("i")];
    let envs = [String::from("app/prod")];
    assert_ne!(
      rendered_digest(&envs, Some("fp1"), "k1", &files, &inputs),
      rendered_digest(&envs, Some("fp2"), "k1", &files, &inputs)
    );
    assert_ne!(
      rendered_digest(&envs, Some("fp1"), "k1", &files, &inputs),
      rendered_digest(&envs, None, "k1", &files, &inputs)
    );
    // A rotated marker key: every file is fetched again once.
    assert_ne!(
      rendered_digest(&envs, Some("fp1"), "k1", &files, &inputs),
      rendered_digest(&envs, Some("fp1"), "k2", &files, &inputs)
    );
  }

  #[test]
  fn source_environments_are_validated() {
    assert_eq!(
      validate_source_environments(vec![
        String::from(" app/prod "),
        String::from("env_0123"),
      ])
      .unwrap(),
      ["app/prod", "env_0123"]
    );
    for bad in [
      vec![String::new()],
      vec![String::from("a//b")],
      vec![String::from("a/..")],
      vec![String::from("a+b")],
      vec![String::from("a,b")],
      vec![String::from("x"), String::from("x")],
      vec![String::from("x"); MAX_SOURCE_ENVIRONMENTS + 1],
    ] {
      assert!(
        validate_source_environments(bad.clone()).is_err(),
        "{bad:?}"
      );
    }
    assert!(
      validate_source_environments(Vec::new()).unwrap().is_empty()
    );
  }

  #[test]
  fn kept_files_keep_their_mode_until_rendered_content_lands() {
    let rendered = marker_key(1, "fs_a")
      .rendered_marker(&render_input("x", "Brackets"), b"d");
    assert_eq!(
      kept_mode(Some(&rendered)),
      Some(InterpolationMode::Disabled)
    );
    assert_eq!(kept_mode(Some("0123abcd")), None);
    assert_eq!(kept_mode(Some("cicada:node_1:1")), None);
    assert_eq!(kept_mode(None), None);
  }

  #[test]
  fn links_point_at_the_remote_filesystem_page() {
    assert_eq!(
      link("https://cicada.example.com", "fs_1").as_deref(),
      Some("https://cicada.example.com/filesystems/fs_1")
    );
    assert_eq!(
      link("https://cicada.example.com/prefix/", "my configs")
        .as_deref(),
      Some(
        "https://cicada.example.com/prefix/filesystems/my%20configs"
      )
    );
  }
}
