//! Keeping a tmpfs mount in sync with its source filesystem, see
//! [Syncer]. The pieces:
//!
//! - [fetch]: the remote tree from Cicada, with the content cache.
//! - [plan]: the local scan and the three way comparison (rw).
//! - [push]: executing a plan against Cicada (rw).
//! - [apply]: moves, prune and apply of the remote tree locally.
//! - [base]: persisting the last synced tree across restarts.
//!
//! Everything local goes through the symlink-safe primitives of
//! [crate::filesystem::safe].

use std::{
  collections::{HashMap, HashSet},
  ffi::{OsStr, OsString},
  path::{Path, PathBuf},
  sync::Arc,
};

use anyhow::Context as _;
use cicada_client::entities::node::{NodeId, NodeKind};
use zeroize::Zeroizing;

use crate::{
  config::periphery_config, options::FilesystemMountOptions,
};

mod apply;
mod base;
pub(crate) mod fetch;
mod plan;
mod push;

use crate::filesystem::{
  safe::{Dir, Hashed, Kind, MOVE_TMP_PREFIX, read_file},
  target::{Target, on_tmpfs},
};
pub use base::base_file_name;
pub(crate) use base::has_base;

use fetch::ContentCache;

use crate::hooks::SyncChanges;

/// What one [Syncer::sync] pass found, besides its changes.
pub struct SyncOutcome {
  /// Whether the mount changed under the sync — a local edit that
  /// landed after the scan the push planned from — so the caller
  /// can run another pass right away instead of leaving it
  /// unpushed until the reconcile interval. Not a contents change.
  pub changed_meanwhile: bool,
}

/// Suffix of the persisted base snapshot (see [base_file_name]).
const BASE_FILE_SUFFIX: &str = ".cicada-base";

/// A file's contents, as the sync holds them: an interpolated
/// mount's carry resolved secrets (ro mounts interpolate by
/// default), like an environment mount's or a FUSE snapshot, so they
/// are wiped when the last holder lets go. Shared, not copied,
/// between the content cache, the fetched tree and the base a pass
/// keeps (see [fetch::ContentCache]).
type Contents = Arc<Zeroizing<Vec<u8>>>;

/// The content of a node, as far as sync is concerned. Its `Debug`
/// shows sizes, never contents.
#[derive(Clone, PartialEq, Eq)]
struct Node {
  kind: NodeKind,
  perm: u32,
  /// File contents. Empty for folders, for a base loaded from disk
  /// and for a local file a scan found (only the digest is kept:
  /// the push reads what it sends again, see [plan::scan_local]).
  data: Contents,
  /// SHA-256 of the contents. Comparisons go through this, so a
  /// node without its contents still compares.
  digest: [u8; 32],
  /// The length of the contents, for logs. 0 for a folder, and for
  /// a base loaded from disk.
  size: u64,
  /// A local file whose contents were left unread (`data` is
  /// empty), and why (see [Unread]). The sync neither pushes it
  /// nor deletes it in Cicada, and prune keeps it. Never set on a
  /// remote or base node.
  unread: Option<Unread>,
}

/// Why the scan left a local file's contents unread (see
/// [Node::unread]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
  /// Larger than any Core request carries (see
  /// [plan::scan_local]): its size.
  TooLarge(u64),
  /// It has other names, a hard link: maybe a file outside the
  /// mount, never read as the mount's own (see
  /// [crate::filesystem::safe::FileRead::Linked]). A write from
  /// Cicada replaces the name, dropping the link.
  Linked,
}

impl std::fmt::Debug for Node {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Node")
      .field("kind", &self.kind)
      .field("perm", &format_args!("{:o}", self.perm))
      .field("bytes", &self.size)
      .field("unread", &self.unread)
      .finish_non_exhaustive()
  }
}

impl Node {
  fn file(perm: u32, data: Vec<u8>) -> Node {
    Node {
      kind: NodeKind::File,
      perm,
      digest: digest(&data),
      size: data.len() as u64,
      data: Arc::new(Zeroizing::new(data)),
      unread: None,
    }
  }

  fn folder(perm: u32) -> Node {
    Node {
      kind: NodeKind::Folder,
      perm,
      digest: digest(&[]),
      size: 0,
      data: Contents::default(),
      unread: None,
    }
  }

  /// A local file a scan hashed: its digest and size, its contents
  /// not kept (see [Node::data]).
  fn scanned(perm: u32, hashed: Hashed) -> Node {
    Node {
      kind: NodeKind::File,
      perm,
      digest: hashed.digest,
      size: hashed.size,
      data: Contents::default(),
      unread: None,
    }
  }

  /// A local file left unread, see [Node::unread].
  fn unread(perm: u32, unread: Unread) -> Node {
    Node {
      unread: Some(unread),
      size: match unread {
        Unread::TooLarge(size) => size,
        Unread::Linked => 0,
      },
      ..Node::file(perm, Vec::new())
    }
  }

  /// Same kind, permissions and contents. Two unread files are the
  /// same as far as anyone can tell, whatever their sizes or
  /// reasons (a log growing during a sync is no change worth
  /// another pass: it is never synced either way), and never the
  /// same as a read one.
  fn same(&self, other: &Node) -> bool {
    self.kind == other.kind
      && self.perm == other.perm
      && self.digest == other.digest
      && self.unread.is_some() == other.unread.is_some()
  }
}

fn same_opt(a: Option<&Node>, b: Option<&Node>) -> bool {
  match (a, b) {
    (None, None) => true,
    (Some(a), Some(b)) => a.same(b),
    _ => false,
  }
}

fn digest(data: &[u8]) -> [u8; 32] {
  use sha2::Digest as _;
  sha2::Sha256::digest(data).into()
}

struct RemoteNode {
  id: NodeId,
  inode: u64,
  node: Node,
  /// A file whose contents Core could not send, too large for the
  /// mount's transport (see [fetch::fetch]): `node` holds its kind
  /// and mode only. A pass leaves the local file alone, whatever
  /// it holds, pushes nothing for it (Cicada's side is unknown, so
  /// a local edit waits until the two can be compared) and keeps
  /// its entry of the base (see [next_base]).
  unfetched: bool,
}

struct RemoteTree {
  root_inode: u64,
  nodes: HashMap<PathBuf, RemoteNode>,
}

/// What the mount options resolve to in Cicada: a folder, mirrored
/// as a directory tree, or (with `path` naming a file) a single file.
enum Remote {
  Tree(RemoteTree),
  File(RemoteNode),
}

/// Where a pass reached the mount's target (see
/// [crate::filesystem::target]): everything the pass does locally
/// goes through it, never through the mountpoint's path again.
#[derive(Clone, Copy)]
enum Reached<'a> {
  /// A directory target, opened.
  Tree(&'a Dir),
  /// A single file target: the directory holding it, and its name.
  File(&'a Target),
}

impl Reached<'_> {
  /// The directory the base snapshot is kept in, and its name
  /// there (see [base_file_name]).
  fn base(&self) -> (&Dir, OsString) {
    match self {
      Reached::Tree(dir) => (dir, base_file_name(None)),
      Reached::File(target) => {
        (&target.parent, base_file_name(Some(&target.name)))
      }
    }
  }
}

/// Keeps a tmpfs mount in sync with its source filesystem.
///
/// Pull is always on: the remote tree is mirrored into the tmpfs
/// every sync. With `rw`, local changes since the last sync are
/// pushed to Cicada first, using a three way comparison against
/// the tree as of the last sync. When a path changed on both sides,
/// the Cicada version wins.
///
/// Local files and folders are modified in place wherever possible
/// (in place writes, renames for nodes moved in Cicada) so their
/// kernel inodes stay stable, keeping bind mounts of sub paths into
/// containers valid across syncs and restarts.
///
/// Each sync lists the remote tree (metadata only) and re-reads the
/// contents of a file only when its `updated_at` moved since they
/// were last read, see [ContentCache].
pub struct Syncer<'a> {
  options: &'a FilesystemMountOptions,
  uid: u32,
  gid: u32,
  /// State as of the last successful sync, with node ids so moves in
  /// Cicada can be detected. None until the first sync completes
  /// (and after a fresh mount), which makes that sync pull only:
  /// there is no base to diff local against.
  base: Option<Remote>,
  /// Whether a pass reached the target yet: the first one restores
  /// the persisted base from there (see [Syncer::restore_base]).
  reached: bool,
  cache: ContentCache,
  /// The local paths left out of the push for a name Cicada cannot
  /// hold (see [plan::is_pushable_name]), each warned about once
  /// while it stays (see [warn_unpushable]).
  unpushable: HashSet<PathBuf>,
}

/// Warns once about each local path a scan left out for its name
/// (`found`, see [plan::is_pushable_name]): it stays on this device
/// only. `warned` holds the ones warned about and still there, so
/// one that comes back is warned about again.
fn warn_unpushable(
  warned: &mut HashSet<PathBuf>,
  mount: &str,
  found: Vec<PathBuf>,
) {
  let found = found.into_iter().collect::<HashSet<_>>();
  for rel in &found {
    if !warned.contains(rel) {
      warn!(
        "Filesystem {mount}: not pushing {rel:?} to Cicada: a node cannot be named so (not UTF-8, `*`, surrounding whitespace, ...) | it stays on this device only, with everything below it"
      );
    }
  }
  *warned = found;
}

/// The local state an rw sync planned its push from, carried into
/// prune and apply so a change landing after the scan is neither
/// deleted nor overwritten (a lost update: the mount user's edit
/// silently reverted, with nothing left to push next round).
struct TreeScan {
  /// Everything the mount held when the push was planned.
  local: HashMap<PathBuf, Node>,
  /// Whether anything was pushed (the remote tree was re-fetched).
  pushed: bool,
  /// New files the push left local (see
  /// [push::PushOutcome::left_local]): prune keeps them.
  left_local: HashSet<PathBuf>,
}

/// [TreeScan] of a single file target.
struct FileScan {
  local: Option<Node>,
  pushed: bool,
}

/// The paths [apply::apply_into] must not rewrite: those where Cicada
/// still holds what the base had, or exactly what the scan found
/// locally (the contents this sync just pushed). Writing them
/// would at best be a no-op and at worst revert an edit made
/// during the sync — which, unlike a genuine conflict, was never
/// weighed against a remote change. Everything else is Cicada
/// moving away from what the local file was, and Cicada wins.
fn keep_local(
  base: Option<&HashMap<PathBuf, RemoteNode>>,
  scanned: &HashMap<PathBuf, Node>,
  remote: &RemoteTree,
) -> HashSet<PathBuf> {
  remote
    .nodes
    .iter()
    .filter(|(rel, r)| {
      let base =
        base.and_then(|base| base.get(*rel)).map(|b| &b.node);
      same_opt(Some(&r.node), base)
        || same_opt(Some(&r.node), scanned.get(*rel))
    })
    .map(|(rel, _)| rel.clone())
    .collect()
}

/// [keep_local] for a single file target.
fn keep_local_file(
  base: Option<&Node>,
  scan: &FileScan,
  remote: &RemoteNode,
) -> bool {
  same_opt(Some(&remote.node), base)
    || same_opt(Some(&remote.node), scan.local.as_ref())
}

/// The tree a pass leaves as the next pass's base: what it fetched,
/// except that an unfetched file (see [RemoteNode::unfetched])
/// keeps the entry the old base had for its node (by id, so one
/// moved in Cicada keeps it at its new path), or has none: its
/// placeholder contents were never synced.
fn next_base(
  base: Option<&HashMap<PathBuf, RemoteNode>>,
  mut tree: RemoteTree,
) -> RemoteTree {
  tree.nodes.retain(|_, r| {
    if !r.unfetched {
      return true;
    }
    let Some(b) =
      base.and_then(|base| base.values().find(|b| b.id.0 == r.id.0))
    else {
      return false;
    };
    r.node = b.node.clone();
    r.unfetched = false;
    true
  });
  tree
}

/// Whether the mount changed under the sync: a path which is
/// neither what the scan saw nor what was just applied. A path
/// that still holds exactly what the scan found is NOT a change,
/// even when it differs from Cicada (an edit whose push was
/// refused, say). Waking on that would loop the syncing process.
fn tree_changed_during_sync(
  after: &HashMap<PathBuf, Node>,
  scanned: &HashMap<PathBuf, Node>,
  applied: &RemoteTree,
) -> bool {
  after
    .keys()
    .chain(scanned.keys())
    .chain(applied.nodes.keys())
    .any(|rel| {
      let after = after.get(rel);
      !same_opt(after, scanned.get(rel))
        && !same_opt(after, applied.nodes.get(rel).map(|r| &r.node))
    })
}

impl<'a> Syncer<'a> {
  pub fn new(
    options: &'a FilesystemMountOptions,
    uid: u32,
    gid: u32,
  ) -> Syncer<'a> {
    Syncer {
      options,
      uid,
      gid,
      base: None,
      reached: false,
      cache: ContentCache::default(),
      unpushable: HashSet::new(),
    }
  }

  /// With clear=false the contents survive restarts, and so does
  /// the base, so local edits made in between can still be pushed.
  /// Only rw mounts have anything to push, and only they keep a
  /// base file. An ro mount's tree is Cicada's alone, and a
  /// periphery-owned file in it is one more thing its consumers
  /// (and its prune) have to know about.
  fn persists_base(&self) -> bool {
    !self.options.clear_on_shutdown && self.options.rw
  }

  /// The base for a pass that reached the target: forgotten when
  /// the target is `fresh` (empty), as its emptiness would otherwise
  /// look like everything was deleted locally and be pushed. The
  /// first pass reads the persisted one back from the target.
  fn restore_base(&mut self, fresh: bool, reached: Reached) {
    let first = !std::mem::replace(&mut self.reached, true);
    if fresh {
      self.base = None;
    } else if first && self.persists_base() {
      let (dir, name) = reached.base();
      self.base = base::load_base(dir, &name, &self.options.name);
    }
  }

  /// Persists the base where the pass reached the target, see
  /// [Syncer::persists_base].
  fn persist_base(&self, reached: Reached) {
    if !self.persists_base() {
      return;
    }
    let Some(base) = &self.base else {
      return;
    };
    let (dir, name) = reached.base();
    if let Err(e) = base::save_base(dir, &name, base) {
      // Not fatal: without it the next start is pull only.
      warn!(
        "[TMPFS] Failed to persist sync state for {} | {e:#}",
        self.options.name
      );
    }
  }

  /// One sync pass, see [SyncOutcome]. The changes made to the
  /// mount's contents are recorded into `changes` as they happen,
  /// for the change hooks: a pass failing part way keeps them.
  pub fn sync(
    &mut self,
    changes: &mut SyncChanges,
  ) -> anyhow::Result<SyncOutcome> {
    self.sync_with(&mut Core, changes)
  }

  /// [Syncer::sync] against `cicada`.
  fn sync_with(
    &mut self,
    cicada: &mut dyn Cicada,
    changes: &mut SyncChanges,
  ) -> anyhow::Result<SyncOutcome> {
    let Some(remote) = cicada.fetch(self.options, &mut self.cache)?
    else {
      // A single file target too large to fetch (warned about):
      // left as it is, and so is the base.
      return Ok(SyncOutcome {
        changed_meanwhile: false,
      });
    };

    // The kind of target (directory or file) is only known from the
    // source, so the target is ensured here, after fetching, and
    // the pass works on what that reached (see Reached).
    let mount_root = &periphery_config().default_mount_root;
    let mut changed_meanwhile = false;

    match remote {
      Remote::Tree(mut tree) => {
        let (fresh, root) = super::ensure_dir_target(
          self.options,
          mount_root,
          self.uid,
          self.gid,
          // A file that the pass writes. The pass does not write
          // a file that Core could not send.
          &|rel| {
            tree.nodes.get(rel).is_some_and(|remote| {
              remote.node.kind == NodeKind::File && !remote.unfetched
            })
          },
        )?;
        self.restore_base(fresh, Reached::Tree(&root));
        let base = match &self.base {
          Some(Remote::Tree(base)) => Some(&base.nodes),
          // Source changed kind since last sync, nothing to diff.
          _ => None,
        };

        let mut unpushable = None;
        let scan =
          self.push_tree(cicada, &root, base, &tree, &mut unpushable);
        // Also when the push failed: they were never part of it.
        if let Some(found) = unpushable {
          warn_unpushable(
            &mut self.unpushable,
            &self.options.name,
            found,
          );
        }
        let scan = scan?;

        if scan.as_ref().is_some_and(|scan| scan.pushed) {
          // Re-fetch so server assigned ids / inodes
          // of pushed nodes are reflected.
          tree = match cicada.fetch(self.options, &mut self.cache)? {
            Some(Remote::Tree(tree)) => tree,
            Some(Remote::File(_)) | None => {
              return Err(anyhow::anyhow!(
                "Source changed from folder to file during sync"
              ));
            }
          };
        }

        if let Some(base) = base {
          apply::apply_moves(&root, base, &tree, changes)?;
        }
        apply::prune_into(
          &root,
          Path::new(""),
          &tree.nodes,
          self.options.rw,
          scan.as_ref(),
          changes,
        )?;
        let scanned = scan.as_ref().map(|scan| &scan.local);
        let keep =
          scanned.map(|scanned| keep_local(base, scanned, &tree));
        apply::apply_into(
          &root,
          &tree.nodes,
          self.uid,
          self.gid,
          self.options.rw,
          keep.as_ref(),
          changes,
        )?;

        // Anything the mount user wrote between the scan and here
        // survived (prune and apply were limited to what the scan
        // saw), but is not pushed yet. Sync again rather than
        // leaving it until the reconcile interval.
        if let Some(scanned) = scanned {
          let after = plan::scan_local(&root, self.scan_limit())?;
          changed_meanwhile =
            tree_changed_during_sync(&after, scanned, &tree);
        }

        self.base = Some(Remote::Tree(next_base(base, tree)));
        self.persist_base(Reached::Tree(&root));
      }
      Remote::File(mut node) => {
        let (fresh, target) =
          super::ensure_file_target(self.options, mount_root)?;
        self.restore_base(fresh, Reached::File(&target));
        let base = match &self.base {
          Some(Remote::File(base)) => Some(base),
          _ => None,
        };

        let scan = self.push_file(cicada, base, &node, &target)?;

        if scan.as_ref().is_some_and(|scan| scan.pushed) {
          node = match cicada.fetch(self.options, &mut self.cache)? {
            Some(Remote::File(node)) => node,
            Some(Remote::Tree(_)) => {
              return Err(anyhow::anyhow!(
                "Source changed from file to folder during sync"
              ));
            }
            // Grown past the transport since the push (warned
            // about): the target stays as pushed, and the base as
            // it was, until the file can be fetched again.
            None => {
              return Ok(SyncOutcome {
                changed_meanwhile: false,
              });
            }
          };
        }

        // Same rule as the tree case. The target is only rewritten
        // when Cicada moved away from what the scan matched, and
        // only while it is still there. A missing one is recreated
        // like any other.
        let keep = scan.as_ref().is_some_and(|scan| {
          keep_local_file(base.map(|b| &b.node), scan, &node)
        }) && matches!(
          target.parent.kind(&target.name),
          Ok(Kind::File)
        );
        // A kept file (the app's own edit) is no change for the
        // hooks either: the app made it.
        if !keep {
          // The spec names this file, so the pass writes it also
          // when it had contents of the operator. From here on the
          // file is the file of the mount: a write that stops with
          // an error (the owner cannot be set) leaves the contents
          // in the file, and a clear must remove them.
          crate::filesystem::owned::claim(&target);
          let outcome = apply::apply_file(
            self.options,
            &target,
            &node,
            self.uid,
            self.gid,
          )
          // A write that stops with an error can keep the contents
          // of the file: they stay on this host while the mount is
          // tried again.
          .inspect_err(|_| {
            changes.write_stopped(
              &target.parent,
              &target.name,
              Path::new(""),
            )
          })?;
          changes.record(
            Path::new(""),
            outcome,
            node.node.data.len(),
          );
        }

        if let Some(scan) = &scan {
          let after = plan::scan_local_file(
            &target.parent,
            &target.name,
            self.scan_limit(),
          )?;
          changed_meanwhile =
            !same_opt(after.as_ref(), scan.local.as_ref())
              && !same_opt(after.as_ref(), Some(&node.node));
        }

        self.base = Some(Remote::File(node));
        self.persist_base(Reached::File(&target));
        // Each pass makes sure of the record: the write can make a
        // new file.
        crate::filesystem::owned::adopt(&target);
      }
    }

    Ok(SyncOutcome { changed_meanwhile })
  }

  /// Pushes local changes to Cicada without pulling anything back.
  /// Used on shutdown so rw edits made since the last sync are not
  /// lost when the tmpfs is cleared.
  #[instrument(
    "TmpfsFlush",
    skip_all,
    fields(filesystem = self.options.name)
  )]
  pub fn flush(&mut self) -> anyhow::Result<()> {
    self.flush_with(&mut Core)
  }

  /// [Syncer::flush] against `cicada`.
  fn flush_with(
    &mut self,
    cicada: &mut dyn Cicada,
  ) -> anyhow::Result<()> {
    if !self.options.rw {
      return Ok(());
    }
    let options = self.options;
    let mountpoint = &options.local_mountpoint;
    match (&self.base, cicada.fetch(options, &mut self.cache)?) {
      (Some(Remote::Tree(base)), Some(Remote::Tree(remote))) => {
        let root =
          super::resolve_target(options)?.open_dir().with_context(
            || format!("Failed to open mountpoint {mountpoint:?}"),
          )?;
        if !flushes(&root, mountpoint)? {
          return Ok(());
        }
        self.push_tree(
          cicada,
          &root,
          Some(&base.nodes),
          &remote,
          &mut None,
        )?;
      }
      (Some(Remote::File(base)), Some(Remote::File(remote))) => {
        let target = super::resolve_target(options)?;
        if !flushes(&target.parent, mountpoint)? {
          return Ok(());
        }
        self.push_file(cicada, Some(base), &remote, &target)?;
      }
      _ => {}
    }
    Ok(())
  }

  /// With `rw` and a base to diff against, pushes local changes to
  /// Cicada. Returns the scan it planned from (`None` without rw
  /// or a base — then nothing local is consulted at all), which
  /// prune and apply are limited to. Any push failure aborts
  /// before prune/apply, so local edits survive and are retried
  /// next cycle. The paths the scan left out for their names (see
  /// [plan::is_pushable_name]) go into `unpushable` once scanned,
  /// whatever the push does next.
  fn push_tree(
    &self,
    cicada: &mut dyn Cicada,
    root: &Dir,
    base: Option<&HashMap<PathBuf, RemoteNode>>,
    remote: &RemoteTree,
    unpushable: &mut Option<Vec<PathBuf>>,
  ) -> anyhow::Result<Option<TreeScan>> {
    if !self.options.rw {
      return Ok(None);
    }
    let Some(base) = base else {
      return Ok(None);
    };
    let mut found = Vec::new();
    let local =
      plan::scan_local_with(root, self.scan_limit(), &mut found)?;
    *unpushable = Some(found);
    let ops = plan::plan(base, &local, remote);
    let limit = self.scan_limit();
    let outcome =
      self.execute_ops(cicada, remote, ops, &|rel: &Path| {
        read_file(root, rel, limit)
      })?;
    Ok(Some(TreeScan {
      local,
      pushed: outcome.pushed,
      left_local: outcome.left_local,
    }))
  }

  /// Single file equivalent of [Syncer::push_tree], for the file
  /// target reached at `target`.
  fn push_file(
    &self,
    cicada: &mut dyn Cicada,
    base: Option<&RemoteNode>,
    remote: &RemoteNode,
    target: &Target,
  ) -> anyhow::Result<Option<FileScan>> {
    if !self.options.rw {
      return Ok(None);
    }
    let Some(base) = base else {
      return Ok(None);
    };
    let local = plan::scan_local_file(
      &target.parent,
      &target.name,
      self.scan_limit(),
    )?;
    let ops = plan::plan_file(base, local.as_ref(), remote);
    // File ops only update by id, the tree is not consulted.
    let tree = RemoteTree {
      root_inode: 0,
      nodes: HashMap::new(),
    };
    let limit = self.scan_limit();
    let outcome =
      self.execute_ops(cicada, &tree, ops, &|_: &Path| {
        read_file(&target.parent, Path::new(&target.name), limit)
      })?;
    Ok(Some(FileScan {
      local,
      pushed: outcome.pushed,
    }))
  }

  /// The largest local file a scan reads: anything larger could
  /// never be pushed, as no single Core request over the mount's
  /// transport carries it ([push::request_limit]).
  fn scan_limit(&self) -> u64 {
    push::request_limit(self.options.transport) as u64
  }

  /// Pushes `ops`, the contents of the files they send read again
  /// through `read` (see [push::ReadLocal]).
  fn execute_ops(
    &self,
    cicada: &mut dyn Cicada,
    remote: &RemoteTree,
    ops: Vec<plan::Op>,
    read: push::ReadLocal,
  ) -> anyhow::Result<push::PushOutcome> {
    if ops.is_empty() {
      return Ok(push::PushOutcome::default());
    }
    info!(
      "Filesystem {}: pushing {} local change(s) to Cicada",
      self.options.name,
      ops.len()
    );
    cicada.push(self.options, remote, ops, read)
  }
}

/// Tells if the last push can read the target in (or at) `dir`:
/// only on a tmpfs, the same as a clear. When the tmpfs of a mount is
/// gone, the directory below it has files that are not the files of
/// the mount. The push must not send them to Cicada, and it must not
/// delete the files of the mount in Cicada.
fn flushes(dir: &Dir, mountpoint: &Path) -> anyhow::Result<bool> {
  let ram = on_tmpfs(dir.as_file())
    .with_context(|| format!("Failed to statfs {mountpoint:?}"))?;
  if !ram {
    warn!(
      "[TMPFS] {mountpoint:?} is not on a tmpfs, skipping the final push of local changes | the tmpfs of the mount is gone, and what is at its path is not the mount's"
    );
  }
  Ok(ram)
}

/// What a pass asks of Cicada: the tree, fetched ([fetch::fetch]),
/// and a plan, pushed ([push::execute]). Core's api ([Core]) outside
/// the tests, which serve a tree of their own and keep what a pass
/// would have pushed.
trait Cicada {
  fn fetch(
    &mut self,
    options: &FilesystemMountOptions,
    cache: &mut ContentCache,
  ) -> anyhow::Result<Option<Remote>>;

  fn push(
    &mut self,
    options: &FilesystemMountOptions,
    remote: &RemoteTree,
    ops: Vec<plan::Op>,
    read: push::ReadLocal,
  ) -> anyhow::Result<push::PushOutcome>;
}

/// Cicada Core, over the mount's transport.
struct Core;

impl Cicada for Core {
  fn fetch(
    &mut self,
    options: &FilesystemMountOptions,
    cache: &mut ContentCache,
  ) -> anyhow::Result<Option<Remote>> {
    fetch::fetch(options, cache)
  }

  fn push(
    &mut self,
    options: &FilesystemMountOptions,
    remote: &RemoteTree,
    ops: Vec<plan::Op>,
    read: push::ReadLocal,
  ) -> anyhow::Result<push::PushOutcome> {
    push::execute(options, remote, ops, read)
  }
}

/// Scratch files which should never be pushed to Cicada,
/// nor pruned out from under a running editor. Includes the
/// syncer's own staging files (`.<name>.cicada-sync`, see
/// [write_preserving_inode](crate::filesystem::safe::write_preserving_inode)): with rw they survive prune so a
/// crash between write and rename leaves them for the next write
/// to replace, without rw prune removes them.
pub(crate) fn is_scratch(name: &OsStr) -> bool {
  let name = name.to_string_lossy();
  name.ends_with(".cicada-sync")
    || name.ends_with('~')
    || name.ends_with(".swp")
    || name.ends_with(".swx")
    || name.starts_with(".#")
}

/// Temporary names from an interrupted move. Never pushed to
/// Cicada, but pruned like anything else not in the source.
pub(super) fn is_move_tmp(name: &OsStr) -> bool {
  name.to_string_lossy().starts_with(MOVE_TMP_PREFIX)
}

/// The persisted base snapshot, or its temp file (`contains`, not
/// `ends_with`, so `.cicada-base.tmp` left by a crash between write
/// and rename is never pushed as a local file; the next
/// [base::save_base] renames it away). Never pushed, and never
/// pruned from an rw mount. The name is reserved for the rw sync
/// (see [is_reserved]): a node so named in Cicada is not delivered
/// into an rw mount. An ro mount keeps no base of its own: it
/// delivers such a node, and prune clears a base file left behind
/// by an earlier rw configuration.
pub(super) fn is_base_file(name: &OsStr) -> bool {
  name.to_string_lossy().contains(BASE_FILE_SUFFIX)
}

/// The names reserved for the rw sync: editor scratch files
/// ([is_scratch], the syncer's own staging files included), an
/// interrupted move's temporary names ([is_move_tmp]) and the
/// persisted base ([is_base_file]). One rule for both sides of an
/// rw mount: a local entry so named is never scanned, so never
/// pushed (nor anything below it), and a Cicada node so named is
/// never delivered into the mount (nor anything below it), so
/// never planned as a deletion either. Were the two sides to
/// disagree, a node delivered but never scanned would read as
/// deleted locally on the next pass, and be deleted in Cicada. An
/// ro mount pushes nothing: it delivers such nodes as any other.
pub(crate) fn is_reserved(name: &OsStr) -> bool {
  is_scratch(name) || is_move_tmp(name) || is_base_file(name)
}

/// Whether any component of `rel` is [is_reserved]: the path is
/// neither delivered to an rw mount nor pushed from one.
pub(super) fn is_reserved_path(rel: &Path) -> bool {
  rel
    .components()
    .any(|component| is_reserved(component.as_os_str()))
}

#[cfg(test)]
mod tests {
  use super::{
    apply::{apply, prune},
    plan::{Op, plan, scan_local},
    test_support::{
      LIMIT, file, file_target, folder, ino, options, remote, scan,
      temp_root, unfetched,
    },
    *,
  };

  /// A Cicada serving one tree, keeping what a pass would push.
  struct Served<'a> {
    tree: &'a dyn Fn() -> RemoteTree,
    pushed: Vec<String>,
  }

  impl Cicada for Served<'_> {
    fn fetch(
      &mut self,
      _: &FilesystemMountOptions,
      _: &mut ContentCache,
    ) -> anyhow::Result<Option<Remote>> {
      Ok(Some(Remote::Tree((self.tree)())))
    }

    fn push(
      &mut self,
      _: &FilesystemMountOptions,
      _: &RemoteTree,
      ops: Vec<Op>,
      _: push::ReadLocal,
    ) -> anyhow::Result<push::PushOutcome> {
      self.pushed.extend(ops.iter().map(|op| format!("{op:?}")));
      Ok(push::PushOutcome::default())
    }
  }

  /// A Cicada with one file, for a mount of that file. It keeps what
  /// a pass pushes.
  struct ServedFile<'a>(&'a dyn Fn() -> RemoteNode, Vec<String>);

  impl Cicada for ServedFile<'_> {
    fn fetch(
      &mut self,
      _: &FilesystemMountOptions,
      _: &mut ContentCache,
    ) -> anyhow::Result<Option<Remote>> {
      Ok(Some(Remote::File((self.0)())))
    }

    fn push(
      &mut self,
      _: &FilesystemMountOptions,
      _: &RemoteTree,
      ops: Vec<Op>,
      _: push::ReadLocal,
    ) -> anyhow::Result<push::PushOutcome> {
      self.1.extend(ops.iter().map(|op| format!("{op:?}")));
      Ok(push::PushOutcome::default())
    }
  }

  /// The first pass on a directory that is not the directory of the
  /// mount examines it with the files of the filesystem. The files of
  /// a previous start are files of the filesystem, and the pass
  /// writes them. A file with contents that the filesystem does not
  /// have stops the pass before it changes the directory. A file
  /// that Core could not send is not a file that the pass writes.
  #[test]
  fn the_first_pass_examines_a_directory_with_the_files_of_the_filesystem()
   {
    let base = temp_root("examined");
    if !on_tmpfs(Dir::open(&base).unwrap().as_file()).unwrap() {
      eprintln!("the temp dir is no tmpfs, which the mount needs");
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let tree = || RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o600, "secret a"), 2)),
        (PathBuf::from("sub"), remote(folder(), 3)),
        (
          PathBuf::from("sub/b.txt"),
          remote(file(0o600, "secret b"), 4),
        ),
      ]),
    };
    let pass = |mountpoint: &Path, tree: &dyn Fn() -> RemoteTree| {
      let options = FilesystemMountOptions {
        rw: false,
        ..options(mountpoint.to_path_buf())
      };
      let mut cicada = Served {
        tree,
        pushed: Vec::new(),
      };
      Syncer::new(&options, uid, gid)
        .sync_with(&mut cicada, &mut SyncChanges::default())
        .map(|_| ())
    };
    let read = |path: PathBuf| std::fs::read_to_string(path).unwrap();

    // The files of a previous start, with no record: Periphery
    // could not write one.
    let previous = base.join("previous");
    std::fs::create_dir_all(previous.join("sub")).unwrap();
    std::fs::write(previous.join("a.txt"), "old a").unwrap();
    std::fs::write(previous.join("sub/b.txt"), "old b").unwrap();
    pass(&previous, &tree).unwrap();
    assert_eq!(read(previous.join("a.txt")), "secret a");
    assert_eq!(read(previous.join("sub/b.txt")), "secret b");
    assert!(base.join(".previous.cicada-mount").is_file());

    // One file more, which the filesystem does not have.
    let foreign = base.join("foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(foreign.join("a.txt"), "old a").unwrap();
    std::fs::write(foreign.join("nginx.pid"), "4242").unwrap();
    let err = pass(&foreign, &tree).unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
        && format!("{err:#}").contains(
          "holds \"nginx.pid\", a file with contents that the filesystem does not have"
        ),
      "{err:#}"
    );
    assert_eq!(read(foreign.join("a.txt")), "old a");
    assert_eq!(read(foreign.join("nginx.pid")), "4242");
    assert!(!base.join(".foreign.cicada-mount").exists());

    // A file that Core could not send: the pass does not write it,
    // so a file with contents at its path is not a file of the
    // mount.
    let large = base.join("large");
    std::fs::create_dir_all(&large).unwrap();
    std::fs::write(large.join("big.bin"), "theirs").unwrap();
    let unsent = || RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("big.bin"),
        unfetched(0o600, 2),
      )]),
    };
    assert!(pass(&large, &unsent).is_err());
    assert_eq!(read(large.join("big.bin")), "theirs");

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A file target that is not in the mount root is the file of the
  /// mount from the write of its first sync. Before that, a clear
  /// does not change a file that the operator made. After that, a
  /// clear removes the contents, also in the next start of
  /// Periphery. A write that stops after it wrote the contents makes
  /// the file the file of the mount all the same.
  #[test]
  fn a_file_target_is_cleared_only_when_it_is_the_mounts_own() {
    let base = temp_root("own-file-target");
    if !on_tmpfs(Dir::open(&base).unwrap().as_file()).unwrap() {
      eprintln!(
        "the temp dir is no tmpfs, which a file target needs"
      );
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let mountpoint = base.join("leaf.pem");
    std::fs::write(&mountpoint, "HAND").unwrap();
    let options = FilesystemMountOptions {
      rw: false,
      ..options(mountpoint.clone())
    };
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let node = || remote(file(0o600, "from cicada"), 2);
    let read = |path: &Path| std::fs::read_to_string(path).unwrap();
    let target = || {
      Target::resolve(
        &mountpoint,
        &periphery_config().default_mount_root,
      )
      .unwrap()
    };
    let syncer =
      std::cell::RefCell::new(Syncer::new(&options, uid, gid));

    // Cicada rejects the mount from its start: no clear changes the
    // file of the operator.
    let mut changes = SyncChanges::default();
    let kept = super::super::clear_revoked(
      &options,
      &syncer,
      uid,
      gid,
      &mut changes,
    )
    .unwrap_err();
    assert!(
      kept.downcast_ref::<crate::mount::Kept>().is_some(),
      "{kept:#}"
    );
    assert!(!super::super::clear::clear(&mountpoint));
    assert_eq!(read(&mountpoint), "HAND");

    // The sync writes the file that the spec names, and the record
    // is adjacent to the file.
    syncer
      .borrow_mut()
      .sync_with(
        &mut ServedFile(&node, Vec::new()),
        &mut SyncChanges::default(),
      )
      .unwrap();
    assert_eq!(read(&mountpoint), "from cicada");
    assert!(base.join(".leaf.pem.cicada-mount").is_file());

    // The next start: the record names the file, and the clear of a
    // refusal removes the contents.
    crate::filesystem::owned::restarted(&target());
    let mut changes = SyncChanges::default();
    super::super::clear_revoked(
      &options,
      &syncer,
      uid,
      gid,
      &mut changes,
    )
    .unwrap();
    assert!(changes.changed() > 0);
    assert_eq!(read(&mountpoint), "");

    // A write that stops after it wrote the contents: Periphery is
    // not root, and it cannot give the file to a different user.
    if !crate::filesystem::safe::is_root() {
      let second = base.join("second.pem");
      std::fs::write(&second, "HAND").unwrap();
      let options = FilesystemMountOptions {
        rw: false,
        ..crate::tests::util::filesystem_options(second.clone())
      };
      let mut syncer = Syncer::new(&options, uid + 1, gid);
      let err = syncer
        .sync_with(
          &mut ServedFile(&node, Vec::new()),
          &mut SyncChanges::default(),
        )
        .err()
        .expect("the owner of the file was set");
      assert!(format!("{err:#}").contains("owner"), "{err:#}");
      assert_eq!(read(&second), "from cicada");
      assert!(super::super::clear::clear(&second));
      assert_eq!(read(&second), "");
    }

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A previous start wrote the file target, and the file has two
  /// names (a hard link). Because of this, it is not the file of the
  /// mount, and the write replaces its name through a staging file. A
  /// directory with the name of the staging file stops the write
  /// before it changes the file. The file keeps its contents, and it
  /// counts ([SyncChanges::write_stopped]).
  #[test]
  fn a_file_target_that_a_stopped_write_keeps_counts() {
    let base = temp_root("kept-file-target");
    if !on_tmpfs(Dir::open(&base).unwrap().as_file()).unwrap() {
      eprintln!(
        "the temp dir is no tmpfs, which a file target needs"
      );
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let mountpoint = base.join("leaf.pem");
    std::fs::write(&mountpoint, "previous").unwrap();
    std::fs::hard_link(&mountpoint, base.join("leaf.pem.link"))
      .unwrap();
    std::fs::create_dir(base.join(".leaf.pem.cicada-sync")).unwrap();
    let options = FilesystemMountOptions {
      rw: false,
      ..options(mountpoint.clone())
    };
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let node = || remote(file(0o600, "from cicada"), 2);

    let mut changes = SyncChanges::default();
    let err = Syncer::new(&options, uid, gid)
      .sync_with(&mut ServedFile(&node, Vec::new()), &mut changes)
      .err()
      .expect("the staging directory stops the write");
    assert!(
      format!("{err:#}").contains("stale temp file"),
      "{err:#}"
    );
    assert_eq!(
      std::fs::read_to_string(&mountpoint).unwrap(),
      "previous"
    );
    assert!(changes.found_contents());
    assert!(!changes.wrote_contents());

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// Root or `CAP_SYS_ADMIN` is necessary: run the test as root, or
  /// in a user namespace
  /// (`unshare -rm <test binary> --ignored --exact ...`). The last
  /// push of a writable mount reads a target only on a tmpfs. When
  /// the tmpfs of the mount is gone, the directory below it has the
  /// files of a different application. The push then sends nothing,
  /// and it deletes nothing in Cicada. The directory is adjacent to
  /// the test binary, which is on a disk.
  #[test]
  #[ignore]
  fn the_final_push_reads_no_directory_below_a_tmpfs_that_is_gone() {
    let base = std::env::current_exe()
      .unwrap()
      .parent()
      .unwrap()
      .join(format!("cicada-tmpfs-flush-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mountpoint = base.join("etc-app");
    std::fs::create_dir_all(&mountpoint).unwrap();
    std::fs::write(mountpoint.join("theirs.conf"), "theirs").unwrap();
    assert!(
      !on_tmpfs(Dir::open(&mountpoint).unwrap().as_file()).unwrap(),
      "the test binary's directory is on a tmpfs"
    );
    let options = options(mountpoint.clone());
    let (uid, gid) = crate::options::owner(None, None);
    let tree = || RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("a.txt"),
        remote(file(0o600, "secret a"), 2),
      )]),
    };
    let mut cicada = Served {
      tree: &tree,
      pushed: Vec::new(),
    };
    let mut syncer = Syncer::new(&options, uid, gid);

    // Synced twice: filled, then a pass with a base to diff against.
    for _ in 0..2 {
      syncer
        .sync_with(&mut cicada, &mut SyncChanges::default())
        .unwrap();
    }
    assert_eq!(
      std::fs::read(mountpoint.join("a.txt")).unwrap(),
      b"secret a"
    );
    assert!(!mountpoint.join("theirs.conf").exists());
    assert!(cicada.pushed.is_empty(), "{:?}", cicada.pushed);

    // On the tmpfs, the final push sends an edit.
    std::fs::write(mountpoint.join("a.txt"), "edited").unwrap();
    syncer.flush_with(&mut cicada).unwrap();
    assert_eq!(cicada.pushed.len(), 1, "{:?}", cicada.pushed);
    cicada.pushed.clear();

    // The operator unmounts the tmpfs: the directory has the file
    // of the application, and no file of the mount.
    let path = std::ffi::CString::new(
      mountpoint.clone().into_os_string().into_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::umount(path.as_ptr()) }, 0);
    assert!(mountpoint.join("theirs.conf").is_file());
    syncer.flush_with(&mut cicada).unwrap();
    assert!(cicada.pushed.is_empty(), "{:?}", cicada.pushed);

    // The same for a file target. Its directory is a tmpfs of the
    // system, which the test mounts. Below that tmpfs, the directory
    // has a file of an application with the same name.
    let run = base.join("run");
    std::fs::create_dir_all(&run).unwrap();
    let leaf = run.join("leaf.pem");
    std::fs::write(&leaf, "theirs").unwrap();
    let run_path = std::ffi::CString::new(
      run.clone().into_os_string().into_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(
      unsafe {
        libc::mount(
          c"tmpfs".as_ptr(),
          run_path.as_ptr(),
          c"tmpfs".as_ptr(),
          0,
          std::ptr::null(),
        )
      },
      0
    );
    let options =
      crate::tests::util::filesystem_options(leaf.clone());
    let node = || remote(file(0o600, "secret"), 2);
    let mut cicada = ServedFile(&node, Vec::new());
    let mut syncer = Syncer::new(&options, uid, gid);
    for _ in 0..2 {
      syncer
        .sync_with(&mut cicada, &mut SyncChanges::default())
        .unwrap();
    }
    assert_eq!(std::fs::read(&leaf).unwrap(), b"secret");
    assert!(cicada.1.is_empty(), "{:?}", cicada.1);
    std::fs::write(&leaf, "edited").unwrap();
    syncer.flush_with(&mut cicada).unwrap();
    assert_eq!(cicada.1.len(), 1, "{:?}", cicada.1);
    cicada.1.clear();
    assert_eq!(unsafe { libc::umount(run_path.as_ptr()) }, 0);
    assert_eq!(std::fs::read(&leaf).unwrap(), b"theirs");
    syncer.flush_with(&mut cicada).unwrap();
    assert!(cicada.1.is_empty(), "{:?}", cicada.1);

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// The revocation clear of an rw mount truncates every file and
  /// removes the persisted base. Its refill, once the grant is back,
  /// pulls Cicada's contents, unchanged, and pushes nothing: the
  /// clear starts a fresh syncer, which has no base to take the
  /// truncated files for local edits by. Kept, the old one's base
  /// planned an empty `UpdateData` for each file, emptying them in
  /// Cicada. Whole passes against a served tree, on a tmpfs (the
  /// clear empties nothing else).
  #[test]
  fn an_rw_mounts_revocation_clear_pushes_nothing_back() {
    let base = temp_root("revoked-rw");
    if !crate::filesystem::target::on_tmpfs(
      Dir::open(&base).unwrap().as_file(),
    )
    .unwrap()
    {
      eprintln!("the temp dir is no tmpfs, which the clear needs");
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let mountpoint = base.join("mount");
    let options = FilesystemMountOptions {
      // The base persisted in the mount too, which the clear must
      // remove first.
      clear_on_shutdown: false,
      ..options(mountpoint.clone())
    };
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let tree = || RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o600, "secret a"), 2)),
        (PathBuf::from("sub"), remote(folder(), 3)),
        (
          PathBuf::from("sub/b.txt"),
          remote(file(0o600, "secret b"), 4),
        ),
      ]),
    };
    let mut cicada = Served {
      tree: &tree,
      pushed: Vec::new(),
    };
    let read =
      |rel: &str| std::fs::read(mountpoint.join(rel)).unwrap();
    let syncer =
      std::cell::RefCell::new(Syncer::new(&options, uid, gid));

    // Synced twice: filled, then a pass with a base to diff against.
    for _ in 0..2 {
      syncer
        .borrow_mut()
        .sync_with(&mut cicada, &mut SyncChanges::default())
        .unwrap();
    }
    assert_eq!(read("a.txt"), b"secret a");
    assert!(mountpoint.join(base_file_name(None)).is_file());

    // Revoked: the files truncated, the base removed.
    let mut cleared = SyncChanges::default();
    super::super::clear_revoked(
      &options,
      &syncer,
      uid,
      gid,
      &mut cleared,
    )
    .unwrap();
    assert!(cleared.changed() > 0);
    assert_eq!(read("a.txt"), b"");
    assert_eq!(read("sub/b.txt"), b"");
    assert!(!mountpoint.join(base_file_name(None)).exists());

    // The grant back, Cicada as it was: pulled, nothing pushed.
    let mut refill = SyncChanges::default();
    syncer
      .borrow_mut()
      .sync_with(&mut cicada, &mut refill)
      .unwrap();
    assert_eq!(cicada.pushed, Vec::<String>::new());
    assert_eq!(read("a.txt"), b"secret a");
    assert_eq!(read("sub/b.txt"), b"secret b");
    assert!(refill.changed() > 0);
    // And the next pass has nothing to push either.
    syncer
      .borrow_mut()
      .sync_with(&mut cicada, &mut SyncChanges::default())
      .unwrap();
    assert_eq!(cicada.pushed, Vec::<String>::new());

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A node named like an editor scratch file or one of
  /// Periphery's own (`a~`, a folder `d.swp`) is reserved for the
  /// rw sync on both sides (see [is_reserved]): never delivered
  /// into an rw mount, so never taken for a local deletion. It used
  /// to be delivered, then never scanned: the second pass read it
  /// as deleted locally and deleted it in Cicada, a folder with its
  /// subtree. An ro mount delivers it as any other node. Driven
  /// phase by phase, the fetch walk's filter applied to Cicada's
  /// tree path by path.
  #[test]
  fn reserved_names_are_never_deleted_in_cicada() {
    let root = temp_root("reserved");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let cicada = || RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a~"), remote(file(0o644, "backup"), 2)),
        (PathBuf::from("d.swp"), remote(folder(), 3)),
        (PathBuf::from("d.swp/x"), remote(file(0o644, "x"), 4)),
        (PathBuf::from("app.conf"), remote(file(0o644, "conf"), 5)),
      ]),
    };
    let mut cache = fetch::ContentCache::default();
    let mut deliver = |options: &FilesystemMountOptions| {
      let mut tree = cicada();
      let mut seen = HashSet::new();
      tree.nodes.retain(|rel, _| {
        !cache.skips_reserved(options, rel, &mut seen)
      });
      tree
    };
    let rw = options(root.clone());
    let ro = FilesystemMountOptions {
      rw: false,
      ..options(root.clone())
    };
    assert_eq!(deliver(&ro).nodes.len(), 4);
    let delivered = deliver(&rw);
    assert_eq!(
      delivered.nodes.keys().collect::<Vec<_>>(),
      [Path::new("app.conf")]
    );

    // The first pass (no base) pulls what is delivered.
    apply(&dir, &delivered.nodes, uid, gid, true, None).unwrap();
    assert!(!root.join("a~").exists());
    assert!(!root.join("d.swp").exists());
    let base = next_base(None, delivered);

    // The mount user's own scratch files, of the same names.
    std::fs::write(root.join("a~"), "mine").unwrap();
    std::fs::create_dir(root.join("d.swp")).unwrap();
    std::fs::write(root.join("d.swp/y"), "mine").unwrap();

    // The next passes push nothing, and leave them alone.
    for _ in 0..2 {
      let scanned = scan_local(&dir, LIMIT).unwrap();
      let tree = deliver(&rw);
      let ops = plan(&base.nodes, &scanned, &tree);
      assert!(ops.is_empty(), "{ops:?}");
      prune(
        &dir,
        Path::new(""),
        &tree.nodes,
        true,
        Some(&scan(&scanned)),
      )
      .unwrap();
      let keep = keep_local(Some(&base.nodes), &scanned, &tree);
      apply(&dir, &tree.nodes, uid, gid, true, Some(&keep)).unwrap();
      assert_eq!(std::fs::read(root.join("a~")).unwrap(), b"mine");
      assert_eq!(
        std::fs::read(root.join("d.swp/y")).unwrap(),
        b"mine"
      );
    }

    // A base holding them anyway (a base file the mount user
    // rewrote) plans no deletion of them either.
    let scanned = scan_local(&dir, LIMIT).unwrap();
    let ops = plan(&cicada().nodes, &scanned, &cicada());
    assert!(
      !ops.iter().any(|op| matches!(op, Op::Delete { .. })),
      "{ops:?}"
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The lost update window: an edit landing between the local
  /// scan the push plans from and the apply that mirrors Cicada
  /// back down. It must survive (nothing pushed it yet, so
  /// reverting it loses it for good) and push on the next sync.
  /// Driven phase by phase — a full [Syncer::sync] would need a
  /// Core to fetch from.
  #[test]
  fn local_edits_during_a_sync_survive_and_push_next_round() {
    let root = temp_root("lost-update");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let read = |rel: &str| std::fs::read(root.join(rel)).unwrap();
    let write = |rel: &str, data: &str| {
      std::fs::write(root.join(rel), data).unwrap()
    };

    // State as of the last sync, mirrored into the mount.
    let base = HashMap::from([
      (PathBuf::from("kept.txt"), remote(file(0o644, "v1"), 2)),
      (PathBuf::from("pushed.txt"), remote(file(0o644, "v1"), 3)),
      (PathBuf::from("remote.txt"), remote(file(0o644, "v1"), 4)),
    ]);
    apply(&dir, &base, uid, gid, true, None).unwrap();
    let kept_ino = ino(&root.join("kept.txt"));

    // An edit made before this sync, and a remote change to
    // another file. The scan plans the push from what it sees.
    write("pushed.txt", "local edit");
    let scanned = scan_local(&dir, LIMIT).unwrap();
    let fetched = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("kept.txt"), remote(file(0o644, "v1"), 2)),
        (PathBuf::from("pushed.txt"), remote(file(0o644, "v1"), 3)),
        (PathBuf::from("remote.txt"), remote(file(0o644, "v2"), 4)),
      ]),
    };
    let ops = plan(&base, &scanned, &fetched);
    assert!(
      matches!(
        ops.as_slice(),
        [Op::UpdateData { rel, digest: d, .. }]
          if rel == Path::new("pushed.txt")
            && *d == digest(b"local edit")
      ),
      "{ops:?}"
    );
    // Cicada as re-fetched after that push.
    let tree = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("kept.txt"), remote(file(0o644, "v1"), 2)),
        (
          PathBuf::from("pushed.txt"),
          remote(file(0o644, "local edit"), 3),
        ),
        (PathBuf::from("remote.txt"), remote(file(0o644, "v2"), 4)),
      ]),
    };

    // The mount user writes while the sync is mid flight.
    write("kept.txt", "edited during sync");
    write("pushed.txt", "edited again during sync");
    write("new.txt", "created during sync");

    // Prune and apply are limited to what the scan saw.
    let keep = keep_local(Some(&base), &scanned, &tree);
    assert!(keep.contains(Path::new("kept.txt")));
    assert!(keep.contains(Path::new("pushed.txt")));
    // Cicada moved away from the scan there, so Cicada wins.
    assert!(!keep.contains(Path::new("remote.txt")));
    prune(
      &dir,
      Path::new(""),
      &tree.nodes,
      true,
      Some(&scan(&scanned)),
    )
    .unwrap();
    apply(&dir, &tree.nodes, uid, gid, true, Some(&keep)).unwrap();

    assert_eq!(read("kept.txt"), b"edited during sync");
    assert_eq!(read("pushed.txt"), b"edited again during sync");
    assert_eq!(read("new.txt"), b"created during sync");
    // In place, as always: bind mounts of the file stay valid.
    assert_eq!(ino(&root.join("kept.txt")), kept_ino);
    // A file that changed in Cicada still lands.
    assert_eq!(read("remote.txt"), b"v2");

    // The sync noticed the mount changed under it and asks for
    // another pass...
    let after = scan_local(&dir, LIMIT).unwrap();
    assert!(tree_changed_during_sync(&after, &scanned, &tree));
    // ... which pushes every edit, none of them lost.
    let ops = plan(&tree.nodes, &after, &tree)
      .iter()
      .map(|op| match op {
        Op::Create { rel, .. } => format!("create {}", rel.display()),
        Op::UpdateData { rel, .. } => {
          format!("update {}", rel.display())
        }
        Op::UpdatePerm { rel, .. } => {
          format!("chmod {}", rel.display())
        }
        Op::Delete { rel, .. } => format!("delete {}", rel.display()),
      })
      .collect::<Vec<_>>();
    assert_eq!(
      ops,
      ["update kept.txt", "create new.txt", "update pushed.txt"]
    );

    // A pass where nothing changed under the sync never asks for
    // another one, even with local state Cicada does not have (a
    // push it refused): that would sync at debounce cadence
    // forever, and the watcher's self-quench relies on it.
    assert!(!tree_changed_during_sync(&after, &after, &tree));

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A file Core cannot send (413, too large for the websocket)
  /// used to fail the whole pass, every retry. It is skipped
  /// instead: its local copy stays through prune and apply, nothing
  /// is pushed for it, and the base keeps the entry it had, so a
  /// local edit made meanwhile is still weighed once it can be
  /// fetched again. The rest of the mount syncs as usual.
  #[test]
  fn unfetched_files_keep_their_local_copy_and_base_entry() {
    let root = temp_root("unfetched");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let read = |rel: &str| std::fs::read(root.join(rel)).unwrap();

    let base = HashMap::from([
      (PathBuf::from("big.txt"), remote(file(0o644, "v1"), 2)),
      (PathBuf::from("small.txt"), remote(file(0o644, "v1"), 3)),
    ]);
    apply(&dir, &base, uid, gid, true, None).unwrap();

    // Edited locally, while Cicada's copy grew too large to fetch.
    std::fs::write(root.join("big.txt"), "local edit").unwrap();
    let scanned = scan_local(&dir, LIMIT).unwrap();
    let tree = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("big.txt"), unfetched(0o644, 2)),
        (PathBuf::from("small.txt"), remote(file(0o644, "v2"), 3)),
      ]),
    };
    assert!(plan(&base, &scanned, &tree).is_empty());
    let keep = keep_local(Some(&base), &scanned, &tree);
    let pruned = prune(
      &dir,
      Path::new(""),
      &tree.nodes,
      true,
      Some(&scan(&scanned)),
    )
    .unwrap();
    assert_eq!(pruned.removed, 0);
    let applied =
      apply(&dir, &tree.nodes, uid, gid, true, Some(&keep)).unwrap();
    assert_eq!(applied.written, 1);
    assert_eq!(read("big.txt"), b"local edit");
    assert_eq!(read("small.txt"), b"v2");
    let after = scan_local(&dir, LIMIT).unwrap();
    assert!(!tree_changed_during_sync(&after, &scanned, &tree));

    // An ro mount (no base, no scan) leaves it alone too.
    prune(&dir, Path::new(""), &tree.nodes, false, None).unwrap();
    apply(&dir, &tree.nodes, uid, gid, false, None).unwrap();
    assert_eq!(read("big.txt"), b"local edit");

    // The next base keeps big.txt as last synced, never the
    // placeholder...
    let next = next_base(Some(&base), tree);
    let big = &next.nodes[Path::new("big.txt")];
    assert!(!big.unfetched);
    assert!(big.node.same(&file(0o644, "v1")));
    // ... so once it can be fetched again, the edit is a local
    // change: pushed while Cicada still has v1.
    let fetched = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("big.txt"), remote(file(0o644, "v1"), 2)),
        (PathBuf::from("small.txt"), remote(file(0o644, "v2"), 3)),
      ]),
    };
    assert!(matches!(
      plan(&next.nodes, &after, &fetched).as_slice(),
      [Op::UpdateData { rel, digest: d, .. }]
        if rel == Path::new("big.txt")
          && *d == digest(b"local edit")
    ));

    // Moved in Cicada meanwhile: the entry follows the node id.
    let moved = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("sub/big.txt"),
        unfetched(0o644, 2),
      )]),
    };
    let next = next_base(Some(&base), moved);
    assert!(
      next.nodes[Path::new("sub/big.txt")]
        .node
        .same(&file(0o644, "v1"))
    );
    // Never synced before: no entry at all.
    let fresh = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("big.txt"),
        unfetched(0o644, 9),
      )]),
    };
    assert!(next_base(Some(&base), fresh).nodes.is_empty());

    // The ro apply made the root read-only.
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(
      &root,
      std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A file Cicada cannot store (contents not UTF-8: a database, a
  /// compiled file the app writes into an rw mount) used to fail
  /// the whole push, and with it every pass: nothing from Cicada
  /// landed for as long as the file was there. It is left local
  /// instead, through prune and apply, and the pull goes on.
  #[test]
  fn files_cicada_cannot_store_stay_local_and_the_pull_goes_on() {
    let root = temp_root("not-utf8");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let read = |rel: &str| std::fs::read(root.join(rel)).unwrap();

    let base = HashMap::from([
      (PathBuf::from("app.yaml"), remote(file(0o644, "v1"), 2)),
      (PathBuf::from("notes.txt"), remote(file(0o644, "text"), 3)),
    ]);
    apply(&dir, &base, uid, gid, true, None).unwrap();

    // The app writes binary data: a new file, and over a file
    // Cicada has. Cicada changes app.yaml meanwhile.
    std::fs::write(root.join("app.db"), [0xff, 0xfe, 0x00]).unwrap();
    std::fs::write(root.join("notes.txt"), [0xc3, 0x28]).unwrap();
    let fetched = || RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("app.yaml"), remote(file(0o644, "v2"), 2)),
        (PathBuf::from("notes.txt"), remote(file(0o644, "text"), 3)),
      ]),
    };
    let tree = fetched();
    let options = options(root.clone());
    let push = |local: HashMap<PathBuf, Node>, base| {
      let ops = plan(base, &local, &tree);
      assert_eq!(ops.len(), 2, "{ops:?}");
      let read = |rel: &Path| read_file(&dir, rel, LIMIT);
      let outcome =
        push::execute(&options, &tree, ops, &read).unwrap();
      // Nothing reached Cicada, so nothing to fetch again.
      assert!(!outcome.pushed);
      TreeScan {
        local,
        pushed: outcome.pushed,
        left_local: outcome.left_local,
      }
    };
    let scan = push(scan_local(&dir, LIMIT).unwrap(), &base);

    // The pull goes on, around the files left local.
    prune(&dir, Path::new(""), &tree.nodes, true, Some(&scan))
      .unwrap();
    let keep = keep_local(Some(&base), &scan.local, &tree);
    apply(&dir, &tree.nodes, uid, gid, true, Some(&keep)).unwrap();
    assert_eq!(read("app.yaml"), b"v2");
    assert_eq!(read("app.db"), [0xff, 0xfe, 0x00]);
    assert_eq!(read("notes.txt"), [0xc3, 0x28]);
    // Nothing changed under the sync: no immediate re-sync.
    let after = scan_local(&dir, LIMIT).unwrap();
    assert!(!tree_changed_during_sync(&after, &scan.local, &tree));

    // The next pass plans (and leaves) the same, losing nothing.
    let base = next_base(Some(&base), fetched());
    let scan = push(after, &base.nodes);
    prune(&dir, Path::new(""), &tree.nodes, true, Some(&scan))
      .unwrap();
    assert_eq!(read("app.db"), [0xff, 0xfe, 0x00]);

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A local name Cicada cannot hold as it is (`*`, surrounding
  /// whitespace, a control character, not UTF-8) used to be pushed:
  /// refused (400), or
  /// folded onto another node's name (409), failing every pass
  /// before anything was pulled; or stored trimmed, the prune then
  /// deleting the local file. Such a file or folder (with
  /// everything below it) is left out of the scan, warned about
  /// once, and stays local: the pull goes on around it.
  #[test]
  fn names_cicada_cannot_hold_stay_local_and_the_pull_goes_on() {
    use std::os::unix::ffi::OsStrExt as _;
    let root = temp_root("unpushable-names");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let base = HashMap::from([(
      PathBuf::from("x"),
      remote(file(0o644, "v1"), 2),
    )]);
    apply(&dir, &base, uid, gid, true, None).unwrap();

    // The app's own files, beside x.
    let not_utf8 = OsStr::from_bytes(b"caf\xe9");
    let control = OsStr::new("a\u{1b}[31mb");
    for name in [OsStr::new("*"), OsStr::new(" x"), control, not_utf8]
    {
      std::fs::write(root.join(name), "mine").unwrap();
    }
    std::fs::create_dir(root.join("d ")).unwrap();
    std::fs::write(root.join("d /a"), "mine").unwrap();

    // Cicada changes x meanwhile.
    let tree = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("x"),
        remote(file(0o644, "v2"), 2),
      )]),
    };
    let mut unpushable = Vec::new();
    let scanned =
      plan::scan_local_with(&dir, LIMIT, &mut unpushable).unwrap();
    unpushable.sort();
    assert_eq!(
      unpushable,
      [
        PathBuf::from(" x"),
        PathBuf::from("*"),
        PathBuf::from(control),
        PathBuf::from(not_utf8),
        PathBuf::from("d "),
      ]
    );
    // Nothing is pushed: x is pulled.
    let ops = plan(&base, &scanned, &tree);
    assert!(ops.is_empty(), "{ops:?}");
    prune(
      &dir,
      Path::new(""),
      &tree.nodes,
      true,
      Some(&scan(&scanned)),
    )
    .unwrap();
    let keep = keep_local(Some(&base), &scanned, &tree);
    apply(&dir, &tree.nodes, uid, gid, true, Some(&keep)).unwrap();
    assert_eq!(std::fs::read(root.join("x")).unwrap(), b"v2");
    for name in [OsStr::new("*"), OsStr::new(" x"), control, not_utf8]
    {
      assert_eq!(std::fs::read(root.join(name)).unwrap(), b"mine");
    }
    assert_eq!(std::fs::read(root.join("d /a")).unwrap(), b"mine");

    // Warned about once while they stay, again once back.
    let mut warned = HashSet::new();
    warn_unpushable(&mut warned, "test", unpushable.clone());
    assert_eq!(warned.len(), 5);
    warn_unpushable(&mut warned, "test", vec![PathBuf::from("*")]);
    assert_eq!(warned, HashSet::from([PathBuf::from("*")]));

    // A folder whose create Core refused stays, with what it holds
    // (the push leaves both local, see push::refused_create).
    std::fs::create_dir(root.join("ok")).unwrap();
    std::fs::write(root.join("ok/new"), "new").unwrap();
    let mut local = scanned;
    local.insert(PathBuf::from("ok"), Node::folder(0o700));
    local.insert(PathBuf::from("ok/new"), file(0o600, "new"));
    let left = TreeScan {
      local,
      pushed: false,
      left_local: HashSet::from([
        PathBuf::from("ok"),
        PathBuf::from("ok/new"),
      ]),
    };
    let pruned =
      prune(&dir, Path::new(""), &tree.nodes, true, Some(&left))
        .unwrap();
    assert_eq!(pruned.removed, 0);
    assert_eq!(std::fs::read(root.join("ok/new")).unwrap(), b"new");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A node Cicada holds under a name it no longer takes (named
  /// before a rule of Core's: a control character, say) is pulled
  /// like any other, and its local file, which every scan leaves
  /// out for that name, is no local deletion: the plan never
  /// deletes it in Cicada, nor anything below such a folder.
  #[test]
  fn a_name_cicada_no_longer_takes_is_never_deleted_in_cicada() {
    let root = temp_root("legacy-names");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let legacy = PathBuf::from("legacy\u{1b}[31m.txt");
    let folder_path = PathBuf::from("dir\tname");
    let below = folder_path.join("a");
    let nodes = || {
      HashMap::from([
        (legacy.clone(), remote(file(0o644, "v1"), 2)),
        (folder_path.clone(), remote(folder(), 3)),
        (below.clone(), remote(file(0o644, "a"), 4)),
        (PathBuf::from("x"), remote(file(0o644, "x"), 5)),
      ])
    };
    apply(&dir, &nodes(), uid, gid, true, None).unwrap();
    assert_eq!(std::fs::read(root.join(&legacy)).unwrap(), b"v1");
    assert_eq!(std::fs::read(root.join(&below)).unwrap(), b"a");
    let tree = RemoteTree {
      root_inode: 1,
      nodes: nodes(),
    };
    let mut unpushable = Vec::new();
    let scanned =
      plan::scan_local_with(&dir, LIMIT, &mut unpushable).unwrap();
    unpushable.sort();
    assert_eq!(unpushable, [folder_path.clone(), legacy.clone()]);
    let ops = plan(&nodes(), &scanned, &tree);
    assert!(ops.is_empty(), "{ops:?}");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A scan used to hold every local file's contents (and the
  /// end-of-pass rescan a second copy), bounded only by what the
  /// mount user wrote: a tmpfs holding gigabytes took Periphery,
  /// every other mount with it, down. A scan keeps digests only,
  /// and the push reads again just the files it sends: here two
  /// edits out of 64 files (left local, not text, so nothing is
  /// sent without a Core), two reads.
  #[test]
  fn scans_hold_no_contents_and_the_push_reads_what_it_sends() {
    use std::cell::RefCell;
    let root = temp_root("digest-scan");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let contents =
      |i: usize| format!("{i:02}{}", "x".repeat(64 << 10));
    let tree = RemoteTree {
      root_inode: 1,
      nodes: (0..64)
        .map(|i| {
          (
            PathBuf::from(format!("f{i:02}")),
            remote(file(0o644, &contents(i)), i as u64 + 2),
          )
        })
        .collect(),
    };
    apply(&dir, &tree.nodes, uid, gid, true, None).unwrap();
    std::fs::write(root.join("f07"), [0xff, 0x07]).unwrap();
    std::fs::write(root.join("f42"), [0xff, 0x42]).unwrap();

    let scanned = scan_local(&dir, LIMIT).unwrap();
    assert_eq!(scanned.len(), 64);
    for (rel, node) in &scanned {
      assert!(node.data.is_empty(), "{rel:?} held");
    }
    assert!(
      scanned[Path::new("f00")].same(&file(0o644, &contents(0)))
    );
    assert_eq!(
      scanned[Path::new("f07")].digest,
      digest(&[0xff, 0x07])
    );

    let ops = plan(&tree.nodes, &scanned, &tree);
    assert_eq!(ops.len(), 2, "{ops:?}");
    let reads = RefCell::new(Vec::new());
    let read = |rel: &Path| {
      reads.borrow_mut().push(rel.to_path_buf());
      read_file(&dir, rel, LIMIT)
    };
    let outcome =
      push::execute(&options(root.clone()), &tree, ops, &read)
        .unwrap();
    assert!(!outcome.pushed);
    let mut reads = reads.into_inner();
    reads.sort();
    assert_eq!(reads, [PathBuf::from("f07"), PathBuf::from("f42")]);

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The mount user decides how large their files are: an rw mount
  /// holding a file larger than any Core request carries (a sparse
  /// 1 TiB one costs nothing to make; an app's multi GB database is
  /// no attack at all) used to be read whole by every scan, twice a
  /// pass. It is scanned as its size alone: never pushed, never
  /// deleted in Cicada, never pruned, left alone by apply while
  /// Cicada's copy is as synced, and its growing is no change worth
  /// another pass. Cicada changing it still lands, written without
  /// reading the local one.
  #[test]
  fn oversized_local_files_are_never_read_pushed_or_pruned() {
    let root = temp_root("oversized");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let tib = 1 << 40;
    let grow = |rel: &str, len: u64| {
      std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(rel))
        .unwrap()
        .set_len(len)
        .unwrap()
    };
    let size = |rel: &str| root.join(rel).metadata().unwrap().len();
    let tree = |log: &str| RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("app.log"), remote(file(0o644, log), 2)),
        (PathBuf::from("app.yaml"), remote(file(0o644, "a: 1"), 3)),
      ]),
    };
    let base = tree("v1").nodes;
    apply(&dir, &base, uid, gid, true, None).unwrap();

    // The app grows a file Cicada has, and makes one it does not.
    grow("app.log", tib);
    grow("app.db", tib);
    let scanned = scan_local(&dir, LIMIT).unwrap();
    assert_eq!(
      scanned[Path::new("app.log")].unread,
      Some(Unread::TooLarge(tib))
    );
    assert_eq!(
      scanned[Path::new("app.db")].unread,
      Some(Unread::TooLarge(tib))
    );
    assert!(scanned[Path::new("app.log")].data.is_empty());

    // Cicada unchanged: nothing pushed, nothing pruned or written.
    let synced = tree("v1");
    assert!(plan(&base, &scanned, &synced).is_empty());
    let pruned = prune(
      &dir,
      Path::new(""),
      &synced.nodes,
      true,
      Some(&scan(&scanned)),
    )
    .unwrap();
    assert_eq!(pruned.removed, 0);
    let keep = keep_local(Some(&base), &scanned, &synced);
    let applied =
      apply(&dir, &synced.nodes, uid, gid, true, Some(&keep))
        .unwrap();
    assert_eq!(applied.written, 0);
    assert_eq!((size("app.log"), size("app.db")), (tib, tib));

    // Growing on while unread is no change.
    grow("app.log", 2 * tib);
    let after = scan_local(&dir, LIMIT).unwrap();
    assert!(!tree_changed_during_sync(&after, &scanned, &synced));

    // A single file target is scanned the same way.
    let reached = file_target(&root.join("app.db"));
    let local =
      plan::scan_local_file(&reached.parent, &reached.name, LIMIT)
        .unwrap()
        .unwrap();
    assert_eq!(local.unread, Some(Unread::TooLarge(tib)));
    let db = remote(file(0o644, "db"), 4);
    assert!(plan::plan_file(&db, Some(&local), &db).is_empty());

    // Cicada changes app.log: it wins, as in any conflict, and the
    // local file is replaced without being read. app.db stays.
    let changed = tree("v2");
    let keep = keep_local(Some(&base), &after, &changed);
    prune(
      &dir,
      Path::new(""),
      &changed.nodes,
      true,
      Some(&scan(&after)),
    )
    .unwrap();
    apply(&dir, &changed.nodes, uid, gid, true, Some(&keep)).unwrap();
    assert_eq!(std::fs::read(root.join("app.log")).unwrap(), b"v2");
    assert_eq!(size("app.db"), tib);

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A file of an rw mount with other names (a hard link the mount
  /// user made, maybe to a file outside the mount) is not the
  /// mount's own, and never read: not pushed (it used to be, the
  /// outside file's contents with it), nor taken for a deletion,
  /// and left alone while Cicada's copy is as synced. Cicada
  /// changing it replaces the name: the file it linked to keeps its
  /// bytes.
  #[test]
  fn hard_linked_local_files_are_never_read_or_pushed() {
    let root = temp_root("hard-linked");
    let mount = root.join("mount");
    std::fs::create_dir(&mount).unwrap();
    let dir = Dir::open(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let outside = root.join("outside");
    std::fs::write(&outside, "outside").unwrap();
    let tree = |conf: &str| RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("app.conf"),
        remote(file(0o644, conf), 2),
      )]),
    };
    let base = tree("v1").nodes;
    apply(&dir, &base, uid, gid, true, None).unwrap();

    // The mount user swaps app.conf for a link, and adds another.
    std::fs::remove_file(mount.join("app.conf")).unwrap();
    std::fs::hard_link(&outside, mount.join("app.conf")).unwrap();
    std::fs::hard_link(&outside, mount.join("new.conf")).unwrap();
    let scanned = scan_local(&dir, LIMIT).unwrap();
    for rel in ["app.conf", "new.conf"] {
      let node = &scanned[Path::new(rel)];
      assert_eq!(node.unread, Some(Unread::Linked), "{rel}");
      assert!(node.data.is_empty(), "{rel}");
    }

    // Cicada unchanged: nothing pushed, pruned or written.
    let synced = tree("v1");
    let ops = plan(&base, &scanned, &synced);
    assert!(ops.is_empty(), "{ops:?}");
    let pruned = prune(
      &dir,
      Path::new(""),
      &synced.nodes,
      true,
      Some(&scan(&scanned)),
    )
    .unwrap();
    assert_eq!(pruned.removed, 0);
    let keep = keep_local(Some(&base), &scanned, &synced);
    let applied =
      apply(&dir, &synced.nodes, uid, gid, true, Some(&keep))
        .unwrap();
    assert_eq!(applied.written, 0);

    // Cicada changes it: the name is replaced, the link dropped.
    let changed = tree("v2");
    let keep = keep_local(Some(&base), &scanned, &changed);
    apply(&dir, &changed.nodes, uid, gid, true, Some(&keep)).unwrap();
    assert_eq!(std::fs::read(mount.join("app.conf")).unwrap(), b"v2");
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    assert_eq!(
      std::fs::read(mount.join("new.conf")).unwrap(),
      b"outside"
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The same window for a single file target.
  #[test]
  fn local_edits_during_a_file_sync_survive() {
    let root = temp_root("lost-update-file");
    let target = root.join("config.yaml");
    let options = options(target.clone());
    let reached = file_target(&target);
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    let base = remote(file(0o600, "a: 1"), 9);
    apply::apply_file(&options, &reached, &base, uid, gid).unwrap();

    // Scanned, then edited while the sync runs.
    let scan = FileScan {
      local: plan::scan_local_file(
        &reached.parent,
        &reached.name,
        LIMIT,
      )
      .unwrap(),
      pushed: false,
    };
    std::fs::write(&target, "a: edited during sync").unwrap();

    // Cicada unchanged: the target is left alone.
    assert!(keep_local_file(Some(&base.node), &scan, &base));
    assert_eq!(
      std::fs::read(&target).unwrap(),
      b"a: edited during sync"
    );

    // Cicada changed: it wins, as it does for a plain conflict.
    let changed = remote(file(0o600, "a: 2"), 9);
    assert!(!keep_local_file(Some(&base.node), &scan, &changed));
    apply::apply_file(&options, &reached, &changed, uid, gid)
      .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"a: 2");

    std::fs::remove_dir_all(&root).unwrap();
  }
}

/// Fixtures shared by the submodules' tests.
#[cfg(test)]
mod test_support {
  use std::path::PathBuf;

  use super::*;

  pub(super) fn file(perm: u32, data: &str) -> Node {
    Node::file(perm, data.as_bytes().to_vec())
  }

  pub(super) fn folder() -> Node {
    Node::folder(0o755)
  }

  pub(super) fn remote(node: Node, inode: u64) -> RemoteNode {
    RemoteNode {
      id: NodeId(format!("id-{inode}")),
      inode,
      node,
      unfetched: false,
    }
  }

  /// [remote] for a file whose contents could not be fetched.
  pub(super) fn unfetched(perm: u32, inode: u64) -> RemoteNode {
    RemoteNode {
      unfetched: true,
      ..remote(Node::file(perm, Vec::new()), inode)
    }
  }

  pub(super) use crate::tests::util::filesystem_options as options;

  /// What a websocket mount's scans read up to.
  pub(super) const LIMIT: u64 =
    super::push::request_limit(crate::options::Transport::Ws) as u64;

  /// The single file target at `path` as a pass reaches it, its
  /// directory the mount root (the operator's, opened by path).
  pub(super) fn file_target(path: &Path) -> Target {
    Target::resolve(path, path.parent().unwrap()).unwrap()
  }

  /// The [TreeScan] of a push that saw `local` and left nothing
  /// local.
  pub(super) fn scan(local: &HashMap<PathBuf, Node>) -> TreeScan {
    TreeScan {
      local: local.clone(),
      pushed: true,
      left_local: HashSet::new(),
    }
  }

  pub(super) fn temp_root(name: &str) -> PathBuf {
    crate::tests::util::temp_root(&format!("tmpfs-{name}"))
  }

  pub(super) fn ino(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    path.metadata().unwrap().ino()
  }
}
