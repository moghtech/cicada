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
  safe::{Dir, Kind, MOVE_TMP_PREFIX},
  target::Target,
};
pub use base::base_file_name;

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
  /// File contents. Empty for folders,
  /// and for a base loaded from disk (only the digest is kept).
  data: Contents,
  /// SHA-256 of `data`. Comparisons go through this, so a base
  /// restored from disk (without contents) still compares.
  digest: [u8; 32],
  /// A local file larger than any Core request carries (see
  /// [plan::scan_local]): its size, its contents left unread
  /// (`data` is empty). The sync neither pushes it nor deletes it in
  /// Cicada, and prune keeps it. Never set on a remote or base
  /// node.
  unread: Option<u64>,
}

impl std::fmt::Debug for Node {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Node")
      .field("kind", &self.kind)
      .field("perm", &format_args!("{:o}", self.perm))
      .field("bytes", &self.data.len())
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
      data: Arc::new(Zeroizing::new(data)),
      unread: None,
    }
  }

  fn folder(perm: u32) -> Node {
    Node {
      kind: NodeKind::Folder,
      perm,
      digest: digest(&[]),
      data: Contents::default(),
      unread: None,
    }
  }

  /// A local file of `size` bytes left unread, see [Node::unread].
  fn unread(perm: u32, size: u64) -> Node {
    Node {
      unread: Some(size),
      ..Node::file(perm, Vec::new())
    }
  }

  /// Same kind, permissions and contents. Two unread files are the
  /// same as far as anyone can tell, whatever their sizes (a log
  /// growing during a sync is no change worth another pass: it is
  /// never synced either way), and never the same as a read one.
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
    let Some(remote) = fetch::fetch(self.options, &mut self.cache)?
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
        )?;
        self.restore_base(fresh, Reached::Tree(&root));
        let base = match &self.base {
          Some(Remote::Tree(base)) => Some(&base.nodes),
          // Source changed kind since last sync, nothing to diff.
          _ => None,
        };

        let scan = self.push_tree(&root, base, &tree)?;

        if scan.as_ref().is_some_and(|scan| scan.pushed) {
          // Re-fetch so server assigned ids / inodes
          // of pushed nodes are reflected.
          tree = match fetch::fetch(self.options, &mut self.cache)? {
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

        let scan = self.push_file(base, &node, &target)?;

        if scan.as_ref().is_some_and(|scan| scan.pushed) {
          node = match fetch::fetch(self.options, &mut self.cache)? {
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
          let outcome = apply::apply_file(
            self.options,
            &target,
            &node,
            self.uid,
            self.gid,
          )?;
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
    if !self.options.rw {
      return Ok(());
    }
    match (&self.base, fetch::fetch(self.options, &mut self.cache)?) {
      (Some(Remote::Tree(base)), Some(Remote::Tree(remote))) => {
        let root = super::resolve_target(self.options)?
          .open_dir()
          .with_context(|| {
            format!(
              "Failed to open mountpoint {:?}",
              self.options.local_mountpoint
            )
          })?;
        self.push_tree(&root, Some(&base.nodes), &remote)?;
      }
      (Some(Remote::File(base)), Some(Remote::File(remote))) => {
        let target = super::resolve_target(self.options)?;
        self.push_file(Some(base), &remote, &target)?;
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
  /// next cycle.
  fn push_tree(
    &self,
    root: &Dir,
    base: Option<&HashMap<PathBuf, RemoteNode>>,
    remote: &RemoteTree,
  ) -> anyhow::Result<Option<TreeScan>> {
    if !self.options.rw {
      return Ok(None);
    }
    let Some(base) = base else {
      return Ok(None);
    };
    let local = plan::scan_local(root, self.scan_limit())?;
    let ops = plan::plan(base, &local, remote);
    let outcome = self.execute_ops(remote, ops)?;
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
    let outcome = self.execute_ops(&tree, ops)?;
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

  fn execute_ops(
    &self,
    remote: &RemoteTree,
    ops: Vec<plan::Op>,
  ) -> anyhow::Result<push::PushOutcome> {
    if ops.is_empty() {
      return Ok(push::PushOutcome::default());
    }
    info!(
      "Filesystem {}: pushing {} local change(s) to Cicada",
      self.options.name,
      ops.len()
    );
    push::execute(self.options, remote, ops)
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
/// pruned from an rw mount — which also means a node named with
/// this substring in Cicada is synced down but local edits to it
/// are ignored and its deletion never prunes: the name is
/// effectively reserved. An ro mount keeps no base of its own, so
/// prune clears one left behind by an earlier rw configuration.
pub(super) fn is_base_file(name: &OsStr) -> bool {
  name.to_string_lossy().contains(BASE_FILE_SUFFIX)
}

#[cfg(test)]
mod tests {
  use super::{
    apply::{apply, prune},
    plan::{Op, plan, scan_local},
    test_support::{
      LIMIT, file, file_target, ino, options, remote, scan,
      temp_root, unfetched,
    },
    *,
  };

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
        [Op::UpdateData { rel, data, .. }]
          if rel == Path::new("pushed.txt")
            && data.as_slice() == b"local edit"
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
      [Op::UpdateData { rel, data, .. }]
        if rel == Path::new("big.txt")
          && data.as_slice() == b"local edit"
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
      let outcome = push::execute(&options, &tree, ops).unwrap();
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
    assert_eq!(scanned[Path::new("app.log")].unread, Some(tib));
    assert_eq!(scanned[Path::new("app.db")].unread, Some(tib));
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
    assert_eq!(local.unread, Some(tib));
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
