//! Keeping a tmpfs mount in sync with its source filesystem, see
//! [Syncer]. The pieces:
//!
//! - [fetch]: the remote tree from Cicada, with the content cache.
//! - [plan]: the local scan and the three way comparison (rw).
//! - [push]: executing a plan against Cicada (rw).
//! - [apply]: moves, prune and apply of the remote tree locally.
//! - [base]: persisting the last synced tree across restarts.
//! - [fs]: the symlink-safe filesystem primitives everything
//!   local goes through.

use std::{
  collections::HashMap,
  ffi::OsStr,
  path::{Path, PathBuf},
};

use cicada_client::entities::node::{NodeId, NodeKind};

use crate::options::FilesystemMountOptions;

mod apply;
mod base;
mod fetch;
mod fs;
mod plan;
mod push;

pub use base::base_file_path;
pub(crate) use fs::{
  Dir, Kind, set_owner_perm, truncate_file, write_preserving_inode,
};

use fetch::ContentCache;

/// Prefix of the temporary names used while moving entries.
const MOVE_TMP_PREFIX: &str = ".cicada-move-";
/// Suffix of the persisted base snapshot (see [base_file_path]).
const BASE_FILE_SUFFIX: &str = ".cicada-base";

/// The content of a node, as far as sync is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
  kind: NodeKind,
  perm: u32,
  /// File contents. Empty for folders,
  /// and for a base loaded from disk (only the digest is kept).
  data: Vec<u8>,
  /// SHA-256 of `data`. Comparisons go through this, so a base
  /// restored from disk (without contents) still compares.
  digest: [u8; 32],
}

impl Node {
  fn file(perm: u32, data: Vec<u8>) -> Node {
    Node {
      kind: NodeKind::File,
      perm,
      digest: digest(&data),
      data,
    }
  }

  fn folder(perm: u32) -> Node {
    Node {
      kind: NodeKind::Folder,
      perm,
      digest: digest(&[]),
      data: Vec::new(),
    }
  }

  /// Same kind, permissions and contents.
  fn same(&self, other: &Node) -> bool {
    self.kind == other.kind
      && self.perm == other.perm
      && self.digest == other.digest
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
  cache: ContentCache,
}

impl<'a> Syncer<'a> {
  pub fn new(
    options: &'a FilesystemMountOptions,
    uid: u32,
    gid: u32,
  ) -> Syncer<'a> {
    // With clear=false the contents survive restarts, and so does
    // the base, so local edits made in between can still be pushed.
    let base = if options.clear_on_shutdown {
      None
    } else {
      base::load_base(options)
    };
    Syncer {
      options,
      uid,
      gid,
      base,
      cache: ContentCache::default(),
    }
  }

  pub fn sync(&mut self) -> anyhow::Result<()> {
    let remote = fetch::fetch(self.options, &mut self.cache)?;

    // The kind of target (directory or file) is only known from the
    // source, so the target is ensured here, after fetching. A fresh
    // (empty) target must forget the base, otherwise its emptiness
    // would look like everything was deleted locally and be pushed.
    let fresh = match &remote {
      Remote::Tree(_) => {
        super::ensure_dir_target(self.options, self.uid, self.gid)?
      }
      Remote::File(_) => super::ensure_file_target(self.options)?,
    };
    if fresh {
      self.base = None;
    }

    match remote {
      Remote::Tree(mut tree) => {
        let base = match &self.base {
          Some(Remote::Tree(base)) => Some(&base.nodes),
          // Source changed kind since last sync, nothing to diff.
          _ => None,
        };
        let root = self.open_root()?;

        if self.push_tree(&root, base, &tree)? {
          // Re-fetch so server assigned ids / inodes
          // of pushed nodes are reflected.
          tree = match fetch::fetch(self.options, &mut self.cache)? {
            Remote::Tree(tree) => tree,
            Remote::File(_) => {
              return Err(anyhow::anyhow!(
                "Source changed from folder to file during sync"
              ));
            }
          };
        }

        if let Some(base) = base {
          apply::apply_moves(&root, base, &tree)?;
        }
        apply::prune(
          &root,
          Path::new(""),
          &tree.nodes,
          self.options.rw,
        )?;
        apply::apply(
          &root,
          &tree.nodes,
          self.uid,
          self.gid,
          self.options.rw,
        )?;

        self.base = Some(Remote::Tree(tree));
      }
      Remote::File(mut node) => {
        let base = match &self.base {
          Some(Remote::File(base)) => Some(base),
          _ => None,
        };

        if self.push_file(base, &node)? {
          node = match fetch::fetch(self.options, &mut self.cache)? {
            Remote::File(node) => node,
            Remote::Tree(_) => {
              return Err(anyhow::anyhow!(
                "Source changed from file to folder during sync"
              ));
            }
          };
        }

        apply::apply_file(self.options, &node, self.uid, self.gid)?;

        self.base = Some(Remote::File(node));
      }
    }

    if !self.options.clear_on_shutdown
      && let Some(base) = &self.base
      && let Err(e) = base::save_base(self.options, base)
    {
      // Not fatal: without it the next start is pull only.
      warn!(
        "[TMPFS] Failed to persist sync state for {} | {e:#}",
        self.options.name
      );
    }

    Ok(())
  }

  /// Pushes local changes to Cicada without pulling anything back.
  /// Used on shutdown so rw edits made since the last sync are not
  /// lost when the tmpfs is cleared.
  pub fn flush(&mut self) -> anyhow::Result<()> {
    if !self.options.rw {
      return Ok(());
    }
    match (&self.base, fetch::fetch(self.options, &mut self.cache)?) {
      (Some(Remote::Tree(base)), Remote::Tree(remote)) => {
        let root = self.open_root()?;
        self.push_tree(&root, Some(&base.nodes), &remote)?;
      }
      (Some(Remote::File(base)), Remote::File(remote)) => {
        self.push_file(Some(base), &remote)?;
      }
      _ => {}
    }
    Ok(())
  }

  /// The mount root as a directory handle: every local operation
  /// of a tree sync resolves below it without following symlinks.
  fn open_root(&self) -> anyhow::Result<Dir> {
    use anyhow::Context as _;
    Dir::open(&self.options.local_mountpoint).with_context(|| {
      format!(
        "Failed to open mountpoint {:?}",
        self.options.local_mountpoint
      )
    })
  }

  /// With `rw` and a base to diff against, pushes local changes to
  /// Cicada. Returns whether anything was pushed. Any push failure
  /// aborts before prune/apply, so local edits survive and are
  /// retried next cycle.
  fn push_tree(
    &self,
    root: &Dir,
    base: Option<&HashMap<PathBuf, RemoteNode>>,
    remote: &RemoteTree,
  ) -> anyhow::Result<bool> {
    if !self.options.rw {
      return Ok(false);
    }
    let Some(base) = base else {
      return Ok(false);
    };
    let local = plan::scan_local(root)?;
    let ops = plan::plan(base, &local, remote);
    self.execute_ops(remote, ops)
  }

  /// Single file equivalent of [Syncer::push_tree].
  fn push_file(
    &self,
    base: Option<&RemoteNode>,
    remote: &RemoteNode,
  ) -> anyhow::Result<bool> {
    if !self.options.rw {
      return Ok(false);
    }
    let Some(base) = base else {
      return Ok(false);
    };
    let local =
      plan::scan_local_file(&self.options.local_mountpoint)?;
    let ops = plan::plan_file(base, local.as_ref(), remote);
    // File ops only update by id, the tree is not consulted.
    let tree = RemoteTree {
      root_inode: 0,
      nodes: HashMap::new(),
    };
    self.execute_ops(&tree, ops)
  }

  fn execute_ops(
    &self,
    remote: &RemoteTree,
    ops: Vec<plan::Op>,
  ) -> anyhow::Result<bool> {
    if ops.is_empty() {
      return Ok(false);
    }
    info!(
      "Filesystem {}: pushing {} local change(s) to Cicada",
      self.options.name,
      ops.len()
    );
    push::execute(self.options, remote, ops)?;
    Ok(true)
  }
}

/// Scratch files which should never be pushed to Cicada,
/// nor pruned out from under a running editor. Includes the
/// syncer's own staging files (`.<name>.cicada-sync`, see
/// [write_preserving_inode]): with rw they survive prune so a
/// crash between write and rename leaves them for the next write
/// to replace, without rw prune removes them.
pub(super) fn is_scratch(name: &OsStr) -> bool {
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
/// [base::save_base] renames it away). Never pushed, never pruned
/// — which also means a node named with this substring in Cicada
/// is synced down but local edits to it are ignored and its
/// deletion never prunes: the name is effectively reserved.
pub(super) fn is_base_file(name: &OsStr) -> bool {
  name.to_string_lossy().contains(BASE_FILE_SUFFIX)
}

/// Fixtures shared by the submodules' tests.
#[cfg(test)]
mod test_support {
  use std::{path::PathBuf, time::Duration};

  use cicada_client::entities::filesystem::FilesystemId;

  use super::*;
  use crate::options::MountKind;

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
    }
  }

  pub(super) fn options(
    mountpoint: PathBuf,
  ) -> FilesystemMountOptions {
    FilesystemMountOptions {
      name: "test".into(),
      filesystem: FilesystemId("test".into()),
      remote_path: None,
      local_mountpoint: mountpoint,
      kind: MountKind::Tmpfs,
      rw: true,
      interpolated: false,
      environments: Vec::new(),
      uid: None,
      gid: None,
      allow: Vec::new(),
      sync_interval: Duration::from_secs(60),
      clear_on_shutdown: true,
      transport: crate::options::Transport::Ws,
    }
  }

  pub(super) fn temp_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir()
      .join(format!("cicada-tmpfs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
  }

  pub(super) fn ino(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    path.metadata().unwrap().ino()
  }
}
