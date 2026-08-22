use std::{
  collections::{BTreeSet, HashMap},
  ffi::OsStr,
  os::unix::fs::{PermissionsExt as _, chown},
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::{
  api::{
    read::{FindNodeWithPath, GetNode, ListNodes},
    write::{CreateNode, DeleteNode, UpdateNode, UpdateNodeData},
  },
  entities::node::{NodeId, NodeKind},
};

use crate::{cicada, options::FilesystemMountOptions};

/// The content of a node, as far as sync is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
  kind: NodeKind,
  perm: u32,
  /// File contents. Empty for folders.
  data: Vec<u8>,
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

/// Keeps a tmpfs mount in sync with its source filesystem.
///
/// Pull is always on: the remote tree is mirrored into the tmpfs
/// every sync. With `rw`, local changes since the last sync are
/// pushed to Cicada first, using a three way comparison against
/// the tree as of the last sync. When a path changed on both sides,
/// the Cicada version wins.
pub struct Syncer<'a> {
  options: &'a FilesystemMountOptions,
  uid: u32,
  gid: u32,
  /// Tree contents as of the last successful sync. None until the
  /// first sync completes (and after a fresh mount), which makes
  /// that sync pull only: there is no base to diff local against.
  base: Option<HashMap<PathBuf, Node>>,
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
    }
  }

  /// Forget the last synced tree. Must be called when the tmpfs was
  /// (re)mounted fresh, otherwise its empty contents would look like
  /// every file was deleted locally and be pushed as deletions.
  pub fn reset(&mut self) {
    self.base = None;
  }

  pub fn sync(&mut self) -> anyhow::Result<()> {
    let mut remote = fetch_tree(self.options)?;

    if self.options.rw
      && let Some(base) = &self.base
    {
      let local = scan_local(&self.options.mountpoint)?;
      let ops = plan(base, &local, &remote);
      if !ops.is_empty() {
        info!(
          "Filesystem {}: pushing {} local change(s) to Cicada",
          self.options.name,
          ops.len()
        );
        // Any push failure aborts the sync before prune/apply, so
        // the local edits survive and are retried next cycle.
        execute(self.options, &remote, ops)?;
        // Re-fetch so server assigned ids / inodes
        // of pushed nodes are reflected.
        remote = fetch_tree(self.options)?;
      }
    }

    prune(
      &self.options.mountpoint,
      Path::new(""),
      &remote.nodes,
      self.options.rw,
    )?;
    apply(self.options, &remote.nodes, self.uid, self.gid)?;

    self.base = Some(
      remote
        .nodes
        .into_iter()
        .map(|(rel, remote)| (rel, remote.node))
        .collect(),
    );

    Ok(())
  }
}

fn fetch_tree(
  options: &FilesystemMountOptions,
) -> anyhow::Result<RemoteTree> {
  let root_inode = if let Some(path) = &options.path
    && path.components().count() > 0
  {
    let node = cicada()
      .read(FindNodeWithPath {
        filesystem: options.id.clone(),
        path: path.clone(),
        interpolated: options.interpolated,
      })
      .with_context(|| format!("Failed to find node at {path:?}"))?;
    if !matches!(node.kind, NodeKind::Folder) {
      return Err(anyhow::anyhow!(
        "Path {path:?} resolves to a file | tmpfs mounts require a folder, use kind=fuse or mount the parent folder"
      ));
    }
    node.inode
  } else {
    1
  };

  let mut nodes = HashMap::new();
  let mut stack = vec![(root_inode, PathBuf::new())];

  while let Some((parent, rel)) = stack.pop() {
    let items = cicada()
      .read(ListNodes {
        filesystem: options.id.clone(),
        parent,
      })
      .with_context(|| {
        format!("Failed to list nodes under {rel:?}")
      })?;
    for item in items {
      // A name with path separators or '..' could escape the
      // mountpoint when written to the real filesystem.
      if item.name.is_empty()
        || item.name == "."
        || item.name == ".."
        || item.name.contains('/')
        || item.name.contains('\0')
      {
        warn!(
          "Filesystem {}: skipping node with unsafe name {:?}",
          options.name, item.name
        );
        continue;
      }
      let rel = rel.join(&item.name);
      let node = match item.kind {
        NodeKind::Folder => {
          stack.push((item.inode, rel.clone()));
          Node {
            kind: NodeKind::Folder,
            perm: item.perm.unwrap_or(0o755) as u32,
            data: Vec::new(),
          }
        }
        NodeKind::File => {
          let entity = cicada()
            .read(GetNode {
              id: item.id.clone(),
              interpolated: options.interpolated,
            })
            .with_context(|| {
              format!("Failed to get node data for {rel:?}")
            })?;
          Node {
            kind: NodeKind::File,
            perm: item.perm.unwrap_or(0o644) as u32,
            data: entity
              .data
              .map(String::into_bytes)
              .unwrap_or_default(),
          }
        }
      };
      nodes.insert(
        rel,
        RemoteNode {
          id: item.id,
          inode: item.inode,
          node,
        },
      );
    }
  }

  Ok(RemoteTree { root_inode, nodes })
}

/// Scratch files which should never be pushed to Cicada,
/// nor pruned out from under a running editor.
fn is_ignored(name: &OsStr) -> bool {
  let name = name.to_string_lossy();
  name.ends_with(".cicada-sync")
    || name.ends_with('~')
    || name.ends_with(".swp")
    || name.ends_with(".swx")
    || name.starts_with(".#")
}

fn scan_local(
  mountpoint: &Path,
) -> anyhow::Result<HashMap<PathBuf, Node>> {
  let mut local = HashMap::new();
  let mut stack = vec![PathBuf::new()];
  while let Some(rel_dir) = stack.pop() {
    let abs_dir = mountpoint.join(&rel_dir);
    let entries = std::fs::read_dir(&abs_dir).with_context(|| {
      format!("Failed to read directory {abs_dir:?}")
    })?;
    for entry in entries {
      let entry = entry.with_context(|| {
        format!("Failed to read entry in {abs_dir:?}")
      })?;
      if is_ignored(&entry.file_name()) {
        continue;
      }
      let rel = rel_dir.join(entry.file_name());
      let abs = entry.path();
      let metadata = entry.metadata().with_context(|| {
        format!("Failed to read metadata of {abs:?}")
      })?;
      let perm = metadata.permissions().mode() & 0o777;
      if metadata.is_dir() {
        stack.push(rel.clone());
        local.insert(
          rel,
          Node {
            kind: NodeKind::Folder,
            perm,
            data: Vec::new(),
          },
        );
      } else if metadata.is_file() {
        let data = std::fs::read(&abs)
          .with_context(|| format!("Failed to read {abs:?}"))?;
        local.insert(
          rel,
          Node {
            kind: NodeKind::File,
            perm,
            data,
          },
        );
      }
      // Symlinks and special files cannot be represented
      // in Cicada. They are left to prune.
    }
  }
  Ok(local)
}

#[derive(Debug)]
enum Op {
  Create {
    rel: PathBuf,
    node: Node,
  },
  UpdateData {
    rel: PathBuf,
    id: NodeId,
    data: Vec<u8>,
  },
  UpdatePerm {
    rel: PathBuf,
    id: NodeId,
    perm: u32,
  },
  Delete {
    rel: PathBuf,
    id: NodeId,
  },
}

/// Three way comparison of local vs remote against the last synced
/// base. Returns the operations which bring Cicada up to date with
/// local changes. Creates / updates come parents first, deletes come
/// children first.
fn plan(
  base: &HashMap<PathBuf, Node>,
  local: &HashMap<PathBuf, Node>,
  remote: &RemoteTree,
) -> Vec<Op> {
  // Parents before children, deterministic order.
  let paths = base
    .keys()
    .chain(local.keys())
    .map(|rel| (rel.components().count(), rel.clone()))
    .collect::<BTreeSet<_>>();

  let mut ops = Vec::new();
  let mut deletes = Vec::new();

  for (_, rel) in paths {
    let b = base.get(&rel);
    let l = local.get(&rel);
    let r = remote.nodes.get(&rel);
    let r_node = r.map(|r| &r.node);

    if l == b {
      // Not changed locally, pull handles any remote change.
      continue;
    }
    if r_node != b {
      if l != r_node {
        warn!(
          "Conflict: {rel:?} changed both locally and in Cicada | keeping the Cicada version"
        );
      }
      continue;
    }

    match (l, r) {
      (None, Some(r)) => deletes.push(Op::Delete {
        rel,
        id: r.id.clone(),
      }),
      (None, None) => {}
      (Some(l), None) => ops.push(Op::Create {
        rel,
        node: l.clone(),
      }),
      (Some(l), Some(r)) => {
        if l.kind != r.node.kind {
          warn!(
            "{rel:?} changed kind locally (file <-> folder) | this is not supported, keeping the Cicada version"
          );
          continue;
        }
        if l.data != r.node.data {
          ops.push(Op::UpdateData {
            rel: rel.clone(),
            id: r.id.clone(),
            data: l.data.clone(),
          });
        }
        if l.perm != r.node.perm {
          ops.push(Op::UpdatePerm {
            rel,
            id: r.id.clone(),
            perm: l.perm,
          });
        }
      }
    }
  }

  // Children before parents
  deletes.reverse();
  ops.extend(deletes);
  ops
}

fn execute(
  options: &FilesystemMountOptions,
  remote: &RemoteTree,
  ops: Vec<Op>,
) -> anyhow::Result<()> {
  // Inodes of folders created in this pass,
  // so their children can be created under them.
  let mut created = HashMap::<PathBuf, u64>::new();

  for op in ops {
    match op {
      Op::Create { rel, node } => {
        let parent = match rel.parent() {
          Some(parent) if parent.components().count() > 0 => {
            remote
              .nodes
              .get(parent)
              .map(|r| r.inode)
              .or_else(|| created.get(parent).copied())
              .with_context(|| {
                format!("Cannot create {rel:?}, parent folder is unknown")
              })?
          }
          _ => remote.root_inode,
        };
        let data = match node.kind {
          NodeKind::Folder => None,
          NodeKind::File => Some(
            String::from_utf8(node.data).with_context(|| {
              format!("Cannot push {rel:?}, contents are not valid UTF-8")
            })?,
          ),
        };
        let name = rel
          .file_name()
          .context("Node path has no file name")?
          .to_string_lossy()
          .into_owned();
        info!("Creating {rel:?} in Cicada");
        let entity = cicada()
          .write(CreateNode {
            filesystem: options.id.clone(),
            parent,
            name,
            perm: Some(node.perm as u16),
            kind: node.kind,
            data,
            interpolated: options.interpolated,
            ..Default::default()
          })
          .with_context(|| format!("Failed to create {rel:?}"))?;
        created.insert(rel, entity.inode);
      }
      Op::UpdateData { rel, id, data } => {
        let data = String::from_utf8(data).with_context(|| {
          format!("Cannot push {rel:?}, contents are not valid UTF-8")
        })?;
        info!("Updating {rel:?} contents in Cicada");
        cicada()
          .write(UpdateNodeData {
            id,
            data,
            interpolated: options.interpolated,
            ..Default::default()
          })
          .with_context(|| format!("Failed to update {rel:?}"))?;
      }
      Op::UpdatePerm { rel, id, perm } => {
        info!("Updating {rel:?} permissions in Cicada");
        cicada()
          .write(UpdateNode {
            id,
            perm: Some(perm as u16),
            ..Default::default()
          })
          .with_context(|| {
            format!("Failed to update {rel:?} permissions")
          })?;
      }
      Op::Delete { rel, id } => {
        info!("Deleting {rel:?} in Cicada");
        cicada()
          .write(DeleteNode {
            id,
            move_children: None,
            interpolated: options.interpolated,
          })
          .with_context(|| format!("Failed to delete {rel:?}"))?;
      }
    }
  }

  Ok(())
}

/// Removes local entries that are not in the desired tree, or whose
/// kind (file vs folder) does not match. Mismatches are recreated by
/// [apply]. With `rw`, editor scratch files are left alone.
fn prune(
  abs_dir: &Path,
  rel_dir: &Path,
  desired: &HashMap<PathBuf, RemoteNode>,
  rw: bool,
) -> anyhow::Result<()> {
  let entries = std::fs::read_dir(abs_dir).with_context(|| {
    format!("Failed to read directory {abs_dir:?}")
  })?;
  for entry in entries {
    let entry = entry.with_context(|| {
      format!("Failed to read entry in {abs_dir:?}")
    })?;
    if rw && is_ignored(&entry.file_name()) {
      continue;
    }
    let abs = entry.path();
    let rel = rel_dir.join(entry.file_name());
    // DirEntry::metadata does not follow symlinks, so a symlink never
    // counts as a matching file/folder and gets removed below.
    let metadata = entry.metadata().with_context(|| {
      format!("Failed to read metadata of {abs:?}")
    })?;
    match desired.get(&rel).map(|r| r.node.kind) {
      Some(NodeKind::Folder) if metadata.is_dir() => {
        prune(&abs, &rel, desired, rw)?
      }
      Some(NodeKind::File) if metadata.is_file() => {}
      _ => {
        if metadata.is_dir() {
          std::fs::remove_dir_all(&abs)
        } else {
          std::fs::remove_file(&abs)
        }
        .with_context(|| format!("Failed to remove {abs:?}"))?;
      }
    }
  }
  Ok(())
}

fn apply(
  options: &FilesystemMountOptions,
  desired: &HashMap<PathBuf, RemoteNode>,
  uid: u32,
  gid: u32,
) -> anyhow::Result<()> {
  // Re-assert root dir ownership in case the tmpfs
  // was mounted by an earlier run with other options.
  set_owner_perm(
    &options.mountpoint,
    uid,
    gid,
    super::root_mode(options.rw),
  )?;

  let mut paths = desired.keys().collect::<Vec<_>>();
  // Parents before children
  paths.sort_by_key(|path| path.components().count());

  for rel in paths {
    let node = &desired[rel].node;
    let abs = options.mountpoint.join(rel);
    let perm = super::mask_rw(node.perm, options.rw);
    match node.kind {
      NodeKind::Folder => {
        if !abs.is_dir() {
          std::fs::create_dir(&abs).with_context(|| {
            format!("Failed to create directory {abs:?}")
          })?;
        }
        set_owner_perm(&abs, uid, gid, perm)?;
      }
      NodeKind::File => {
        let unchanged = std::fs::read(&abs)
          .map(|current| current == node.data)
          .unwrap_or(false);
        if unchanged {
          set_owner_perm(&abs, uid, gid, perm)?;
          continue;
        }
        // Write to a temp file and rename over the target so
        // readers never observe partial contents. Stray temp
        // files from a crash are cleaned up by the next prune.
        let name = rel
          .file_name()
          .context("Node path has no file name")?
          .to_string_lossy();
        let tmp = abs
          .parent()
          .context("Node path has no parent")?
          .join(format!(".{name}.cicada-sync"));
        std::fs::write(&tmp, &node.data)
          .with_context(|| format!("Failed to write {tmp:?}"))?;
        set_owner_perm(&tmp, uid, gid, perm)?;
        std::fs::rename(&tmp, &abs).with_context(|| {
          format!("Failed to rename {tmp:?} to {abs:?}")
        })?;
      }
    }
  }

  Ok(())
}

fn set_owner_perm(
  path: &Path,
  uid: u32,
  gid: u32,
  perm: u32,
) -> anyhow::Result<()> {
  chown(path, Some(uid), Some(gid))
    .with_context(|| format!("Failed to chown {path:?}"))?;
  std::fs::set_permissions(
    path,
    std::fs::Permissions::from_mode(perm),
  )
  .with_context(|| format!("Failed to set permissions on {path:?}"))
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use cicada_client::entities::filesystem::FilesystemId;

  use super::*;
  use crate::options::MountKind;

  fn file(perm: u32, data: &str) -> Node {
    Node {
      kind: NodeKind::File,
      perm,
      data: data.as_bytes().to_vec(),
    }
  }

  fn folder() -> Node {
    Node {
      kind: NodeKind::Folder,
      perm: 0o755,
      data: Vec::new(),
    }
  }

  fn remote(node: Node, inode: u64) -> RemoteNode {
    RemoteNode {
      id: NodeId(format!("id-{inode}")),
      inode,
      node,
    }
  }

  fn options(mountpoint: PathBuf) -> FilesystemMountOptions {
    FilesystemMountOptions {
      name: "test".into(),
      id: FilesystemId("test".into()),
      path: None,
      mountpoint,
      kind: MountKind::Tmpfs,
      rw: true,
      interpolated: false,
      uid: None,
      gid: None,
      allow: Vec::new(),
      sync_interval: Duration::from_secs(60),
    }
  }

  #[test]
  fn prune_and_apply_mirror_source_exactly() {
    let root = std::env::temp_dir()
      .join(format!("cicada-tmpfs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // Entries not in the source, a folder where a file
    // is expected, a file with stale contents, and an
    // editor scratch file which rw mode must leave alone.
    std::fs::write(root.join("extra.txt"), "extra").unwrap();
    std::fs::create_dir_all(root.join("extra-dir/nested")).unwrap();
    std::fs::create_dir(root.join("file.txt")).unwrap();
    std::fs::write(root.join("stale.txt"), "old").unwrap();
    std::fs::write(root.join(".stale.txt.swp"), "swap").unwrap();

    let desired = HashMap::from([
      (PathBuf::from("file.txt"), remote(file(0o644, "contents"), 2)),
      (PathBuf::from("stale.txt"), remote(file(0o600, "new"), 3)),
      (PathBuf::from("sub"), remote(folder(), 4)),
      (
        PathBuf::from("sub/nested.txt"),
        remote(file(0o644, "nested"), 5),
      ),
    ]);

    let options = options(root.clone());
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    prune(&root, Path::new(""), &desired, true).unwrap();
    apply(&options, &desired, uid, gid).unwrap();

    assert!(!root.join("extra.txt").exists());
    assert!(!root.join("extra-dir").exists());
    assert!(root.join(".stale.txt.swp").exists());
    assert_eq!(
      std::fs::read(root.join("file.txt")).unwrap(),
      b"contents"
    );
    assert_eq!(
      std::fs::read(root.join("stale.txt")).unwrap(),
      b"new"
    );
    assert_eq!(
      std::fs::read(root.join("sub/nested.txt")).unwrap(),
      b"nested"
    );
    assert_eq!(
      root
        .join("stale.txt")
        .metadata()
        .unwrap()
        .permissions()
        .mode()
        & 0o777,
      0o600
    );

    // A second pass over an in-sync tree changes nothing.
    prune(&root, Path::new(""), &desired, true).unwrap();
    apply(&options, &desired, uid, gid).unwrap();
    assert_eq!(
      std::fs::read(root.join("file.txt")).unwrap(),
      b"contents"
    );

    // Without rw, scratch files are pruned too.
    prune(&root, Path::new(""), &desired, false).unwrap();
    assert!(!root.join(".stale.txt.swp").exists());

    // The local scan sees exactly the synced tree.
    let local = scan_local(&root).unwrap();
    assert_eq!(local.len(), 4);
    assert_eq!(local[&PathBuf::from("stale.txt")], file(0o600, "new"));

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn plan_pushes_local_changes_and_lets_remote_win_conflicts() {
    let base = HashMap::from([
      (PathBuf::from("edited.txt"), file(0o644, "base")),
      (PathBuf::from("chmod.txt"), file(0o644, "same")),
      (PathBuf::from("deleted.txt"), file(0o644, "gone")),
      (PathBuf::from("conflict.txt"), file(0o644, "base")),
      (PathBuf::from("converged.txt"), file(0o644, "base")),
      (PathBuf::from("remote-edit.txt"), file(0o644, "base")),
      (PathBuf::from("olddir"), folder()),
      (PathBuf::from("olddir/child.txt"), file(0o644, "child")),
    ]);
    let local = HashMap::from([
      (PathBuf::from("edited.txt"), file(0o644, "local")),
      (PathBuf::from("chmod.txt"), file(0o600, "same")),
      (PathBuf::from("conflict.txt"), file(0o644, "local")),
      (PathBuf::from("converged.txt"), file(0o644, "both")),
      (PathBuf::from("remote-edit.txt"), file(0o644, "base")),
      (PathBuf::from("newdir"), folder()),
      (PathBuf::from("newdir/new.txt"), file(0o644, "new")),
    ]);
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("edited.txt"), remote(file(0o644, "base"), 2)),
        (PathBuf::from("chmod.txt"), remote(file(0o644, "same"), 3)),
        (PathBuf::from("deleted.txt"), remote(file(0o644, "gone"), 4)),
        (
          PathBuf::from("conflict.txt"),
          remote(file(0o644, "remote"), 5),
        ),
        (
          PathBuf::from("converged.txt"),
          remote(file(0o644, "both"), 6),
        ),
        (
          PathBuf::from("remote-edit.txt"),
          remote(file(0o644, "remote"), 7),
        ),
        (PathBuf::from("olddir"), remote(folder(), 8)),
        (
          PathBuf::from("olddir/child.txt"),
          remote(file(0o644, "child"), 9),
        ),
      ]),
    };

    let ops = plan(&base, &local, &remote);
    let summary = ops
      .iter()
      .map(|op| match op {
        Op::Create { rel, .. } => format!("create {}", rel.display()),
        Op::UpdateData { rel, .. } => {
          format!("update {}", rel.display())
        }
        Op::UpdatePerm { rel, perm, .. } => {
          format!("chmod {} {perm:o}", rel.display())
        }
        Op::Delete { rel, .. } => format!("delete {}", rel.display()),
      })
      .collect::<Vec<_>>();

    assert_eq!(
      summary,
      [
        "chmod chmod.txt 600",
        "update edited.txt",
        "create newdir",
        "create newdir/new.txt",
        // Children before parents
        "delete olddir/child.txt",
        "delete olddir",
        "delete deleted.txt",
      ]
    );
  }

  #[test]
  fn plan_is_empty_when_nothing_changed_locally() {
    let base = HashMap::from([
      (PathBuf::from("a.txt"), file(0o644, "a")),
      (PathBuf::from("b.txt"), file(0o644, "b")),
    ]);
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o644, "a"), 2)),
        (PathBuf::from("b.txt"), remote(file(0o644, "changed"), 3)),
        (PathBuf::from("c.txt"), remote(file(0o644, "added"), 4)),
      ]),
    };
    assert!(plan(&base, &base, &remote).is_empty());
  }
}
