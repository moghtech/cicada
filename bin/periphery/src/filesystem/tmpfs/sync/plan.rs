//! The local side of an rw sync: scanning what is in the mount, and
//! the three way comparison against the base and remote trees that
//! decides what to push.

use std::{
  collections::{BTreeSet, HashMap},
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::entities::node::NodeId;

use super::{
  Node, RemoteNode, RemoteTree,
  fs::{Dir, Kind, read_file},
  is_base_file, is_move_tmp, is_scratch, same_opt,
};

/// The single file target at `path`, if there is a regular file
/// there (a symlink is never read through).
pub(super) fn scan_local_file(
  path: &Path,
) -> anyhow::Result<Option<Node>> {
  let (dir, name) = Dir::of_target(path)?;
  Ok(
    read_file(&dir, Path::new(name))?
      .map(|(perm, data)| Node::file(perm, data)),
  )
}

/// Everything below the mount root, read through descriptors so a
/// symlink planted by the mount user (to `/etc/shadow`, say) is
/// never followed — and so never pushed to Cicada as an "edit".
#[instrument("TmpfsScanLocal", skip_all)]
pub(super) fn scan_local(
  root: &Dir,
) -> anyhow::Result<HashMap<PathBuf, Node>> {
  use std::os::unix::fs::MetadataExt as _;
  let mut local = HashMap::new();
  let mut stack =
    vec![(PathBuf::new(), root.open_dir(Path::new(""))?)];
  while let Some((rel_dir, dir)) = stack.pop() {
    let entries = dir.entries().with_context(|| {
      format!("Failed to read directory {rel_dir:?}")
    })?;
    for name in entries {
      if is_scratch(&name)
        || is_move_tmp(&name)
        || is_base_file(&name)
      {
        continue;
      }
      let rel = rel_dir.join(&name);
      match dir.kind(&name) {
        Ok(Kind::Dir) => {
          let child =
            dir.open_dir(Path::new(&name)).with_context(|| {
              format!("Failed to open directory {rel:?}")
            })?;
          let perm = child
            .as_file()
            .metadata()
            .with_context(|| {
              format!("Failed to read metadata of {rel:?}")
            })?
            .mode()
            & 0o777;
          stack.push((rel.clone(), child));
          local.insert(rel, Node::folder(perm));
        }
        Ok(Kind::File) => {
          if let Some((perm, data)) =
            read_file(&dir, Path::new(&name))?
          {
            local.insert(rel, Node::file(perm, data));
          }
        }
        // Symlinks and special files cannot be represented
        // in Cicada. They are left to prune.
        Ok(Kind::Other) => {}
        // Gone between listing and stat.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
          return Err(e).with_context(|| {
            format!("Failed to read metadata of {rel:?}")
          });
        }
      }
    }
  }
  Ok(local)
}

#[derive(Debug)]
pub(super) enum Op {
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
#[instrument(
  "TmpfsPlan",
  skip_all,
  fields(
    base = base.len(),
    local = local.len(),
    remote = remote.nodes.len(),
    ops = tracing::field::Empty,
  )
)]
pub(super) fn plan(
  base: &HashMap<PathBuf, RemoteNode>,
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
    let b = base.get(&rel).map(|b| &b.node);
    let l = local.get(&rel);
    let r = remote.nodes.get(&rel);
    let r_node = r.map(|r| &r.node);

    if same_opt(l, b) {
      // Not changed locally, pull handles any remote change.
      continue;
    }
    if !same_opt(r_node, b) {
      if !same_opt(l, r_node) {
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
        if l.digest != r.node.digest {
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
  tracing::Span::current().record("ops", ops.len());
  ops
}

/// Single file equivalent of [plan]. A locally deleted file is not
/// pushed as a deletion, the target is recreated by apply instead.
pub(super) fn plan_file(
  base: &RemoteNode,
  local: Option<&Node>,
  remote: &RemoteNode,
) -> Vec<Op> {
  let rel = PathBuf::from(".");
  let Some(local) = local else {
    return Vec::new();
  };
  if local.same(&base.node) {
    return Vec::new();
  }
  if !remote.node.same(&base.node) {
    if !local.same(&remote.node) {
      warn!(
        "Conflict: file changed both locally and in Cicada | keeping the Cicada version"
      );
    }
    return Vec::new();
  }
  let mut ops = Vec::new();
  if local.digest != remote.node.digest {
    ops.push(Op::UpdateData {
      rel: rel.clone(),
      id: remote.id.clone(),
      data: local.data.clone(),
    });
  }
  if local.perm != remote.node.perm {
    ops.push(Op::UpdatePerm {
      rel,
      id: remote.id.clone(),
      perm: local.perm,
    });
  }
  ops
}

#[cfg(test)]
mod tests {
  use super::{
    super::test_support::{file, folder, remote},
    *,
  };

  #[test]
  fn plan_pushes_local_changes_and_lets_remote_win_conflicts() {
    let base = HashMap::from([
      (PathBuf::from("edited.txt"), remote(file(0o644, "base"), 2)),
      (PathBuf::from("chmod.txt"), remote(file(0o644, "same"), 3)),
      (PathBuf::from("deleted.txt"), remote(file(0o644, "gone"), 4)),
      (
        PathBuf::from("conflict.txt"),
        remote(file(0o644, "base"), 5),
      ),
      (
        PathBuf::from("converged.txt"),
        remote(file(0o644, "base"), 6),
      ),
      (
        PathBuf::from("remote-edit.txt"),
        remote(file(0o644, "base"), 7),
      ),
      (PathBuf::from("olddir"), remote(folder(), 8)),
      (
        PathBuf::from("olddir/child.txt"),
        remote(file(0o644, "child"), 9),
      ),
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
        (
          PathBuf::from("deleted.txt"),
          remote(file(0o644, "gone"), 4),
        ),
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
      (PathBuf::from("a.txt"), remote(file(0o644, "a"), 2)),
      (PathBuf::from("b.txt"), remote(file(0o644, "b"), 3)),
    ]);
    let local = base
      .iter()
      .map(|(rel, r)| (rel.clone(), r.node.clone()))
      .collect();
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o644, "a"), 2)),
        (PathBuf::from("b.txt"), remote(file(0o644, "changed"), 3)),
        (PathBuf::from("c.txt"), remote(file(0o644, "added"), 4)),
      ]),
    };
    assert!(plan(&base, &local, &remote).is_empty());
  }
}
