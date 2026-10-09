//! The local side of an rw sync: scanning what is in the mount, and
//! the three way comparison against the base and remote trees that
//! decides what to push.

use std::{
  collections::{BTreeSet, HashMap, HashSet},
  ffi::OsStr,
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::entities::node::{NodeId, NodeKind};

use super::{
  Contents, Node, RemoteNode, RemoteTree, is_base_file, is_move_tmp,
  is_scratch, same_opt,
};
use crate::filesystem::safe::{
  Dir, FileRead, Kind, MAX_DEPTH, is_absent, read_file,
};

/// The single file target `name` in `dir` (the directory the pass
/// reached it through), if there is a regular file there (a
/// symlink is never read through). Larger than `limit`, it is not
/// read, see [Node::unread].
pub(super) fn scan_local_file(
  dir: &Dir,
  name: &OsStr,
  limit: u64,
) -> anyhow::Result<Option<Node>> {
  Ok(read_file(dir, Path::new(name), limit)?.map(local_file))
}

/// The node of a local file as [read_file] found it.
fn local_file(read: FileRead) -> Node {
  match read {
    FileRead::Read { perm, data } => Node::file(perm, data),
    FileRead::TooLarge { perm, size } => Node::unread(perm, size),
  }
}

/// Everything below the mount root, read through descriptors so a
/// symlink planted by the mount user (to `/etc/shadow`, say) is
/// never followed — and so never pushed to Cicada as an "edit".
/// Nothing below [MAX_DEPTH] levels is read, nor pushed.
///
/// A file larger than `limit` (the most a Core request carries) is
/// not read either: it could never be pushed, and the mount user
/// decides how large their files are (a sparse 1 TiB file costs
/// nothing to make). It is scanned as its size alone, see
/// [Node::unread].
#[instrument("TmpfsScanLocal", skip_all)]
pub(super) fn scan_local(
  root: &Dir,
  limit: u64,
) -> anyhow::Result<HashMap<PathBuf, Node>> {
  use std::os::unix::fs::MetadataExt as _;
  let mut local = HashMap::new();
  // Paths, not descriptors (as the watcher walks): a wide directory
  // must not hold one descriptor open per subdirectory waiting its
  // turn, which thousands of them would exhaust for the whole
  // process (its websocket, the other mounts). Each directory is
  // opened from the root when its turn comes, without following a
  // symlink on the way. With the depth of its entries.
  let mut pending = vec![(PathBuf::new(), 1)];
  while let Some((rel_dir, depth)) = pending.pop() {
    let dir = match root.open_dir(&rel_dir) {
      Ok(dir) => dir,
      // Gone (or no longer a directory) since its parent was
      // listed: as an entry gone between listing and stat.
      Err(e) if !rel_dir.as_os_str().is_empty() && is_absent(&e) => {
        continue;
      }
      Err(e) => {
        return Err(e).with_context(|| {
          format!("Failed to open directory {rel_dir:?}")
        });
      }
    };
    if !rel_dir.as_os_str().is_empty() {
      // Every permission bit, as apply sets them (see read_file).
      let perm = dir
        .as_file()
        .metadata()
        .with_context(|| {
          format!("Failed to read metadata of {rel_dir:?}")
        })?
        .mode()
        & 0o7777;
      local.insert(rel_dir.clone(), Node::folder(perm));
      if depth > MAX_DEPTH {
        warn!(
          "Not syncing below {rel_dir:?}: nested deeper than {MAX_DEPTH} directories"
        );
        continue;
      }
    }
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
        Ok(Kind::Dir) => pending.push((rel, depth + 1)),
        Ok(Kind::File) => {
          if let Some(read) =
            read_file(&dir, Path::new(&name), limit)?
          {
            local.insert(rel, local_file(read));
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

/// A local change to push. Its `Debug` shows sizes, never
/// contents.
pub(super) enum Op {
  Create {
    rel: PathBuf,
    node: Node,
  },
  UpdateData {
    rel: PathBuf,
    id: NodeId,
    data: Contents,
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

impl std::fmt::Debug for Op {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Op::Create { rel, node } => {
        write!(f, "Create {rel:?} {node:?}")
      }
      Op::UpdateData { rel, data, .. } => {
        write!(f, "UpdateData {rel:?} ({} bytes)", data.len())
      }
      Op::UpdatePerm { rel, perm, .. } => {
        write!(f, "UpdatePerm {rel:?} {perm:o}")
      }
      Op::Delete { rel, .. } => write!(f, "Delete {rel:?}"),
    }
  }
}

/// Three way comparison of local vs remote against the last synced
/// base. Returns the operations which bring Cicada up to date with
/// local changes. Creates / updates come parents first, deletes come
/// children first.
///
/// Where Cicada's version is kept, nothing below it is pushed either
/// when the push would contradict it: a local kind change (file <->
/// folder) takes its subtree with it, and nothing is created in a
/// folder Cicada does not have (deleted there, or a file). Either
/// would delete Cicada's files under a folder kept, or be refused
/// on every pass before anything is pulled.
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
  // Paths not pushed with everything below them: a local kind
  // change, or a path created in a folder Cicada does not have.
  let mut not_pushed = HashSet::<PathBuf>::new();
  // Folders this plan creates, for the creates below them.
  let mut new_folders = HashSet::<PathBuf>::new();

  for (_, rel) in paths {
    let b = base.get(&rel).map(|b| &b.node);
    let l = local.get(&rel);
    let r = remote.nodes.get(&rel);
    if rel
      .ancestors()
      .skip(1)
      .any(|ancestor| not_pushed.contains(ancestor))
    {
      continue;
    }
    if let (Some(l), Some(b)) = (l, b)
      && l.kind != b.kind
    {
      not_pushed.insert(rel.clone());
    }
    if r.is_some_and(|r| r.unfetched) {
      // Cicada's contents are unknown (see RemoteNode::unfetched):
      // a local change there would overwrite whatever they are,
      // never weighed against them. It waits, still a change
      // against the kept base, until they can be fetched.
      continue;
    }
    if let Some(size) = l.and_then(|l| l.unread) {
      // The local contents are unknown (see Node::unread), and no
      // request could carry them: neither pushed, nor taken for a
      // deletion.
      warn!(
        "Not pushing {rel:?} to Cicada: it is {size} bytes, more than a single Core request carries | the file stays on this device only"
      );
      continue;
    }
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
      (Some(l), None) => {
        let parent = rel.parent().unwrap_or(Path::new(""));
        let in_a_folder = parent.as_os_str().is_empty()
          || new_folders.contains(parent)
          || remote.nodes.get(parent).is_some_and(|parent| {
            parent.node.kind == NodeKind::Folder
          });
        if !in_a_folder {
          warn!(
            "Conflict: {rel:?} was created locally in a folder Cicada does not have (deleted there, or a file) | keeping the Cicada version"
          );
          not_pushed.insert(rel);
          continue;
        }
        if l.kind == NodeKind::Folder {
          new_folders.insert(rel.clone());
        }
        ops.push(Op::Create {
          rel,
          node: l.clone(),
        })
      }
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
  if let Some(size) = local.unread {
    warn!(
      "Not pushing the file to Cicada: it is {size} bytes, more than a single Core request carries | it stays on this device only"
    );
    return Vec::new();
  }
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
    super::test_support::{
      LIMIT, file, folder, remote, temp_root, unfetched,
    },
    *,
  };

  /// What tells [wide_trees_scan_under_a_low_descriptor_limit]'s
  /// process apart from a plain `--ignored` run.
  const LOW_FD_LIMIT_CHILD: &str = "CICADA_TEST_LOW_FD_LIMIT_CHILD";

  /// A wide tree scans with a few descriptors whatever its size:
  /// the subdirectories waiting their turn are paths, not open
  /// directories (one each would exhaust the process' descriptors,
  /// its websocket's and the other mounts' included). The scan runs
  /// in a process of its own (the test binary again, running
  /// [wide_trees_scan_under_a_low_descriptor_limit_child] alone),
  /// whose soft RLIMIT_NOFILE is 64 while 300 subdirectories wait.
  #[test]
  fn wide_trees_scan_under_a_low_descriptor_limit() {
    let child = format!(
      "{}::wide_trees_scan_under_a_low_descriptor_limit_child",
      module_path!().split_once("::").unwrap().1
    );
    let output =
      std::process::Command::new(std::env::current_exe().unwrap())
        .args([&child, "--exact", "--ignored", "--test-threads=1"])
        .env(LOW_FD_LIMIT_CHILD, "1")
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{report}");
    assert!(report.contains("1 passed"), "{report}");
  }

  /// See [wide_trees_scan_under_a_low_descriptor_limit]. Lowers the
  /// descriptor limit of its whole process, so it does nothing
  /// unless that test started it.
  #[test]
  #[ignore = "run by wide_trees_scan_under_a_low_descriptor_limit"]
  fn wide_trees_scan_under_a_low_descriptor_limit_child() {
    if std::env::var_os(LOW_FD_LIMIT_CHILD).is_none() {
      return;
    }
    const WIDTH: usize = 300;
    let root = temp_root("scan-fd-limit");
    for i in 0..WIDTH {
      let sub = root.join(format!("d{i:03}"));
      std::fs::create_dir_all(sub.join("inner")).unwrap();
      std::fs::write(sub.join("inner/f.txt"), format!("{i}"))
        .unwrap();
    }
    let dir = Dir::open(&root).unwrap();
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    assert_eq!(
      unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
      0
    );
    limit.rlim_cur = 64;
    assert_eq!(
      unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) },
      0
    );
    let local = scan_local(&dir, LIMIT).unwrap();
    // Each subdirectory, its inner one and the file in it.
    assert_eq!(local.len(), WIDTH * 3);
    assert_eq!(
      local[Path::new("d123/inner/f.txt")].data.as_slice(),
      b"123"
    );
    std::fs::remove_dir_all(&root).unwrap();
  }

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

  /// A plan names paths and sizes, never contents: it shows up in
  /// logs and test failures.
  #[test]
  fn ops_never_show_contents() {
    let local = file(0o600, "token=hunter2");
    let shown = format!(
      "{:?}",
      [
        Op::Create {
          rel: PathBuf::from("a"),
          node: local.clone(),
        },
        Op::UpdateData {
          rel: PathBuf::from("b"),
          id: NodeId("id".into()),
          data: local.data.clone(),
        },
      ]
    );
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("13 bytes"), "{shown}");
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

  /// A local kind change (file <-> folder) is never pushed, Cicada's
  /// version is kept: nor is anything below it. A folder the mount
  /// replaced with a file used to push the deletion of every file
  /// Cicada had in it; a file replaced with a folder, the creation
  /// of files under one of Cicada's files, refused (400) on every
  /// pass before anything was pulled.
  #[test]
  fn plan_pushes_nothing_below_a_local_kind_change() {
    let tree = |nodes: Vec<(&str, RemoteNode)>| RemoteTree {
      root_inode: 1,
      nodes: nodes
        .into_iter()
        .map(|(rel, node)| (PathBuf::from(rel), node))
        .collect(),
    };
    let local = |nodes: Vec<(&str, Node)>| {
      nodes
        .into_iter()
        .map(|(rel, node)| (PathBuf::from(rel), node))
        .collect::<HashMap<_, _>>()
    };

    // Folder -> file.
    let synced = || {
      tree(vec![
        ("d", remote(folder(), 2)),
        ("d/a", remote(file(0o644, "a"), 3)),
      ])
    };
    let ops = plan(
      &synced().nodes,
      &local(vec![("d", file(0o644, "now a file"))]),
      &synced(),
    );
    assert!(ops.is_empty(), "{ops:?}");

    // File -> folder.
    let synced = || tree(vec![("d", remote(file(0o644, "d"), 2))]);
    let ops = plan(
      &synced().nodes,
      &local(vec![
        ("d", folder()),
        ("d/x", file(0o644, "x")),
        ("d/sub", folder()),
        ("d/sub/y", file(0o644, "y")),
      ]),
      &synced(),
    );
    assert!(ops.is_empty(), "{ops:?}");
  }

  /// Nothing is created in a folder Cicada does not have: deleted
  /// there, or turned into a file, while the mount added to it. The
  /// create would be refused on every pass (no such folder, or a
  /// file), before anything was pulled; Cicada wins instead, as in
  /// any conflict.
  #[test]
  fn plan_creates_nothing_in_a_folder_cicada_does_not_have() {
    let base =
      HashMap::from([(PathBuf::from("d"), remote(folder(), 2))]);
    let local = HashMap::from([
      (PathBuf::from("d"), folder()),
      (PathBuf::from("d/new"), file(0o644, "new")),
      (PathBuf::from("d/sub"), folder()),
      (PathBuf::from("d/sub/x"), file(0o644, "x")),
    ]);
    let deleted = RemoteTree {
      root_inode: 1,
      nodes: HashMap::new(),
    };
    let ops = plan(&base, &local, &deleted);
    assert!(ops.is_empty(), "{ops:?}");
    let now_a_file = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("d"),
        remote(file(0o644, "d"), 2),
      )]),
    };
    let ops = plan(&base, &local, &now_a_file);
    assert!(ops.is_empty(), "{ops:?}");
  }

  /// A file too large to fetch has unknown contents in Cicada:
  /// nothing is pushed for it, whatever the local side did (an
  /// edit, a delete, a file created at its name). The placeholder
  /// (an empty file of the node's mode) would otherwise read as
  /// "unchanged since the base" wherever the base is an empty file
  /// of that mode, and the local side would overwrite Cicada's
  /// contents, or delete the file.
  #[test]
  fn plan_pushes_nothing_for_unfetched_files() {
    let base = HashMap::from([
      (PathBuf::from("edited.txt"), remote(file(0o644, "base"), 2)),
      (PathBuf::from("deleted.txt"), remote(file(0o644, "base"), 3)),
      (PathBuf::from("was_empty.txt"), remote(file(0o644, ""), 5)),
      (
        PathBuf::from("was_empty_deleted.txt"),
        remote(file(0o644, ""), 6),
      ),
    ]);
    let local = HashMap::from([
      (PathBuf::from("edited.txt"), file(0o600, "local")),
      (PathBuf::from("created.txt"), file(0o644, "local")),
      (PathBuf::from("was_empty.txt"), file(0o644, "local")),
    ]);
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("edited.txt"), unfetched(0o644, 2)),
        (PathBuf::from("deleted.txt"), unfetched(0o644, 3)),
        (PathBuf::from("created.txt"), unfetched(0o644, 4)),
        (PathBuf::from("was_empty.txt"), unfetched(0o644, 5)),
        (PathBuf::from("was_empty_deleted.txt"), unfetched(0o644, 6)),
      ]),
    };
    let ops = plan(&base, &local, &remote);
    assert!(ops.is_empty(), "{ops:?}");
  }
}
