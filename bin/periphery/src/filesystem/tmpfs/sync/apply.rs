//! Mirroring the remote tree into the mount: moves, prune, apply.
//! Everything goes through [Dir] descriptors (see
//! [crate::filesystem::safe]):
//! the mount user owns the tree and periphery runs as root, so a
//! symlink it plants must never be followed. Without root, the
//! read-only modes of an ro mount are lifted only while writing
//! into a directory, and only then (see [WriteHold]): an in-sync
//! pass touches nothing.

use std::{
  collections::{HashMap, HashSet},
  ffi::OsStr,
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::entities::node::NodeKind;

use super::{
  MOVE_TMP_PREFIX, RemoteNode, RemoteTree, TreeScan, is_base_file,
  is_move_tmp, is_scratch,
};
use crate::{
  filesystem::{
    safe::{
      Dir, Kind, MAX_DEPTH, WriteHold, WriteHolds, WriteOutcome,
      set_owner_perm, write_preserving_inode,
    },
    target::Target,
    tmpfs::DEFAULT_FOLDER_PERM,
  },
  hooks::SyncChanges,
  options::FilesystemMountOptions,
};

/// Splits a relative node path into its parent (possibly empty)
/// and name.
fn split(rel: &Path) -> anyhow::Result<(&Path, &OsStr)> {
  let name = rel
    .file_name()
    .with_context(|| format!("Node path {rel:?} has no file name"))?;
  Ok((rel.parent().unwrap_or(Path::new("")), name))
}

/// Ensures the directory `rel` below `root` exists (creating
/// missing components) and returns it. A non-directory in the way
/// is removed: it cannot be part of the desired tree there.
fn mkdir_p(
  root: &Dir,
  rel: &Path,
  holds: &mut WriteHolds,
) -> anyhow::Result<Dir> {
  let mut dir = root.open_dir(Path::new(""))?;
  for component in rel.components() {
    let name = component.as_os_str();
    match dir.kind(name) {
      Ok(Kind::Dir) => {}
      Ok(Kind::File | Kind::Other) => {
        holds.hold(&dir)?;
        dir.remove_all(name).with_context(|| {
          format!(
            "Failed to remove {name:?} in the way of a directory"
          )
        })?;
        dir.mkdir(name, DEFAULT_FOLDER_PERM)?;
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        holds.hold(&dir)?;
        dir.mkdir(name, DEFAULT_FOLDER_PERM)?;
      }
      Err(e) => return Err(e.into()),
    }
    dir = dir.open_dir(Path::new(name)).with_context(|| {
      format!("Failed to open directory {name:?}")
    })?;
  }
  Ok(dir)
}

/// Renames local entries whose node moved to a different path in
/// Cicada since the last sync, instead of letting prune/apply delete
/// and recreate them. A rename keeps the kernel inode, so a bind
/// mount of that folder or file into a container stays valid.
///
/// Moves go through temporary names in two phases: first every
/// source is moved out (deepest first, so children leave a folder
/// before the folder itself moves), then each is moved to its
/// destination (shallowest first, so parents exist). This handles
/// nested moves, chains and swaps without special casing.
///
/// Every path is resolved below `root` component by component, so
/// a base entry (loaded from a file the mount user can replace) or
/// a planted symlink cannot make a rename reach outside the mount.
///
/// Records each rename into `changes` once it landed, so a failure
/// part way still reports the ones done.
#[instrument(
  "TmpfsApplyMoves",
  skip_all,
  fields(base = base.len(), remote = remote.nodes.len())
)]
pub(super) fn apply_moves(
  root: &Dir,
  base: &HashMap<PathBuf, RemoteNode>,
  remote: &RemoteTree,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  let remote_by_id = remote
    .nodes
    .iter()
    .map(|(rel, node)| (node.id.0.as_str(), (rel, node)))
    .collect::<HashMap<_, _>>();

  let mut moves = Vec::new();
  for (old, b) in base {
    let Some((new, r)) = remote_by_id.get(b.id.0.as_str()) else {
      continue;
    };
    if *new == old || r.node.kind != b.node.kind {
      continue;
    }
    // Only move what is still the entry we synced there.
    let Ok((parent, name)) = split(old) else {
      continue;
    };
    let Ok(kind) =
      root.open_dir(parent).and_then(|dir| dir.kind(name))
    else {
      continue;
    };
    let same_kind = match b.node.kind {
      NodeKind::Folder => kind == Kind::Dir,
      NodeKind::File => kind == Kind::File,
    };
    if same_kind {
      moves.push((old.clone(), (*new).clone()));
    }
  }
  if moves.is_empty() {
    return Ok(());
  }

  // Every directory renamed out of or into is held writable until
  // the moves are done, for an unprivileged periphery.
  let mut holds = WriteHolds::default();
  holds.hold(root)?;

  // Phase 1: deepest sources first, out to temporary names. Free
  // ones: an interrupted earlier move may have left its own behind
  // (pruned after this).
  moves.sort_by_key(|(old, _)| {
    std::cmp::Reverse(old.components().count())
  });
  let mut staged = Vec::new();
  let mut next = 0;
  for (old, new) in moves {
    let tmp = root
      .free_name(MOVE_TMP_PREFIX, &mut next)
      .context("Failed to pick a temporary name")?;
    let (parent, name) = split(&old)?;
    root
      .open_dir(parent)
      .and_then(|dir| {
        holds.hold(&dir)?;
        dir.rename(name, root, &tmp)
      })
      .with_context(|| {
        format!("Failed to move {old:?} to {tmp:?}")
      })?;
    info!("Moving {old:?} to {new:?}");
    staged.push((tmp, new));
  }

  // Phase 2: shallowest destinations first, into place.
  staged.sort_by_key(|(_, new)| new.components().count());
  for (tmp, new) in staged {
    let (parent, name) = split(&new)?;
    let dir =
      mkdir_p(root, parent, &mut holds).with_context(|| {
        format!("Failed to create directory {parent:?}")
      })?;
    holds.hold(&dir)?;
    // Whatever sits at the destination is not in the source at this
    // path any more (the moved node is), so it would be pruned.
    match dir.kind(name) {
      Ok(_) => dir
        .remove_all(name)
        .with_context(|| format!("Failed to remove {new:?}"))?,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(e)
          .with_context(|| format!("Failed to stat {new:?}"));
      }
    }
    root.rename(&tmp, &dir, name).with_context(|| {
      format!("Failed to move {tmp:?} to {new:?}")
    })?;
    changes.moved_to(&new);
  }

  holds
    .release()
    .context("Failed to put back read-only modes after moving")?;
  Ok(())
}

/// Removes local entries that are not in the desired tree, or whose
/// kind (file vs folder) does not match. Mismatches are recreated by
/// [apply_into]. With `rw`, editor scratch files and the persisted sync
/// state are left alone (an ro mount keeps neither). Symlinks never
/// match anything and are always removed, as is what an interrupted
/// move left under a temporary name (see [apply_moves]).
///
/// `scan` is the local scan the push planned from (rw only): with
/// it, only entries that scan saw are removed. One created while
/// the sync was running is not in Cicada yet exactly because the
/// push did not know about it, and deleting it would lose it. It is
/// pushed on the next pass instead. The same goes for the files the
/// push left local ([TreeScan::left_local]), which never get into
/// Cicada.
///
/// Records the removals into `changes` as they happen, plus
/// whether any file kept held contents (see [SyncChanges]): this
/// walk sees every entry of the tree, including the ones
/// [apply_into] leaves alone.
///
/// A directory [MAX_DEPTH] levels down is not entered: nothing is
/// synced below it.
#[instrument(
  "TmpfsPrune",
  skip_all,
  fields(nodes = desired.len(), rw)
)]
pub(super) fn prune_into(
  dir: &Dir,
  rel_dir: &Path,
  desired: &HashMap<PathBuf, RemoteNode>,
  rw: bool,
  scan: Option<&TreeScan>,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  let depth = rel_dir.components().count() + 1;
  prune_dir(dir, rel_dir, depth, desired, rw, scan, changes)
}

/// [prune_into] fresh changes, returned.
#[cfg(test)]
pub(super) fn prune(
  dir: &Dir,
  rel_dir: &Path,
  desired: &HashMap<PathBuf, RemoteNode>,
  rw: bool,
  scan: Option<&TreeScan>,
) -> anyhow::Result<SyncChanges> {
  let mut changes = SyncChanges::default();
  prune_into(dir, rel_dir, desired, rw, scan, &mut changes)?;
  Ok(changes)
}

/// The recursive body of [prune_into], one call per directory, its
/// entries `depth` levels below the mount.
fn prune_dir(
  dir: &Dir,
  rel_dir: &Path,
  depth: usize,
  desired: &HashMap<PathBuf, RemoteNode>,
  rw: bool,
  scan: Option<&TreeScan>,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  let entries = dir.entries().with_context(|| {
    format!("Failed to read directory {rel_dir:?}")
  })?;
  // Unprivileged, removing from a read-only directory needs its
  // write bit: lifted on the first removal, put back at the end.
  let mut hold: Option<WriteHold> = None;
  for name in entries {
    if rw && (is_scratch(&name) || is_base_file(&name)) {
      continue;
    }
    let rel = rel_dir.join(&name);
    let stat = match dir.stat(&name) {
      Ok(stat) => stat,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
      Err(e) => {
        return Err(e).with_context(|| {
          format!("Failed to read metadata of {rel:?}")
        });
      }
    };
    let kind = stat.kind;
    match (desired.get(&rel).map(|r| r.node.kind), kind) {
      // Nothing is fetched below it either.
      (Some(NodeKind::Folder), Kind::Dir) if depth >= MAX_DEPTH => {}
      (Some(NodeKind::Folder), Kind::Dir) => {
        let child = dir
          .open_dir(Path::new(&name))
          .with_context(|| format!("Failed to open {rel:?}"))?;
        prune_dir(
          &child,
          &rel,
          depth + 1,
          desired,
          rw,
          scan,
          changes,
        )?
      }
      (Some(NodeKind::File), Kind::File) => {
        changes.seen(&rel, stat.size)
      }
      // Appeared after the push was planned, or left out of its
      // scan for a name Cicada cannot hold (plan::is_pushable_name,
      // warned about by the sync) (symlinks, special files and
      // moves' temporary names aside — those are never in a scan,
      // and never pushed).
      _ if matches!(kind, Kind::Dir | Kind::File)
        && !is_move_tmp(&name)
        && scan
          .is_some_and(|scan| !scan.local.contains_key(&rel)) =>
      {
        debug!(
          "Leaving {rel:?}, which the push did not scan (it appeared while syncing, or its name cannot be pushed)"
        );
      }
      // Left local by the push (warned about there, a folder with
      // everything below it), and still not in Cicada; or too large
      // for any push, so never read (see Node::unread).
      (None, Kind::File | Kind::Dir)
        if scan.is_some_and(|scan| {
          scan.left_local.contains(&rel)
            || scan
              .local
              .get(&rel)
              .is_some_and(|l| l.unread.is_some())
        }) => {}
      _ => {
        if hold.is_none() {
          hold = Some(dir.hold_writable().with_context(|| {
            format!("Failed to make {rel_dir:?} writable")
          })?);
        }
        // A directory going away takes whatever it held with it,
        // less the files an earlier failed pass wrote.
        let held = if kind == Kind::Dir {
          dir
            .holds_contents_except(&name, &rel, &|path| {
              changes.wrote(path)
            })
            .unwrap_or(false)
        } else {
          stat.size > 0
        };
        dir
          .remove_all(&name)
          .with_context(|| format!("Failed to remove {rel:?}"))?;
        changes.remove_entry(&rel, held);
      }
    }
  }
  if let Some(hold) = hold {
    hold.release().with_context(|| {
      format!("Failed to put back the mode of {rel_dir:?}")
    })?;
  }
  Ok(())
}

/// Writes the desired tree below `root`: directories created,
/// files written in place (see [write_preserving_inode]), owner and
/// mode asserted on everything. Runs after [prune_into], so anything
/// found of the wrong kind arrived in between — a symlink planted
/// by the mount user, say — and is refused rather than followed.
///
/// `keep` are paths whose file must not be rewritten (rw only, see
/// `keep_local`): Cicada holds exactly what the sync's scan
/// matched there, so writing could only revert an edit made since.
/// A kept file is left entirely alone — its owner and mode are
/// asserted again on the first sync that does write it.
///
/// Records what was created or rewritten into `changes` as it
/// happens (see [SyncChanges]).
#[instrument(
  "TmpfsApply",
  skip_all,
  fields(nodes = desired.len(), rw)
)]
pub(super) fn apply_into(
  root: &Dir,
  desired: &HashMap<PathBuf, RemoteNode>,
  uid: u32,
  gid: u32,
  rw: bool,
  keep: Option<&HashSet<PathBuf>>,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  // Re-assert root dir ownership in case the tmpfs
  // was mounted by an earlier run with other options.
  set_owner_perm(
    root.as_file(),
    uid,
    gid,
    super::super::root_mode(rw),
  )
  .context("Failed to set owner / mode of the mount root")?;

  // Read-only modes (an ro mount, or a read-only perm) go on right
  // away, before any children exist — root ignores them. An
  // unprivileged periphery cannot create entries in such a
  // directory: each one that receives a new entry is held writable
  // from that point until everything is in place (dropped on
  // failure), and only those, so an in-sync pass touches nothing.
  let mut holds = WriteHolds::default();

  let mut paths = desired.keys().collect::<Vec<_>>();
  // Parents before children
  paths.sort_by_key(|path| path.components().count());

  for rel in paths {
    let node = &desired[rel].node;
    let perm = super::super::mask_rw(node.perm, rw);
    let (parent_rel, name) = split(rel)?;
    let parent = root.open_dir(parent_rel).with_context(|| {
      format!("Failed to open directory {parent_rel:?}")
    })?;
    let hold_parent = |holds: &mut WriteHolds| {
      holds.hold(&parent).with_context(|| {
        format!("Failed to make {parent_rel:?} writable")
      })
    };
    match node.kind {
      NodeKind::Folder => {
        match parent.kind(name) {
          Ok(Kind::Dir) => {}
          Ok(_) => {
            return Err(anyhow::anyhow!(
              "{rel:?} is not a directory, refusing to touch it"
            ));
          }
          Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            hold_parent(&mut holds)?;
            // Private until its own mode is asserted below.
            parent.mkdir(name, DEFAULT_FOLDER_PERM).with_context(
              || format!("Failed to create directory {rel:?}"),
            )?;
            changes.created(rel);
          }
          Err(e) => {
            return Err(e)
              .with_context(|| format!("Failed to stat {rel:?}"));
          }
        }
        let dir =
          parent.open_dir(Path::new(name)).with_context(|| {
            format!("Failed to open directory {rel:?}")
          })?;
        set_owner_perm(dir.as_file(), uid, gid, perm).with_context(
          || format!("Failed to set owner / mode of {rel:?}"),
        )?;
      }
      NodeKind::File => {
        // Contents unknown (see RemoteNode::unfetched): whatever
        // the mount holds there stays, and nothing is written in
        // its place.
        if desired[rel].unfetched {
          continue;
        }
        // A kept path is only left alone while the file is
        // actually there. Gone (removed during the sync) it is
        // restored like any other missing file.
        if keep.is_some_and(|keep| keep.contains(rel))
          && matches!(parent.kind(name), Ok(Kind::File))
        {
          continue;
        }
        if matches!(
          parent.kind(name),
          Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
          hold_parent(&mut holds)?;
        }
        // What the prune found in the file counts no more: a write
        // that stops part way leaves it empty.
        changes.writing(rel);
        let outcome = write_preserving_inode(
          &parent, name, &node.data, uid, gid, perm,
        )
        // A write that stops before it changes the file keeps its
        // contents, and they count again.
        .inspect_err(|_| changes.write_stopped(&parent, name, rel))
        .with_context(|| format!("Failed to write {rel:?}"))?;
        changes.record(rel, outcome, node.data.len());
      }
    }
  }

  holds
    .release()
    .context("Failed to put back read-only directory modes")?;
  Ok(())
}

/// [apply_into] fresh changes, returned.
#[cfg(test)]
pub(super) fn apply(
  root: &Dir,
  desired: &HashMap<PathBuf, RemoteNode>,
  uid: u32,
  gid: u32,
  rw: bool,
  keep: Option<&HashSet<PathBuf>>,
) -> anyhow::Result<SyncChanges> {
  let mut changes = SyncChanges::default();
  apply_into(root, desired, uid, gid, rw, keep, &mut changes)?;
  Ok(changes)
}

/// Single file equivalent of [apply_into]: writes the target (as
/// the pass reached it) in place when it exists (keeping its
/// inode), creates it atomically otherwise.
pub(super) fn apply_file(
  options: &FilesystemMountOptions,
  target: &Target,
  remote: &RemoteNode,
  uid: u32,
  gid: u32,
) -> anyhow::Result<WriteOutcome> {
  let perm = super::super::mask_rw(remote.node.perm, options.rw);
  write_preserving_inode(
    &target.parent,
    &target.name,
    &remote.node.data,
    uid,
    gid,
    perm,
  )
  .with_context(|| format!("Failed to write {:?}", target.path()))
}

#[cfg(test)]
mod tests {
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  use super::{
    super::{
      Remote,
      base::{base_file_name, save_base},
      is_move_tmp,
      plan::{Op, plan_file, scan_local, scan_local_file},
      test_support::{
        LIMIT, file, file_target, folder, ino, options, remote,
        temp_root,
      },
    },
    *,
  };
  use crate::filesystem::target::truncate_files;

  #[test]
  fn set_owner_perm_is_a_noop_when_already_matching() {
    let root = temp_root("owner-perm");
    let path = root.join("file");
    std::fs::write(&path, "x").unwrap();
    std::fs::set_permissions(
      &path,
      std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let metadata = path.metadata().unwrap();
    let ctime =
      || path.metadata().map(|m| (m.ctime(), m.ctime_nsec()));
    let file = std::fs::File::open(&path).unwrap();

    // Matching values must make no syscalls at all: chown / chmod
    // fire inotify IN_ATTRIB even when nothing changes, which
    // would make [apply] (asserting owner / perm on every node
    // every sync) loop the local change watcher forever. The
    // inode ctime proves nothing was touched.
    let before = ctime().unwrap();
    set_owner_perm(&file, metadata.uid(), metadata.gid(), 0o640)
      .unwrap();
    assert_eq!(ctime().unwrap(), before);

    // A differing mode is still applied.
    set_owner_perm(&file, metadata.uid(), metadata.gid(), 0o600)
      .unwrap();
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn prune_and_apply_mirror_source_exactly() {
    let root = temp_root("mirror");
    let dir = Dir::open(&root).unwrap();

    // Entries not in the source, a folder where a file
    // is expected, a file with stale contents, and an
    // editor scratch file which rw mode must leave alone.
    std::fs::write(root.join("extra.txt"), "extra").unwrap();
    std::fs::create_dir_all(root.join("extra-dir/nested")).unwrap();
    std::fs::create_dir(root.join("file.txt")).unwrap();
    std::fs::write(root.join("stale.txt"), "old").unwrap();
    std::fs::write(root.join(".stale.txt.swp"), "swap").unwrap();
    let stale_ino = ino(&root.join("stale.txt"));

    let desired = HashMap::from([
      (
        PathBuf::from("file.txt"),
        remote(file(0o644, "contents"), 2),
      ),
      (PathBuf::from("stale.txt"), remote(file(0o600, "new"), 3)),
      (PathBuf::from("sub"), remote(folder(), 4)),
      (
        PathBuf::from("sub/nested.txt"),
        remote(file(0o644, "nested"), 5),
      ),
    ]);

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    // The stale entries go (a file, a directory tree, a directory
    // where a file belongs), and the stale file held contents.
    let pruned =
      prune(&dir, Path::new(""), &desired, true, None).unwrap();
    assert_eq!(pruned.removed, 3);
    assert!(pruned.held_contents);
    let applied =
      apply(&dir, &desired, uid, gid, true, None).unwrap();
    // file.txt, stale.txt, sub/, sub/nested.txt.
    assert_eq!(applied.written, 4);
    assert!(applied.held_contents);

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
    // Updated in place: same inode as before the sync.
    assert_eq!(ino(&root.join("stale.txt")), stale_ino);

    // A second pass over an in-sync tree changes nothing, and
    // reports the contents it found in place.
    let mut second =
      prune(&dir, Path::new(""), &desired, true, None).unwrap();
    second
      .merge(apply(&dir, &desired, uid, gid, true, None).unwrap());
    assert_eq!(second.changed(), 0);
    assert!(second.held_contents);
    assert_eq!(
      std::fs::read(root.join("file.txt")).unwrap(),
      b"contents"
    );

    // Without rw, scratch files are pruned too.
    prune(&dir, Path::new(""), &desired, false, None).unwrap();
    assert!(!root.join(".stale.txt.swp").exists());

    // The local scan sees exactly the synced tree.
    let local = scan_local(&dir, LIMIT).unwrap();
    assert_eq!(local.len(), 4);
    // Hashed, not held (see plan::scan_local).
    let stale = &local[&PathBuf::from("stale.txt")];
    assert!(stale.same(&file(0o600, "new")), "{stale:?}");
    assert!(stale.data.is_empty());

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A removed directory counts as held contents when a file
  /// below it had any: a folder deleted in Cicada while periphery
  /// was down (clear=false) must fire the hooks on the next start
  /// like a deleted file does.
  #[test]
  fn removed_directories_report_held_contents() {
    let root = temp_root("removed-dirs");
    let dir = Dir::open(&root).unwrap();
    std::fs::create_dir_all(root.join("conf/deep")).unwrap();
    std::fs::write(root.join("conf/deep/app.yaml"), "a: 1").unwrap();
    let pruned =
      prune(&dir, Path::new(""), &HashMap::new(), false, None)
        .unwrap();
    assert_eq!(pruned.removed, 1);
    assert!(pruned.held_contents);
    assert!(pruned.fires(true));

    std::fs::create_dir_all(root.join("empty/deep")).unwrap();
    std::fs::write(root.join("empty/deep/app.yaml"), "").unwrap();
    let pruned =
      prune(&dir, Path::new(""), &HashMap::new(), false, None)
        .unwrap();
    assert_eq!(pruned.removed, 1);
    assert!(!pruned.held_contents);
    assert!(!pruned.fires(true));
    assert!(pruned.fires(false));
    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A pass failing part way keeps what it already changed in the
  /// caller's changes, and the retry does not take its own earlier
  /// writes for contents the target held: a clear=true restart
  /// whose first attempt failed half way still does not fire.
  #[test]
  fn a_failing_pass_keeps_what_it_changed() {
    let root = temp_root("partial");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // A cleared target (the shutdown truncated a.txt), with
    // something in the way of b/c.
    std::fs::write(root.join("a.txt"), "").unwrap();
    std::fs::create_dir(root.join("b")).unwrap();
    std::os::unix::fs::symlink(
      root.join("elsewhere"),
      root.join("b/c"),
    )
    .unwrap();
    let desired = HashMap::from([
      (PathBuf::from("a.txt"), remote(file(0o644, "a"), 2)),
      (PathBuf::from("b"), remote(folder(), 3)),
      (PathBuf::from("b/c"), remote(folder(), 4)),
      (PathBuf::from("b/c/x.txt"), remote(file(0o644, "x"), 5)),
    ]);

    let mut pending = SyncChanges::default();
    apply_into(&dir, &desired, uid, gid, true, None, &mut pending)
      .unwrap_err();
    // a.txt was refilled before the failure.
    assert_eq!(pending.written, 1);
    assert!(!pending.held_contents);

    std::fs::remove_file(root.join("b/c")).unwrap();
    prune_into(
      &dir,
      Path::new(""),
      &desired,
      true,
      None,
      &mut pending,
    )
    .unwrap();
    apply_into(&dir, &desired, uid, gid, true, None, &mut pending)
      .unwrap();
    // a.txt (unchanged now), b/c and b/c/x.txt.
    assert_eq!(pending.written, 3);
    assert!(
      !pending.held_contents,
      "periphery's own refill counted as held contents"
    );
    assert!(!pending.fires(true));
    assert!(pending.fires(false));

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A file with contents that the prune found counts until the apply
  /// starts to write it ([SyncChanges::found_contents]). A write that
  /// stops with an error can make the file empty. After the prune, a
  /// user can put a symbolic link at the position of a file, and the
  /// apply rejects it. The mount is an rw mount, because the test
  /// puts the links in it.
  ///
  /// In the first pass, the file of the previous start has the same
  /// contents. The apply rejects the link of a new file before it
  /// gets to the directory of the file of the previous start: that
  /// file stays. In the subsequent pass, the link is at the position
  /// of the file of the previous start: no file with contents stays.
  #[test]
  fn found_contents_count_until_the_write_of_the_file() {
    let root = temp_root("found");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let link = |name: &str| {
      let _ = std::fs::remove_file(root.join(name));
      std::os::unix::fs::symlink(
        root.join("elsewhere"),
        root.join(name),
      )
      .unwrap();
    };
    let pass = |desired: &HashMap<PathBuf, RemoteNode>,
                planted: &str| {
      let mut pending = SyncChanges::default();
      prune_into(
        &dir,
        Path::new(""),
        desired,
        true,
        None,
        &mut pending,
      )
      .unwrap();
      link(planted);
      apply_into(&dir, desired, uid, gid, true, None, &mut pending)
        .unwrap_err();
      pending
    };
    // A previous start wrote d/a.txt, and stopped with no clear.
    std::fs::create_dir(root.join("d")).unwrap();
    std::fs::write(root.join("d/a.txt"), "a").unwrap();

    // Parents before children: the apply gets to b.txt before
    // d/a.txt.
    let pending = pass(
      &HashMap::from([
        (PathBuf::from("d"), remote(folder(), 2)),
        (PathBuf::from("d/a.txt"), remote(file(0o644, "a"), 3)),
        (PathBuf::from("b.txt"), remote(file(0o644, "b"), 4)),
      ]),
      "b.txt",
    );
    assert!(pending.found_contents());
    assert!(!pending.wrote_contents());
    assert_eq!(
      std::fs::read_to_string(root.join("d/a.txt")).unwrap(),
      "a"
    );

    std::fs::remove_file(root.join("b.txt")).unwrap();
    let pending = pass(
      &HashMap::from([
        (PathBuf::from("d"), remote(folder(), 2)),
        (PathBuf::from("d/a.txt"), remote(file(0o644, "new a"), 3)),
      ]),
      "d/a.txt",
    );
    assert!(!pending.found_contents());
    assert!(!pending.wrote_contents());

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A write can stop before it changes a file that the prune found.
  /// The file then keeps its contents, and it counts again
  /// ([SyncChanges::write_stopped]).
  ///
  /// Here, the file of the previous start has two names (a hard
  /// link). Because of this, it is not the file of the mount, and the
  /// apply replaces its name through a staging file. A directory with
  /// the name of the staging file stops the replace before it changes
  /// the file. The mount is an rw mount, because the test puts the
  /// link and the directory in it.
  #[test]
  fn a_found_file_counts_again_after_a_write_that_does_not_change_it()
  {
    let root = temp_root("found-kept");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // A previous start wrote d/a.txt, and stopped with no clear.
    std::fs::create_dir(root.join("d")).unwrap();
    std::fs::write(root.join("d/a.txt"), "a").unwrap();
    let desired = HashMap::from([
      (PathBuf::from("d"), remote(folder(), 2)),
      (PathBuf::from("d/a.txt"), remote(file(0o644, "new a"), 3)),
    ]);

    let mut pending = SyncChanges::default();
    prune_into(
      &dir,
      Path::new(""),
      &desired,
      true,
      None,
      &mut pending,
    )
    .unwrap();
    std::fs::hard_link(root.join("d/a.txt"), root.join("a.link"))
      .unwrap();
    std::fs::create_dir(root.join("d/.a.txt.cicada-sync")).unwrap();
    let err =
      apply_into(&dir, &desired, uid, gid, true, None, &mut pending)
        .unwrap_err();
    assert!(
      format!("{err:#}").contains("stale temp file"),
      "{err:#}"
    );
    assert_eq!(
      std::fs::read_to_string(root.join("d/a.txt")).unwrap(),
      "a"
    );
    assert!(pending.found_contents());
    assert!(!pending.wrote_contents());

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A directory removed in Cicada between a failed first attempt
  /// and its retry: the files below it the attempt refilled are
  /// periphery's own bytes, so pruning it does not count as the
  /// target having held contents. Files it never wrote still do.
  #[test]
  fn a_retry_pruning_a_directory_ignores_its_own_writes() {
    let root = temp_root("partial-dir");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // A cleared target (the shutdown truncated b/x.txt), with
    // something in the way of c/d/e.
    std::fs::create_dir(root.join("b")).unwrap();
    std::fs::write(root.join("b/x.txt"), "").unwrap();
    std::fs::create_dir_all(root.join("c/d")).unwrap();
    std::os::unix::fs::symlink(
      root.join("elsewhere"),
      root.join("c/d/e"),
    )
    .unwrap();
    let mut desired = HashMap::from([
      (PathBuf::from("b"), remote(folder(), 2)),
      (PathBuf::from("b/x.txt"), remote(file(0o644, "x"), 3)),
      (PathBuf::from("c"), remote(folder(), 4)),
      (PathBuf::from("c/d"), remote(folder(), 5)),
      (PathBuf::from("c/d/e"), remote(folder(), 6)),
    ]);

    let mut pending = SyncChanges::default();
    apply_into(&dir, &desired, uid, gid, true, None, &mut pending)
      .unwrap_err();
    // b/x.txt was refilled before the failure.
    assert_eq!(pending.written, 1);
    assert!(!pending.held_contents);

    // b is removed in Cicada before the retry.
    desired.remove(Path::new("b"));
    desired.remove(Path::new("b/x.txt"));
    prune_into(
      &dir,
      Path::new(""),
      &desired,
      true,
      None,
      &mut pending,
    )
    .unwrap();
    // b and the symlink in the way.
    assert_eq!(pending.removed, 2);
    assert!(!root.join("b").exists());
    assert!(
      !pending.held_contents,
      "periphery's own refill below a removed directory counted as held contents"
    );
    apply_into(&dir, &desired, uid, gid, true, None, &mut pending)
      .unwrap();
    assert!(!pending.fires(true));
    assert!(pending.fires(false));

    // A directory holding a file periphery never wrote.
    std::fs::create_dir(root.join("g")).unwrap();
    std::fs::write(root.join("g/h.txt"), "h").unwrap();
    prune_into(
      &dir,
      Path::new(""),
      &desired,
      true,
      None,
      &mut pending,
    )
    .unwrap();
    assert!(pending.held_contents);
    assert!(pending.fires(true));

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn symlinks_are_pruned_never_followed() {
    let root = temp_root("symlinks");
    let outside = root.join("outside");
    std::fs::create_dir_all(outside.join("dir")).unwrap();
    std::fs::write(outside.join("dir/secret"), "secret").unwrap();
    std::fs::write(outside.join("target"), "target").unwrap();
    let mount = root.join("mount");
    std::fs::create_dir(&mount).unwrap();
    let dir = Dir::open(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    let desired = HashMap::from([
      (PathBuf::from("config.yaml"), remote(file(0o600, "cfg"), 2)),
      (PathBuf::from("sub"), remote(folder(), 3)),
      (PathBuf::from("sub/nested.txt"), remote(file(0o644, "n"), 4)),
    ]);

    // Planted before prune: removed, targets untouched.
    std::os::unix::fs::symlink(
      outside.join("target"),
      mount.join("config.yaml"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
      outside.join("dir"),
      mount.join("sub"),
    )
    .unwrap();
    prune(&dir, Path::new(""), &desired, true, None).unwrap();
    assert!(mount.join("config.yaml").symlink_metadata().is_err());
    assert!(mount.join("sub").symlink_metadata().is_err());
    apply(&dir, &desired, uid, gid, true, None).unwrap();
    assert_eq!(
      std::fs::read(outside.join("target")).unwrap(),
      b"target"
    );
    assert_eq!(
      std::fs::read(outside.join("dir/secret")).unwrap(),
      b"secret"
    );
    assert!(!outside.join("dir/nested.txt").exists());
    assert_eq!(
      std::fs::read(mount.join("config.yaml")).unwrap(),
      b"cfg"
    );

    // Planted after prune (the race): apply refuses instead of
    // writing / chmodding through the link.
    std::fs::remove_file(mount.join("config.yaml")).unwrap();
    std::os::unix::fs::symlink(
      outside.join("target"),
      mount.join("config.yaml"),
    )
    .unwrap();
    let target_mode =
      outside.join("target").metadata().unwrap().mode();
    let err =
      apply(&dir, &desired, uid, gid, true, None).unwrap_err();
    assert!(format!("{err:#}").contains("symlink"), "{err:#}");
    assert_eq!(
      std::fs::read(outside.join("target")).unwrap(),
      b"target"
    );
    assert_eq!(
      outside.join("target").metadata().unwrap().mode(),
      target_mode
    );
    std::fs::remove_file(mount.join("config.yaml")).unwrap();
    std::fs::remove_dir_all(mount.join("sub")).unwrap();
    std::os::unix::fs::symlink(
      outside.join("dir"),
      mount.join("sub"),
    )
    .unwrap();
    let err =
      apply(&dir, &desired, uid, gid, true, None).unwrap_err();
    assert!(
      format!("{err:#}").contains("not a directory"),
      "{err:#}"
    );
    assert!(!outside.join("dir/nested.txt").exists());

    // The local scan never reads through a link either.
    std::fs::remove_file(mount.join("sub")).unwrap();
    std::os::unix::fs::symlink(
      outside.join("target"),
      mount.join("leak.txt"),
    )
    .unwrap();
    let local = scan_local(&dir, LIMIT).unwrap();
    assert!(!local.contains_key(&PathBuf::from("leak.txt")));

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The mount user's chain of directories far deeper than any
  /// configuration (see [MAX_DEPTH]), through
  /// the sync's walks on a mount thread's stack: the shutdown clear
  /// and the rw scan stop at the bound (nothing periphery writes
  /// lies deeper, nothing deeper is pushed), and prune removes the
  /// chain whatever its depth, at the top as well as below a tree
  /// as deep as the walks go. Below the bound itself, nothing is
  /// synced, and nothing pruned.
  #[test]
  fn deep_chains_are_cleared_scanned_and_pruned_safely() {
    use crate::tests::util::{deep_chain, on_mount_stack};
    let root = temp_root("deep-chain");
    deep_chain(&root, 10_000, b"x");
    let dir = Dir::open(&root).unwrap();
    let mount = root.clone();
    let dir = on_mount_stack(move || {
      truncate_files(&dir, &mount, &mut false).unwrap();
      let local = scan_local(&dir, LIMIT).unwrap();
      assert_eq!(local.len(), MAX_DEPTH);
      let pruned =
        prune(&dir, Path::new(""), &HashMap::new(), false, None)
          .unwrap();
      assert_eq!(pruned.removed, 1);
      assert!(dir.entries().unwrap().is_empty());
      dir
    });

    // Cicada's folders down to just above the bound, the chain
    // below them.
    deep_chain(&root, 10_000, b"x");
    let chain = |depth| std::iter::repeat_n("d", depth).collect();
    let desired = |levels| {
      (1..=levels)
        .map(|depth| (chain(depth), remote(folder(), depth as u64)))
        .collect::<HashMap<PathBuf, _>>()
    };
    let above = desired(MAX_DEPTH - 1);
    let dir = on_mount_stack(move || {
      let pruned =
        prune(&dir, Path::new(""), &above, false, None).unwrap();
      assert_eq!(pruned.removed, 1);
      dir
    });
    let bottom = dir.open_dir(&chain(MAX_DEPTH - 1)).unwrap();
    assert!(bottom.entries().unwrap().is_empty());

    // Down to the bound: what lies below it is left alone.
    dir.remove_all(OsStr::new("d")).unwrap();
    deep_chain(&root, 10_000, b"x");
    let all = desired(MAX_DEPTH);
    let dir = on_mount_stack(move || {
      let pruned =
        prune(&dir, Path::new(""), &all, false, None).unwrap();
      assert_eq!(pruned.removed, 0);
      dir
    });
    let below = dir.open_dir(&chain(MAX_DEPTH)).unwrap();
    assert_eq!(below.entries().unwrap(), [OsStr::new("d")]);
    dir.remove_all(OsStr::new("d")).unwrap();

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// Perm bits above 0o777 (setuid / setgid / sticky: FUSE mounts
  /// store them, Core takes any perm) are applied as they are, and
  /// read back the same way: an rw pass used to see them stripped,
  /// a local change, and push the stripped perm to Cicada.
  #[test]
  fn special_perm_bits_round_trip() {
    use super::super::{Node, plan::plan};
    let root = temp_root("special-perms");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let synced = HashMap::from([
      (PathBuf::from("tool"), remote(file(0o4755, "#!/bin/sh"), 2)),
      (PathBuf::from("drop"), remote(Node::folder(0o1777), 3)),
      (PathBuf::from("drop/x"), remote(file(0o644, "x"), 4)),
    ]);
    apply(&dir, &synced, uid, gid, true, None).unwrap();
    let local = scan_local(&dir, LIMIT).unwrap();
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("tool"), remote(file(0o4755, "#!/bin/sh"), 2)),
        (PathBuf::from("drop"), remote(Node::folder(0o1777), 3)),
        (PathBuf::from("drop/x"), remote(file(0o644, "x"), 4)),
      ]),
    };
    let ops = plan(&synced, &local, &remote);
    assert!(ops.is_empty(), "{ops:?}");
    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn clear_and_refill_keep_inodes() {
    let root = temp_root("clear");
    let dir = Dir::open(&root).unwrap();
    let desired = HashMap::from([
      (PathBuf::from("sub"), remote(folder(), 2)),
      (PathBuf::from("sub/a.txt"), remote(file(0o644, "aaa"), 3)),
      (PathBuf::from("b.txt"), remote(file(0o644, "bbb"), 4)),
    ]);
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    apply(&dir, &desired, uid, gid, true, None).unwrap();
    let sub_ino = ino(&root.join("sub"));
    let a_ino = ino(&root.join("sub/a.txt"));
    let b_ino = ino(&root.join("b.txt"));

    truncate_files(&dir, &root, &mut false).unwrap();
    assert!(root.join("sub").is_dir());
    assert_eq!(std::fs::read(root.join("sub/a.txt")).unwrap(), b"");
    assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"");

    // Next run: pull only, refills in place. The refill of a
    // cleared target is not a change the hooks fire for on a
    // mount's first sync (periphery restarted, the app did not
    // miss anything), while later it is.
    let mut refill =
      prune(&dir, Path::new(""), &desired, true, None).unwrap();
    refill
      .merge(apply(&dir, &desired, uid, gid, true, None).unwrap());
    assert_eq!(refill.written, 2);
    assert!(!refill.held_contents);
    assert!(!refill.fires(true));
    assert!(refill.fires(false));
    assert_eq!(
      std::fs::read(root.join("sub/a.txt")).unwrap(),
      b"aaa"
    );
    assert_eq!(ino(&root.join("sub")), sub_ino);
    assert_eq!(ino(&root.join("sub/a.txt")), a_ino);
    assert_eq!(ino(&root.join("b.txt")), b_ino);

    // Changed contents over held ones fire either way.
    let changed = HashMap::from([
      (PathBuf::from("sub"), remote(folder(), 2)),
      (PathBuf::from("sub/a.txt"), remote(file(0o644, "aaa2"), 3)),
      (PathBuf::from("b.txt"), remote(file(0o644, "bbb"), 4)),
    ]);
    let mut update =
      prune(&dir, Path::new(""), &changed, true, None).unwrap();
    update
      .merge(apply(&dir, &changed, uid, gid, true, None).unwrap());
    assert_eq!(update.written, 1);
    assert!(update.held_contents);
    assert!(update.fires(true));
    assert!(update.fires(false));

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// What a move interrupted between its two phases leaves behind
  /// (an error, or the process killed): a stale copy under a
  /// temporary name, never pushed. It used to stay forever in an rw
  /// mount (never in a scan, it passed as "appeared while
  /// syncing"), and a later move picking the same name failed on it
  /// every pass. It is pruned, and moves pick a free name.
  #[test]
  fn interrupted_moves_leave_nothing_behind() {
    let root = temp_root("move-leftovers");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let base = HashMap::from([
      (PathBuf::from("a"), remote(folder(), 2)),
      (PathBuf::from("a/x"), remote(file(0o644, "x"), 3)),
    ]);
    apply(&dir, &base, uid, gid, true, None).unwrap();
    std::fs::create_dir(root.join(".cicada-move-0")).unwrap();
    std::fs::write(root.join(".cicada-move-0/secret"), "s").unwrap();
    std::fs::write(root.join(".cicada-move-1"), "stale").unwrap();

    // a moved to b in Cicada: the move goes around the leftovers.
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("b"), remote(folder(), 2)),
        (PathBuf::from("b/x"), remote(file(0o644, "x"), 3)),
      ]),
    };
    let a_ino = ino(&root.join("a"));
    let mut moved = SyncChanges::default();
    apply_moves(&dir, &base, &remote, &mut moved).unwrap();
    // a, and a/x, a move of its own, carried along.
    assert_eq!(moved.moved, 2);
    assert_eq!(ino(&root.join("b")), a_ino);
    // The record has where each entry went.
    assert!(moved.moved_onto(Path::new("b/x")));
    assert!(!moved.moved_onto(Path::new("a/x")));

    // An rw pass with a scan (which never holds them) prunes them.
    let scanned = scan_local(&dir, LIMIT).unwrap();
    assert!(!scanned.keys().any(|rel| is_move_tmp(rel.as_os_str())));
    prune(
      &dir,
      Path::new(""),
      &remote.nodes,
      true,
      Some(&super::super::test_support::scan(&scanned)),
    )
    .unwrap();
    assert_eq!(dir.entries().unwrap(), [OsStr::new("b")]);

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn moves_in_cicada_rename_locally_keeping_inodes() {
    let root = temp_root("moves");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    // Last sync: dir/ with a child, plus x.txt, y.txt and swap/ pair.
    let base = HashMap::from([
      (PathBuf::from("dir"), remote(folder(), 2)),
      (
        PathBuf::from("dir/child.txt"),
        remote(file(0o644, "child"), 3),
      ),
      (PathBuf::from("x.txt"), remote(file(0o644, "x"), 4)),
      (PathBuf::from("one"), remote(folder(), 5)),
      (PathBuf::from("two"), remote(folder(), 6)),
      (PathBuf::from("stays.txt"), remote(file(0o644, "s"), 7)),
    ]);
    apply(&dir, &base, uid, gid, true, None).unwrap();
    let dir_ino = ino(&root.join("dir"));
    let child_ino = ino(&root.join("dir/child.txt"));
    let x_ino = ino(&root.join("x.txt"));
    let one_ino = ino(&root.join("one"));
    let two_ino = ino(&root.join("two"));

    // In Cicada since: dir -> renamed/dir (into a new folder),
    // x.txt -> renamed/dir/x.txt, one <-> two swapped.
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("renamed"), remote(folder(), 8)),
        (PathBuf::from("renamed/dir"), remote(folder(), 2)),
        (
          PathBuf::from("renamed/dir/child.txt"),
          remote(file(0o644, "child"), 3),
        ),
        (
          PathBuf::from("renamed/dir/x.txt"),
          remote(file(0o644, "x"), 4),
        ),
        (PathBuf::from("two"), remote(folder(), 5)),
        (PathBuf::from("one"), remote(folder(), 6)),
        (PathBuf::from("stays.txt"), remote(file(0o644, "s"), 7)),
      ]),
    };

    // dir, its child (a move of its own, carried along), x.txt,
    // one and two are renamed.
    let mut moved = SyncChanges::default();
    apply_moves(&dir, &base, &remote, &mut moved).unwrap();
    assert_eq!(moved.moved, 5);
    prune(&dir, Path::new(""), &remote.nodes, true, None).unwrap();
    apply(&dir, &remote.nodes, uid, gid, true, None).unwrap();

    assert!(!root.join("dir").exists());
    assert!(!root.join("x.txt").exists());
    assert_eq!(ino(&root.join("renamed/dir")), dir_ino);
    assert_eq!(ino(&root.join("renamed/dir/child.txt")), child_ino);
    assert_eq!(ino(&root.join("renamed/dir/x.txt")), x_ino);
    assert_eq!(ino(&root.join("two")), one_ino);
    assert_eq!(ino(&root.join("one")), two_ino);
    assert_eq!(
      std::fs::read(root.join("renamed/dir/child.txt")).unwrap(),
      b"child"
    );
    assert!(
      std::fs::read_dir(&root)
        .unwrap()
        .all(|e| { !is_move_tmp(&e.unwrap().file_name()) })
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// What a mount delivers without perms in Cicada is its owner's
  /// alone: the mount directory and folders `0700`, files `0600`,
  /// write bits off on a read-only mount, so other local users read
  /// nothing. A perm set in Cicada still applies to its own node,
  /// behind the owner-only mount directory.
  #[test]
  fn mounts_are_private_by_default() {
    use super::super::{Node, fetch::node_mode};
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let tree = HashMap::from([
      (
        PathBuf::from("conf.d"),
        remote(Node::folder(node_mode(NodeKind::Folder, None)), 2),
      ),
      (
        PathBuf::from("conf.d/secret.yaml"),
        remote(
          Node::file(
            node_mode(NodeKind::File, None),
            b"a: 1".to_vec(),
          ),
          3,
        ),
      ),
      (
        PathBuf::from("public.yaml"),
        remote(
          Node::file(
            node_mode(NodeKind::File, Some(0o644)),
            b"b".to_vec(),
          ),
          4,
        ),
      ),
    ]);
    for (rw, folder, file, public) in
      [(true, 0o700, 0o600, 0o644), (false, 0o500, 0o400, 0o444)]
    {
      let root = temp_root(&format!("private-{rw}"));
      let dir = Dir::open(&root).unwrap();
      let mode = |rel: &str| {
        root.join(rel).metadata().unwrap().mode() & 0o7777
      };
      apply(&dir, &tree, uid, gid, rw, None).unwrap();
      assert_eq!(mode(""), folder, "mount directory, rw={rw}");
      assert_eq!(mode("conf.d"), folder, "folder, rw={rw}");
      assert_eq!(mode("conf.d/secret.yaml"), file, "file, rw={rw}");
      assert_eq!(mode("public.yaml"), public, "perm, rw={rw}");
      // Cleanup through an rw pass, which opens the tree back up.
      apply(&dir, &tree, uid, gid, true, None).unwrap();
      std::fs::remove_dir_all(&root).unwrap();
    }
  }

  /// An ro mount synced by an unprivileged periphery (the test
  /// user): the read-only modes it asserts must not lock it out of
  /// its own tree, and must be back in place after every step. Root
  /// ignores modes, so as root this exercises only the modes
  /// themselves — the assertions hold either way.
  #[test]
  fn read_only_mount_syncs_unprivileged() {
    let root = temp_root("read-only");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let read = |rel: &str| std::fs::read(root.join(rel)).unwrap();
    let mode =
      |rel: &str| root.join(rel).metadata().unwrap().mode() & 0o777;
    let ctime = |rel: &str| {
      let m = root.join(rel).metadata().unwrap();
      (m.ctime(), m.ctime_nsec())
    };

    let v1 = HashMap::from([
      (PathBuf::from("config.yaml"), remote(file(0o644, "a: 1"), 2)),
      (PathBuf::from("conf.d"), remote(folder(), 3)),
      (
        PathBuf::from("conf.d/extra.yaml"),
        remote(file(0o600, "b: 1"), 4),
      ),
    ]);
    prune(&dir, Path::new(""), &v1, false, None).unwrap();
    apply(&dir, &v1, uid, gid, false, None).unwrap();
    assert_eq!(read("config.yaml"), b"a: 1");
    assert_eq!(read("conf.d/extra.yaml"), b"b: 1");
    assert_eq!(mode(""), 0o500);
    assert_eq!(mode("conf.d"), 0o555);
    assert_eq!(mode("config.yaml"), 0o444);
    assert_eq!(mode("conf.d/extra.yaml"), 0o400);
    let config_ino = ino(&root.join("config.yaml"));
    let conf_d_ino = ino(&root.join("conf.d"));

    // An in-sync pass touches nothing: no mode is lifted just to
    // look (chmod fires IN_ATTRIB for the rw watcher's sake, see
    // set_owner_perm), which the unchanged inode ctimes prove.
    let before = (ctime(""), ctime("conf.d"), ctime("config.yaml"));
    prune(&dir, Path::new(""), &v1, false, None).unwrap();
    apply(&dir, &v1, uid, gid, false, None).unwrap();
    assert_eq!(
      (ctime(""), ctime("conf.d"), ctime("config.yaml")),
      before
    );

    // Changes land through the read-only tree: a rewrite in place
    // (same inode), a removal, a new file — modes back after.
    let v2 = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (
          PathBuf::from("config.yaml"),
          remote(file(0o644, "a: 2"), 2),
        ),
        (PathBuf::from("conf.d"), remote(folder(), 3)),
        (
          PathBuf::from("conf.d/other.yaml"),
          remote(file(0o644, "c: 1"), 5),
        ),
      ]),
    };
    prune(&dir, Path::new(""), &v2.nodes, false, None).unwrap();
    apply(&dir, &v2.nodes, uid, gid, false, None).unwrap();
    assert_eq!(read("config.yaml"), b"a: 2");
    assert_eq!(ino(&root.join("config.yaml")), config_ino);
    assert_eq!(ino(&root.join("conf.d")), conf_d_ino);
    assert!(!root.join("conf.d/extra.yaml").exists());
    assert_eq!(read("conf.d/other.yaml"), b"c: 1");
    assert_eq!(mode(""), 0o500);
    assert_eq!(mode("conf.d"), 0o555);
    assert_eq!(mode("config.yaml"), 0o444);
    assert_eq!(mode("conf.d/other.yaml"), 0o444);

    // A failed apply puts the modes back too: the root is lifted
    // for `new-dir` (depth 1, so first), then the file where a
    // folder is expected (depth 2) is refused.
    let mut broken = HashMap::from([
      (PathBuf::from("new-dir"), remote(folder(), 6)),
      (PathBuf::from("conf.d/other.yaml"), remote(folder(), 7)),
    ]);
    broken.extend(
      v2.nodes
        .iter()
        .filter(|(rel, _)| rel.as_os_str() != "conf.d/other.yaml")
        .map(|(rel, r)| {
          (rel.clone(), remote(r.node.clone(), r.inode))
        }),
    );
    let err =
      apply(&dir, &broken, uid, gid, false, None).unwrap_err();
    assert!(
      format!("{err:#}").contains("not a directory"),
      "{err:#}"
    );
    assert!(root.join("new-dir").is_dir());
    assert_eq!(mode(""), 0o500);
    assert_eq!(mode("new-dir"), 0o555);

    // The clear=false sync state and the shutdown clear go
    // through the read-only tree as well.
    save_base(&dir, &base_file_name(None), &Remote::Tree(v2))
      .unwrap();
    assert!(root.join(".cicada-base").is_file());
    assert_eq!(mode(""), 0o500);
    truncate_files(&dir, &root, &mut false).unwrap();
    assert_eq!(read("config.yaml"), b"");
    assert_eq!(read("conf.d/other.yaml"), b"");
    assert_eq!(ino(&root.join("config.yaml")), config_ino);
    assert_eq!(mode(""), 0o500);
    assert_eq!(mode("config.yaml"), 0o444);

    // Cleanup: an rw pass (pruning the read-only `new-dir` and
    // `conf.d/other.yaml`) opens everything back up.
    prune(&dir, Path::new(""), &v1, true, None).unwrap();
    apply(&dir, &v1, uid, gid, true, None).unwrap();
    assert!(!root.join("new-dir").exists());
    assert_eq!(mode(""), 0o700);
    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn single_file_target_syncs_in_place_and_pushes_edits() {
    let root = temp_root("file");
    let target = root.join("config.yaml");
    let mut options = options(target.clone());
    options.remote_path = Some(PathBuf::from("config.yaml"));
    let reached = file_target(&target);
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    // Created atomically, then updated in place.
    let v1 = remote(file(0o600, "a: 1"), 9);
    apply_file(&options, &reached, &v1, uid, gid).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"a: 1");
    assert_eq!(
      target.metadata().unwrap().permissions().mode() & 0o777,
      0o600
    );
    let first_ino = ino(&target);
    let v2 = remote(file(0o600, "a: 2"), 9);
    apply_file(&options, &reached, &v2, uid, gid).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"a: 2");
    assert_eq!(ino(&target), first_ino);

    // Shutdown clear keeps the inode, refill restores it.
    truncate_files(&reached.parent, &root, &mut false).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"");
    apply_file(&options, &reached, &v2, uid, gid).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"a: 2");
    assert_eq!(ino(&target), first_ino);

    // A local edit against an unchanged remote is pushed.
    std::fs::write(&target, "a: 3").unwrap();
    let local =
      scan_local_file(&reached.parent, &reached.name, LIMIT).unwrap();
    let ops = plan_file(&v2, local.as_ref(), &v2);
    assert!(matches!(
      ops.as_slice(),
      [Op::UpdateData { digest, .. }]
        if *digest == super::super::digest(b"a: 3")
    ));

    // Changed on both sides: Cicada wins, nothing pushed.
    let v3 = remote(file(0o600, "a: remote"), 9);
    assert!(plan_file(&v2, local.as_ref(), &v3).is_empty());

    // No local file: nothing to push (apply recreates it).
    std::fs::remove_file(&target).unwrap();
    assert!(plan_file(&v2, None, &v2).is_empty());

    std::fs::remove_dir_all(&root).unwrap();
  }
}
