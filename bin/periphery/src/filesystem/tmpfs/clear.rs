use std::{ffi::OsStr, path::Path};

use crate::{
  config::periphery_config,
  filesystem::{
    owned,
    safe::{Dir, Kind, truncate_file},
    target::{Target, missing, on_tmpfs, truncate_files},
  },
};

/// Empties every file inside the tmpfs, leaving the mount, the folder
/// tree and the files themselves in place. The tmpfs lifecycle is
/// intentionally independent of this process (it may be bind mounted
/// into containers, as may its sub folders and files), so shutdown
/// only takes the synced contents and secrets out of RAM without
/// destroying any inode a container mount may be pinned to. The next
/// run refills the files in place.
///
/// The target is reached the way a sync pass reaches it (see
/// [crate::filesystem::target]), so the clear truncates nothing a
/// symlink on the way points at. Does nothing if it is not on a
/// tmpfs: nothing was ever written there, and a regular directory
/// must not be emptied.
///
/// Returns whether a file it emptied held contents. A target which
/// held none (never reached, never filled, or cleared before) is
/// as it was.
#[instrument("TmpfsClear", skip_all, fields(mountpoint = ?mountpoint))]
pub fn clear(mountpoint: &Path) -> bool {
  clear_below(mountpoint, &periphery_config().default_mount_root)
}

/// Tells if a previous start of Periphery made the target at
/// `mountpoint`: the target is there, and it is the target of its
/// mount ([ours]).
///
/// A mount of a filesystem knows the kind of its target only after a
/// fetch, and it sets up the target at that time. With this
/// function, the mount knows before its first fetch that a stop must
/// clear the target. Cicada possibly gives no response in this start.
pub(crate) fn left_by_a_previous_start(mountpoint: &Path) -> bool {
  left_below(mountpoint, &periphery_config().default_mount_root)
}

/// [left_by_a_previous_start], with the mount root `root`.
fn left_below(mountpoint: &Path, root: &Path) -> bool {
  Target::resolve(mountpoint, root).is_ok_and(|target| {
    target.kind().is_ok_and(|kind| kind.is_some()) && ours(&target)
  })
}

/// Gets the cause for which a clear does not change the target at
/// `mountpoint`. The target is not in the mount root, it is not the
/// target of its mount ([ours]), and it has contents. The result is
/// `None` for a target that a clear can change, and for a target
/// with no contents.
pub(super) fn kept(mountpoint: &Path) -> Option<String> {
  kept_below(mountpoint, &periphery_config().default_mount_root)
}

/// [kept], with the mount root `root`.
fn kept_below(mountpoint: &Path, root: &Path) -> Option<String> {
  let target = Target::resolve(mountpoint, root).ok()?;
  if ours(&target) {
    return None;
  }
  // A target that cannot be read is not changed.
  let held = match target.kind().ok()?? {
    Kind::Dir => {
      let dir = target.open_dir().ok()?;
      dir.entries().map_or(true, |entries| {
        entries
          .iter()
          .any(|name| dir.holds_contents(name).unwrap_or(true))
      })
    }
    Kind::File => {
      std::fs::metadata(mountpoint).is_ok_and(|file| file.len() > 0)
    }
    Kind::Other => false,
  };
  held.then(|| {
    format!(
      "[TMPFS] Not clearing {mountpoint:?} | it is outside the mount root and has contents that no sync of this start wrote, and no record of a previous start is beside it: the contents are possibly not the mount's own | if a previous start of Periphery left them, remove them"
    )
  })
}

/// Tells if the target is the target of its mount, for a clear. This
/// is so when the record of ownership tells it ([owned::own]), or
/// when the sync state of a previous start is there. The sync state
/// of a directory is in the directory. The sync state of a file is
/// adjacent to the file.
fn ours(target: &Target) -> bool {
  if owned::own(target) {
    return true;
  }
  match target.kind() {
    Ok(Some(Kind::Dir)) => target.open_dir().is_ok_and(|dir| {
      super::sync::has_base(&dir, &super::sync::base_file_name(None))
    }),
    Ok(Some(Kind::File)) => super::sync::has_base(
      &target.parent,
      &super::sync::base_file_name(Some(&target.name)),
    ),
    _ => false,
  }
}

/// [clear] of a mountpoint, `root` the mount root.
fn clear_below(mountpoint: &Path, root: &Path) -> bool {
  let target = match Target::resolve(mountpoint, root) {
    Ok(target) => target,
    // No sync ever reached the target (a mount Core refused from
    // its start): nothing was written there.
    Err(e) if missing(&e) => {
      debug!("[TMPFS] Nothing to clear at {mountpoint:?}");
      return false;
    }
    Err(e) => {
      warn!(
        "[TMPFS] Failed to reach {mountpoint:?}, not clearing | {e:#}"
      );
      return false;
    }
  };
  // No sync of this start wrote the target, and no record of a
  // previous start names it: what is there is possibly not the
  // mount's.
  if !ours(&target) {
    match kept_below(mountpoint, root) {
      Some(why) => warn!("{why}"),
      None => debug!(
        "[TMPFS] Nothing of this start to clear at {mountpoint:?}"
      ),
    }
    return false;
  }
  let mut held = false;
  match target.kind() {
    Ok(Some(Kind::Dir)) => match target.open_dir() {
      Ok(dir) => {
        if clears(&dir, mountpoint)
          && remove_base(&dir, &super::sync::base_file_name(None))
          && let Err(e) = truncate_files(&dir, mountpoint, &mut held)
        {
          error!("[TMPFS] Failed to clear {mountpoint:?} | {e:#}");
        }
      }
      Err(e) => {
        error!(
          "[TMPFS] Failed to open {mountpoint:?}, not clearing | {e}"
        )
      }
    },
    Ok(Some(Kind::File)) => {
      let base = super::sync::base_file_name(Some(&target.name));
      if clears(&target.parent, mountpoint)
        && remove_base(&target.parent, &base)
      {
        match truncate_file(&target.parent, &target.name) {
          Ok(was_held) => held = was_held,
          Err(e) => {
            error!("[TMPFS] Failed to clear {mountpoint:?} | {e:#}")
          }
        }
      }
    }
    // Nothing a sync writes.
    Ok(Some(Kind::Other) | None) => {
      debug!("[TMPFS] Nothing to clear at {mountpoint:?}")
    }
    Err(e) => error!(
      "[TMPFS] Failed to read metadata of {mountpoint:?}, not clearing | {e}"
    ),
  }
  held
}

/// Whether the target in (or at) `dir` is cleared: only on a
/// tmpfs, see [clear].
fn clears(dir: &Dir, mountpoint: &Path) -> bool {
  match on_tmpfs(dir.as_file()) {
    Ok(true) => {
      info!("[TMPFS] Clearing contents of {mountpoint:?}");
      true
    }
    Ok(false) => {
      debug!(
        "[TMPFS] {mountpoint:?} is not on a tmpfs, nothing to clear"
      );
      false
    }
    Err(e) => {
      warn!(
        "[TMPFS] Failed to check whether {mountpoint:?} is on a tmpfs, not clearing | {e}"
      );
      false
    }
  }
}

/// Removes the persisted sync state `name` from `dir`, which must
/// go before the contents: a base describing files which are then
/// truncated would make the next start push the empty files to
/// Cicada as local edits. False (the clear stops) when it could
/// not be removed.
fn remove_base(dir: &Dir, name: &OsStr) -> bool {
  match dir.unlink(name) {
    Ok(()) => true,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
    Err(e) => {
      error!(
        "[TMPFS] Failed to remove sync state {name:?}, not clearing | {e}"
      );
      false
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A target no sync ever reached holds nothing to clear: a mount
  /// Core refused from its start is cleared before its directory was
  /// ever made (the target is only made once its source is known).
  /// The clear leaves it at that, and makes nothing on the way. A
  /// file in the way is another matter, and no missing directory.
  #[test]
  fn a_target_never_reached_holds_nothing_to_clear() {
    let base = crate::tests::util::temp_root("clear-never-reached");
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let target = root.join("conf/certs");
    let e = Target::resolve(&target, &root).err().unwrap();
    assert!(missing(&e), "{e:#}");
    assert!(!clear_below(&target, &root), "nothing was emptied");
    assert!(!root.join("conf").exists());

    std::fs::write(root.join("file"), "kept").unwrap();
    let e = Target::resolve(&root.join("file/certs"), &root)
      .err()
      .unwrap();
    assert!(!missing(&e), "{e:#}");
    assert!(!clear_below(&root.join("file/certs"), &root));
    assert_eq!(std::fs::read(root.join("file")).unwrap(), b"kept");

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// The clear says whether a file it emptied held contents, which a
  /// revocation clear tells the change hooks (see
  /// [crate::mount::Revocation]): a directory target and a single
  /// file target alike. A target whose files are empty (cleared
  /// before, by the shutdown or by a refusal, or never filled) loses
  /// nothing, and neither does its sync state, which is no contents
  /// of the mount.
  #[test]
  fn the_clear_says_whether_it_emptied_contents() {
    let base = crate::tests::util::temp_root("clear-held");
    let root = base.join("root");
    std::fs::create_dir_all(root.join("tree/sub")).unwrap();
    // The clear only touches a tmpfs.
    if !super::on_tmpfs(Dir::open(&root).unwrap().as_file()).unwrap()
    {
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let tree = root.join("tree");
    let single = root.join("single.pem");
    std::fs::write(tree.join("sub/empty"), "").unwrap();
    std::fs::write(tree.join(".cicada-base"), "{}").unwrap();
    std::fs::write(&single, "").unwrap();
    assert!(!clear_below(&tree, &root), "empty files, a sync state");
    assert!(!tree.join(".cicada-base").exists());
    assert!(!clear_below(&single, &root), "an empty file");

    std::fs::write(tree.join("sub/file"), "synced").unwrap();
    std::fs::write(&single, "synced").unwrap();
    assert!(clear_below(&tree, &root));
    assert!(clear_below(&single, &root));
    assert_eq!(std::fs::read(tree.join("sub/file")).unwrap(), b"");
    assert_eq!(std::fs::read(&single).unwrap(), b"");
    // Cleared: nothing more to empty.
    assert!(!clear_below(&tree, &root));
    assert!(!clear_below(&single, &root));

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// A previous start made the target if the target is there and it
  /// is the target of its mount. This is so in the mount root, with
  /// the record, and with the sync state. A target that is not there
  /// is not such a target, and the directory of a different
  /// application is not one.
  #[test]
  fn a_target_of_a_previous_start_is_known_before_a_fetch() {
    let base = crate::tests::util::temp_root("clear-previous");
    let root = base.join("root");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("leaf.pem"), "").unwrap();

    // In the mount root: a directory, a file, and nothing.
    assert!(left_below(&root.join("app"), &root));
    assert!(left_below(&root.join("leaf.pem"), &root));
    assert!(!left_below(&root.join("missing"), &root));

    // Not in the mount root: the directory of something else.
    let site = base.join("run/site");
    std::fs::create_dir_all(&site).unwrap();
    assert!(!left_below(&site, &root));
    assert!(!left_below(&base.join("run/missing"), &root));
    // With the record of a previous start.
    let target = || Target::resolve(&site, &root).unwrap();
    owned::adopt(&target());
    owned::restarted(&target());
    assert!(left_below(&site, &root));
    // With the sync state of a previous start, and no record.
    let synced = base.join("run/synced");
    std::fs::create_dir_all(&synced).unwrap();
    std::fs::write(synced.join(".cicada-base"), "{}").unwrap();
    assert!(left_below(&synced, &root));
    // A folder with the name of the sync state is not the sync
    // state.
    let folder = base.join("run/folder");
    std::fs::create_dir_all(folder.join(".cicada-base")).unwrap();
    assert!(!left_below(&folder, &root));

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A clear does not change a target that is not in the mount root
  /// and that is not the target of its mount. Such a target is a
  /// directory of a different application on a tmpfs, or a file that
  /// the operator made. The record of ownership makes the target the
  /// mount's own. The sync state of a previous start has the same
  /// effect.
  #[test]
  fn a_clear_keeps_a_target_that_is_not_the_mounts_own() {
    let base = crate::tests::util::temp_root("clear-not-own");
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    // The clear only touches a tmpfs.
    if !super::on_tmpfs(Dir::open(&root).unwrap().as_file()).unwrap()
    {
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let tree = base.join("run/nginx");
    let single = base.join("run/app.pem");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("sub/nginx.pid"), "4242").unwrap();
    std::fs::write(&single, "by hand").unwrap();
    let read = |path: &Path| std::fs::read_to_string(path).unwrap();

    for target in [&tree, &single] {
      let why = kept_below(target, &root).unwrap();
      assert!(
        why.contains("Not clearing")
          && why.contains("that no sync of this start wrote"),
        "{why}"
      );
      assert!(!clear_below(target, &root));
    }
    assert_eq!(read(&tree.join("sub/nginx.pid")), "4242");
    assert_eq!(read(&single), "by hand");

    // The sync state of a previous start: in the directory, and
    // beside the file.
    std::fs::write(tree.join(".cicada-base"), "{}").unwrap();
    std::fs::write(base.join("run/.app.pem.cicada-base"), "{}")
      .unwrap();
    for target in [&tree, &single] {
      assert!(kept_below(target, &root).is_none());
      assert!(clear_below(target, &root));
    }
    assert_eq!(read(&tree.join("sub/nginx.pid")), "");
    assert_eq!(read(&single), "");

    // The record of ownership.
    std::fs::write(tree.join("sub/nginx.pid"), "4242").unwrap();
    std::fs::write(&single, "by hand").unwrap();
    for target in [&tree, &single] {
      assert!(kept_below(target, &root).is_some());
      owned::adopt(&Target::resolve(target, &root).unwrap());
      assert!(kept_below(target, &root).is_none());
      assert!(clear_below(target, &root));
    }
    assert_eq!(read(&tree.join("sub/nginx.pid")), "");
    assert_eq!(read(&single), "");

    // A target with no contents has nothing to keep, and the clear
    // changes nothing there: also no socket of a different
    // application.
    let empty = base.join("run/empty");
    std::fs::create_dir_all(&empty).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", empty.join("link"))
      .unwrap();
    assert!(kept_below(&empty, &root).is_none());
    assert!(!clear_below(&empty, &root));
    assert!(empty.join("link").symlink_metadata().is_ok());

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// The shutdown clear reaches its target the way a sync does: a
  /// symlink below the root, on the way or at the target, is never
  /// followed, so nothing outside the mount is truncated. The
  /// target itself is cleared, its sync state first.
  #[test]
  fn the_clear_never_follows_a_symlink_below_the_root() {
    let base = crate::tests::util::temp_root("clear-symlinks");
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(root.join("real/sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret"), "secret").unwrap();
    std::fs::write(root.join("real/sub/file"), "synced").unwrap();
    std::fs::write(root.join("real/.cicada-base"), "{}").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

    // On the way, and at the target.
    clear_below(&root.join("link/conf"), &root);
    clear_below(&root.join("link"), &root);
    assert_eq!(
      std::fs::read(outside.join("secret")).unwrap(),
      b"secret"
    );

    let on_tmpfs =
      super::on_tmpfs(Dir::open(&root).unwrap().as_file()).unwrap();
    let held = clear_below(&root.join("real"), &root);
    assert_eq!(held, on_tmpfs, "emptied only on a tmpfs");
    if on_tmpfs {
      assert_eq!(
        std::fs::read(root.join("real/sub/file")).unwrap(),
        b""
      );
      assert!(!root.join("real/.cicada-base").exists());
    }

    std::fs::remove_dir_all(&base).unwrap();
  }
}
