use std::{ffi::OsStr, path::Path};

use crate::{
  config::periphery_config,
  filesystem::{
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
