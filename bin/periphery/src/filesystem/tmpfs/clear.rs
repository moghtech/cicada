use std::path::Path;

use anyhow::Context as _;

use crate::filesystem::safe::{Dir, MAX_DEPTH, truncate_file};

/// Empties every file inside the tmpfs, leaving the mount, the folder
/// tree and the files themselves in place. The tmpfs lifecycle is
/// intentionally independent of this process (it may be bind mounted
/// into containers, as may its sub folders and files), so shutdown
/// only takes the synced contents and secrets out of RAM without
/// destroying any inode a container mount may be pinned to. The next
/// run refills the files in place.
///
/// Does nothing if the path is not on a tmpfs: nothing was ever
/// written there, and a regular directory must not be emptied.
#[instrument("TmpfsClear", skip_all, fields(mountpoint = ?mountpoint))]
pub fn clear(mountpoint: &Path) {
  match super::is_on_tmpfs(mountpoint) {
    Ok(true) => {}
    Ok(false) => {
      debug!(
        "[TMPFS] {mountpoint:?} is not on a tmpfs, nothing to clear"
      );
      return;
    }
    Err(e) => {
      warn!(
        "[TMPFS] Failed to check whether {mountpoint:?} is on a tmpfs, not clearing | {e:#}"
      );
      return;
    }
  }

  info!("[TMPFS] Clearing contents of {mountpoint:?}");

  // The persisted sync state must go before the contents: a base
  // describing files which are then truncated would make the next
  // start push the empty files to Cicada as local edits.
  if let Some(base) = super::sync::base_file_path(mountpoint)
    && let Err(e) = std::fs::remove_file(&base)
    && e.kind() != std::io::ErrorKind::NotFound
  {
    error!(
      "[TMPFS] Failed to remove sync state {base:?}, not clearing | {e}"
    );
    return;
  }

  let result = match mountpoint.symlink_metadata() {
    Ok(metadata) if metadata.is_file() => truncate_target(mountpoint),
    Ok(metadata) if metadata.is_dir() => truncate_files(mountpoint),
    Ok(_) => Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(e).with_context(|| {
      format!("Failed to read metadata of {mountpoint:?}")
    }),
  };
  if let Err(e) = result {
    error!("[TMPFS] Failed to clear {mountpoint:?} | {e:#}");
  }
}

/// Truncates the single file at `path` to zero length, keeping its
/// inode. Never follows a symlink at the name.
pub(crate) fn truncate_target(path: &Path) -> anyhow::Result<()> {
  let (dir, name) = Dir::of_target(path)?;
  truncate_file(&dir, name)
}

/// Truncates every regular file under `dir` to zero length, recursing
/// into folders. Symlinks and special files are removed, they cannot
/// hold synced contents and are not preserved by sync anyway. The
/// walk goes through directory descriptors, so a symlink planted in
/// the tree is never followed out of it, and stops at [MAX_DEPTH]:
/// nothing is synced deeper.
///
/// Best effort: an entry that fails is warned about and the walk
/// goes on, so every other file is still cleared (one gone by then
/// needs no clearing); the failures make the error.
pub fn truncate_files(dir: &Path) -> anyhow::Result<()> {
  let root = Dir::open(dir)
    .with_context(|| format!("Failed to open directory {dir:?}"))?;
  match truncate_all(&root, dir, 1) {
    0 => Ok(()),
    failed => Err(anyhow::anyhow!(
      "{failed} entries could not be cleared (see the warnings above)"
    )),
  }
}

/// [truncate_files] of `dir`, whose entries are `depth` levels
/// below the walk's start (described as `desc`). Returns how many
/// entries failed, each warned about.
fn truncate_all(dir: &Dir, desc: &Path, depth: usize) -> usize {
  use crate::filesystem::safe::Kind;
  let entries = match dir.entries() {
    Ok(entries) => entries,
    Err(e) => {
      warn!("[TMPFS] Failed to read directory {desc:?} | {e}");
      return 1;
    }
  };
  let mut failed = 0;
  // Unprivileged, unlinking from a read-only directory (an ro
  // mount) needs its write bit: lifted on the first removal, put
  // back at the end.
  let mut hold = None;
  for name in entries {
    let path = desc.join(&name);
    let result = match dir.kind(&name) {
      Ok(Kind::Dir) if depth >= MAX_DEPTH => {
        warn!(
          "[TMPFS] Not clearing below {path:?}: nested deeper than {MAX_DEPTH} directories, where nothing is synced"
        );
        Ok(())
      }
      Ok(Kind::Dir) => match dir.open_dir(Path::new(&name)) {
        Ok(child) => {
          failed += truncate_all(&child, &path, depth + 1);
          Ok(())
        }
        Err(e) => Err(anyhow::Error::from(e)),
      },
      Ok(Kind::File) => truncate_file(dir, &name),
      Ok(Kind::Other) => {
        if hold.is_none() {
          hold = dir.hold_writable().map(Some).unwrap_or_else(|e| {
            warn!("[TMPFS] Failed to make {desc:?} writable | {e}");
            None
          });
        }
        dir.unlink(&name).map_err(Into::into)
      }
      Err(e) => Err(e.into()),
    };
    match result {
      Ok(()) => {}
      // Gone since the listing: nothing left to clear.
      Err(e)
        if e.downcast_ref::<std::io::Error>().is_some_and(|e| {
          e.kind() == std::io::ErrorKind::NotFound
        }) => {}
      Err(e) => {
        warn!("[TMPFS] Failed to clear {path:?} | {e:#}");
        failed += 1;
      }
    }
  }
  if let Some(hold) = hold
    && let Err(e) = hold.release()
  {
    warn!("[TMPFS] Failed to put back the mode of {desc:?} | {e}");
    failed += 1;
  }
  failed
}

#[cfg(test)]
mod tests {
  use std::os::unix::fs::PermissionsExt as _;

  use super::*;

  /// One entry failing (here a directory the walk cannot open)
  /// used to stop the whole shutdown clear, leaving every file the
  /// walk had not reached yet with its contents in RAM. Each
  /// failure is reported, and the walk goes on.
  #[test]
  fn clearing_goes_on_past_failing_entries() {
    // Root opens a directory whatever its mode.
    if unsafe { libc::geteuid() } == 0 {
      return;
    }
    let root = crate::test_util::temp_root("clear-partial");
    std::fs::create_dir(root.join("sub")).unwrap();
    // Around the failing directory in any listing order.
    std::fs::write(root.join("sub/before.txt"), "secret").unwrap();
    std::fs::create_dir(root.join("sub/locked")).unwrap();
    std::fs::write(root.join("sub/locked/inner.txt"), "secret")
      .unwrap();
    std::fs::write(root.join("sub/after.txt"), "secret").unwrap();
    std::fs::write(root.join("top.txt"), "secret").unwrap();
    let mode = |path: &str, mode| {
      std::fs::set_permissions(
        root.join(path),
        std::fs::Permissions::from_mode(mode),
      )
      .unwrap()
    };
    mode("sub/locked", 0o000);

    let e = truncate_files(&root).unwrap_err();
    assert!(
      format!("{e:#}").contains("could not be cleared"),
      "{e:#}"
    );
    for file in ["sub/before.txt", "sub/after.txt", "top.txt"] {
      assert_eq!(
        std::fs::read(root.join(file)).unwrap(),
        b"",
        "{file}"
      );
    }

    mode("sub/locked", 0o755);
    std::fs::remove_dir_all(&root).unwrap();
  }
}
