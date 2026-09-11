use std::path::Path;

use anyhow::Context as _;

use super::sync::{Dir, truncate_file};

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
/// the tree is never followed out of it.
pub fn truncate_files(dir: &Path) -> anyhow::Result<()> {
  let root = Dir::open(dir)
    .with_context(|| format!("Failed to open directory {dir:?}"))?;
  truncate_all(&root, dir)
}

fn truncate_all(dir: &Dir, desc: &Path) -> anyhow::Result<()> {
  use super::sync::Kind;
  let entries = dir
    .entries()
    .with_context(|| format!("Failed to read directory {desc:?}"))?;
  // Unprivileged, unlinking from a read-only directory (an ro
  // mount) needs its write bit: lifted on the first removal, put
  // back at the end.
  let mut hold = None;
  for name in entries {
    let path = desc.join(&name);
    match dir.kind(&name) {
      Ok(Kind::Dir) => {
        let child = dir
          .open_dir(Path::new(&name))
          .with_context(|| format!("Failed to open {path:?}"))?;
        truncate_all(&child, &path)?;
      }
      Ok(Kind::File) => truncate_file(dir, &name)
        .with_context(|| format!("Failed to truncate {path:?}"))?,
      Ok(Kind::Other) => {
        if hold.is_none() {
          hold = Some(dir.hold_writable().with_context(|| {
            format!("Failed to make {desc:?} writable")
          })?);
        }
        dir
          .unlink(&name)
          .with_context(|| format!("Failed to remove {path:?}"))?
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(e).with_context(|| {
          format!("Failed to read metadata of {path:?}")
        });
      }
    }
  }
  if let Some(hold) = hold {
    hold.release().with_context(|| {
      format!("Failed to put back the mode of {desc:?}")
    })?;
  }
  Ok(())
}
