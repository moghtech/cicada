use std::path::Path;

use anyhow::Context as _;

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
    Ok(metadata) if metadata.is_file() => truncate_file(mountpoint),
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

fn truncate_file(path: &Path) -> anyhow::Result<()> {
  std::fs::OpenOptions::new()
    .write(true)
    .truncate(true)
    .open(path)
    .with_context(|| format!("Failed to truncate {path:?}"))?;
  Ok(())
}

/// Truncates every regular file under `dir` to zero length, recursing
/// into folders. Symlinks and special files are removed, they cannot
/// hold synced contents and are not preserved by sync anyway.
pub fn truncate_files(dir: &Path) -> anyhow::Result<()> {
  let entries = std::fs::read_dir(dir)
    .with_context(|| format!("Failed to read directory {dir:?}"))?;
  for entry in entries {
    let entry = entry
      .with_context(|| format!("Failed to read entry in {dir:?}"))?;
    let path = entry.path();
    let metadata = entry.metadata().with_context(|| {
      format!("Failed to read metadata of {path:?}")
    })?;
    if metadata.is_dir() {
      truncate_files(&path)?;
    } else if metadata.is_file() {
      truncate_file(&path)?;
    } else {
      std::fs::remove_file(&path)
        .with_context(|| format!("Failed to remove {path:?}"))?;
    }
  }
  Ok(())
}
