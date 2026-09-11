use std::path::Path;

use anyhow::Context as _;

use crate::options::{FilesystemMountOptions, MountKind};

pub mod fuse;
pub mod tmpfs;

/// Context marker for mount errors that retrying cannot fix
/// (eg. missing privileges). Attach with `.context(Unrecoverable)`,
/// the mount loop checks for it with `downcast_ref`.
#[derive(Debug)]
pub struct Unrecoverable;

impl std::fmt::Display for Unrecoverable {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("Unrecoverable")
  }
}

/// Mounts the filesystem and blocks until it is
/// unmounted (fuse) or shutdown (tmpfs).
pub fn mount(
  options: FilesystemMountOptions,
  ready: &'static crate::ready::Token,
) -> anyhow::Result<()> {
  match options.kind {
    MountKind::Fuse => {
      ensure_mountpoint_dir(&options.local_mountpoint)?;
      fuse::FuseFs::mount(options, ready)
    }
    MountKind::Tmpfs => tmpfs::mount(options, ready),
  }
}

/// Unmounts every configured FUSE filesystem, which also ends their
/// blocked mount threads. Blocking.
///
/// Tmpfs mounts are left in place (their lifecycle is independent of
/// this process). Their final push and clear is done by their own
/// mount thread once it observes shutdown, so nothing races the
/// sync state here.
#[instrument("UnmountAll")]
pub fn unmount_all() {
  // If the mount options were never loaded, nothing was mounted.
  // Loading them here would also make a blocking request to Core.
  let Some(all_options) =
    crate::config::loaded_filesystem_mount_options()
  else {
    return;
  };
  std::thread::scope(|s| {
    for options in all_options {
      s.spawn(|| match options.kind {
        MountKind::Fuse => {
          fuse::unmount::with_retries(&options.local_mountpoint)
        }
        MountKind::Tmpfs => {}
      });
    }
  });
}

/// FUSE will happily mount over a regular file, producing a broken
/// filesystem, so the mountpoint must be a directory before mounting.
pub fn ensure_mountpoint_dir(
  mountpoint: &Path,
) -> anyhow::Result<()> {
  let metadata = match mountpoint.metadata() {
    Ok(metadata) => Ok(metadata),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return std::fs::create_dir_all(mountpoint).with_context(
        || {
          format!(
            "Failed to create mountpoint directory {mountpoint:?}"
          )
        },
      );
    }
    Err(_) => {
      // A dead FUSE mount left by an unclean exit makes metadata fail
      // (ENOTCONN). Detach it the same way CicadaFs::mount cleans up
      // stale mounts, then check again.
      match fuse::unmount::unmount(mountpoint, false, true) {
        Ok(status) if status.success() => {}
        _ => {
          fuse::unmount::unmount(mountpoint, true, true).ok();
        }
      }
      mountpoint.metadata().with_context(|| {
        format!(
          "Failed to read metadata of mountpoint {mountpoint:?}"
        )
      })
    }
  }?;
  if metadata.is_dir() {
    Ok(())
  } else {
    Err(anyhow::anyhow!(
      "Mountpoint {mountpoint:?} exists but is not a directory"
    ))
  }
}
