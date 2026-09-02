use std::{ffi::CString, os::unix::ffi::OsStrExt as _, path::Path};

use anyhow::Context as _;

use crate::{
  config::periphery_config, options::FilesystemMountOptions,
};

pub mod clear;
pub mod sync;
pub mod watch;

/// TMPFS_MAGIC from linux/magic.h
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Keeps a RAM backed directory synced to the source filesystem.
/// The mountpoint is used as is when it is already on a tmpfs (one
/// from a previous run, or a directory under a system tmpfs such as
/// /run), otherwise a tmpfs is mounted there. Blocks until shutdown, re-checking the mount
/// and re-syncing contents every `sync_interval`. On shutdown the
/// contents are cleared but the tmpfs itself is left mounted.
pub fn mount(
  options: FilesystemMountOptions,
  ready: &crate::ready::Token,
) -> anyhow::Result<()> {
  let uid = options.uid.unwrap_or_else(|| unsafe { libc::getuid() });
  let gid = options.gid.unwrap_or_else(|| unsafe { libc::getgid() });

  if !options.allow.is_empty() {
    warn!(
      "[TMPFS] Filesystem {}: 'allow' uids cannot be enforced on tmpfs mounts and are ignored | use kind=fuse for per-uid access control",
      options.name
    );
  }

  info!(
    "[TMPFS] Mounting {} ({}) to {:?} as {uid}:{gid} with envs={}, rw={}, sync={}s, clear_on_shutdown={}",
    options.name,
    options.filesystem.0,
    options.local_mountpoint,
    options.environments.join(","),
    options.rw,
    options.sync_interval.as_secs(),
    options.clear_on_shutdown
  );

  // Event-driven syncing: pushed change events (and reconnects)
  // wake the trigger; `sync_interval` is the reconcile bound when
  // no event arrives.
  let trigger = crate::ws::register_trigger(
    Some(options.filesystem.0.clone()),
    options.interpolated,
  );

  let mut syncer = sync::Syncer::new(&options, uid, gid);
  let mut synced = false;
  // With rw, local edits are watched so they push on the next
  // debounce instead of the next reconcile.
  let mut local_watch = watch::LocalWatch::new();

  loop {
    if crate::should_shutdown() {
      break;
    }

    // A failure while connected retries soon rather than leaving
    // the mount stale for the full reconcile interval; a
    // disconnection instead waits for the reconnect wake.
    let mut retry_soon = false;
    if let Err(e) = syncer.sync() {
      // Until the first successful sync the tmpfs may be empty, so
      // fail out to the caller's backoff loop instead of exposing an
      // empty filesystem for a full sync interval.
      if !synced {
        return Err(e);
      }
      if crate::api::core_unreachable(&e) {
        // Not a mount failure: keep serving the last-synced
        // contents; the reconnect wakes the trigger.
        debug!(
          "[TMPFS] Core is unreachable, filesystem {} serves the last synced contents",
          options.name
        );
        // No reconnect wake will come over http: poll again soon.
        retry_soon =
          options.transport == crate::options::Transport::Http;
      } else {
        error!(
          "[TMPFS] Failed to sync filesystem {} | {e:#}",
          options.name
        );
        retry_soon = true;
      }
    } else {
      synced = true;
      ready.ready();
      local_watch.ensure(&options, &trigger);
    }

    let max_wait = if retry_soon {
      crate::ws::SYNC_ERROR_RETRY.min(options.sync_interval)
    } else {
      options.sync_interval
    };
    match trigger.wait(max_wait) {
      crate::ws::WakeReason::Shutdown => break,
      crate::ws::WakeReason::Triggered => {
        // Let a burst of events settle, then collapse it into
        // this one sync.
        crate::sleep_unless_shutdown(crate::ws::sync_debounce());
        trigger.clear();
      }
      crate::ws::WakeReason::Timeout => {}
    }
  }

  // Shutdown cleanup is owned by this thread, strictly after the last
  // sync: a concurrent clear while the flush scans local state would
  // look like every file was deleted locally and push deletions.
  if options.rw {
    info!("[TMPFS] Pushing final local changes for {}", options.name);
    if let Err(e) = syncer.flush() {
      error!(
        "[TMPFS] Failed to push final local changes for {} | {e:#}",
        options.name
      );
    }
  }
  if options.clear_on_shutdown {
    clear::clear(&options.local_mountpoint);
  } else {
    info!(
      "[TMPFS] Leaving contents of {:?} in place (clear=false)",
      options.local_mountpoint
    );
  }

  Ok(())
}

/// Ensures the mountpoint is a RAM backed directory, mounting a
/// tmpfs if needed. Returns whether it is fresh (empty): a new mount
/// or a directory just created, as opposed to one being reused.
pub(super) fn ensure_dir_target(
  options: &FilesystemMountOptions,
  uid: u32,
  gid: u32,
) -> anyhow::Result<bool> {
  let mountpoint = &options.local_mountpoint;

  clear_conflicts(
    mountpoint,
    true,
    &periphery_config().default_mount_root,
  )?;
  let existed = mountpoint.exists();
  crate::filesystem::ensure_mountpoint_dir(mountpoint)?;

  // Already RAM backed: either a tmpfs from a previous run, or a
  // directory under an existing tmpfs such as /run. Use it as is,
  // no privileges needed. A directory just created under a parent
  // tmpfs is as fresh (empty) as a new mount.
  if is_on_tmpfs(mountpoint)? {
    if !existed {
      info!(
        "[TMPFS] Created {mountpoint:?} on existing tmpfs for {}",
        options.name
      );
    }
    return Ok(!existed);
  }

  let source = CString::new(options.name.as_str())
    .context("Filesystem name contains a null byte")?;
  let target = CString::new(mountpoint.as_os_str().as_bytes())
    .context("Mountpoint contains a null byte")?;
  let root_mode = root_mode(options.rw);
  let data =
    CString::new(format!("mode={root_mode:o},uid={uid},gid={gid}"))
      .expect("tmpfs mount data contains a null byte");

  let result = unsafe {
    libc::mount(
      source.as_ptr(),
      target.as_ptr(),
      c"tmpfs".as_ptr(),
      libc::MS_NOSUID | libc::MS_NODEV,
      data.as_ptr() as *const libc::c_void,
    )
  };
  if result != 0 {
    let e = std::io::Error::last_os_error();
    let permission = e.raw_os_error() == Some(libc::EPERM);
    let mut e = anyhow::Error::from(e);
    if permission {
      // Privileges will not appear by retrying.
      e = e.context(crate::filesystem::Unrecoverable);
    }
    return Err(e.context(format!(
      "[TMPFS] Failed to mount tmpfs at {mountpoint:?} | mounting tmpfs requires root or CAP_SYS_ADMIN, or use a mount root on an existing tmpfs such as /run/cicada"
    )));
  }

  info!(
    "[TMPFS] Mounted tmpfs for {} at {mountpoint:?}",
    options.name
  );

  Ok(true)
}

/// Ensures the parent of a single file target is a RAM backed
/// directory. A tmpfs can only be mounted on a directory, so file
/// targets must live on an existing tmpfs such as /run. Returns
/// whether the target is fresh (did not exist yet).
pub(super) fn ensure_file_target(
  options: &FilesystemMountOptions,
) -> anyhow::Result<bool> {
  let mountpoint = &options.local_mountpoint;
  let parent = mountpoint
    .parent()
    .filter(|parent| !parent.as_os_str().is_empty())
    .with_context(|| {
      format!("File target {mountpoint:?} has no parent directory")
    })?;
  clear_conflicts(
    mountpoint,
    false,
    &periphery_config().default_mount_root,
  )?;
  std::fs::create_dir_all(parent).with_context(|| {
    format!("Failed to create directory {parent:?}")
  })?;
  if !is_on_tmpfs(parent)? {
    return Err(
      anyhow::anyhow!(
        "[TMPFS] {parent:?} is not on a tmpfs | a single file target must be under an existing tmpfs, eg. default_mount_root = \"/run/cicada\""
      )
      .context(crate::filesystem::Unrecoverable),
    );
  }
  match mountpoint.symlink_metadata() {
    Ok(metadata) if metadata.is_file() => Ok(false),
    Ok(metadata) if metadata.is_dir() => Err(anyhow::anyhow!(
      "[TMPFS] {mountpoint:?} is a directory, but the source path is a file"
    )),
    Ok(_) => {
      // Symlink or special file: not ours, replace it.
      std::fs::remove_file(mountpoint).with_context(|| {
        format!("Failed to remove {mountpoint:?}")
      })?;
      Ok(true)
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
    Err(e) => Err(e).with_context(|| {
      format!("Failed to read metadata of {mountpoint:?}")
    }),
  }
}

/// Removes entries left by an earlier configuration which are in the
/// way of `target`: a file where one of its parent directories must
/// be, or a file / directory of the wrong kind at the target itself
/// (eg. after switching a mount between a folder and a single file,
/// or moving a file target into a sub directory of its old name).
///
/// Only entries inside the default mount root are removed, as that
/// tree is owned by periphery and holds nothing but synced copies.
/// Anywhere else, a conflicting entry is an error.
pub(crate) fn clear_conflicts(
  target: &Path,
  want_dir: bool,
  root: &Path,
) -> anyhow::Result<()> {
  // Parents, outermost first.
  let mut parents = target.ancestors().skip(1).collect::<Vec<_>>();
  parents.reverse();
  for parent in parents {
    // Follows symlinks, a link to a directory is a fine parent.
    if let Ok(metadata) = parent.metadata()
      && !metadata.is_dir()
    {
      remove_stale(parent, root)?;
    }
  }
  if let Ok(metadata) = target.metadata()
    && metadata.is_dir() != want_dir
  {
    remove_stale(target, root)?;
  }
  Ok(())
}

fn remove_stale(path: &Path, root: &Path) -> anyhow::Result<()> {
  if !path.starts_with(root) || path == root {
    return Err(anyhow::anyhow!(
      "{path:?} is in the way of the mount target and outside the mount root {root:?} | refusing to remove it, please move it out of the way"
    ));
  }
  warn!(
    "[TMPFS] Removing {path:?} left by an earlier configuration, it is in the way of the mount target"
  );
  let metadata = path.symlink_metadata().with_context(|| {
    format!("Failed to read metadata of {path:?}")
  })?;
  if metadata.is_dir() {
    std::fs::remove_dir_all(path)
  } else {
    std::fs::remove_file(path)
  }
  .with_context(|| format!("Failed to remove {path:?}"))
}

/// Whether the path is RAM backed: its own tmpfs mount, or a
/// directory inside a larger tmpfs (eg. under /run or /dev/shm).
pub fn is_on_tmpfs(path: &Path) -> anyhow::Result<bool> {
  let cpath = CString::new(path.as_os_str().as_bytes())
    .context("Mountpoint contains a null byte")?;
  let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
  if unsafe { libc::statfs(cpath.as_ptr(), &mut stat) } != 0 {
    return Err(std::io::Error::last_os_error())
      .with_context(|| format!("Failed to statfs {path:?}"));
  }
  Ok(stat.f_type as i64 == TMPFS_MAGIC)
}

fn root_mode(rw: bool) -> u32 {
  mask_rw(0o755, rw)
}

/// Without rw, strip all write bits so mount users cannot modify
/// contents (the syncing process itself bypasses the modes only
/// when running as root, the deployment ro mounts assume).
fn mask_rw(perm: u32, rw: bool) -> u32 {
  if rw { perm } else { perm & !0o222 }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn clear_conflicts_replaces_stale_entries_inside_root_only() {
    let root = std::env::temp_dir()
      .join(format!("cicada-tmpfs-conflicts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // A file target was at root/Testo, now a directory is needed
    // there as parent of root/Testo/config.yaml.
    std::fs::write(root.join("Testo"), "old file target").unwrap();
    clear_conflicts(&root.join("Testo/config.yaml"), false, &root)
      .unwrap();
    assert!(!root.join("Testo").exists());

    // A directory mount was at root/Testo, now a file is wanted.
    std::fs::create_dir_all(root.join("Testo/inner")).unwrap();
    clear_conflicts(&root.join("Testo"), false, &root).unwrap();
    assert!(!root.join("Testo").exists());

    // A file is at root/Testo, now a directory is wanted.
    std::fs::write(root.join("Testo"), "file").unwrap();
    clear_conflicts(&root.join("Testo"), true, &root).unwrap();
    assert!(!root.join("Testo").exists());

    // Matching kinds are left alone.
    std::fs::create_dir_all(root.join("Testo")).unwrap();
    clear_conflicts(&root.join("Testo"), true, &root).unwrap();
    assert!(root.join("Testo").is_dir());

    // Outside the root, conflicts are errors, not removals.
    let outside = root.join("outside");
    std::fs::write(&outside, "keep").unwrap();
    let err =
      clear_conflicts(&outside.join("x"), true, &root.join("Testo"))
        .unwrap_err();
    assert!(err.to_string().contains("refusing to remove"));
    assert!(outside.exists());

    std::fs::remove_dir_all(&root).unwrap();
  }
}
