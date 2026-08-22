use std::{ffi::CString, os::unix::ffi::OsStrExt as _, path::Path};

use anyhow::Context as _;

use crate::options::FilesystemMountOptions;

pub mod clear;
pub mod sync;

/// TMPFS_MAGIC from linux/magic.h
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Keeps a RAM backed directory synced to the source filesystem.
/// The mountpoint is used as is when it is already on a tmpfs (one
/// from a previous run, or a directory under a system tmpfs such as
/// /run), otherwise a tmpfs is mounted there. Blocks until shutdown, re-checking the mount
/// and re-syncing contents every `sync_interval`. On shutdown the
/// contents are cleared but the tmpfs itself is left mounted.
pub fn mount(options: FilesystemMountOptions) -> anyhow::Result<()> {
  let uid = options.uid.unwrap_or_else(|| unsafe { libc::getuid() });
  let gid = options.gid.unwrap_or_else(|| unsafe { libc::getgid() });

  if !options.allow.is_empty() {
    warn!(
      "[TMPFS] Filesystem {}: 'allow' uids cannot be enforced on tmpfs mounts and are ignored | use kind=fuse for per-uid access control",
      options.name
    );
  }

  info!(
    "[TMPFS] Mounting {} ({}) to {:?} as {uid}:{gid} with rw={}, sync={}s",
    options.name,
    options.filesystem.0,
    options.local_mountpoint,
    options.rw,
    options.sync_interval.as_secs()
  );

  let mut syncer = sync::Syncer::new(&options, uid, gid);
  let mut synced = false;

  loop {
    if crate::should_shutdown() {
      break;
    }

    if let Err(e) = syncer.sync() {
      // Until the first successful sync the tmpfs may be empty, so
      // fail out to the caller's backoff loop instead of exposing an
      // empty filesystem for a full sync interval.
      if !synced {
        return Err(e);
      }
      error!(
        "[TMPFS] Failed to sync filesystem {} | {e:#}",
        options.name
      );
    } else {
      synced = true;
    }

    if crate::sleep_unless_shutdown(options.sync_interval) {
      break;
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
  clear::clear(&options.local_mountpoint);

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

/// Without rw, strip all write bits so only
/// the syncing (root) user can modify contents.
fn mask_rw(perm: u32, rw: bool) -> u32 {
  if rw { perm } else { perm & !0o222 }
}
