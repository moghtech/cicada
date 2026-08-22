use std::{
  ffi::CString,
  os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _},
  path::Path,
};

use anyhow::Context as _;

use crate::options::FilesystemMountOptions;

pub mod clear;
pub mod sync;

/// TMPFS_MAGIC from linux/magic.h
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Mounts a tmpfs at the mountpoint (reusing one that is already
/// mounted, eg. from a previous run) and keeps its contents synced to
/// the source filesystem. Blocks until shutdown, re-checking the mount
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
    options.id.0,
    options.mountpoint,
    options.rw,
    options.sync_interval.as_secs()
  );

  let mut syncer = sync::Syncer::new(&options, uid, gid);
  let mut synced = false;

  loop {
    if crate::should_shutdown() {
      break;
    }

    if let Err(e) =
      ensure_mounted(&options, uid, gid).and_then(|fresh| {
        if fresh {
          syncer.reset();
        }
        syncer.sync()
      })
    {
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
  clear::clear(&options.mountpoint);

  Ok(())
}

/// Returns whether a fresh (empty) tmpfs was mounted,
/// as opposed to an existing one being reused.
fn ensure_mounted(
  options: &FilesystemMountOptions,
  uid: u32,
  gid: u32,
) -> anyhow::Result<bool> {
  let mountpoint = &options.mountpoint;

  crate::filesystem::ensure_mountpoint_dir(mountpoint)?;

  if is_tmpfs_mountpoint(mountpoint)? {
    return Ok(false);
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
      "[TMPFS] Failed to mount tmpfs at {mountpoint:?} | mounting tmpfs requires root or CAP_SYS_ADMIN"
    )));
  }

  info!(
    "[TMPFS] Mounted tmpfs for {} at {mountpoint:?}",
    options.name
  );

  Ok(true)
}

/// A path merely living on a tmpfs (e.g. nested under another mount)
/// is not enough: it only counts as mounted if the path itself is a
/// mountpoint, i.e. sits on a different device than its parent.
pub fn is_tmpfs_mountpoint(path: &Path) -> anyhow::Result<bool> {
  let cpath = CString::new(path.as_os_str().as_bytes())
    .context("Mountpoint contains a null byte")?;
  let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
  if unsafe { libc::statfs(cpath.as_ptr(), &mut stat) } != 0 {
    return Err(std::io::Error::last_os_error())
      .with_context(|| format!("Failed to statfs {path:?}"));
  }
  if stat.f_type as i64 != TMPFS_MAGIC {
    return Ok(false);
  }
  let Some(parent) = path.parent() else {
    return Ok(true);
  };
  let dev = path
    .metadata()
    .with_context(|| format!("Failed to read metadata of {path:?}"))?
    .dev();
  let parent_dev = parent
    .metadata()
    .with_context(|| {
      format!("Failed to read metadata of {parent:?}")
    })?
    .dev();
  Ok(dev != parent_dev)
}

fn root_mode(rw: bool) -> u32 {
  mask_rw(0o755, rw)
}

/// Without rw, strip all write bits so only
/// the syncing (root) user can modify contents.
fn mask_rw(perm: u32, rw: bool) -> u32 {
  if rw { perm } else { perm & !0o222 }
}
