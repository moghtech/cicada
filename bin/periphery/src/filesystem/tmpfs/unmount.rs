use std::{
  ffi::CString, os::unix::ffi::OsStrExt as _, path::Path,
  time::Duration,
};

pub fn with_retries(mountpoint: &Path) {
  // Nothing to do if the tmpfs never got mounted (eg. the mount
  // failed for lack of privileges). Without this check, umount2 on a
  // plain directory fails EPERM as non root, which is not an
  // "already unmounted" error we could otherwise distinguish.
  match super::is_tmpfs_mountpoint(mountpoint) {
    Ok(true) => {}
    Ok(false) => {
      debug!("[TMPFS] {mountpoint:?} is not mounted, nothing to unmount");
      return;
    }
    Err(e) => {
      warn!("[TMPFS] Failed to check whether {mountpoint:?} is mounted | {e:#}");
    }
  }
  for attempt in 1..=3 {
    info!("[TMPFS] Unmounting tmpfs {mountpoint:?} (attempt {attempt})");
    match unmount(mountpoint, false) {
      Ok(()) => return,
      // Not a mountpoint / does not exist: nothing to unmount
      Err(e)
        if matches!(
          e.raw_os_error(),
          Some(libc::EINVAL) | Some(libc::ENOENT)
        ) =>
      {
        return;
      }
      Err(e) => {
        error!("[TMPFS] Failed to unmount tmpfs {mountpoint:?} | {e}")
      }
    }
    if attempt < 3 {
      info!("[TMPFS] Waiting 2s for retry...");
      std::thread::sleep(Duration::from_secs(2));
    }
  }
  // A normal unmount fails EBUSY while processes hold files inside the
  // mount. Exiting anyway would leave the contents in RAM, so lazily
  // detach it: the tmpfs is freed as soon as the last user releases it.
  warn!(
    "[TMPFS] Failed to unmount {mountpoint:?} | Falling back to lazy unmount"
  );
  if let Err(e) = unmount(mountpoint, true) {
    error!(
      "[TMPFS] Failed to lazy unmount tmpfs {mountpoint:?} | {e}"
    )
  }
}

fn unmount(mountpoint: &Path, lazy: bool) -> std::io::Result<()> {
  let target = CString::new(mountpoint.as_os_str().as_bytes())
    .map_err(|e| {
      std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
    })?;
  let flags = if lazy { libc::MNT_DETACH } else { 0 };
  if unsafe { libc::umount2(target.as_ptr(), flags) } != 0 {
    return Err(std::io::Error::last_os_error());
  }
  Ok(())
}
