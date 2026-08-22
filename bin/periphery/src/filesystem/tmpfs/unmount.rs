use std::{
  ffi::CString, os::unix::ffi::OsStrExt as _, path::Path,
  time::Duration,
};

pub fn with_retries(mountpoint: &Path) {
  for attempt in 1..=3 {
    info!("Unmounting tmpfs {mountpoint:?} (attempt {attempt})");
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
        error!("Failed to unmount tmpfs {mountpoint:?} | {e}")
      }
    }
    if attempt < 3 {
      info!("waiting 2s for retry...");
      std::thread::sleep(Duration::from_secs(2));
    }
  }
  // A normal unmount fails EBUSY while processes hold files inside the
  // mount. Exiting anyway would leave the contents in RAM, so lazily
  // detach it: the tmpfs is freed as soon as the last user releases it.
  warn!(
    "Failed to unmount {mountpoint:?} | Falling back to lazy unmount"
  );
  if let Err(e) = unmount(mountpoint, true) {
    error!(
      "[FATAL] Failed to lazy unmount tmpfs {mountpoint:?} | {e}"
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
