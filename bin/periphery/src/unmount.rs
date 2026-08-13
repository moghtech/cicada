use std::{path::Path, time::Duration};

use crate::config::filesystem_mount_options;

pub fn all() {
  std::thread::scope(|s| {
    for options in filesystem_mount_options() {
      s.spawn(|| unmount_with_retries(&options.mountpoint));
    }
  });
}

fn unmount_with_retries(mountpoint: &Path) {
  for attempt in 1..=3 {
    info!("Unmounting {mountpoint:?} (attempt {attempt})");
    match unmount(mountpoint, false, false) {
      Ok(status) if status.success() => return,
      Ok(status) => {
        error!("fusermount3 exited with {status} for {mountpoint:?}");
      }
      Err(e) => {
        error!("Failed to unmount {mountpoint:?} | {e:#}");
      }
    }
    if attempt < 3 {
      info!("waiting 2s for retry...");
      std::thread::sleep(Duration::from_secs(2));
    }
  }
  // A normal unmount fails EBUSY while processes hold files inside the
  // mount. Exiting anyway would leave a dead endpoint mounted, so lazily
  // detach it: existing users keep their handles until released, and the
  // mountpoint is immediately free for the next mount.
  warn!(
    "Failed to unmount {mountpoint:?} | Falling back to lazy unmount"
  );
  match unmount(mountpoint, true, false) {
    Ok(status) if status.success() => {}
    Ok(status) => error!(
      "[FATAL] Lazy unmount exited with {status} for {mountpoint:?}"
    ),
    Err(e) => {
      error!("[FATAL] Failed to lazy unmount {mountpoint:?} | {e:#}")
    }
  }
}

pub fn unmount(
  mountpoint: &Path,
  lazy: bool,
  suppress_output: bool,
) -> std::io::Result<std::process::ExitStatus> {
  let mut child = std::process::Command::new("fusermount3");
  if lazy {
    child.arg("-uz").arg(mountpoint);
  } else {
    child.arg("-u").arg(mountpoint);
  }
  if suppress_output {
    child
      .stdout(std::process::Stdio::null())
      .stderr(std::process::Stdio::null());
  };
  let mut child = child.spawn()?;
  let timeout = Duration::from_secs(2);
  let start = std::time::Instant::now();
  loop {
    if let Some(status) = child.try_wait()? {
      return Ok(status);
    }
    if start.elapsed() >= timeout {
      let _ = child.kill();
      return Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "fusermount3 timed out after 2s",
      ));
    }
    std::thread::sleep(Duration::from_millis(50));
  }
}
