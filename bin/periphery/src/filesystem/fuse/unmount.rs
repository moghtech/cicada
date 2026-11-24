use std::{path::Path, time::Duration};

/// Unmounts the FUSE filesystem at `mountpoint`, for the shutdown:
/// up to three times, then lazily. Only while its mount thread is
/// in its session ([super::in_session]): one which ended meanwhile
/// (unmounted from outside, or by an attempt `fusermount3` reported
/// as failed) has nothing left mounted.
pub fn with_retries(mountpoint: &Path) {
  for attempt in 1..=3 {
    if !super::in_session(mountpoint) {
      debug!("[FUSE] Nothing mounted at {mountpoint:?} any more");
      return;
    }
    info!("[FUSE] Unmounting {mountpoint:?} (attempt {attempt})");
    match unmount(mountpoint, false, false) {
      Ok(status) if status.success() => return,
      Ok(status) => {
        error!(
          "[FUSE] fusermount3 exited with {status} for {mountpoint:?}"
        );
      }
      Err(e) => {
        error!("[FUSE] Failed to unmount {mountpoint:?} | {e:#}");
      }
    }
    if attempt < 3 {
      info!("[FUSE] Waiting 2s for retry...");
      std::thread::sleep(Duration::from_secs(2));
    }
  }
  if !super::in_session(mountpoint) {
    return;
  }
  // A normal unmount fails EBUSY while processes hold files inside the
  // mount. Exiting anyway would leave a dead endpoint mounted, so lazily
  // detach it: existing users keep their handles until released, and the
  // mountpoint is immediately free for the next mount.
  warn!(
    "[FUSE] Failed to unmount {mountpoint:?} | Falling back to lazy unmount"
  );
  match unmount(mountpoint, true, false) {
    Ok(status) if status.success() => {}
    Ok(status) => error!(
      "[FUSE] Lazy unmount exited with {status} for {mountpoint:?}"
    ),
    Err(e) => {
      error!("[FUSE] Failed to lazy unmount {mountpoint:?} | {e:#}")
    }
  }
}

/// Detaches a dead FUSE mount at `mountpoint`, one left by an
/// unclean exit (every lookup in it fails, ENOTCONN, which also
/// makes a fresh mount there fail): a plain unmount, lazily when
/// that fails (EBUSY while processes still hold files in it, the
/// lazy one frees the path right away). Output suppressed: usually
/// nothing is mounted there, and the failure is expected.
pub fn detach_stale(mountpoint: &Path) {
  match unmount(mountpoint, false, true) {
    Ok(status) if status.success() => {}
    _ => {
      unmount(mountpoint, true, true).ok();
    }
  }
}

pub fn unmount(
  mountpoint: &Path,
  lazy: bool,
  suppress_output: bool,
) -> std::io::Result<std::process::ExitStatus> {
  let mut child = fusermount_command(mountpoint, lazy);
  if suppress_output {
    child
      .stdout(std::process::Stdio::null())
      .stderr(std::process::Stdio::null());
  };
  wait_or_kill(child.spawn()?, Duration::from_secs(2))
}

/// The `fusermount3` call unmounting `mountpoint` (lazily: `-uz`).
/// The mountpoint comes after `--`, as fuser passes its own: a
/// default mountpoint is `<default_mount_root>/<filesystem name>`,
/// the name chosen in Cicada, and must never be read as an option
/// whatever it starts with.
fn fusermount_command(
  mountpoint: &Path,
  lazy: bool,
) -> std::process::Command {
  let mut command = std::process::Command::new("fusermount3");
  command
    .arg(if lazy { "-uz" } else { "-u" })
    .arg("--")
    .arg(mountpoint);
  command
}

/// Waits up to `timeout` for `child` to exit, then kills it and
/// leaves it to a thread to reap once gone: unwaited, it would stay
/// a zombie for the life of the process (periphery is PID 1 in its
/// images, where nothing else reaps), and one stuck in the kernel
/// (a hung FUSE mount) only dies when that call returns, which the
/// shutdown must not wait on.
fn wait_or_kill(
  mut child: std::process::Child,
  timeout: Duration,
) -> std::io::Result<std::process::ExitStatus> {
  let start = std::time::Instant::now();
  loop {
    if let Some(status) = child.try_wait()? {
      return Ok(status);
    }
    if start.elapsed() >= timeout {
      let _ = child.kill();
      std::thread::spawn(move || child.wait());
      return Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("fusermount3 timed out after {timeout:?}"),
      ));
    }
    std::thread::sleep(Duration::from_millis(50));
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The shutdown's unmount of a mountpoint whose mount never came
  /// up (or ended) asks `fusermount3` for nothing: it used to fail
  /// three times and once more lazily, two seconds apart, with an
  /// error line each.
  #[test]
  fn a_mount_out_of_its_session_is_not_unmounted() {
    let start = std::time::Instant::now();
    with_retries(Path::new("/nonexistent/cicada-fuse-never-up"));
    assert!(
      start.elapsed() < Duration::from_secs(1),
      "waited {:?}",
      start.elapsed()
    );
  }

  /// The mountpoint follows `--` in both calls, so a path a
  /// filesystem name could make start with `-` (`-z`, under an
  /// empty or relative mount root) is never an option.
  #[test]
  fn the_mountpoint_follows_the_end_of_options() {
    for (lazy, flag) in [(false, "-u"), (true, "-uz")] {
      let command = fusermount_command(Path::new("-z"), lazy);
      assert_eq!(command.get_program(), "fusermount3");
      assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [flag, "--", "-z"],
      );
    }
  }

  /// A timed out fusermount3 is killed, and reaped once gone: left
  /// unwaited, it stayed a zombie for the life of the process
  /// (periphery is PID 1 in its images, where nothing else reaps).
  #[test]
  fn a_timed_out_child_is_reaped() {
    let child = std::process::Command::new("sleep")
      .arg("30")
      .spawn()
      .unwrap();
    let proc = format!("/proc/{}", child.id());
    let e =
      wait_or_kill(child, Duration::from_millis(100)).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    let start = std::time::Instant::now();
    while Path::new(&proc).exists() {
      assert!(
        start.elapsed() < Duration::from_secs(5),
        "{proc} was never reaped"
      );
      std::thread::sleep(Duration::from_millis(20));
    }
  }
}
