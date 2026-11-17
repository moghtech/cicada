//! Startup readiness: once every configured mount has completed its
//! first successful sync (tmpfs, environment files) or is being
//! served (fuse), the ready marker file is written. Container
//! healthchecks test for the file (see the periphery Dockerfiles),
//! so with docker compose `depends_on: condition: service_healthy`,
//! containers consuming the mounted configs and env files only
//! start once every file is in place.
//!
//! The marker lives at `ready_marker` when configured, else under
//! the default mount root. The images configure a container-local
//! path: the mount root is usually bind mounted from the host and
//! shared with other periphery containers, and a shared marker
//! would report their readiness rather than this one's.

use std::{
  path::{Path, PathBuf},
  sync::{
    LazyLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
};

use tokio::sync::Notify;

use crate::config::periphery_config;

const READY_MARKER: &str = ".cicada-ready";

fn marker_path() -> PathBuf {
  let config = periphery_config();
  resolve_marker_path(
    &config.ready_marker,
    &config.default_mount_root,
  )
}

/// The configured marker path, falling back to `.cicada-ready`
/// under the mount root when none is configured.
fn resolve_marker_path(
  configured: &Path,
  mount_root: &Path,
) -> PathBuf {
  if configured.as_os_str().is_empty() {
    mount_root.join(READY_MARKER)
  } else {
    configured.to_path_buf()
  }
}

/// Mounts still waiting for their first success. Initialized by
/// [init]; the sentinel keeps a stray early [Token::ready] from
/// ever reaching zero before that.
static PENDING: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Sets how many mounts must report ready. Counted from the
/// configured specs rather than the successfully parsed mounts, so
/// a spec that cannot be parsed or mounted withholds the marker:
/// files a consumer expects will never appear, which is exactly
/// what an unhealthy container should signal.
pub fn init(total: usize) {
  PENDING.store(total, Ordering::SeqCst);
  if total == 0 {
    write_marker();
  }
}

/// Removes the marker. Called at startup before anything slow
/// (onboarding, mounting) so a marker left by a previous run never
/// reports ready, and again when shutdown begins or a mount gives
/// up for good.
pub fn clear_marker() {
  clear_marker_at(&marker_path());
}

fn clear_marker_at(path: &Path) {
  match std::fs::remove_file(path) {
    Ok(()) => info!("Removed ready marker {path:?}"),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => {
      warn!("Failed to remove ready marker {path:?} | {e}")
    }
  }
}

/// Marks a mount as permanently failed: the marker is removed and
/// can never be written again, keeping the container unhealthy even
/// if the remaining mounts (re)report ready.
pub fn given_up() {
  PENDING.fetch_add(1, Ordering::SeqCst);
  clear_marker();
}

/// Set once every mount first reported ready, and never reset:
/// a mount giving up later still leaves the contents which were
/// served (see [wait_ready]).
static READY: AtomicBool = AtomicBool::new(false);
static READY_NOTIFY: LazyLock<Notify> = LazyLock::new(Notify::new);

fn write_marker() {
  if !write_marker_unless(&marker_path(), crate::should_shutdown()) {
    return;
  }
  READY.store(true, Ordering::SeqCst);
  READY_NOTIFY.notify_waiters();
}

/// Writes the marker at `path`, unless `shutting_down`: shutdown
/// cleared it for good, the mounts are being cleared, so a first
/// sync finishing after that never reports them ready. Whether it
/// got past that (the write itself may still fail, warned about).
fn write_marker_unless(path: &Path, shutting_down: bool) -> bool {
  if shutting_down {
    return false;
  }
  if let Err(e) = write_marker_at(path) {
    warn!("Failed to write ready marker {path:?} | {e}");
  } else {
    info!("All mounts are ready | wrote ready marker {path:?}");
  }
  true
}

/// Resolves once every configured mount has reported ready for the
/// first time (the point the ready marker is written), whether or
/// not the marker file itself could be written. Drives the
/// `auto_shutdown` timer.
pub async fn wait_ready() {
  loop {
    // Register before checking, so a ready between the check and
    // the await is never missed.
    let notified = READY_NOTIFY.notified();
    if READY.load(Ordering::SeqCst) {
      return;
    }
    notified.await;
  }
}

/// Creates the marker's parent directories as needed: a configured
/// path like `/run/cperiphery/ready` sits outside the mount root.
fn write_marker_at(path: &Path) -> std::io::Result<()> {
  if let Some(parent) = path.parent()
    && !parent.as_os_str().is_empty()
  {
    std::fs::create_dir_all(parent)?;
  }
  std::fs::write(path, "")
}

/// One-shot readiness of a single mount. Safe to call [Token::ready]
/// on every sync: only the first call counts down [PENDING].
pub struct Token {
  label: String,
  marked: AtomicBool,
}

impl Token {
  /// Leaked to `'static`: the fuse session stores the token, and the
  /// mount retry loop outlives any one mount attempt anyway.
  pub fn new(label: String) -> &'static Self {
    Box::leak(Box::new(Token {
      label,
      marked: AtomicBool::new(false),
    }))
  }

  /// A token that reported ready already, for the tests driving a
  /// mount's sync loop: its [Token::ready] counts nothing down, so
  /// it never races the readiness test over the process global
  /// count.
  #[cfg(test)]
  pub fn reported(label: &str) -> &'static Self {
    Box::leak(Box::new(Token {
      label: label.to_string(),
      marked: AtomicBool::new(true),
    }))
  }

  pub fn ready(&self) {
    if self.marked.swap(true, Ordering::SeqCst) {
      return;
    }
    let remaining = PENDING.fetch_sub(1, Ordering::SeqCst) - 1;
    if remaining == 0 {
      write_marker();
    } else {
      info!(
        "Mount of {} is ready | waiting on {remaining} more mount(s)",
        self.label
      );
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn resolves_under_mount_root_when_unconfigured() {
    assert_eq!(
      resolve_marker_path(Path::new(""), Path::new("/run/cicada")),
      PathBuf::from("/run/cicada/.cicada-ready")
    );
    assert_eq!(
      resolve_marker_path(
        Path::new("/run/cperiphery/ready"),
        Path::new("/run/cicada")
      ),
      PathBuf::from("/run/cperiphery/ready")
    );
  }

  /// Shutdown clears the marker for good: a first sync finishing
  /// after it (the mounts are being cleared by then) used to write
  /// it again, and nothing removed it before the process exited.
  #[test]
  fn never_writes_once_shutdown_began() {
    let dir = crate::tests::util::temp_root("ready-shutdown");
    let path = dir.join("ready");
    assert!(!write_marker_unless(&path, true));
    assert!(!path.exists());
    assert!(write_marker_unless(&path, false));
    assert!(path.is_file());
    std::fs::remove_dir_all(&dir).unwrap();
  }

  #[test]
  fn writes_creating_parents_and_clears() {
    let dir = crate::tests::util::temp_root("ready");
    let path = dir.join("state/deep/ready");

    write_marker_at(&path).unwrap();
    assert!(path.is_file());

    clear_marker_at(&path);
    assert!(!path.exists());
    // Clearing an absent marker is fine (fresh start).
    clear_marker_at(&path);

    std::fs::remove_dir_all(&dir).unwrap();
  }
}
