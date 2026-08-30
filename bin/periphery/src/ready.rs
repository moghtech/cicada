//! Startup readiness: once every configured mount has completed its
//! first successful sync (tmpfs, environment files) or is being
//! served (fuse), the `.cicada-ready` marker file is written under
//! the default mount root. Container healthchecks test for the file
//! (see the periphery Dockerfiles), so with docker compose
//! `depends_on: condition: service_healthy`, containers consuming
//! the mounted configs and env files only start once every file is
//! in place.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::config::periphery_config;

const READY_MARKER: &str = ".cicada-ready";

fn marker_path() -> std::path::PathBuf {
  periphery_config().default_mount_root.join(READY_MARKER)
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
  let path = marker_path();
  match std::fs::remove_file(&path) {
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

fn write_marker() {
  let path = marker_path();
  if let Err(e) = std::fs::write(&path, "") {
    warn!("Failed to write ready marker {path:?} | {e}");
  } else {
    info!("All mounts are ready | wrote ready marker {path:?}");
  }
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
