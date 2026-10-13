//! Waiting for a live dependency to get somewhere.

use std::time::{Duration, Instant};

/// Polls `probe` every `interval` until it answers Some, for
/// `timeout` at most. None when it never did: the caller's check
/// fails with what it waited for.
pub fn until<T>(
  timeout: Duration,
  interval: Duration,
  mut probe: impl FnMut() -> Option<T>,
) -> Option<T> {
  let started = Instant::now();
  loop {
    if let Some(value) = probe() {
      return Some(value);
    }
    if started.elapsed() >= timeout {
      return None;
    }
    std::thread::sleep(interval);
  }
}

/// A clock started early (a long window) and asserted late: how long
/// is left of `window` since it started.
pub struct Clock {
  started: Instant,
}

impl Clock {
  pub fn start() -> Clock {
    Clock {
      started: Instant::now(),
    }
  }

  pub fn elapsed(&self) -> Duration {
    self.started.elapsed()
  }

  /// Sleeps until `window` has passed since the start, if it has not.
  pub fn wait_out(&self, window: Duration) {
    if let Some(left) = window.checked_sub(self.elapsed()) {
      std::thread::sleep(left);
    }
  }
}
