//! The shutdown signal the device runtime observes: rotation stops
//! at its checkpoints, waits end, blocking sleeps return early.

use std::{
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

use tokio::sync::Notify;

#[derive(Default)]
struct Inner {
  triggered: AtomicBool,
  notify: Notify,
}

/// A trigger-once flag shared by everything that must stop
/// together. Periphery holds two: the process shutdown (the mounts
/// stop, no rotation starts) and the link shutdown, set only once
/// the mounts finished so their final push has a socket. The
/// loader holds one.
#[derive(Clone, Default)]
pub struct Shutdown(Arc<Inner>);

impl Shutdown {
  pub fn new() -> Shutdown {
    Shutdown::default()
  }

  /// Triggers the shutdown. Idempotent: later calls change nothing.
  pub fn trigger(&self) {
    self.0.triggered.store(true, Ordering::SeqCst);
    self.0.notify.notify_waiters();
  }

  pub fn is_triggered(&self) -> bool {
    self.0.triggered.load(Ordering::SeqCst)
  }

  /// Resolves once triggered (immediately when it already is).
  pub async fn triggered(&self) {
    loop {
      // Register before re-checking, so a trigger between the
      // check and the wait is not missed.
      let notified = self.0.notify.notified();
      if self.is_triggered() {
        return;
      }
      notified.await;
    }
  }

  /// Blocking sleep in short increments, returning early (with
  /// `true`) once triggered, so long waits never delay a shutdown.
  /// A duration too long to represent waits for the trigger alone.
  pub fn sleep_unless_triggered(&self, duration: Duration) -> bool {
    let deadline = std::time::Instant::now().checked_add(duration);
    while deadline
      .is_none_or(|deadline| std::time::Instant::now() < deadline)
    {
      if self.is_triggered() {
        return true;
      }
      std::thread::sleep(Duration::from_millis(250));
    }
    self.is_triggered()
  }

  /// Async sleep ending early once triggered: `true` when it did.
  pub async fn sleep(&self, duration: Duration) -> bool {
    tokio::select! {
      _ = tokio::time::sleep(duration) => self.is_triggered(),
      _ = self.triggered() => true,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn triggers_once_and_wakes_waiters() {
    let shutdown = Shutdown::new();
    assert!(!shutdown.is_triggered());
    // Not triggered: a bounded wait times out.
    assert!(
      tokio::time::timeout(
        Duration::from_millis(20),
        shutdown.triggered()
      )
      .await
      .is_err()
    );
    let waiter = {
      let shutdown = shutdown.clone();
      tokio::spawn(async move { shutdown.triggered().await })
    };
    shutdown.trigger();
    shutdown.trigger();
    assert!(shutdown.is_triggered());
    waiter.await.unwrap();
    // Already triggered: resolves at once, and sleeps end early.
    shutdown.triggered().await;
    assert!(shutdown.sleep(Duration::from_secs(10)).await);
    assert!(shutdown.sleep_unless_triggered(Duration::from_secs(10)));
  }

  #[test]
  fn blocking_sleep_runs_out_when_not_triggered() {
    let shutdown = Shutdown::new();
    assert!(
      !shutdown.sleep_unless_triggered(Duration::from_millis(10))
    );
  }
}
