//! The work Core finishes before it exits, past the requests the
//! server drains: what outlives the request it was spawned for. The
//! requests tunneled over a device websocket (an upgraded connection
//! is no longer one the server's drain waits for), an HTTP write
//! whose client went away (the write finishes all the same), and the
//! audit rows of the requests answered. They are spawned with
//! [spawn], and once Core is shutting down ([close]) they get
//! [TASK_GRACE] to finish in ([wait]).

use std::{sync::LazyLock, time::Duration};

use tokio_util::task::TaskTracker;

/// How long Core waits for the tracked tasks once the server
/// stopped and the device websockets closed.
pub const TASK_GRACE: Duration = Duration::from_secs(10);

static TASKS: LazyLock<Tasks> = LazyLock::new(Tasks::default);

/// Spawns `task` on the runtime, tracked: Core waits for it before
/// it exits (see the module docs).
pub fn spawn<F>(task: F) -> tokio::task::JoinHandle<F::Output>
where
  F: Future + Send + 'static,
  F::Output: Send + 'static,
{
  TASKS.0.spawn(task)
}

/// Marks Core shutting down: the device websockets dispatch nothing
/// new from now on ([closing]). Tasks spawned since are still waited
/// for: a request in flight records its audit row.
pub fn close() {
  TASKS.0.close();
}

/// Whether Core is shutting down ([close]).
pub fn closing() -> bool {
  TASKS.0.is_closed()
}

/// Waits for the tracked tasks, [TASK_GRACE] at most: the process
/// exit drops what is still running then.
pub async fn wait() {
  TASKS.wait(TASK_GRACE).await;
}

#[derive(Default)]
struct Tasks(TaskTracker);

impl Tasks {
  /// Closes the tracker and waits for its tasks, `bound` at most.
  /// Returns whether they all finished.
  async fn wait(&self, bound: Duration) -> bool {
    self.0.close();
    let running = self.0.len();
    if running == 0 {
      return true;
    }
    info!(
      "Waiting up to {}s for {running} tasks to finish (tunneled requests, audit records)",
      bound.as_secs()
    );
    if tokio::time::timeout(bound, self.0.wait()).await.is_ok() {
      return true;
    }
    warn!(
      "{} tasks still running after {}s, stopping without them",
      self.0.len(),
      bound.as_secs()
    );
    false
  }
}

#[cfg(test)]
mod tests {
  use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  };

  use super::*;

  /// Waiting closes the tracker and returns once its tasks are done,
  /// those spawned after the close included (a request's audit
  /// record), and at the bound when one never finishes.
  #[tokio::test]
  async fn waiting_finishes_the_tasks_within_a_bound() {
    let tasks = Tasks::default();
    assert!(tasks.wait(Duration::from_secs(1)).await);
    assert!(tasks.0.is_closed());

    let tasks = Arc::new(Tasks::default());
    let done = Arc::new(AtomicBool::new(false));
    tasks.0.spawn({
      let (tasks, done) = (tasks.clone(), done.clone());
      async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Spawned once the tracker is closed: still waited for.
        assert!(tasks.0.is_closed());
        tasks.0.spawn(async move {
          tokio::time::sleep(Duration::from_millis(100)).await;
          done.store(true, Ordering::SeqCst);
        });
      }
    });
    assert!(tasks.wait(Duration::from_secs(10)).await);
    assert!(done.load(Ordering::SeqCst));

    let tasks = Tasks::default();
    tasks.0.spawn(std::future::pending::<()>());
    let begun = std::time::Instant::now();
    assert!(!tasks.wait(Duration::from_millis(200)).await);
    let took = begun.elapsed();
    assert!(
      took >= Duration::from_millis(200)
        && took < Duration::from_secs(5),
      "{took:?}"
    );
  }
}
