//! The link to Core, as this periphery uses it: the shared
//! supervised websocket ([cicada_client::device::link]) carrying
//! the read / write requests of ws-transport mounts (see
//! [mod@crate::api]), plus the pushed change events and commands that
//! drive every mount's sync loop.
//!
//! - The request facade is [cicada_client::device::Link]
//!   ([link]): the same generic `read` / `write` shape the HTTP
//!   client has, blocking, failing fast with `WsDisconnected` while
//!   the socket is down so filesystem users degrade into quick
//!   errors instead of hanging.
//! - [supervisor] runs the shared supervisor with this periphery's
//!   [PeripheryHooks], routing pushes into the [MountTrigger]s the
//!   mount loops wait on in place of a fixed sleep.

use std::{
  sync::{
    Arc, Condvar, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, Instant},
};

use cicada_client::{
  api::ws::{ChangeEvent, CoreRequest, DeviceCommand, MountInfo},
  device::{Link, LinkHooks},
  ws::WsConnection,
};

use crate::config::periphery_config;

// ========
// = LINK =
// ========

/// The link to Core, live once [supervisor] runs.
pub fn link() -> &'static Link {
  crate::device().link()
}

/// Whether the link is connected right now. For blocking threads
/// (the mount loops) polling for a reconnect without the runtime.
pub fn is_connected() -> bool {
  link().is_connected()
}

/// Resolves once the link is connected (used at startup: mounts
/// wait for the first connection). Errors on shutdown.
pub async fn wait_connected() -> anyhow::Result<()> {
  crate::device().wait_connected().await
}

/// Called after the mounts are done: closes the link and stops
/// the supervisor.
pub fn shutdown_link() {
  crate::device::LINK_SHUTDOWN.trigger();
  // A startup that failed on its config has no device (and no
  // link to close).
  if let Some(device) = crate::device::try_device() {
    device.link().close();
  }
}

/// Declares the mounts to Core. Seeded with a best-effort parse of
/// the raw specs before the first connect (mount option resolution
/// itself needs the connection), then replaced with the resolved
/// set once per process (from `mount::mounts()` after option
/// resolution), which re-Hellos over the live connection.
pub fn set_mounts(mounts: Vec<MountInfo>) {
  let complete = link().set_mounts(mounts);
  DECLARATION_COMPLETE.store(complete, Ordering::Relaxed);
}

/// Whether the declaration Core has names every filesystem and
/// environment the mounts use (see [set_mounts]).
static DECLARATION_COMPLETE: AtomicBool = AtomicBool::new(true);

/// Whether Core pushes the change events of every filesystem and
/// environment the mounts use: false when the declaration had to
/// leave some out (past Core's caps). A FUSE mount must not trust
/// events to say when what it serves went stale then.
pub fn declaration_complete() -> bool {
  DECLARATION_COMPLETE.load(Ordering::Relaxed)
}

/// Owns the websocket for the process lifetime: connect
/// (regaining access when Core refuses the device: onboarding, or
/// a recovery), serve until the connection dies, back off,
/// reconnect. Spawned once at startup; exits only on
/// [shutdown_link].
pub async fn supervisor() {
  cicada_client::device::link::supervisor(
    crate::device().clone(),
    crate::device::LINK_SHUTDOWN.clone(),
    Arc::new(PeripheryHooks),
  )
  .await
}

/// What this periphery does with the link's events: every mount
/// syncs on (re)connect and on ForceSync (anything may have
/// changed), change events wake the mounts they concern.
struct PeripheryHooks;

impl LinkHooks for PeripheryHooks {
  fn on_connect(&self, _conn: &WsConnection) {
    // Every mount syncs on (re)connect: anything may have
    // changed while disconnected.
    wake_all();
  }

  fn on_events(&self, events: Vec<ChangeEvent>) {
    for event in &events {
      route_event(event);
    }
  }

  fn on_command(&self, command: &DeviceCommand) {
    if let DeviceCommand::ForceSync {} = command {
      info!("Core requested a sync of every mount");
      wake_all();
    }
  }

  /// Core's own requests: the token review of a TokenReview
  /// trusted issuer naming this device, served with this
  /// periphery's Kubernetes api and its own service account.
  fn on_request(
    &self,
    request: CoreRequest,
  ) -> std::pin::Pin<
    Box<
      dyn std::future::Future<Output = (u16, serde_json::Value)>
        + Send,
    >,
  > {
    Box::pin(async move {
      match request {
        CoreRequest::ReviewKubernetesToken(review) => {
          review_kubernetes_token(review).await
        }
      }
    })
  }
}

/// Serves [CoreRequest::ReviewKubernetesToken]: asks the cluster
/// through the periphery's own Kubernetes api. A periphery without
/// one (not in a cluster, or misconfigured) answers 503, a failed
/// review 502, and Core reports the issuer unavailable either way.
async fn review_kubernetes_token(
  review: cicada_client::api::ws::ReviewKubernetesToken,
) -> (u16, serde_json::Value) {
  let client = match crate::kubernetes::client() {
    Ok(client) => client,
    Err(e) => {
      warn!("Cannot review the token | {e:#}");
      return (
        503,
        serde_json::json!({
          "error": format!("This periphery has no Kubernetes api: {e:#}")
        }),
      );
    }
  };
  match client
    .review_token(&review.token, &review.audiences)
    .await
  {
    Ok(status) => {
      // The TokenReview's status, reshaped as the
      // ReviewedKubernetesToken Core reads.
      let audiences = status["audiences"]
        .as_array()
        .cloned()
        .unwrap_or_default();
      (
        200,
        serde_json::json!({
          "authenticated":
            status["authenticated"].as_bool().unwrap_or(false),
          "username":
            status["user"]["username"].as_str().unwrap_or_default(),
          "audiences": audiences,
          "error": status["error"].as_str().unwrap_or_default(),
        }),
      )
    }
    Err(e) => {
      warn!("Token review failed | {e:#}");
      (502, serde_json::json!({ "error": format!("{e:#}") }))
    }
  }
}

// ==================
// = MOUNT TRIGGERS =
// ==================

/// Why a [MountTrigger::wait] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeReason {
  /// A change event (or reconnect / ForceSync) marked the mount
  /// dirty: sync now (after the debounce).
  Triggered,
  /// The reconcile interval elapsed with no event: run the
  /// periodic full sync anyway (bounds staleness against dropped
  /// events and undetectable remote changes).
  Timeout,
  /// Shutdown was requested.
  Shutdown,
}

struct TriggerInner {
  /// The filesystem id this mount serves, for
  /// [ChangeEvent::FilesystemChanged] routing.
  filesystem: Option<String>,
  /// Whether the mount's contents depend on secret environments
  /// (interpolated filesystem mounts, env file mounts):
  /// [ChangeEvent::EnvironmentsChanged] routes to these. Coarse
  /// on purpose — a spurious wake costs one change-gated sync.
  env_dependent: bool,
  dirty: Mutex<bool>,
  cond: Condvar,
}

/// The event-driven replacement for the mount loops' interval
/// sleep. Registered per mount attempt; drops deregister (the
/// registry holds weak references). Clones share the dirty flag
/// (and keep the registration alive): the local change watcher
/// holds one to wake the mount thread from its callback.
#[derive(Clone)]
pub struct MountTrigger(Arc<TriggerInner>);

static TRIGGERS: Mutex<Vec<Weak<TriggerInner>>> =
  Mutex::new(Vec::new());

pub fn register_trigger(
  filesystem: Option<String>,
  env_dependent: bool,
) -> MountTrigger {
  let inner = Arc::new(TriggerInner {
    filesystem,
    env_dependent,
    dirty: Mutex::new(false),
    cond: Condvar::new(),
  });
  let mut triggers = TRIGGERS.lock().expect("triggers lock poisoned");
  triggers.retain(|trigger| trigger.strong_count() > 0);
  triggers.push(Arc::downgrade(&inner));
  MountTrigger(inner)
}

impl MountTrigger {
  /// Blocks until an event marks this mount dirty, `max` elapses,
  /// or shutdown. Waits in short increments so a shutdown racing
  /// registration can never hang the thread.
  pub fn wait(&self, max: Duration) -> WakeReason {
    let deadline = Instant::now() + max;
    let mut dirty =
      self.0.dirty.lock().expect("trigger lock poisoned");
    loop {
      if crate::should_shutdown() {
        return WakeReason::Shutdown;
      }
      if *dirty {
        *dirty = false;
        return WakeReason::Triggered;
      }
      let now = Instant::now();
      if now >= deadline {
        return WakeReason::Timeout;
      }
      let (guard, _) = self
        .0
        .cond
        .wait_timeout(
          dirty,
          (deadline - now).min(Duration::from_millis(250)),
        )
        .expect("trigger lock poisoned");
      dirty = guard;
    }
  }

  /// Clears the dirty flag: called after the debounce sleep so a
  /// burst of events collapses into one sync.
  pub fn clear(&self) {
    *self.0.dirty.lock().expect("trigger lock poisoned") = false;
  }

  /// Clears the dirty flag, returning whether it was set: a
  /// [MountTrigger::wait] that never blocks, for a FUSE mount, which
  /// has no sync loop to wake but must learn of the changes its
  /// shared snapshots cannot outlive (see
  /// [crate::filesystem::fuse]).
  pub fn take_dirty(&self) -> bool {
    std::mem::take(
      &mut *self.0.dirty.lock().expect("trigger lock poisoned"),
    )
  }

  /// Marks this mount dirty directly, waking a concurrent
  /// [MountTrigger::wait]. Used by the local change watcher —
  /// pushed change events route through their interest instead.
  pub fn wake(&self) {
    wake(&self.0);
  }
}

/// A trigger outside the global registry, so tests exercising it
/// cannot be cross-woken by concurrent tests routing events.
#[cfg(test)]
pub fn unregistered_trigger() -> MountTrigger {
  MountTrigger(Arc::new(TriggerInner {
    filesystem: None,
    env_dependent: false,
    dirty: Mutex::new(false),
    cond: Condvar::new(),
  }))
}

fn wake(inner: &TriggerInner) {
  *inner.dirty.lock().expect("trigger lock poisoned") = true;
  inner.cond.notify_all();
}

fn for_each_trigger(f: impl Fn(&TriggerInner)) {
  let mut triggers = TRIGGERS.lock().expect("triggers lock poisoned");
  triggers.retain(|trigger| match trigger.upgrade() {
    Some(inner) => {
      f(&inner);
      true
    }
    None => false,
  });
}

/// Wakes every mount loop (a reconnect, ForceSync, an everything
/// event). No evidence of a change by itself: the change hooks
/// hear only from [route_event] and the sync passes.
pub fn wake_all() {
  for_each_trigger(wake);
}

/// Wakes the mount loops the event concerns, and tells the change
/// hooks about the FUSE mounts it concerns (those have no sync
/// pass to report a change from). A reconnect or ForceSync wakes
/// the loops but is no evidence of a change, so it never reaches
/// the hooks.
fn route_event(event: &ChangeEvent) {
  match event {
    ChangeEvent::FilesystemChanged { id } => {
      for_each_trigger(|inner| {
        if inner.filesystem.as_deref() == Some(id.0.as_str()) {
          wake(inner);
        }
      });
      crate::hooks::filesystem_changed(id);
    }
    ChangeEvent::EnvironmentsChanged { .. } => {
      for_each_trigger(|inner| {
        if inner.env_dependent {
          wake(inner);
        }
      });
      crate::hooks::environments_changed();
    }
    ChangeEvent::AllChanged => {
      wake_all();
      crate::hooks::all_changed();
    }
  }
}

/// Wakes every waiting mount thread so they observe the shutdown
/// flag immediately (they re-check it on every wakeup anyway,
/// bounded by the 250ms wait increments).
pub fn notify_shutdown() {
  for_each_trigger(|inner| inner.cond.notify_all());
}

/// The debounce applied after a Triggered wake.
pub fn sync_debounce() -> Duration {
  Duration::from_millis(periphery_config().sync_debounce_ms)
}

/// How soon a mount retries after a sync failed while connected
/// (a Core error, a request timeout). Deliberately much shorter
/// than the reconcile interval: an error must not leave a mount
/// stale for the full `sync_interval`, and a disconnection is
/// handled separately (the reconnect wakes every trigger).
pub const SYNC_ERROR_RETRY: Duration = Duration::from_secs(15);

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    environment::EnvironmentId, filesystem::FilesystemId,
  };

  use super::*;

  /// One test exercises the whole registry (it is a global; two
  /// tests routing concurrently would wake each other's triggers).
  #[test]
  fn triggers_route_wakes_and_collapse_bursts() {
    let short = Duration::from_millis(30);
    let fs_trigger =
      register_trigger(Some("fs_1".to_string()), false);
    let env_trigger = register_trigger(None, true);

    // Nothing pending: both time out.
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);
    assert_eq!(env_trigger.wait(short), WakeReason::Timeout);

    // Filesystem events reach only the matching filesystem.
    route_event(&ChangeEvent::FilesystemChanged {
      id: FilesystemId("fs_1".into()),
    });
    route_event(&ChangeEvent::FilesystemChanged {
      id: FilesystemId("fs_other".into()),
    });
    assert_eq!(fs_trigger.wait(short), WakeReason::Triggered);
    // The dirty flag was consumed: a second wait times out.
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);
    assert_eq!(env_trigger.wait(short), WakeReason::Timeout);

    // Environment events (ids are informational) reach only
    // env-dependent mounts.
    route_event(&ChangeEvent::EnvironmentsChanged {
      ids: vec![EnvironmentId("env_1".into())],
    });
    assert_eq!(env_trigger.wait(short), WakeReason::Triggered);
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);

    // AllChanged / ForceSync / reconnect reach everything.
    wake_all();
    assert_eq!(fs_trigger.wait(short), WakeReason::Triggered);
    assert_eq!(env_trigger.wait(short), WakeReason::Triggered);

    // A wake landing during the debounce is collapsed by clear().
    wake_all();
    fs_trigger.clear();
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);

    // A wake from another thread interrupts a blocking wait.
    let waiter = std::thread::spawn(move || {
      fs_trigger.wait(Duration::from_secs(5))
    });
    std::thread::sleep(Duration::from_millis(50));
    route_event(&ChangeEvent::AllChanged);
    assert_eq!(waiter.join().unwrap(), WakeReason::Triggered);

    // Dropped triggers are pruned from the registry.
    drop(env_trigger);
    wake_all();
    let live = TRIGGERS
      .lock()
      .unwrap()
      .iter()
      .filter(|t| t.strong_count() > 0)
      .count();
    assert_eq!(live, 0);
  }
}
