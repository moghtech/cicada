//! Change hooks: reloading or restarting the applications that
//! consume a mount once its contents changed on disk.
//!
//! Applications embedding `cicada_loader` learn of changes
//! themselves (`on_change`, `CICADA_EXIT_ON_CHANGE`). Everything
//! else keeps running on stale configuration after a rotation until
//! something restarts or reloads it, which is what a hook does: a
//! configured action (see [spec]) run once the bytes of a mount it
//! selects actually changed.
//!
//! The mount loops report a changed pass through [changed] (see
//! [SyncChanges::fires] for the rule), FUSE mounts through the
//! change events Core pushes ([filesystem_changed] and friends,
//! since a FUSE mount writes nothing). One dispatcher task
//! coalesces the reports per hook (an application with several
//! mounts is restarted once per change wave, see [schedule]), runs
//! the actions, retries failures with backoff and stops on
//! shutdown.

use std::{
  fmt,
  path::PathBuf,
  sync::{Arc, Mutex, OnceLock},
  time::Duration,
};

use cicada_client::{
  api::ws::MountKind, device::Shutdown,
  entities::filesystem::FilesystemId,
};
use futures_util::FutureExt as _;
use tokio::{sync::Notify, task::JoinSet, time::Instant};
use tracing::Instrument as _;

use crate::options::{
  EnvironmentMountOptions, FilesystemMountOptions,
};

mod change;
mod docker;
mod exec;
mod http;
mod schedule;
mod signal;
mod spec;

pub use change::SyncChanges;
pub use spec::{Hook, ParseContext};

use schedule::{Completion, Launch, Scheduler, SlotConfig};

/// Retries a failed hook run gets by default (`retries=` overrides).
pub const DEFAULT_RETRIES: u32 = 3;
/// How long [shutdown] waits for runs in flight before abandoning
/// them: the mounts' own shutdown needs most of the process budget.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// A configured mount as the hooks see it: what selectors match
/// against, and what an action is told changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRef {
  pub kind: MountKind,
  /// Filesystem mounts: the filesystem name. Environment mounts:
  /// the environments joined with `+` (their internal name joins
  /// with `,`, which the spec grammar uses to separate selectors).
  pub name: String,
  pub mountpoint: PathBuf,
  pub filesystem: Option<FilesystemId>,
  pub environments: Vec<String>,
  pub rw: bool,
}

impl MountRef {
  pub fn filesystem(options: &FilesystemMountOptions) -> MountRef {
    MountRef {
      kind: options.kind.into(),
      name: options.name.clone(),
      mountpoint: options.local_mountpoint.clone(),
      filesystem: Some(options.filesystem.clone()),
      environments: options.environments.clone(),
      rw: options.rw,
    }
  }

  pub fn environment(options: &EnvironmentMountOptions) -> MountRef {
    MountRef {
      kind: options.format.into(),
      name: options.environments.join("+"),
      mountpoint: options.local_mountpoint.clone(),
      filesystem: None,
      environments: options.environments.clone(),
      rw: false,
    }
  }

  fn kind_label(&self) -> &'static str {
    match self.kind {
      MountKind::Tmpfs => "tmpfs",
      MountKind::Fuse => "fuse",
      MountKind::EnvFile => "environment file",
      MountKind::SecretDir => "secret directory",
      MountKind::Loader => "loader",
    }
  }
}

impl fmt::Display for MountRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "{} {} at {}",
      self.kind_label(),
      self.name,
      self.mountpoint.display()
    )
  }
}

/// What reported the change a hook runs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookTrigger {
  /// A sync pass wrote different bytes to the mount's target.
  Sync,
  /// Core pushed a change event for a FUSE mount, which serves
  /// its contents live and writes nothing.
  Event,
}

impl HookTrigger {
  pub fn as_str(self) -> &'static str {
    match self {
      HookTrigger::Sync => "sync",
      HookTrigger::Event => "event",
    }
  }
}

/// One coalesced wave of changes a hook runs for: the mounts that
/// changed, deduped by mountpoint, first change first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookChange {
  pub mounts: Vec<MountRef>,
  pub trigger: HookTrigger,
}

impl HookChange {
  /// The changed mounts' names, comma separated.
  pub fn mount_names(&self) -> String {
    self
      .mounts
      .iter()
      .map(|mount| mount.name.as_str())
      .collect::<Vec<_>>()
      .join(",")
  }

  /// The changed mounts' mountpoints, comma separated.
  pub fn mountpoints(&self) -> String {
    self
      .mounts
      .iter()
      .map(|mount| mount.mountpoint.to_string_lossy())
      .collect::<Vec<_>>()
      .join(",")
  }

  /// Every environment the changed mounts use, in order, deduped,
  /// comma separated.
  pub fn environments(&self) -> String {
    let mut environments = Vec::<&str>::new();
    for mount in &self.mounts {
      for environment in &mount.environments {
        if !environments.contains(&environment.as_str()) {
          environments.push(environment);
        }
      }
    }
    environments.join(",")
  }
}

impl fmt::Display for HookChange {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for (i, mount) in self.mounts.iter().enumerate() {
      if i > 0 {
        f.write_str(", ")?;
      }
      write!(f, "{} ({})", mount.name, mount.mountpoint.display())?;
    }
    Ok(())
  }
}

// ==============
// = DISPATCHER =
// ==============

/// A FUSE mount, whose changes arrive as events rather than
/// through a sync pass.
struct EventMount {
  mount: MountRef,
  filesystem: FilesystemId,
  interpolated: bool,
}

/// The one dispatcher of the process, see [init].
pub struct Dispatcher {
  hooks: &'static [Hook],
  debounce: Duration,
  event_mounts: Vec<EventMount>,
  /// Reported changes waiting for the loop, deduped by mountpoint.
  /// Mount threads only ever take this lock for a push, so a
  /// running action never blocks them.
  inbox: Mutex<Vec<(MountRef, HookTrigger)>>,
  notify: Notify,
  /// Set by [shutdown]; the loop watches the process shutdown too.
  stop: Shutdown,
  task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

static DISPATCHER: OnceLock<Arc<Dispatcher>> = OnceLock::new();

/// Starts the dispatcher for the configured hooks, once the mounts
/// are resolved and before any mount thread runs. With no hooks
/// configured nothing is spawned, and every report below is a
/// no-op. Warns about a hook selecting no configured mount.
pub fn init(
  filesystems: impl Iterator<Item = &'static FilesystemMountOptions>,
  environments: impl Iterator<Item = &'static EnvironmentMountOptions>,
) {
  if DISPATCHER.get().is_some() {
    return;
  }
  let hooks = crate::config::hook_options();
  if hooks.is_empty() {
    debug!("[HOOK] No change hooks configured");
    return;
  }
  let filesystems = filesystems.collect::<Vec<_>>();
  let environments = environments.collect::<Vec<_>>();
  let mounts = filesystems
    .iter()
    .map(|options| MountRef::filesystem(options))
    .chain(
      environments
        .iter()
        .map(|options| MountRef::environment(options)),
    )
    .collect::<Vec<_>>();
  for hook in hooks {
    let matched = mounts
      .iter()
      .filter(|mount| hook.matches(mount))
      .collect::<Vec<_>>();
    if matched.is_empty() {
      warn!(
        "[HOOK] Hook '{}' selects none of the configured mounts, it will never run | mounts: {}",
        hook.label,
        list(mounts.iter())
      );
      continue;
    }
    info!(
      "[HOOK] Hook '{}' runs when these change: {}",
      hook.label,
      list(matched.iter().copied())
    );
    // Core does not exclude the originating device from its
    // events, so an rw FUSE mount's own writes come back as
    // changes and would restart the app that made them.
    for mount in matched {
      if mount.kind == MountKind::Fuse && mount.rw {
        warn!(
          "[HOOK] Hook '{}' selects the writable FUSE mount {mount}: the application's own writes to it trigger the hook",
          hook.label
        );
      }
    }
  }
  let event_mounts = event_mounts(filesystems.iter().copied());
  let dispatcher = DISPATCHER.get_or_init(|| {
    Arc::new(Dispatcher::new(
      hooks,
      crate::config::hook_debounce(),
      event_mounts,
    ))
  });
  let task = tokio::spawn(dispatcher.clone().run());
  *dispatcher.task.lock().unwrap_or_else(|e| e.into_inner()) =
    Some(task);
}

/// The mounts whose changes arrive as Core's events: the FUSE ones.
/// A tmpfs mount reports through its own sync pass, so routing the
/// events to it too would fire its hooks twice.
fn event_mounts<'a>(
  filesystems: impl Iterator<Item = &'a FilesystemMountOptions>,
) -> Vec<EventMount> {
  filesystems
    .filter(|options| {
      matches!(options.kind, crate::options::MountKind::Fuse)
    })
    .map(|options| EventMount {
      mount: MountRef::filesystem(options),
      filesystem: options.filesystem.clone(),
      interpolated: options.interpolated,
    })
    .collect()
}

fn list<'a>(mounts: impl Iterator<Item = &'a MountRef>) -> String {
  let list = mounts.map(MountRef::to_string).collect::<Vec<_>>();
  if list.is_empty() {
    "none".to_string()
  } else {
    list.join(", ")
  }
}

/// A sync pass changed the mount's contents on disk. Non-blocking:
/// called from the mount's own thread.
pub fn changed(mount: &MountRef) {
  if let Some(dispatcher) = DISPATCHER.get() {
    dispatcher.push(mount.clone(), HookTrigger::Sync);
  }
}

/// Core pushed a change of this filesystem: the FUSE mounts serving
/// it changed. Called from the link task.
pub fn filesystem_changed(id: &FilesystemId) {
  if let Some(dispatcher) = DISPATCHER.get() {
    dispatcher.filesystem_changed(id);
  }
}

/// Core pushed a change of secret environments: every interpolated
/// FUSE mount may serve different contents now (the event is
/// coarse, ids are not matched against the mount's environments).
pub fn environments_changed() {
  if let Some(dispatcher) = DISPATCHER.get() {
    dispatcher.environments_changed();
  }
}

/// Core pushed a change of everything: every FUSE mount.
pub fn all_changed() {
  if let Some(dispatcher) = DISPATCHER.get() {
    dispatcher.all_changed();
  }
}

/// Stops the dispatcher: waves still settling are dropped (the
/// mounts are about to be cleared, and restarting an application
/// into cleared secrets helps no one), runs in flight are awaited.
/// Bounded by the caller's shutdown budget.
pub async fn shutdown() {
  let Some(dispatcher) = DISPATCHER.get() else {
    return;
  };
  dispatcher.stop.trigger();
  let task = dispatcher
    .task
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .take();
  let Some(mut task) = task else {
    return;
  };
  match tokio::time::timeout(SHUTDOWN_WAIT, &mut task).await {
    Ok(Ok(())) => {}
    Ok(Err(e)) => error!("[HOOK] The hook dispatcher failed | {e}"),
    Err(_) => {
      task.abort();
      warn!(
        "[HOOK] Hook runs still in flight after {}s, abandoning them",
        SHUTDOWN_WAIT.as_secs()
      );
    }
  }
}

impl Dispatcher {
  fn new(
    hooks: &'static [Hook],
    debounce: Duration,
    event_mounts: Vec<EventMount>,
  ) -> Dispatcher {
    Dispatcher {
      hooks,
      debounce,
      event_mounts,
      inbox: Mutex::new(Vec::new()),
      notify: Notify::new(),
      stop: Shutdown::new(),
      task: Mutex::new(None),
    }
  }

  /// A dispatcher outside the process global, for tests.
  #[cfg(test)]
  fn for_test(
    hooks: &'static [Hook],
    debounce: Duration,
    event_mounts: Vec<EventMount>,
  ) -> Arc<Dispatcher> {
    Arc::new(Dispatcher::new(hooks, debounce, event_mounts))
  }

  /// See [filesystem_changed].
  fn filesystem_changed(&self, id: &FilesystemId) {
    for event_mount in &self.event_mounts {
      if &event_mount.filesystem == id {
        self.push(event_mount.mount.clone(), HookTrigger::Event);
      }
    }
  }

  /// See [environments_changed].
  fn environments_changed(&self) {
    for event_mount in &self.event_mounts {
      if event_mount.interpolated {
        self.push(event_mount.mount.clone(), HookTrigger::Event);
      }
    }
  }

  /// See [all_changed].
  fn all_changed(&self) {
    for event_mount in &self.event_mounts {
      self.push(event_mount.mount.clone(), HookTrigger::Event);
    }
  }

  /// Queues a changed mount for the loop. A mount already queued
  /// is not queued twice; a sync report outranks an event one.
  fn push(&self, mount: MountRef, trigger: HookTrigger) {
    {
      let mut inbox =
        self.inbox.lock().unwrap_or_else(|e| e.into_inner());
      match inbox
        .iter_mut()
        .find(|(queued, _)| queued.mountpoint == mount.mountpoint)
      {
        Some((_, queued_trigger)) => {
          if trigger == HookTrigger::Sync {
            *queued_trigger = HookTrigger::Sync;
          }
        }
        None => inbox.push((mount, trigger)),
      }
    }
    self.notify.notify_one();
  }

  fn take_inbox(&self) -> Vec<(MountRef, HookTrigger)> {
    std::mem::take(
      &mut *self.inbox.lock().unwrap_or_else(|e| e.into_inner()),
    )
  }

  /// The loop: reports in, launches out, completions back. Each
  /// launch runs on its own task, joined here.
  async fn run(self: Arc<Self>) {
    let mut scheduler = Scheduler::new(
      self
        .hooks
        .iter()
        .map(|hook| SlotConfig {
          debounce: hook.debounce.unwrap_or(self.debounce),
          retries: hook.retries.unwrap_or(DEFAULT_RETRIES),
        })
        .collect(),
    );
    let mut runs = JoinSet::<(usize, u64, Option<String>)>::new();
    loop {
      let now = Instant::now();
      for (mount, trigger) in self.take_inbox() {
        let matching = self
          .hooks
          .iter()
          .enumerate()
          .filter(|(_, hook)| hook.matches(&mount))
          .map(|(i, _)| i)
          .collect::<Vec<_>>();
        scheduler.changed(matching, &mount, trigger, now);
      }
      for launch in scheduler.due(now) {
        let hook = &self.hooks[launch.hook];
        let (index, generation) = (launch.hook, launch.generation);
        runs.spawn(async move {
          // A completion lost to a panic outside run_once's own
          // catch_unwind would leave the slot running forever.
          std::panic::AssertUnwindSafe(run_once(hook, launch))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| {
              (
                index,
                generation,
                Some("the hook run panicked".into()),
              )
            })
        });
      }
      // Deadlines are recomputed every iteration from the
      // scheduler's state, so a sleep is never lost to a
      // notification arriving first.
      let deadline = scheduler.next_deadline();
      tokio::select! {
        _ = self.notify.notified() => {}
        _ = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {}
        Some(result) = runs.join_next(), if !runs.is_empty() => {
          self.completed(&mut scheduler, result, false);
        }
        _ = self.stop.triggered() => break,
        _ = crate::device::SHUTDOWN.triggered() => break,
      }
    }
    let dropped = scheduler.drop_pending();
    if dropped > 0 {
      info!(
        "[HOOK] Shutting down: dropping {dropped} pending hook run(s), the mounts are about to be cleared"
      );
    }
    while let Some(result) = runs.join_next().await {
      self.completed(&mut scheduler, result, true);
    }
  }

  /// Books a finished run with the scheduler and logs a failure.
  /// `stopping`: the loop is gone, nothing is retried.
  fn completed(
    &self,
    scheduler: &mut Scheduler,
    result: Result<
      (usize, u64, Option<String>),
      tokio::task::JoinError,
    >,
    stopping: bool,
  ) {
    let (hook, generation, failed) = match result {
      Ok(done) => done,
      Err(e) => {
        // run_once catches panics itself; this is a cancellation.
        if e.is_panic() {
          error!("[HOOK] A hook run panicked | {e}");
        }
        return;
      }
    };
    let label = &self.hooks[hook].label;
    let Some(e) = failed else {
      scheduler.completed(hook, generation, false, Instant::now());
      return;
    };
    match scheduler.completed(hook, generation, true, Instant::now())
    {
      Completion::Retry { .. } if stopping => warn!(
        "[HOOK] '{label}' failed, not retried: shutting down | {e}"
      ),
      Completion::Retry {
        delay,
        next_attempt,
        max_attempts,
      } => warn!(
        "[HOOK] '{label}' failed, retrying in {}s (attempt {next_attempt} of {max_attempts}) | {e}",
        delay.as_secs()
      ),
      Completion::GaveUp { attempts } => error!(
        "[HOOK] '{label}' failed {attempts} time(s), giving up until the next change | {e}"
      ),
      Completion::Superseded => warn!(
        "[HOOK] '{label}' failed, a newer change is pending, not retrying | {e}"
      ),
      Completion::Done | Completion::Stale => {}
    }
  }
}

/// One attempt of a hook: the action under its timeout bound, with
/// a panic contained, spanned and logged. Returns what the loop
/// needs to book the completion: the hook, the launch generation,
/// and the failure if any.
async fn run_once(
  hook: &'static Hook,
  launch: Launch,
) -> (usize, u64, Option<String>) {
  let span = info_span!(
    "HookRun",
    hook = %hook.label,
    action = %hook.action.describe(),
    attempt = launch.attempt,
    mounts = %launch.change,
    trigger = launch.change.trigger.as_str(),
    otel.status_code = tracing::field::Empty,
    otel.status_description = tracing::field::Empty,
  );
  async move {
    info!(
      "[HOOK] Running '{}' for {} (attempt {})",
      hook.label, launch.change, launch.attempt
    );
    let started = Instant::now();
    let run =
      std::panic::AssertUnwindSafe(hook.action.run(&launch.change))
        .catch_unwind();
    let result = match hook.action.timeout_bound() {
      Some(bound) => {
        tokio::time::timeout(bound, run).await.map_err(|_| bound)
      }
      None => Ok(run.await),
    };
    let failed = match result {
      Ok(Ok(Ok(()))) => None,
      Ok(Ok(Err(e))) => Some(format!("{e:#}")),
      Ok(Err(_)) => Some("the action panicked".to_string()),
      Err(bound) => Some(format!("timed out after {bound:?}")),
    };
    match &failed {
      None => info!(
        "[HOOK] '{}' done in {:.1?}",
        hook.label,
        started.elapsed()
      ),
      Some(e) => {
        // The description last, see the MountSync span.
        let span = tracing::Span::current();
        span.record("otel.status_code", "ERROR");
        span.record("otel.status_description", e.as_str());
      }
    }
    (launch.hook, launch.generation, failed)
  }
  .instrument(span)
  .await
}

#[cfg(test)]
mod tests {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use super::{
    spec::{ActionSpec, MountSelector},
    *,
  };

  fn mount(name: &str) -> MountRef {
    MountRef {
      kind: MountKind::EnvFile,
      name: name.to_string(),
      mountpoint: PathBuf::from(format!("/run/cicada/{name}/.env")),
      filesystem: None,
      environments: vec![name.to_string()],
      rw: false,
    }
  }

  /// A hook whose action records every change it runs for and
  /// fails the first `fail` runs, taking `delay` each.
  struct Recorder {
    calls: Mutex<Vec<HookChange>>,
    fail: AtomicUsize,
    delay: Duration,
  }

  impl Recorder {
    fn hook(
      selectors: Vec<MountSelector>,
      fail: usize,
      delay: Duration,
      retries: Option<u32>,
    ) -> (&'static Hook, &'static Recorder) {
      let recorder: &'static Recorder =
        Box::leak(Box::new(Recorder {
          calls: Mutex::new(Vec::new()),
          fail: AtomicUsize::new(fail),
          delay,
        }));
      let action = ActionSpec::Test(Arc::new(move |change| {
        async move {
          tokio::time::sleep(recorder.delay).await;
          recorder.calls.lock().unwrap().push(change);
          if recorder
            .fail
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
              n.checked_sub(1)
            })
            .is_ok()
          {
            Err(anyhow::anyhow!("boom"))
          } else {
            Ok(())
          }
        }
        .boxed()
      }));
      let hook: &'static Hook = Box::leak(Box::new(Hook {
        label: "test".to_string(),
        selectors,
        action,
        debounce: None,
        retries,
      }));
      (hook, recorder)
    }

    fn calls(&self) -> Vec<HookChange> {
      self.calls.lock().unwrap().clone()
    }
  }

  fn hooks(hooks: Vec<&'static Hook>) -> &'static [Hook] {
    // Hooks are moved into one slice; the leaked originals are
    // only used to build it.
    let owned = hooks
      .into_iter()
      .map(|hook| Hook {
        label: hook.label.clone(),
        selectors: hook.selectors.clone(),
        action: hook.action.clone(),
        debounce: hook.debounce,
        retries: hook.retries,
      })
      .collect::<Vec<_>>();
    Box::leak(owned.into_boxed_slice())
  }

  #[tokio::test(start_paused = true)]
  async fn coalesces_a_wave_into_one_run_and_retries_failures() {
    let (hook, recorder) = Recorder::hook(
      vec![MountSelector::All],
      1,
      Duration::from_millis(10),
      Some(2),
    );
    let dispatcher = Dispatcher::for_test(
      hooks(vec![hook]),
      Duration::from_secs(1),
      Vec::new(),
    );
    let task = tokio::spawn(dispatcher.clone().run());

    // Two mounts within the debounce: one run with both.
    dispatcher.push(mount("a"), HookTrigger::Sync);
    tokio::time::sleep(Duration::from_millis(500)).await;
    dispatcher.push(mount("b"), HookTrigger::Event);
    dispatcher.push(mount("a"), HookTrigger::Sync);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(recorder.calls().is_empty(), "still settling");
    tokio::time::sleep(Duration::from_millis(700)).await;
    let calls = recorder.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].mount_names(), "a,b");
    assert_eq!(calls[0].trigger, HookTrigger::Sync);

    // The first run failed: retried after 1s with the same change.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let calls = recorder.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1], calls[0]);

    // Nothing more.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(recorder.calls().len(), 2);

    dispatcher.stop.trigger();
    task.await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn hooks_run_independently_and_never_concurrently_with_themselves()
   {
    let (slow, slow_recorder) = Recorder::hook(
      vec![MountSelector::All],
      0,
      Duration::from_secs(5),
      None,
    );
    let (fast, fast_recorder) = Recorder::hook(
      vec![MountSelector::All],
      0,
      Duration::from_millis(10),
      None,
    );
    let dispatcher = Dispatcher::for_test(
      hooks(vec![slow, fast]),
      Duration::from_millis(100),
      Vec::new(),
    );
    let task = tokio::spawn(dispatcher.clone().run());

    dispatcher.push(mount("a"), HookTrigger::Sync);
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The fast hook is done while the slow one still runs.
    assert_eq!(fast_recorder.calls().len(), 1);
    assert!(slow_recorder.calls().is_empty());

    // A change during the slow run waits for it, then runs once.
    dispatcher.push(mount("b"), HookTrigger::Sync);
    tokio::time::sleep(Duration::from_millis(50)).await;
    dispatcher.push(mount("c"), HookTrigger::Sync);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(fast_recorder.calls().len(), 2);
    assert_eq!(fast_recorder.calls()[1].mount_names(), "b,c");
    let slow_calls = slow_recorder.calls();
    assert_eq!(slow_calls.len(), 1);
    assert_eq!(slow_calls[0].mount_names(), "a");
    tokio::time::sleep(Duration::from_secs(6)).await;
    let slow_calls = slow_recorder.calls();
    assert_eq!(slow_calls.len(), 2);
    assert_eq!(slow_calls[1].mount_names(), "b,c");

    dispatcher.stop.trigger();
    task.await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn shutdown_drops_pending_and_awaits_in_flight() {
    let (hook, recorder) = Recorder::hook(
      vec![MountSelector::All],
      0,
      Duration::from_secs(2),
      None,
    );
    let dispatcher = Dispatcher::for_test(
      hooks(vec![hook]),
      Duration::from_millis(100),
      Vec::new(),
    );
    let task = tokio::spawn(dispatcher.clone().run());

    dispatcher.push(mount("a"), HookTrigger::Sync);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // In flight; a second wave is pending.
    dispatcher.push(mount("b"), HookTrigger::Sync);
    dispatcher.stop.trigger();
    task.await.unwrap();
    let calls = recorder.calls();
    assert_eq!(calls.len(), 1, "the in-flight run completed");
    assert_eq!(calls[0].mount_names(), "a");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
      recorder.calls().len(),
      1,
      "the pending wave was dropped"
    );
  }

  fn filesystem_options(
    name: &str,
    kind: crate::options::MountKind,
    interpolated: bool,
  ) -> FilesystemMountOptions {
    FilesystemMountOptions {
      name: name.to_string(),
      filesystem: FilesystemId(format!("{name}-id")),
      remote_path: None,
      local_mountpoint: PathBuf::from(format!(
        "/run/cicada/{name}-{}",
        match kind {
          crate::options::MountKind::Fuse => "fuse",
          crate::options::MountKind::Tmpfs => "tmpfs",
        }
      )),
      kind,
      rw: false,
      interpolated,
      environments: Vec::new(),
      uid: None,
      gid: None,
      sync_interval: Duration::from_secs(60),
      clear_on_shutdown: true,
      allow: Vec::new(),
      transport: crate::options::Transport::Ws,
    }
  }

  /// Core's change events reach the FUSE mounts only (a tmpfs
  /// mount reports through its sync pass): a filesystem's event
  /// its own mounts, an environments event the interpolated ones,
  /// an everything event all of them.
  #[tokio::test(start_paused = true)]
  async fn events_route_to_the_fuse_mounts_only() {
    use crate::options::MountKind as Kind;
    let fuse_1 = filesystem_options("fs1", Kind::Fuse, true);
    let fuse_2 = filesystem_options("fs2", Kind::Fuse, false);
    let tmpfs_1 = filesystem_options("fs1", Kind::Tmpfs, true);
    let routed =
      event_mounts([&fuse_1, &fuse_2, &tmpfs_1].into_iter());
    assert_eq!(
      routed
        .iter()
        .map(|event_mount| &event_mount.mount.mountpoint)
        .collect::<Vec<_>>(),
      vec![&fuse_1.local_mountpoint, &fuse_2.local_mountpoint]
    );
    assert!(routed[0].interpolated && !routed[1].interpolated);

    let (hook, recorder) = Recorder::hook(
      vec![MountSelector::All],
      0,
      Duration::ZERO,
      None,
    );
    let dispatcher = Dispatcher::for_test(
      hooks(vec![hook]),
      Duration::from_millis(100),
      routed,
    );
    let inbox = |dispatcher: &Dispatcher| {
      dispatcher
        .take_inbox()
        .into_iter()
        .map(|(mount, trigger)| (mount.mountpoint, trigger))
        .collect::<Vec<_>>()
    };

    dispatcher.filesystem_changed(&fuse_1.filesystem);
    assert_eq!(
      inbox(&dispatcher),
      vec![(fuse_1.local_mountpoint.clone(), HookTrigger::Event)]
    );
    dispatcher.filesystem_changed(&FilesystemId("other".into()));
    assert!(inbox(&dispatcher).is_empty());
    dispatcher.environments_changed();
    assert_eq!(
      inbox(&dispatcher),
      vec![(fuse_1.local_mountpoint.clone(), HookTrigger::Event)]
    );
    dispatcher.all_changed();
    assert_eq!(
      inbox(&dispatcher),
      vec![
        (fuse_1.local_mountpoint.clone(), HookTrigger::Event),
        (fuse_2.local_mountpoint.clone(), HookTrigger::Event),
      ]
    );
    // A sync report of a queued mount upgrades its trigger; an
    // event never downgrades one.
    dispatcher.all_changed();
    dispatcher.push(MountRef::filesystem(&fuse_2), HookTrigger::Sync);
    dispatcher.filesystem_changed(&fuse_2.filesystem);
    assert_eq!(
      inbox(&dispatcher),
      vec![
        (fuse_1.local_mountpoint.clone(), HookTrigger::Event),
        (fuse_2.local_mountpoint.clone(), HookTrigger::Sync),
      ]
    );

    // Through the loop: one run for the wave, with its trigger.
    let task = tokio::spawn(dispatcher.clone().run());
    dispatcher.filesystem_changed(&fuse_1.filesystem);
    dispatcher.environments_changed();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let calls = recorder.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].mount_names(), "fs1");
    assert_eq!(calls[0].trigger, HookTrigger::Event);
    dispatcher.stop.trigger();
    task.await.unwrap();
  }

  #[test]
  fn change_summaries() {
    let mut a = mount("app");
    a.environments = vec!["app".into(), "app/prod".into()];
    let mut b = mount("db");
    b.environments = vec!["app/prod".into(), "db".into()];
    let change = HookChange {
      mounts: vec![a, b],
      trigger: HookTrigger::Sync,
    };
    assert_eq!(change.mount_names(), "app,db");
    assert_eq!(
      change.mountpoints(),
      "/run/cicada/app/.env,/run/cicada/db/.env"
    );
    assert_eq!(change.environments(), "app,app/prod,db");
    assert_eq!(
      change.to_string(),
      "app (/run/cicada/app/.env), db (/run/cicada/db/.env)"
    );
  }
}
