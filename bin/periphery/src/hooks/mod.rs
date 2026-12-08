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
  collections::HashMap,
  fmt,
  path::PathBuf,
  sync::{Arc, Mutex, OnceLock},
  time::{Duration, SystemTime},
};

use cicada_client::{
  api::{write::ReportHookRun, ws::MountKind},
  device::Shutdown,
  entities::{
    filesystem::FilesystemId, hook_run::MAX_HOOK_RUN_OUTPUT_BYTES,
  },
};
use futures_util::FutureExt as _;
use tokio::{sync::Notify, task::JoinSet, time::Instant};
use tracing::Instrument as _;

use crate::options::{
  EnvironmentMountOptions, FilesystemMountOptions,
};

mod change;
mod container;
mod exec;
mod http;
mod rollout;
mod schedule;
mod served;
mod service;
mod signal;
mod spec;

pub use change::SyncChanges;
pub(crate) use container::ContainerHost;
/// The hook tests' HTTP server, for the tests of other modules
/// calling an API.
#[cfg(test)]
pub(crate) use http::testing;
pub(crate) use rollout::RolloutAction;
pub(crate) use schedule::{MAX_DEBOUNCE, MAX_WAIT_FACTOR, backoff};
pub(crate) use service::{
  DEFAULT_TIMEOUT as SERVICE_TIMEOUT, ServiceAction,
};
pub(crate) use spec::parse_hook_duration;
pub use spec::{Hook, ParseContext, hook_label};

use schedule::{Completion, Launch, Scheduler, SlotConfig};
use served::Probe;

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
  /// The user the mount is configured for (`uid=`), if any: the
  /// application reading it runs as that user, so a `process=` hook
  /// may signal its processes (see [signal]).
  pub uid: Option<u32>,
}

impl MountRef {
  pub fn filesystem(options: &FilesystemMountOptions) -> MountRef {
    MountRef {
      kind: options.ws_kind(),
      name: options.name.clone(),
      mountpoint: options.local_mountpoint.clone(),
      filesystem: Some(options.filesystem.clone()),
      environments: options.environments.clone(),
      rw: options.rw,
      uid: options.uid,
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
      uid: options.uid,
    }
  }

  fn kind_label(&self) -> &'static str {
    match self.kind {
      MountKind::Tmpfs => "tmpfs",
      MountKind::Fuse => "fuse",
      MountKind::EnvFile => "environment file",
      MountKind::SecretDir => "secret directory",
      MountKind::KubernetesSecret => "kubernetes secret",
      MountKind::KubernetesConfigMap => "kubernetes configmap",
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
  /// The first sync after a start of Periphery filled a target that
  /// had no contents ([Refill]). Only a `container=` hook runs for
  /// it, and only for the containers that started while the target
  /// was empty ([spec::ActionSpec::acts_on_refill]). Cicada gets the
  /// report of the run as a report of [HookTrigger::Sync].
  Refill(Refill),
}

impl HookTrigger {
  pub fn as_str(self) -> &'static str {
    match self {
      HookTrigger::Sync => "sync",
      HookTrigger::Event => "event",
      HookTrigger::Refill(_) => "refill",
    }
  }

  /// The wire form a run report carries.
  fn wire(self) -> cicada_client::entities::hook_run::HookTrigger {
    use cicada_client::entities::hook_run::HookTrigger as Wire;
    match self {
      HookTrigger::Sync | HookTrigger::Refill(_) => Wire::Sync,
      HookTrigger::Event => Wire::Event,
    }
  }

  /// The trigger of a wave with the changes of `self` and of
  /// `other`. A sync is more important than an event. An event is
  /// more important than a refill. With a sync or an event in the
  /// wave, the hook runs for each target. Two refills give one
  /// refill, with the time of the two ([Refill::with]).
  fn merge(self, other: HookTrigger) -> HookTrigger {
    match (self, other) {
      (HookTrigger::Sync, _) | (_, HookTrigger::Sync) => {
        HookTrigger::Sync
      }
      (HookTrigger::Event, _) | (_, HookTrigger::Event) => {
        HookTrigger::Event
      }
      (HookTrigger::Refill(one), HookTrigger::Refill(other)) => {
        HookTrigger::Refill(one.with(other))
      }
    }
  }
}

/// The time in which the target of a mount had no contents. This
/// time starts at the clear of the target. It stops at the end of the
/// first sync after a start of Periphery ([HookTrigger::Refill]). An
/// application that started in this time read an empty target. For
/// example, Docker starts the containers again when it starts, and it
/// does not wait until their `depends_on` are healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refill {
  /// The time of the clear that removed the contents of the target,
  /// from its record
  /// ([crate::filesystem::cleared]). `None` if there is no record,
  /// for example after a reboot: the time then has no start.
  pub since: Option<SystemTime>,
  /// The time at the end of the sync that filled the target.
  pub until: SystemTime,
}

impl Refill {
  /// The time of a wave with the refills `self` and `other`: from
  /// the first of the two starts to the last of the two ends. A
  /// container that started in this time read an empty target of the
  /// two, if it uses that target.
  fn with(self, other: Refill) -> Refill {
    Refill {
      since: self
        .since
        .zip(other.since)
        .map(|(one, two)| one.min(two)),
      until: self.until.max(other.until),
    }
  }

  /// Tells if a container that started at `started` started in this
  /// time. This is `true` if it started before the end of the sync,
  /// and after the clear (if the time has a start).
  pub fn contains(&self, started: SystemTime) -> bool {
    self.since.is_none_or(|since| since < started)
      && started < self.until
  }
}

/// The text of the time `at` in a log line or a run report: RFC 3339
/// in UTC, with milliseconds.
pub(crate) fn show_time(at: SystemTime) -> String {
  chrono::DateTime::<chrono::Utc>::from(at)
    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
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

  /// Every environment the changed mounts use, in order, deduped.
  pub fn environment_list(&self) -> Vec<String> {
    let mut environments = Vec::<String>::new();
    for mount in &self.mounts {
      for environment in &mount.environments {
        if !environments.contains(environment) {
          environments.push(environment.clone());
        }
      }
    }
    environments
  }

  /// [HookChange::environment_list], comma separated.
  pub fn environments(&self) -> String {
    self.environment_list().join(",")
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

/// What a run reports to Core beside success or failure: bounded
/// lines the action records as it works (an exec's output, an http
/// response, the containers acted on) — the same text its log lines
/// carry, and as redacted as they are. Cloneable: an action may
/// hand it to a blocking task (the `process=` signals).
#[derive(Clone, Default)]
pub struct RunOutput(Arc<Mutex<OutputLines>>);

#[derive(Default)]
struct OutputLines {
  lines: Vec<String>,
  bytes: usize,
  truncated: bool,
}

impl RunOutput {
  /// How much output one run keeps: past it, lines are dropped
  /// with [Self::DROPPED]. The full text with the marker fits the
  /// output limit of Cicada. As a result, Cicada does not cut a
  /// report in the middle of a line.
  const LIMIT: usize = MAX_HOOK_RUN_OUTPUT_BYTES;
  /// The last line of an output that was cut.
  const DROPPED: &str = "… (more output dropped)";

  pub fn new() -> RunOutput {
    RunOutput::default()
  }

  /// Records one line, while the budget lasts.
  pub fn push(&self, line: impl Into<String>) {
    let line = line.into();
    let mut output = self.0.lock().unwrap_or_else(|e| e.into_inner());
    if output.truncated {
      return;
    }
    // Each line costs its newline in the joined text too, and room
    // stays for the marker.
    let cost = line.len() + 1;
    if output.bytes + cost > Self::LIMIT - Self::DROPPED.len() {
      output.truncated = true;
      output.lines.push(String::from(Self::DROPPED));
      return;
    }
    output.bytes += cost;
    output.lines.push(line);
  }

  /// The recorded lines, joined; None when nothing was recorded.
  pub fn text(&self) -> Option<String> {
    let output = self.0.lock().unwrap_or_else(|e| e.into_inner());
    if output.lines.is_empty() {
      None
    } else {
      Some(output.lines.join("\n"))
    }
  }
}

/// How a finished run's report is shipped: [report_to_core], a
/// no-op with `disable_hook_reports` (see [reporter]), or a recorder
/// in tests.
pub(crate) type ReportFn = Arc<dyn Fn(ReportHookRun) + Send + Sync>;

/// Ships one finished run to Core (`ReportHookRun`), for the device
/// page's hook log: fire and forget on a blocking task (the request
/// blocks, and the dispatcher loop must not). A failed report is
/// logged and dropped — the periphery's own log keeps the full
/// story, and the next run reports again. An older Core that does
/// not know the request fails the same, harmless way. The device
/// picks the transport (refer to
/// [cicada_client::device::Device::report_hook_run]).
fn report_to_core(report: ReportHookRun) {
  tokio::task::spawn_blocking(move || {
    crate::device().report_hook_run(report);
  });
}

/// The reporter of the configuration: [report_to_core], or a no-op
/// with `disable_hook_reports`. The change hooks and the restarts
/// that declared mounts ask for (refer to [crate::declared::restart])
/// both report their runs through it, so the opt-out is read in one
/// place for both. The reporter is called in the context of the
/// runtime.
pub(crate) fn reporter() -> ReportFn {
  if crate::config::periphery_config().disable_hook_reports {
    Arc::new(|_| {})
  } else {
    Arc::new(report_to_core)
  }
}

/// One attempt of an action that a change caused: a run of a hook
/// ([run_once]), or a restart that a declared mount asks for
/// ([crate::declared::restart]). The two run an attempt, tell its
/// failure and report it the same way.
pub(crate) struct Attempt {
  /// Which attempt at the change this is, counting from 1.
  number: u32,
  /// The most attempts the change gets: its retries and the first.
  of: u32,
  /// What the action records as it works, for the report.
  pub output: RunOutput,
  started: Instant,
}

impl Attempt {
  /// The attempt `number` of at most `of`, starting now.
  pub(crate) fn start(number: u32, of: u32) -> Attempt {
    Attempt {
      number,
      of,
      output: RunOutput::new(),
      started: Instant::now(),
    }
  }

  /// How long the attempt has run.
  pub(crate) fn elapsed(&self) -> Duration {
    self.started.elapsed()
  }

  /// Waits for `action`, the action of the attempt, which records to
  /// [Attempt::output]: at most `bound` when one is given, with a
  /// panic contained. A panic must not end the run with no report:
  /// the slot of a hook would stay running, and a declared restart
  /// would stop with no line about it. The result is the failure as
  /// the log and the report tell it, `None` when the action worked.
  pub(crate) async fn finish(
    &self,
    action: impl Future<Output = anyhow::Result<()>>,
    bound: Option<Duration>,
  ) -> Option<String> {
    let run = std::panic::AssertUnwindSafe(action).catch_unwind();
    let result = match bound {
      Some(bound) => {
        tokio::time::timeout(bound, run).await.map_err(|_| bound)
      }
      None => Ok(run.await),
    };
    match result {
      Ok(Ok(Ok(()))) => None,
      Ok(Ok(Err(e))) => Some(format!("{e:#}")),
      Ok(Err(_)) => Some("the action panicked".to_string()),
      Err(bound) => Some(format!("timed out after {bound:?}")),
    }
  }

  /// The report of the attempt to Core, for the Hook Runs section of
  /// the device page: `hook` and `action` as the log lines show them,
  /// the change, and `failed` as [Attempt::finish] gave it.
  /// Everything in it is as redacted as the log lines with the same
  /// text.
  pub(crate) fn report(
    &self,
    hook: String,
    action: String,
    change: &HookChange,
    failed: Option<String>,
  ) -> ReportHookRun {
    ReportHookRun {
      hook,
      action,
      trigger: change.trigger.wire(),
      mounts: change
        .mounts
        .iter()
        .map(|mount| mount.name.clone())
        .collect(),
      mountpoints: change
        .mounts
        .iter()
        .map(|mount| mount.mountpoint.to_string_lossy().into_owned())
        .collect(),
      environments: change.environment_list(),
      attempt: self.number,
      max_attempts: self.of,
      duration_ms: self.elapsed().as_millis().min(u64::MAX as u128)
        as u64,
      error: failed,
      output: self.output.text(),
    }
  }
}

// ==============
// = DISPATCHER =
// ==============

/// A FUSE mount, whose changes arrive as events rather than
/// through a sync pass.
pub struct EventMount {
  mount: MountRef,
  filesystem: FilesystemId,
  interpolated: bool,
  /// The folder it serves (`remote=`), when not the whole filesystem.
  path: Option<PathBuf>,
  transport: crate::options::Transport,
  /// What it served when last looked at, per [Probe] (see
  /// [Dispatcher::moved]).
  last: Mutex<HashMap<Probe, Vec<u8>>>,
}

/// How the dispatcher looks at what a FUSE mount serves:
/// [served::probe], or a stand-in in tests.
type ProbeFn = Arc<
  dyn Fn(&EventMount, Probe) -> anyhow::Result<Option<Vec<u8>>>
    + Send
    + Sync,
>;

/// The one dispatcher of the process, see [init].
pub struct Dispatcher {
  hooks: &'static [Hook],
  debounce: Duration,
  /// The FUSE mounts some hook selects.
  event_mounts: Vec<EventMount>,
  probe: ProbeFn,
  /// Ships each finished run to Core for the device page's hook
  /// log (a no-op with `disable_hook_reports`).
  report: ReportFn,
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
  // Exec actions may leave processes running in the background
  // (a supported pattern); with periphery as the container's PID 1
  // nothing reaps them once their parent exits, and each stays a
  // zombie. An init as PID 1 (compose `init: true`, `docker run
  // --init`) reaps them. Reaping in-process is off the table: a
  // blanket waitpid(-1) would steal the exit statuses the hook
  // runner itself waits on.
  if std::process::id() == 1
    && hooks
      .iter()
      .any(|hook| matches!(hook.action, spec::ActionSpec::Exec(_)))
  {
    warn!(
      "[HOOK] exec= hooks with Periphery as PID 1: background processes their commands leave behind are never reaped and stay zombies | run the container under an init (compose `init: true`, `docker run --init`)"
    );
  }
  let event_mounts = event_mounts(filesystems.iter().copied());
  // Each finished run is reported to Core for the device page's
  // hook log, unless the config opts out.
  let report = reporter();
  let dispatcher = DISPATCHER.get_or_init(|| {
    Arc::new(Dispatcher::new(
      hooks,
      crate::config::hook_debounce(),
      event_mounts,
      Arc::new(served::probe),
      report,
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
      // As the mount reads it: `/` and `.` are the root.
      path: options
        .remote_path
        .clone()
        .filter(|path| crate::filesystem::has_components(path)),
      transport: options.transport,
      last: Mutex::default(),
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
/// called from the mount's own thread. `trigger` is
/// [HookTrigger::Sync], or [HookTrigger::Refill] for a first sync
/// that filled a target with no contents.
pub fn changed(mount: &MountRef, trigger: HookTrigger) {
  if let Some(dispatcher) = DISPATCHER.get() {
    dispatcher.push(mount.clone(), trigger);
  }
}

/// Core pushed a change of this filesystem: the FUSE mounts serving
/// it may serve something else now (see
/// [Dispatcher::filesystem_changed]). Called from the link task.
pub fn filesystem_changed(id: &FilesystemId) {
  if let Some(dispatcher) = DISPATCHER.get() {
    dispatcher.filesystem_changed(id);
  }
}

/// Core pushed a change of secret environments: an interpolated
/// FUSE mount may serve different contents now (see
/// [Dispatcher::environments_changed]).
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
    probe: ProbeFn,
    report: ReportFn,
  ) -> Dispatcher {
    // A FUSE mount no hook selects needs no look at what it serves.
    let event_mounts = event_mounts
      .into_iter()
      .filter(|event_mount| {
        hooks.iter().any(|hook| hook.matches(&event_mount.mount))
      })
      .collect();
    Dispatcher {
      hooks,
      debounce,
      event_mounts,
      probe,
      report,
      inbox: Mutex::new(Vec::new()),
      notify: Notify::new(),
      stop: Shutdown::new(),
      task: Mutex::new(None),
    }
  }

  /// A dispatcher outside the process global, for tests, looking at
  /// what the FUSE mounts serve through `probe` and reporting runs
  /// through `report`.
  #[cfg(test)]
  fn for_test(
    hooks: &'static [Hook],
    debounce: Duration,
    event_mounts: Vec<EventMount>,
    probe: ProbeFn,
    report: ReportFn,
  ) -> Arc<Dispatcher> {
    Arc::new(Dispatcher::new(
      hooks,
      debounce,
      event_mounts,
      probe,
      report,
    ))
  }

  /// See [filesystem_changed]. A mount of the whole filesystem
  /// serves every change of it; one of a folder (`remote=`) only the
  /// changes below it, which its listing tells ([Probe::Listing]).
  fn filesystem_changed(self: &Arc<Self>, id: &FilesystemId) {
    for (index, event_mount) in self.event_mounts.iter().enumerate() {
      if &event_mount.filesystem != id {
        continue;
      }
      if event_mount.path.is_some() {
        self.push_if_moved(index, Probe::Listing);
      } else {
        self.push(event_mount.mount.clone(), HookTrigger::Event);
      }
    }
  }

  /// See [environments_changed]. The event comes for any
  /// environment a mount of the device names: an interpolated mount
  /// changed only when the fingerprint of its own environments
  /// moved ([Probe::Secrets]).
  fn environments_changed(self: &Arc<Self>) {
    for (index, event_mount) in self.event_mounts.iter().enumerate() {
      if event_mount.interpolated {
        self.push_if_moved(index, Probe::Secrets);
      }
    }
  }

  /// Queues the event mount `index` once [Dispatcher::moved] says
  /// what `probe` concerns of it moved. Its Core requests run off
  /// the runtime: called from the link task.
  fn push_if_moved(self: &Arc<Self>, index: usize, probe: Probe) {
    let dispatcher = self.clone();
    tokio::spawn(async move {
      let looking = dispatcher.clone();
      let moved = tokio::task::spawn_blocking(move || {
        looking.moved(index, probe)
      })
      .await
      .unwrap_or(true);
      if moved {
        let mount = dispatcher.event_mounts[index].mount.clone();
        dispatcher.push(mount, HookTrigger::Event);
      }
    });
  }

  /// Whether what `probe` concerns of the event mount `index` moved
  /// since the last look (recorded for the next): true as well when
  /// it cannot be told, the first time, or when the look fails, as
  /// a hook firing once too often costs less than one missing a
  /// change. Blocking.
  fn moved(&self, index: usize, probe: Probe) -> bool {
    let event_mount = &self.event_mounts[index];
    match (self.probe)(event_mount, probe) {
      Ok(Some(now)) => {
        let mut last =
          event_mount.last.lock().unwrap_or_else(|e| e.into_inner());
        last.insert(probe, now.clone()).as_ref() != Some(&now)
      }
      Ok(None) => true,
      Err(e) => {
        debug!(
          "[HOOK] Failed to look at what {} serves, taking it as changed | {e:#}",
          event_mount.mount
        );
        true
      }
    }
  }

  /// What every event mount serves as the dispatcher starts, the
  /// first look its events compare with. Off the runtime.
  fn look_at_event_mounts(self: &Arc<Self>) {
    for (index, event_mount) in self.event_mounts.iter().enumerate() {
      let probes = [
        (event_mount.interpolated).then_some(Probe::Secrets),
        event_mount.path.is_some().then_some(Probe::Listing),
      ];
      for probe in probes.into_iter().flatten() {
        let dispatcher = self.clone();
        tokio::task::spawn_blocking(move || {
          dispatcher.moved(index, probe)
        });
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
  /// is not queued twice; a sync report outranks an event one, and
  /// an event outranks a refill ([HookTrigger::merge]).
  /// Keyed on mountpoint AND kind: the one pair of mounts allowed
  /// to share a mountpoint is a Kubernetes Secret and ConfigMap of
  /// the same `<namespace>/<name>` (see `collide`), and they are
  /// distinct mounts to the hooks.
  fn push(&self, mount: MountRef, trigger: HookTrigger) {
    {
      let mut inbox =
        self.inbox.lock().unwrap_or_else(|e| e.into_inner());
      match inbox.iter_mut().find(|(queued, _)| {
        queued.mountpoint == mount.mountpoint
          && queued.kind == mount.kind
      }) {
        Some((_, queued_trigger)) => {
          *queued_trigger = queued_trigger.merge(trigger);
        }
        None => inbox.push((mount, trigger)),
      }
    }
    self.notify.notify_one();
  }

  /// The hooks that a report of `mount` with `trigger` goes to, by
  /// their index: the hooks that select the mount. A refill goes only
  /// to the hooks that run for it
  /// ([spec::ActionSpec::acts_on_refill]).
  fn hooks_for(
    &self,
    mount: &MountRef,
    trigger: HookTrigger,
  ) -> Vec<usize> {
    let refill = matches!(trigger, HookTrigger::Refill(_));
    self
      .hooks
      .iter()
      .enumerate()
      .filter(|(_, hook)| {
        hook.matches(mount)
          && (!refill || hook.action.acts_on_refill())
      })
      .map(|(i, _)| i)
      .collect()
  }

  fn take_inbox(&self) -> Vec<(MountRef, HookTrigger)> {
    std::mem::take(
      &mut *self.inbox.lock().unwrap_or_else(|e| e.into_inner()),
    )
  }

  /// The loop: reports in, launches out, completions back. Each
  /// launch runs on its own task, joined here.
  async fn run(self: Arc<Self>) {
    self.look_at_event_mounts();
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
        let matching = self.hooks_for(&mount, trigger);
        // The change is on disk now: an action which compares
        // what it finds at its run with what was there at the
        // change takes its look (see [spec::ActionSpec::changed]).
        for hook in &matching {
          self.hooks[*hook].action.changed();
        }
        scheduler.changed(matching, &mount, trigger, now);
      }
      for launch in scheduler.due(now) {
        let hook = &self.hooks[launch.hook];
        let (index, generation) = (launch.hook, launch.generation);
        let report = self.report.clone();
        runs.spawn(async move {
          // A completion lost to a panic outside run_once's own
          // catch_unwind would leave the slot running forever.
          std::panic::AssertUnwindSafe(run_once(hook, launch, report))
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
/// a panic contained ([Attempt::finish]), spanned and logged, and
/// the finished run shipped to Core through `report`. Returns what
/// the loop needs to book the completion: the hook, the launch
/// generation, and the failure if any.
///
/// An attempt that works is logged twice: as it starts, and done,
/// with its duration. No action adds a line of its own saying the
/// same (see [spec::ActionSpec::run]). A failure is logged by
/// [Dispatcher::completed], with what follows it.
///
/// For a refill ([HookTrigger::Refill]), the hook first finds if a
/// target started while the mounts had no contents
/// ([spec::ActionSpec::refill_needed]). If no target started in that
/// time, the hook has no work. It then gives no log line at the info
/// level and no report: this is the usual result when Periphery
/// starts.
async fn run_once(
  hook: &'static Hook,
  launch: Launch,
  report: ReportFn,
) -> (usize, u64, Option<String>) {
  if let HookTrigger::Refill(refill) = launch.change.trigger
    && let Ok(false) = hook.action.refill_needed(&refill).await
  {
    debug!(
      "[HOOK] '{}': no target started while {} had no contents, nothing to do",
      hook.label, launch.change
    );
    return (launch.hook, launch.generation, None);
  }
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
    let refill = match launch.change.trigger {
      HookTrigger::Refill(_) => "the refill of ",
      HookTrigger::Sync | HookTrigger::Event => "",
    };
    info!(
      "[HOOK] Running '{}' for {refill}{} (attempt {})",
      hook.label, launch.change, launch.attempt
    );
    let attempt = Attempt::start(
      launch.attempt,
      hook.retries.unwrap_or(DEFAULT_RETRIES).saturating_add(1),
    );
    let failed = attempt
      .finish(
        hook.action.run(&launch.change, &attempt.output),
        hook.action.timeout_bound(),
      )
      .await;
    match &failed {
      None => info!(
        "[HOOK] '{}' done in {:.1?}",
        hook.label,
        attempt.elapsed()
      ),
      Some(e) => {
        // The description last, see the MountSync span.
        let span = tracing::Span::current();
        span.record("otel.status_code", "ERROR");
        span.record("otel.status_description", e.as_str());
      }
    }
    // Everything in the report is as redacted as the log lines
    // carrying the same text: the label (the sanitized spec), the
    // description, the output the action recorded, and failures
    // built from them.
    report(attempt.report(
      hook.label.clone(),
      hook.action.describe(),
      &launch.change,
      failed.clone(),
    ));
    (launch.hook, launch.generation, failed)
  }
  .instrument(span)
  .await
}

#[cfg(test)]
mod tests {
  use std::{
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
  };

  use tracing::Level;

  use super::{
    spec::{ActionSpec, MountSelector},
    *,
  };
  use crate::tests::util::Logged;

  /// A probe that can never tell (every event fires), for the
  /// tests that send no FUSE events.
  fn untold() -> ProbeFn {
    Arc::new(|_, _| Ok(None))
  }

  /// A reporter dropping every run report, for the tests not
  /// asserting on them.
  fn no_reports() -> ReportFn {
    Arc::new(|_| {})
  }

  /// A reporter keeping every run report, in order.
  fn recorded_reports() -> (ReportFn, Arc<Mutex<Vec<ReportHookRun>>>)
  {
    let reports = Arc::new(Mutex::new(Vec::new()));
    let sink = reports.clone();
    (
      Arc::new(move |report| {
        sink.lock().unwrap().push(report);
      }),
      reports,
    )
  }

  fn mount(name: &str) -> MountRef {
    MountRef {
      kind: MountKind::EnvFile,
      name: name.to_string(),
      mountpoint: PathBuf::from(format!("/run/cicada/{name}/.env")),
      filesystem: None,
      environments: vec![name.to_string()],
      rw: false,
      uid: None,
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
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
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

  /// A `service=` restart compares the service as its run finds it
  /// with the service as it was when the change was on disk: the
  /// dispatcher tells the action of a change as it takes the
  /// report, a debounce before the wave runs. The run then finds a
  /// restart which was asked for in between, and leaves the service
  /// alone. Each of a wave's changes is told, and the last one's
  /// look is the one the run goes by.
  #[tokio::test]
  async fn a_change_is_told_to_the_action_before_its_wave_runs() {
    use super::http::testing::{received, serve};
    fn service(counter: u64) -> &'static str {
      Box::leak(
        format!(
          r#"{{"Version":{{"Index":5}},"Spec":{{"Name":"stack_app","TaskTemplate":{{"ForceUpdate":{counter}}}}}}}"#
        )
        .into_boxed_str(),
      )
    }
    let (base, mut requests) = serve(vec![
      // The looks of two changes, then the run of their wave.
      (200, service(1)),
      (200, service(1)),
      (200, service(2)),
    ])
    .await;
    let hook: &'static Hook = Box::leak(Box::new(
      Hook::parse(
        &format!("*|service=stack_app|host={base}"),
        &ParseContext {
          default_mount_root: Path::new("/run/cicada"),
          container_host: "",
          mountpoints: &[],
        },
      )
      .unwrap(),
    ));
    let (report, reports) = recorded_reports();
    let dispatcher = Dispatcher::for_test(
      hooks(vec![hook]),
      Duration::from_secs(1),
      Vec::new(),
      untold(),
      report,
    );
    let task = tokio::spawn(dispatcher.clone().run());

    dispatcher.push(mount("a"), HookTrigger::Sync);
    let look = received(&mut requests).await;
    assert_eq!(
      (look.method.as_str(), look.path.as_str()),
      ("GET", "/services/stack_app")
    );
    // Not the run's read: the wave is still settling.
    assert!(reports.lock().unwrap().is_empty());
    dispatcher.push(mount("b"), HookTrigger::Sync);
    received(&mut requests).await;
    assert!(reports.lock().unwrap().is_empty());

    // The run: one read, and no update.
    received(&mut requests).await;
    tokio::time::timeout(Duration::from_secs(10), async {
      while reports.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
    })
    .await
    .expect("the run was never reported");
    {
      let reports = reports.lock().unwrap();
      assert_eq!(reports.len(), 1);
      assert_eq!(reports[0].action, "service restart stack_app");
      assert_eq!(reports[0].mounts, ["a", "b"]);
      assert_eq!(reports[0].error, None);
      assert_eq!(
        reports[0].output.as_deref(),
        Some(
          "service stack_app was restarted since the change: nothing to do"
        )
      );
    }
    assert!(requests.try_recv().is_err());
    dispatcher.stop.trigger();
    task.await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn coalesces_a_wave_into_one_run_and_retries_failures() {
    let (hook, recorder) = Recorder::hook(
      vec![MountSelector::All],
      1,
      Duration::from_millis(10),
      Some(2),
    );
    let (report, reports) = recorded_reports();
    let dispatcher = Dispatcher::for_test(
      hooks(vec![hook]),
      Duration::from_secs(1),
      Vec::new(),
      untold(),
      report,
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

    // Every attempt was reported for the device page's hook log:
    // the failure with its error, the retry as attempt 2 of 3 (two
    // retries past the first run), both carrying the change.
    // Scoped: the lint doesn't credit an explicit `drop` before
    // the await below.
    {
      let reports = reports.lock().unwrap();
      assert_eq!(reports.len(), 2);
      assert_eq!(reports[0].hook, "test");
      assert_eq!(reports[0].action, "test");
      assert_eq!(reports[0].mounts, ["a", "b"]);
      assert_eq!(
        reports[0].mountpoints,
        ["/run/cicada/a/.env", "/run/cicada/b/.env"]
      );
      assert_eq!(reports[0].environments, ["a", "b"]);
      assert_eq!(
        reports[0].trigger,
        cicada_client::entities::hook_run::HookTrigger::Sync
      );
      assert_eq!(
        (reports[0].attempt, reports[0].max_attempts),
        (1, 3)
      );
      assert_eq!(reports[0].error.as_deref(), Some("boom"));
      assert!(reports[0].output.is_none());
      assert_eq!(reports[1].attempt, 2);
      assert!(reports[1].error.is_none());
    }

    dispatcher.stop.trigger();
    task.await.unwrap();
  }

  /// Each attempt is logged as it starts, a failed one with what
  /// follows it, and the one that works once: by the run, with its
  /// duration.
  #[tokio::test(start_paused = true)]
  async fn each_attempt_is_logged_and_its_success_once() {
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
      untold(),
      no_reports(),
    );
    let logged = Logged::start();
    let task = tokio::spawn(dispatcher.clone().run());
    dispatcher.push(mount("a"), HookTrigger::Sync);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(recorder.calls().len(), 2);
    dispatcher.stop.trigger();
    task.await.unwrap();

    let lines = logged.lines(Level::INFO);
    assert_eq!(lines.len(), 4, "{lines:#?}");
    assert_eq!(
      lines[..3],
      [
        "INFO [HOOK] Running 'test' for a (/run/cicada/a/.env) (attempt 1)",
        "WARN [HOOK] 'test' failed, retrying in 1s (attempt 2 of 3) | boom",
        "INFO [HOOK] Running 'test' for a (/run/cicada/a/.env) (attempt 2)",
      ]
    );
    assert!(
      lines[3].starts_with("INFO [HOOK] 'test' done in "),
      "{lines:#?}"
    );
  }

  /// The actions add no line of their own to a run that works: it
  /// is logged as it starts and as it is done, and what the action
  /// did is in the run's report and a debug line. (`process=` and
  /// `rollout=` are tested where they send and judge: the first
  /// logs from the blocking pool, the second needs a cluster.)
  #[tokio::test]
  async fn a_run_that_works_is_logged_twice() {
    let (base, _requests) =
      testing::serve(vec![(204, ""), (204, "")]).await;
    let ctx = ParseContext {
      default_mount_root: Path::new("/run/cicada"),
      container_host: &base,
      mountpoints: &[],
    };
    for (spec, did) in [
      ("*|container=app".to_string(), "restart container app: done"),
      (format!("*|http={base}/reload"), "204 No Content"),
      ("*|exec=true".to_string(), "exited 0"),
    ] {
      let hook: &'static Hook =
        Box::leak(Box::new(Hook::parse(&spec, &ctx).unwrap()));
      let (report, reports) = recorded_reports();
      let launch = Launch {
        hook: 0,
        generation: 0,
        attempt: 1,
        change: HookChange {
          mounts: vec![mount("a")],
          trigger: HookTrigger::Sync,
        },
      };
      let logged = Logged::start();
      let (_, _, failed) = run_once(hook, launch, report).await;
      assert_eq!(failed, None, "{spec}");

      let lines = logged.lines(Level::INFO);
      assert_eq!(lines.len(), 2, "{lines:#?}");
      assert_eq!(
        lines[0],
        format!(
          "INFO [HOOK] Running '{}' for a (/run/cicada/a/.env) (attempt 1)",
          hook.label
        )
      );
      assert!(
        lines[1].starts_with(&format!(
          "INFO [HOOK] '{}' done in ",
          hook.label
        )),
        "{lines:#?}"
      );
      let reported = reports.lock().unwrap()[0].output.clone();
      assert!(
        reported
          .as_deref()
          .is_some_and(|output| output.contains(did)),
        "{spec}: {reported:?}"
      );
      let debug = logged.lines(Level::DEBUG);
      assert!(
        debug.iter().any(|line| {
          line.starts_with("DEBUG [HOOK] ") && line.ends_with(did)
        }),
        "{debug:#?}"
      );
    }
  }

  /// The refill of these tests: the mounts had no contents from 10 s
  /// to 20 s after 2027-01-15T08:00:00Z.
  fn refill() -> Refill {
    let at = |secs: u64| {
      SystemTime::UNIX_EPOCH
        + Duration::from_secs(1_800_000_000 + secs)
    };
    Refill {
      since: Some(at(10)),
      until: at(20),
    }
  }

  /// A refill goes only to the hooks that run for it. A `container=`
  /// hook compares the start time of each container with the time of
  /// the refill. Each other hook cannot tell if its target read the
  /// empty mount. A sync or an event goes to each hook that selects
  /// the mount.
  #[tokio::test]
  async fn a_refill_goes_only_to_the_container_hooks() {
    let ctx = ParseContext {
      default_mount_root: Path::new("/run/cicada"),
      container_host: "http://127.0.0.1:1",
      mountpoints: &[],
    };
    let parsed: &'static [Hook] = Box::leak(
      [
        "*|container=app",
        "*|http=http://127.0.0.1:1/reload",
        "*|exec=true",
        "db|container=db",
      ]
      .iter()
      .map(|spec| Hook::parse(spec, &ctx).unwrap())
      .collect::<Vec<_>>()
      .into_boxed_slice(),
    );
    let dispatcher = Dispatcher::for_test(
      parsed,
      Duration::from_secs(1),
      Vec::new(),
      untold(),
      no_reports(),
    );
    for trigger in [HookTrigger::Sync, HookTrigger::Event] {
      assert_eq!(
        dispatcher.hooks_for(&mount("app"), trigger),
        [0, 1, 2]
      );
      assert_eq!(
        dispatcher.hooks_for(&mount("db"), trigger),
        [0, 1, 2, 3]
      );
    }
    let trigger = HookTrigger::Refill(refill());
    assert_eq!(dispatcher.hooks_for(&mount("app"), trigger), [0]);
    assert_eq!(dispatcher.hooks_for(&mount("db"), trigger), [0, 3]);
  }

  /// A refill without a container that started while the mounts had
  /// no contents has no work. The hook then gives no log line at the
  /// info level and no report: this is the usual result when
  /// Periphery starts. If a container started in that time, the run
  /// restarts it. Its report has the trigger of a sync.
  #[tokio::test]
  async fn a_refill_runs_only_for_a_container_that_started_while_empty()
   {
    const BEFORE: &str = r#"{"State":{"Running":true,"StartedAt":"2027-01-15T08:00:05Z"}}"#;
    const DURING: &str = r#"{"State":{"Running":true,"StartedAt":"2027-01-15T08:00:15Z"}}"#;
    let (base, mut requests) = testing::serve(vec![
      (200, BEFORE),
      (200, DURING),
      (200, DURING),
      (204, ""),
    ])
    .await;
    let ctx = ParseContext {
      default_mount_root: Path::new("/run/cicada"),
      container_host: &base,
      mountpoints: &[],
    };
    let hook: &'static Hook = Box::leak(Box::new(
      Hook::parse("*|container=app", &ctx).unwrap(),
    ));
    let launch = || Launch {
      hook: 0,
      generation: 0,
      attempt: 1,
      change: HookChange {
        mounts: vec![mount("a")],
        trigger: HookTrigger::Refill(refill()),
      },
    };

    // The container started before the clear.
    let (report, reports) = recorded_reports();
    let logged = Logged::start();
    let (_, _, failed) = run_once(hook, launch(), report).await;
    assert_eq!(failed, None);
    assert!(reports.lock().unwrap().is_empty());
    let lines = logged.lines(Level::INFO);
    assert!(lines.is_empty(), "{lines:#?}");
    let debug = logged.lines(Level::DEBUG);
    assert!(
      debug.iter().any(|line| line.ends_with(
        "no target started while a (/run/cicada/a/.env) had no contents, nothing to do"
      )),
      "{debug:#?}"
    );
    drop(logged);
    let look = testing::received(&mut requests).await;
    assert_eq!(
      (look.method.as_str(), look.path.as_str()),
      ("GET", "/containers/app/json")
    );

    // The container started while the mounts had no contents.
    let (report, reports) = recorded_reports();
    let logged = Logged::start();
    let (_, _, failed) = run_once(hook, launch(), report).await;
    assert_eq!(failed, None);
    let lines = logged.lines(Level::INFO);
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(
      lines[0],
      "INFO [HOOK] Running '*|container=app' for the refill of a (/run/cicada/a/.env) (attempt 1)"
    );
    assert!(
      lines[1].starts_with("INFO [HOOK] '*|container=app' done in "),
      "{lines:#?}"
    );
    {
      let reports = reports.lock().unwrap();
      assert_eq!(reports.len(), 1);
      assert_eq!(
        reports[0].trigger,
        cicada_client::entities::hook_run::HookTrigger::Sync
      );
      assert_eq!(
        reports[0].output.as_deref(),
        Some(
          "container app started at 2027-01-15T08:00:15.000Z, while the mounts had no contents\nrestart container app: done"
        )
      );
    }
    for (method, path) in [
      ("GET", "/containers/app/json"),
      ("GET", "/containers/app/json"),
      ("POST", "/containers/app/restart"),
    ] {
      let request = testing::received(&mut requests).await;
      assert_eq!(
        (request.method.as_str(), request.path.as_str()),
        (method, path)
      );
    }
    assert!(requests.try_recv().is_err());
  }

  #[tokio::test(start_paused = true)]
  async fn secret_and_configmap_of_one_name_are_distinct_mounts() {
    // The one mountpoint collision `collide` allows: a Kubernetes
    // Secret and ConfigMap of the same `<namespace>/<name>`. A
    // wave touching both must reach a hook selecting either.
    let kube = |kind: MountKind, name: &str| MountRef {
      kind,
      name: name.to_string(),
      mountpoint: PathBuf::from("apps/app"),
      filesystem: None,
      environments: vec![name.to_string()],
      rw: false,
      uid: None,
    };
    let named = |name: &str| MountSelector::Named {
      name: name.to_string(),
      path: PathBuf::from(name),
    };
    let (sec_hook, sec_recorder) = Recorder::hook(
      vec![named("sec")],
      0,
      Duration::from_millis(10),
      None,
    );
    let (cm_hook, cm_recorder) = Recorder::hook(
      vec![named("cm")],
      0,
      Duration::from_millis(10),
      None,
    );
    let (report, _reports) = recorded_reports();
    let dispatcher = Dispatcher::for_test(
      hooks(vec![sec_hook, cm_hook]),
      Duration::from_secs(1),
      Vec::new(),
      untold(),
      report,
    );
    let task = tokio::spawn(dispatcher.clone().run());

    dispatcher.push(
      kube(MountKind::KubernetesSecret, "sec"),
      HookTrigger::Sync,
    );
    dispatcher.push(
      kube(MountKind::KubernetesConfigMap, "cm"),
      HookTrigger::Sync,
    );
    tokio::time::sleep(Duration::from_millis(1600)).await;

    let sec_calls = sec_recorder.calls();
    assert_eq!(sec_calls.len(), 1);
    assert_eq!(sec_calls[0].mount_names(), "sec");
    let cm_calls = cm_recorder.calls();
    assert_eq!(cm_calls.len(), 1, "the configmap mount was dropped");
    assert_eq!(cm_calls[0].mount_names(), "cm");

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
      untold(),
      no_reports(),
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
      untold(),
      no_reports(),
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
          crate::options::MountKind::Kubernetes => "kubernetes",
        }
      )),
      kind,
      kubernetes: None,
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
  /// its own mounts, an everything event all of them. (An
  /// environments event, and a filesystem event for a `remote=`
  /// mount, first look at what the mount serves: see
  /// fuse_hooks_fire_when_what_the_mount_serves_moved.)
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
      untold(),
      no_reports(),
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
    dispatcher.filesystem_changed(&fuse_1.filesystem);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let calls = recorder.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].mount_names(), "fs1");
    assert_eq!(calls[0].trigger, HookTrigger::Event);
    dispatcher.stop.trigger();
    task.await.unwrap();
  }

  /// What a [ProbeFn] stand-in answers: per mount name and probe,
  /// the current state (`Err` for a failing look), and how many
  /// looks were taken.
  type Answers = Arc<
    Mutex<(
      HashMap<(String, Probe), Result<Option<Vec<u8>>, ()>>,
      usize,
    )>,
  >;

  fn scripted(answers: &Answers) -> ProbeFn {
    let answers = answers.clone();
    Arc::new(move |event_mount: &EventMount, probe| {
      let mut answers = answers.lock().unwrap();
      answers.1 += 1;
      answers
        .0
        .get(&(event_mount.mount.name.clone(), probe))
        .cloned()
        .unwrap_or(Ok(None))
        .map_err(|()| anyhow::anyhow!("Core is down"))
    })
  }

  fn answer(
    answers: &Answers,
    name: &str,
    probe: Probe,
    state: Result<Option<&[u8]>, ()>,
  ) {
    answers.lock().unwrap().0.insert(
      (name.to_string(), probe),
      state.map(|state| state.map(<[u8]>::to_vec)),
    );
  }

  /// A FUSE mount's hooks fire when what it serves moved, not on the
  /// event alone (C6-12): an environments event comes for any
  /// environment a mount of the device names, and fires an
  /// interpolated mount only once the fingerprint of its own
  /// environments moved; a filesystem event fires a `remote=` mount
  /// only once the listing below its folder did. When that cannot
  /// be told (no look yet, a volatile fingerprint, a failing look),
  /// it fires, as before.
  #[test]
  fn fuse_hooks_fire_when_what_the_mount_serves_moved() {
    use crate::options::MountKind as Kind;
    let app = filesystem_options("app", Kind::Fuse, true);
    let mut conf = filesystem_options("conf", Kind::Fuse, false);
    conf.remote_path = Some(PathBuf::from("app1"));
    let (hook, _) = Recorder::hook(
      vec![MountSelector::All],
      0,
      Duration::ZERO,
      None,
    );
    let answers = Answers::default();
    let dispatcher = Dispatcher::for_test(
      hooks(vec![hook]),
      Duration::from_millis(100),
      event_mounts([&app, &conf].into_iter()),
      scripted(&answers),
      no_reports(),
    );
    let (app, conf) = (0, 1);
    assert!(dispatcher.event_mounts[conf].path.is_some());

    answer(&answers, "app", Probe::Secrets, Ok(Some(b"fp1")));
    // No look yet: fires (and is the first look).
    assert!(dispatcher.moved(app, Probe::Secrets));
    // Another environment's change: same fingerprint, no run.
    assert!(!dispatcher.moved(app, Probe::Secrets));
    answer(&answers, "app", Probe::Secrets, Ok(Some(b"fp2")));
    assert!(dispatcher.moved(app, Probe::Secrets));
    assert!(!dispatcher.moved(app, Probe::Secrets));
    // Volatile, or a failing look: fires every time, and the last
    // state stands.
    answer(&answers, "app", Probe::Secrets, Ok(None));
    assert!(dispatcher.moved(app, Probe::Secrets));
    assert!(dispatcher.moved(app, Probe::Secrets));
    answer(&answers, "app", Probe::Secrets, Err(()));
    assert!(dispatcher.moved(app, Probe::Secrets));
    answer(&answers, "app", Probe::Secrets, Ok(Some(b"fp2")));
    assert!(!dispatcher.moved(app, Probe::Secrets));

    // A remote= mount, by its listing.
    answer(&answers, "conf", Probe::Listing, Ok(Some(b"l1")));
    assert!(dispatcher.moved(conf, Probe::Listing));
    assert!(!dispatcher.moved(conf, Probe::Listing));
    answer(&answers, "conf", Probe::Listing, Ok(Some(b"l2")));
    assert!(dispatcher.moved(conf, Probe::Listing));
  }

  /// Through the event entry points: the looks run off the runtime
  /// (the link task calls them), and only a moved mount is queued.
  /// The dispatcher's start takes the first look.
  #[tokio::test]
  async fn probed_events_queue_only_moved_mounts() {
    use crate::options::MountKind as Kind;
    let app = filesystem_options("app", Kind::Fuse, true);
    let mut conf = filesystem_options("conf", Kind::Fuse, false);
    conf.remote_path = Some(PathBuf::from("app1"));
    let (hook, _) = Recorder::hook(
      vec![MountSelector::All],
      0,
      Duration::ZERO,
      None,
    );
    let answers = Answers::default();
    answer(&answers, "app", Probe::Secrets, Ok(Some(b"fp1")));
    answer(&answers, "conf", Probe::Listing, Ok(Some(b"l1")));
    let dispatcher = Dispatcher::for_test(
      hooks(vec![hook]),
      Duration::from_secs(60),
      event_mounts([&app, &conf].into_iter()),
      scripted(&answers),
      no_reports(),
    );
    let looks = || answers.lock().unwrap().1;
    let settle = async |looks_now: usize| {
      let start = std::time::Instant::now();
      while looks() < looks_now {
        assert!(start.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
      // The queueing follows the look on the same task.
      tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let queued = |dispatcher: &Dispatcher| {
      dispatcher
        .take_inbox()
        .into_iter()
        .map(|(mount, _)| mount.name)
        .collect::<Vec<_>>()
    };
    dispatcher.look_at_event_mounts();
    settle(2).await;
    assert!(queued(&dispatcher).is_empty());

    // Unchanged: nothing queued.
    dispatcher.environments_changed();
    dispatcher.filesystem_changed(&conf.filesystem);
    settle(4).await;
    assert!(queued(&dispatcher).is_empty());

    // Moved: queued.
    answer(&answers, "app", Probe::Secrets, Ok(Some(b"fp2")));
    dispatcher.environments_changed();
    settle(5).await;
    assert_eq!(queued(&dispatcher), ["app"]);
    answer(&answers, "conf", Probe::Listing, Ok(Some(b"l2")));
    dispatcher.filesystem_changed(&conf.filesystem);
    settle(6).await;
    assert_eq!(queued(&dispatcher), ["conf"]);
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

  /// The output of a run that prints too much stops at a full line
  /// and ends with the marker. The full text with the marker fits
  /// the limit of Cicada. As a result, Cicada does not cut it again
  /// in the middle of a line.
  #[test]
  fn run_output_fits_what_core_stores() {
    let output = RunOutput::new();
    for _ in 0..1000 {
      output.push("x".repeat(99));
    }
    let text = output.text().unwrap();
    assert!(
      text.len() <= MAX_HOOK_RUN_OUTPUT_BYTES,
      "{}",
      text.len()
    );
    assert!(text.ends_with(&format!("\n{}", RunOutput::DROPPED)));
    assert!(text.lines().all(|line| {
      line.len() == 99 || line == RunOutput::DROPPED
    }));
    // A line past the limit by itself: only the marker.
    let output = RunOutput::new();
    output.push("x".repeat(MAX_HOOK_RUN_OUTPUT_BYTES));
    assert_eq!(output.text().as_deref(), Some(RunOutput::DROPPED));
    // An output in the limit stays as it is.
    let output = RunOutput::new();
    output.push("exited 0");
    assert_eq!(output.text().as_deref(), Some("exited 0"));
  }
}
