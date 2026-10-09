//! The loader's background work: the websocket link to Core (pushed
//! change events, device commands), scheduled key rotation, and the
//! refresh that turns events into [Change] notifications. Runs on a
//! tokio runtime, either the application's ([run]) or a dedicated
//! thread's ([spawn]), once per process.

use std::{
  future::Future,
  pin::Pin,
  sync::{Arc, LazyLock, Mutex},
  task::Poll,
  time::{Duration, Instant},
};

use anyhow::{Context as _, anyhow};
use cicada_client::{
  api::ws::{ChangeEvent, DeviceCommand, MountInfo},
  device::{LinkHooks, Shutdown, link, rotation},
  ws::WsConnection,
};
use tokio::{sync::Notify, task::JoinHandle};
use tracing::{debug, error, info, warn};

use crate::{
  Loader, Trigger,
  cache::{Affected, Cache, Key},
  config::ExitOnChange,
  notify::{Change, publish},
};

/// How soon a failed refresh retries, while connected. Deliberately
/// much shorter than a reconcile interval: an error must not leave
/// an entry stale for long, and a disconnection is handled
/// separately (the reconnect refreshes everything).
const REFRESH_ERROR_RETRY: Duration = Duration::from_secs(15);
/// How long after Core applied a repeat Hello the entries it
/// declared are refreshed once: Core subscribed the connection to
/// their change events then, and a change landing between the
/// entry's first fetch and that moment was not pushed. Core
/// acknowledges the Hello it applied; an older Core which doesn't
/// is taken to apply it as it goes out, which this leaves a moment
/// for.
const DECLARED_SETTLE: Duration = Duration::from_secs(1);

/// The loader's shutdown: the device observes it (rotation stops at
/// its checkpoints), and so do the link supervisor and the refresh.
/// Process wide, created before the loader is (the device needs it),
/// so [Handle::shutdown] works without initializing anything.
pub(crate) static SHUTDOWN: LazyLock<Shutdown> =
  LazyLock::new(Shutdown::new);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
  Idle,
  Running,
  /// Ran and was shut down: the background runs once per process.
  Stopped,
}

static STATE: Mutex<State> = Mutex::new(State::Idle);

fn state() -> std::sync::MutexGuard<'static, State> {
  STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the background is running: then loads serve the cache
/// the background keeps current instead of fetching (while the link
/// is connected, see [crate::load]). An application that starts the
/// background with [run] checks this first: `CICADA_BACKGROUND` (or
/// what implies it) starts one on the first load.
pub fn background_running() -> bool {
  *state() == State::Running
}

/// The claim on the one background per process. Dropping it
/// releases the claim: to `Idle` when nothing ran (a failed
/// initialization, a runtime that could not be built), so a later
/// start may, and to `Stopped` once the background ran, triggering
/// the shutdown so a future dropped mid-run (an aborted task, a
/// runtime shut down) takes its tasks with it.
struct Claim {
  ran: bool,
}

impl Drop for Claim {
  fn drop(&mut self) {
    if self.ran {
      SHUTDOWN.trigger();
    }
    *state() = if self.ran {
      State::Stopped
    } else {
      State::Idle
    };
  }
}

fn claim() -> anyhow::Result<Claim> {
  let mut state = state();
  match *state {
    State::Idle => {
      *state = State::Running;
      Ok(Claim { ran: false })
    }
    State::Running => {
      Err(anyhow!("The cicada_loader background is already running"))
    }
    State::Stopped => Err(anyhow!(
      "The cicada_loader background was stopped: it runs once per process"
    )),
  }
}

/// The background thread, see [spawn]. Dropping it detaches the
/// thread, which then lives for the process (the auto-started
/// background does).
pub struct Handle {
  thread: Option<std::thread::JoinHandle<anyhow::Result<()>>>,
}

impl Handle {
  /// Asks the background to stop: the link closes, the supervisors
  /// end, loads go back to fetching. Final: the background runs once
  /// per process. Does not wait, see [Self::join].
  pub fn shutdown(&self) {
    SHUTDOWN.trigger();
  }

  /// Waits for the thread to end, returning how [run] ended.
  pub fn join(mut self) -> anyhow::Result<()> {
    match self.thread.take() {
      Some(thread) => thread.join().map_err(|_| {
        anyhow!("The cicada_loader background thread panicked")
      })?,
      None => Ok(()),
    }
  }

  /// [Self::shutdown] then [Self::join].
  pub fn stop(self) -> anyhow::Result<()> {
    self.shutdown();
    self.join()
  }
}

/// The background the environment started on the first load
/// ([auto_start]), until [spawn] hands it over.
static AUTO: Mutex<Option<Handle>> = Mutex::new(None);

fn auto() -> std::sync::MutexGuard<'static, Option<Handle>> {
  AUTO.lock().unwrap_or_else(|e| e.into_inner())
}

/// Starts the background on a dedicated thread (`cicada-loader`)
/// with its own single threaded tokio runtime, so it works for
/// applications with and without an async runtime of their own and
/// never nests runtimes. Returns at once; the thread initializes the
/// loader (the `CICADA_...` environment, the device's access) if the
/// first load has not. An initialization error ends the thread, is
/// logged, comes back from [Handle::join], and every load reports it
/// too; the background may then be started again.
///
/// When `CICADA_BACKGROUND` (or what implies it) started the
/// background on the first load, the first call returns the handle
/// to that one, so the same code works with and without it.
/// Otherwise errors when the background is running already (a
/// previous call, [run]) or was stopped: it runs once per process.
pub fn spawn() -> anyhow::Result<Handle> {
  let claim = match claim() {
    Ok(claim) => claim,
    Err(e) => {
      if background_running()
        && let Some(handle) = auto().take()
      {
        return Ok(handle);
      }
      return Err(e);
    }
  };
  // A handle left from an auto-started background that ended (its
  // initialization failed) is stale now.
  auto().take();
  spawn_claimed(claim)
}

fn spawn_claimed(claim: Claim) -> anyhow::Result<Handle> {
  let thread = std::thread::Builder::new()
    .name(String::from("cicada-loader"))
    .spawn(move || {
      let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Failed to build the cicada_loader runtime")
        .and_then(|runtime| {
          runtime.block_on(run_claimed(claim, std::future::pending()))
        });
      if let Err(e) = &result {
        error!(
          "The cicada_loader background ended with an error | {e:#}"
        );
      }
      result
    })
    .context("Failed to spawn the cicada_loader thread")?;
  Ok(Handle {
    thread: Some(thread),
  })
}

/// Runs the background on the current tokio runtime until
/// `shutdown` resolves (or [Handle::shutdown] is called from
/// elsewhere), for applications that own a runtime and want the
/// loader's tasks on it. Initializes the loader if the first load
/// has not. Errors when the background runs already (including one
/// `CICADA_BACKGROUND` started on the first load, see
/// [background_running]) or was stopped. Dropping the future (an
/// aborted task) stops the background too. Should one of its tasks
/// end on its own (a bug), the background stops and this returns
/// the error: loads go back to fetching from Core.
///
/// ```no_run
/// # async fn app() -> anyhow::Result<()> {
/// tokio::spawn(cicada_loader::run(async {
///   let _ = tokio::signal::ctrl_c().await;
/// }));
/// # Ok(()) }
/// ```
pub async fn run(
  shutdown: impl Future<Output = ()> + Send,
) -> anyhow::Result<()> {
  let claim = claim()?;
  auto().take();
  run_claimed(claim, shutdown).await
}

async fn run_claimed(
  mut claim: Claim,
  shutdown: impl Future<Output = ()> + Send,
) -> anyhow::Result<()> {
  // Initialization talks to Core over the blocking client.
  let loader = tokio::task::spawn_blocking(crate::loader)
    .await
    .context("The cicada_loader initialization task failed")??;
  if SHUTDOWN.is_triggered() {
    claim.ran = true;
    return Err(anyhow!(
      "The cicada_loader background was stopped: it runs once per process"
    ));
  }
  claim.ran = true;
  run_inner(loader, shutdown).await
}

async fn run_inner(
  loader: &'static Loader,
  shutdown: impl Future<Output = ()> + Send,
) -> anyhow::Result<()> {
  // No process-wide rustls provider is installed: the loader runs in
  // its host's process, which may choose its own (and expect to be
  // the first), and its transports take theirs per connection.
  let device = loader.device.clone();
  // What was loaded so far goes out in the connect Hello.
  loader.declare_all();

  let hooks: Arc<dyn LinkHooks> = Arc::new(LoaderHooks);
  let tasks = vec![
    (
      "link",
      tokio::spawn(link::supervisor(
        device.clone(),
        SHUTDOWN.clone(),
        hooks,
      )),
    ),
    (
      "rotation",
      tokio::spawn(rotation::supervisor(
        device.clone(),
        loader.startup_max_age,
      )),
    ),
    ("refresh", tokio::spawn(REFRESHER.clone().run(loader))),
  ];
  info!("cicada_loader background started");

  let (ended, running) = watch_tasks(tasks, async {
    tokio::select! {
      _ = shutdown => {}
      _ = SHUTDOWN.triggered() => {}
    }
  })
  .await;
  SHUTDOWN.trigger();
  device.link().close();
  for (name, task) in running {
    if tokio::time::timeout(Duration::from_secs(5), task)
      .await
      .is_err()
    {
      warn!(
        "The cicada_loader background {name} task did not stop in time"
      );
    }
  }
  info!("cicada_loader background stopped");
  match ended {
    Some(name) => Err(anyhow!(
      "The cicada_loader background {name} task ended unexpectedly, so the background stopped: loads fetch from Core again"
    )),
    None => Ok(()),
  }
}

/// Waits for `stop`, unless one of `tasks` ends first. Each runs
/// until the shutdown, so one ending early is a bug (or a panic),
/// and nothing would keep the cache current any more: its name is
/// returned, for the caller to stop the rest. Also returns the
/// tasks still running. A stop wins over tasks that already ended:
/// on a shutdown they end on their own, possibly before this is
/// polled again.
async fn watch_tasks(
  mut tasks: Vec<(&'static str, JoinHandle<()>)>,
  stop: impl Future<Output = ()>,
) -> (Option<&'static str>, Vec<(&'static str, JoinHandle<()>)>) {
  let ended = {
    let any_ended = std::future::poll_fn(|cx| {
      for (i, (_, task)) in tasks.iter_mut().enumerate() {
        if let Poll::Ready(result) = Pin::new(task).poll(cx) {
          return Poll::Ready((i, result));
        }
      }
      Poll::Pending
    });
    tokio::select! {
      biased;
      _ = stop => None,
      ended = any_ended => Some(ended),
    }
  };
  let Some((i, result)) = ended else {
    return (None, tasks);
  };
  let (name, _) = tasks.remove(i);
  match result {
    Ok(()) => error!(
      "The cicada_loader background {name} task ended unexpectedly"
    ),
    Err(e) => {
      error!("The cicada_loader background {name} task failed | {e}")
    }
  }
  (Some(name), tasks)
}

/// Starts the background from the first load when the environment
/// asks for it (`CICADA_BACKGROUND`). The handle is kept for [spawn]
/// to hand over; otherwise the thread is never joined and lives for
/// the process.
pub(crate) fn auto_start() {
  // Held across the start: a concurrent spawn waits for the handle
  // instead of finding the background running without one.
  let mut auto = auto();
  let started = claim().and_then(spawn_claimed);
  match started {
    Ok(handle) => {
      info!(
        "Started the cicada_loader background (CICADA_BACKGROUND)"
      );
      *auto = Some(handle);
    }
    // Already running (the application called spawn / run first).
    Err(e) => {
      debug!("Not auto-starting the cicada_loader background | {e:#}")
    }
  }
}

/// Tells the refresher a new entry was declared to Core, to refresh
/// it once Core subscribed the connection to its events.
pub(crate) fn declared(key: Key) {
  REFRESHER.declared(key);
}

/// What the link's pushes mean for the loaded entries, collected
/// between refresh passes.
#[derive(Default)]
struct Pending {
  affected: Affected,
  trigger: Option<Trigger>,
  /// Entries to refresh regardless of events: a previous pass could
  /// not fetch them, or they were just declared.
  explicit: Vec<Key>,
  /// Entries declared since the last Hello went out.
  declared: Vec<Key>,
}

#[derive(Default)]
struct Refresher {
  pending: Mutex<Pending>,
  notify: Notify,
}

/// One per process, like the loader: declarations reach it before
/// the background runs.
static REFRESHER: LazyLock<Arc<Refresher>> =
  LazyLock::new(Default::default);

impl Refresher {
  fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
    self.pending.lock().unwrap_or_else(|e| e.into_inner())
  }

  fn declared(&self, key: Key) {
    self.lock().declared.push(key);
  }

  fn mark_all(&self, trigger: Trigger) {
    let mut pending = self.lock();
    pending.affected.mark_all();
    pending.trigger = Some(trigger);
    // The declared entries stay: one loaded after this connection's
    // Hello went out is only subscribed once the repeat Hello is
    // processed, and must be refreshed after that, not just now.
    drop(pending);
    self.notify.notify_one();
  }

  fn mark_events(&self, events: &[ChangeEvent]) {
    let mut pending = self.lock();
    for event in events {
      pending.affected.mark_event(event);
    }
    pending.trigger = Some(Trigger::Event);
    drop(pending);
    self.notify.notify_one();
  }

  /// Refresh these entries on the next pass, whatever the events.
  fn mark_keys(&self, keys: Vec<Key>, trigger: Trigger) {
    let mut pending = self.lock();
    for key in keys {
      if !pending.explicit.contains(&key) {
        pending.explicit.push(key);
      }
    }
    pending.trigger.get_or_insert(trigger);
    drop(pending);
    self.notify.notify_one();
  }

  /// The entries declared since the last Hello, to refresh once
  /// Core processed it.
  fn take_declared(&self) -> Vec<Key> {
    std::mem::take(&mut self.lock().declared)
  }

  /// Takes what accumulated: the keys to refresh and the trigger.
  fn take(&self, cache: &Cache) -> (Vec<Key>, Trigger) {
    let mut pending = self.lock();
    let mut keys = if pending.affected.is_empty() {
      Vec::new()
    } else {
      cache.affected(&pending.affected)
    };
    for key in pending.explicit.drain(..) {
      if !keys.contains(&key) {
        keys.push(key);
      }
    }
    let trigger = pending.trigger.take().unwrap_or(Trigger::Event);
    pending.affected = Affected::default();
    (keys, trigger)
  }

  /// The refresh loop: waits for a burst of notifications to
  /// settle, re-fetches what it concerns, notifies on real change.
  async fn run(self: Arc<Self>, loader: &'static Loader) {
    let debounce =
      Duration::from_millis(loader.env.cicada_sync_debounce_ms);
    let interval = loader.sync_interval;
    // Deadlines are kept across iterations: the select recreates
    // its futures every loop, and a sleep restarted on every
    // notification would never fire.
    let mut interval_at = interval
      .and_then(|interval| Instant::now().checked_add(interval));
    let mut retry_at: Option<Instant> = None;
    loop {
      tokio::select! {
        _ = self.notify.notified() => {}
        _ = tokio::time::sleep_until(interval_at.unwrap_or_else(Instant::now).into()), if interval_at.is_some() => {
          interval_at = interval
            .and_then(|interval| Instant::now().checked_add(interval));
          self.mark_all(Trigger::Interval);
        }
        _ = tokio::time::sleep_until(retry_at.unwrap_or_else(Instant::now).into()), if retry_at.is_some() => {
          retry_at = None;
        }
        _ = SHUTDOWN.triggered() => return,
      }
      // Let the burst settle (Core already coalesces per
      // connection; this collapses a reconnect + events, and the
      // loads of a startup batch).
      if SHUTDOWN.sleep(debounce).await {
        return;
      }
      let (keys, trigger) = self.take(&loader.cache);
      if keys.is_empty() {
        continue;
      }
      let refreshing = keys.clone();
      let device = loader.device.clone();
      let refreshed = match tokio::task::spawn_blocking(move || {
        // Built once here, so that a client which can't be built
        // fails the refresh as a whole. The fetches go through the
        // device, which asks nothing while Core refuses it.
        device.client()?;
        anyhow::Ok(loader.cache.refresh(&*device, &refreshing))
      })
      .await
      {
        Ok(Ok(refreshed)) => refreshed,
        Ok(Err(e)) => {
          // The client could not be built: retry everything.
          debug!("Could not refresh loaded configuration | {e:#}");
          self.retry_later(keys, trigger);
          retry_at = Some(Instant::now() + REFRESH_ERROR_RETRY);
          continue;
        }
        Err(e) => {
          error!("The cicada_loader refresh task failed | {e:?}");
          continue;
        }
      };
      if !refreshed.failed.is_empty() {
        self.retry_later(refreshed.failed, trigger);
        retry_at = Some(Instant::now() + REFRESH_ERROR_RETRY);
      }
      if !refreshed.evicted.is_empty() {
        // Dropped entries leave the declaration too.
        loader.declare_all();
      }
      if refreshed.changed.is_empty() {
        continue;
      }
      let change = Change {
        loaded: refreshed.changed,
        trigger,
      };
      let all = loader.cache.loaded();
      let exit = loader.env.cicada_exit_on_change;
      // Callbacks may block (a load of a new key, a channel send):
      // never on a runtime thread.
      let delivered = tokio::task::spawn_blocking(move || {
        let summary = change.to_string();
        publish(change, all);
        if let ExitOnChange::Code(code) = exit {
          warn!(
            "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE)"
          );
          std::process::exit(code);
        }
      })
      .await;
      if let Err(e) = delivered {
        error!("The cicada_loader notification task failed | {e:?}");
      }
    }
  }

  /// Queues entries for the next pass, keeping the trigger that
  /// asked for them.
  fn retry_later(&self, keys: Vec<Key>, trigger: Trigger) {
    let mut pending = self.lock();
    for key in keys {
      if !pending.explicit.contains(&key) {
        pending.explicit.push(key);
      }
    }
    pending.trigger.get_or_insert(trigger);
  }
}

/// The link's events, as the loader reacts to them.
struct LoaderHooks;

impl LinkHooks for LoaderHooks {
  fn on_connect(&self, _conn: &WsConnection) {
    // Anything may have changed while disconnected (or before the
    // first connection).
    REFRESHER.mark_all(Trigger::Reconnect);
  }

  fn on_events(&self, events: Vec<ChangeEvent>) {
    REFRESHER.mark_events(&events);
  }

  fn on_command(&self, command: &DeviceCommand) {
    if let DeviceCommand::ForceSync {} = command {
      info!("Core requested a refresh of the loaded configuration");
      REFRESHER.mark_all(Trigger::ForceSync);
    }
  }

  fn on_hello(&self, _mounts: &[MountInfo]) {
    // The entries this Hello declared were fetched before Core
    // subscribed the connection to their events: refresh them now
    // that it did (a moment later, for a Core which doesn't say
    // when).
    let declared = REFRESHER.take_declared();
    if declared.is_empty() {
      return;
    }
    tokio::spawn(async move {
      tokio::time::sleep(DECLARED_SETTLE).await;
      REFRESHER.mark_keys(declared, Trigger::Event);
    });
  }
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;

  use cicada_client::entities::filesystem::FilesystemId;
  use zeroize::Zeroizing;

  use super::*;
  use crate::cache::EnvForm;

  /// The loader runs inside someone else's process: it never
  /// installs the process-wide rustls provider, which can be set
  /// once (a host installing its own afterwards, expecting it to
  /// take as rustls suggests, would panic, depending on which thread
  /// got there first). Its transports take their provider per
  /// connection.
  #[test]
  fn the_loader_installs_no_process_crypto_provider() {
    let calls = [
      concat!("install_", "crypto_provider("),
      concat!("install_", "default("),
    ];
    for (file, source) in [
      ("lib.rs", include_str!("lib.rs")),
      ("background.rs", include_str!("background.rs")),
      ("cache.rs", include_str!("cache.rs")),
      ("config.rs", include_str!("config.rs")),
      ("env.rs", include_str!("env.rs")),
      ("notify.rs", include_str!("notify.rs")),
      ("path.rs", include_str!("path.rs")),
    ] {
      for call in calls {
        assert!(!source.contains(call), "{file} calls {call}");
      }
    }
  }

  /// The one test of the process wide claim: STATE and SHUTDOWN are
  /// globals, so no other test may depend on them.
  #[test]
  fn claim_runs_once_per_process() {
    let first = claim().expect("idle claims");
    assert!(background_running());
    assert!(claim().is_err(), "second claim while running");
    // Failed initialization: back to Idle, no shutdown.
    drop(first);
    assert_eq!(*state(), State::Idle);
    assert!(!SHUTDOWN.is_triggered());
    // A claim that ran: Stopped, the shutdown triggered, final.
    let mut second = claim().expect("claim after an unused one");
    second.ran = true;
    drop(second);
    assert_eq!(*state(), State::Stopped);
    assert!(SHUTDOWN.is_triggered());
    assert!(!background_running());
    let err = claim().err().expect("stopped refuses");
    assert!(err.to_string().contains("once per process"));
  }

  fn file_key(filesystem: &str, name: &str) -> Key {
    Key::File {
      filesystem: filesystem.into(),
      path: PathBuf::from(name),
      environments: Vec::new(),
    }
  }

  #[test]
  fn refresher_merges_what_accumulated() {
    let cache = Cache::default();
    let app = file_key("app", "config.yaml");
    let other = file_key("other", "config.yaml");
    for (key, id) in [(&app, "fs_app"), (&other, "fs_other")] {
      cache.store_file(
        key.clone(),
        cache.ticket(),
        FilesystemId(id.into()),
        Zeroizing::new(String::new()),
      );
    }
    let stack = Key::Env {
      environments: vec!["app/prod".into()],
    };
    cache.store_env(
      stack.clone(),
      cache.ticket(),
      EnvForm::Vars,
      None,
      Some(Vec::new()),
    );
    let refresher = Refresher::default();

    // Nothing accumulated.
    let (keys, trigger) = refresher.take(&cache);
    assert!(keys.is_empty());
    assert_eq!(trigger, Trigger::Event);

    // An event reaches the entries it concerns.
    refresher.mark_events(&[ChangeEvent::FilesystemChanged {
      id: FilesystemId("fs_other".into()),
    }]);
    assert_eq!(
      refresher.take(&cache),
      (vec![other.clone()], Trigger::Event)
    );

    // Retries and explicit keys are deduplicated, and the trigger
    // that first asked is kept.
    refresher
      .retry_later(vec![app.clone(), app.clone()], Trigger::Interval);
    refresher.mark_keys(vec![app.clone()], Trigger::Event);
    assert_eq!(
      refresher.take(&cache),
      (vec![app.clone()], Trigger::Interval)
    );

    // Everything, once, on a reconnect.
    refresher.mark_keys(vec![app.clone()], Trigger::Event);
    refresher.mark_all(Trigger::Reconnect);
    let (mut keys, trigger) = refresher.take(&cache);
    keys.sort_by_key(|key| key.loaded().to_string());
    assert_eq!(keys, vec![stack, app.clone(), other]);
    assert_eq!(trigger, Trigger::Reconnect);
  }

  /// An entry loaded after the connect Hello is only subscribed once
  /// its repeat Hello is processed: the reconnect refresh must not
  /// forget it.
  #[test]
  fn a_reconnect_keeps_the_declared_entries() {
    let refresher = Refresher::default();
    let key = file_key("app", "late.yaml");
    refresher.declared(key.clone());
    refresher.mark_all(Trigger::Reconnect);
    assert_eq!(refresher.take_declared(), vec![key]);
    assert!(refresher.take_declared().is_empty());
  }

  #[tokio::test]
  async fn a_task_ending_early_is_noticed() {
    let forever = || tokio::spawn(std::future::pending::<()>());
    // Ends on its own: named, the others still running.
    let (ended, running) = watch_tasks(
      vec![("forever", forever()), ("early", tokio::spawn(async {}))],
      std::future::pending(),
    )
    .await;
    assert_eq!(ended, Some("early"));
    assert_eq!(running.len(), 1);
    running.into_iter().for_each(|(_, task)| task.abort());
    // Panics: named too.
    let (ended, _) = watch_tasks(
      vec![("panics", tokio::spawn(async { panic!("boom") }))],
      std::future::pending(),
    )
    .await;
    assert_eq!(ended, Some("panics"));
    // Stopped first: nothing ended, every task handed back.
    let (ended, running) =
      watch_tasks(vec![("forever", forever())], async {}).await;
    assert_eq!(ended, None);
    assert_eq!(running.len(), 1);
    running.into_iter().for_each(|(_, task)| task.abort());
    // A shutdown the tasks saw first (they ended before the watch
    // was polled again): a stop, not a task ending early.
    let shutdown = Shutdown::new();
    let until_shutdown = || {
      let shutdown = shutdown.clone();
      tokio::spawn(async move { shutdown.triggered().await })
    };
    let tasks =
      vec![("link", until_shutdown()), ("refresh", until_shutdown())];
    shutdown.trigger();
    while !tasks.iter().all(|(_, task)| task.is_finished()) {
      tokio::task::yield_now().await;
    }
    // Repeated: an unbiased choice between two ready branches would
    // report the task about half the time.
    let mut tasks = tasks;
    for _ in 0..32 {
      let (ended, running) =
        watch_tasks(tasks, shutdown.triggered()).await;
      assert_eq!(ended, None);
      assert_eq!(running.len(), 2);
      tasks = running;
    }
  }
}
