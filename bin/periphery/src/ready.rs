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
//!
//! The refused marker (`refused_marker`, with the same default
//! place) is for who waits on the ready marker: it is there while
//! waiting does not get the mounts ready, and holds why, a line
//! each. Core refuses the device, Core refuses what a mount
//! delivers, or a mount was given up on. The marker also has a line
//! for a mount with `keys=`, if the environments do not have a
//! secret that `keys=` names. The marker also has a line for a
//! mount spec or a hook spec of the configuration that Periphery
//! cannot read. It has a line for a request of a mount that Core
//! cannot read. Neither marker is written
//! while waiting may still help: Core can't be reached or fails, or
//! is rate limiting. Clocks that are different are told only when
//! they stay different: a host possibly sets its clock a short time
//! after it starts. The images' healthcheck
//! waits for the ready marker, and fails at once on this one.
//!
//! The markers of a Swarm secret driver (`swarm_secret_driver`) do
//! not follow mounts. One Periphery gives the secrets of many
//! services, and Swarm stops a task that is not healthy. A mount
//! that cannot start must not stop the secrets of all the services.
//! The driver writes the ready marker after it connects to Core,
//! when it can start the mounts of the secrets ([init]). Its
//! refused marker tells no mount. It tells a device that Core
//! rejects. The rule is the same for the mounts of the secrets
//! ([Token::detached]) and for the mounts in the configuration of
//! the driver ([Token::new]). A mount in the configuration gives no
//! secrets.

use std::{
  path::{Path, PathBuf},
  sync::{
    Arc, LazyLock, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
};

use tokio::sync::{Notify, watch};

use crate::config::periphery_config;

const READY_MARKER: &str = ".cicada-ready";
const REFUSED_MARKER: &str = ".cicada-refused";

fn marker_path() -> PathBuf {
  let config = periphery_config();
  resolve_marker_path(
    &config.ready_marker,
    &config.default_mount_root,
    READY_MARKER,
  )
}

fn refused_marker_path() -> PathBuf {
  let config = periphery_config();
  resolve_marker_path(
    &config.refused_marker,
    &config.default_mount_root,
    REFUSED_MARKER,
  )
}

/// The configured marker path, falling back to `name`
/// (`.cicada-ready`, `.cicada-refused`) under the mount root when
/// none is configured.
fn resolve_marker_path(
  configured: &Path,
  mount_root: &Path,
  name: &str,
) -> PathBuf {
  if configured.as_os_str().is_empty() {
    mount_root.join(name)
  } else {
    configured.to_path_buf()
  }
}

/// The state of the markers of one Periphery. It has the ready
/// marker, the refused marker, and the count of the mounts that the
/// ready marker waits for.
struct Readiness {
  /// The path of the ready marker.
  ready: PathBuf,
  /// The refused marker.
  refused: RefusedMarker,
  /// `false` for a Swarm secret driver: the markers do not follow
  /// the mounts of the configuration.
  follows_mounts: bool,
  /// The number of mounts that the ready marker waits for. Before
  /// [Readiness::init], the value is `usize::MAX`. As a result, a
  /// token that reports before that time cannot decrease the number
  /// to zero.
  pending: Mutex<usize>,
  /// Set once every mount first reported ready, and never reset:
  /// a mount giving up later still leaves the contents which were
  /// served (see [wait_settled]).
  is_ready: AtomicBool,
  /// Set when the refused marker gets a cause that only a restart of
  /// Periphery clears: a spec that it cannot read, or a mount given
  /// up ([Readiness::spec_refused], [Readiness::given_up]). Never
  /// reset. The `auto_shutdown` timer also starts from here
  /// ([wait_settled]).
  refused_for_good: AtomicBool,
  notify: Notify,
  /// Tells if the shutdown of the process started.
  shutting_down: fn() -> bool,
}

impl Readiness {
  fn at(
    ready: PathBuf,
    refused: PathBuf,
    follows_mounts: bool,
    shutting_down: fn() -> bool,
  ) -> Readiness {
    Readiness {
      ready,
      refused: RefusedMarker::at(refused),
      follows_mounts,
      pending: Mutex::new(usize::MAX),
      is_ready: AtomicBool::new(false),
      refused_for_good: AtomicBool::new(false),
      notify: Notify::new(),
      shutting_down,
    }
  }

  fn pending(&self) -> MutexGuard<'_, usize> {
    self.pending.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// Refer to [init].
  fn init(&self, total: usize) {
    let mut pending = self.pending();
    *pending = if self.follows_mounts { total } else { 0 };
    if *pending == 0 {
      self.write_marker();
    }
  }

  /// Writes the ready marker. The caller has the lock of the count.
  /// As a result, the steps of two mounts cannot occur at the same
  /// time.
  fn write_marker(&self) {
    let ready = if self.follows_mounts {
      "All mounts are ready"
    } else {
      "The Swarm secret driver is ready, and it waits for no mount"
    };
    if !write_marker_unless(
      &self.ready,
      (self.shutting_down)(),
      ready,
    ) {
      return;
    }
    self.is_ready.store(true, Ordering::SeqCst);
    self.notify.notify_waiters();
  }

  /// Counts the first sync of the mount of `token`. The function
  /// writes the ready marker when the marker waits for no more
  /// mounts.
  fn synced(&self, token: &Token) {
    let mut pending = self.pending();
    *pending = pending.saturating_sub(1);
    if *pending == 0 {
      self.write_marker();
    } else {
      info!(
        "Mount of {} is ready | waiting on {} more mount(s)",
        token.label, *pending
      );
    }
  }

  /// Refer to [given_up].
  fn given_up(&self, what: &str, why: &str) {
    {
      // With the lock of the count, no mount writes the ready
      // marker again after this removal.
      let mut pending = self.pending();
      *pending = pending.saturating_add(1);
      clear_marker_at("ready", &self.ready);
    }
    self.refused.refused(what, why, self.shutting_down);
    self.refuse_for_good();
  }

  /// Records that the refused marker has a cause that only a restart
  /// of Periphery clears, and wakes [Readiness::wait_settled].
  fn refuse_for_good(&self) {
    self.refused_for_good.store(true, Ordering::SeqCst);
    self.notify.notify_waiters();
  }

  /// Refer to [mount_given_up].
  fn mount_given_up(&self, what: &str, why: &str) {
    if self.follows_mounts {
      self.given_up(what, why);
    }
  }

  /// Refer to [spec_refused].
  fn spec_refused(&self, what: &str, why: &str) {
    if self.follows_mounts {
      self.refused.refused(what, why, self.shutting_down);
      self.refuse_for_good();
    }
  }

  /// Refer to [discover_refused].
  fn discover_refused(&self, what: &str, why: &str) {
    if self.follows_mounts {
      self.refused.refused(what, why, self.shutting_down);
    }
  }

  /// Refer to [discover_listed].
  fn discover_listed(&self, what: &str, first: bool) {
    self.refused.lifted(what, self.shutting_down);
    if !first || !self.follows_mounts {
      return;
    }
    let mut pending = self.pending();
    *pending = pending.saturating_sub(1);
    if *pending == 0 {
      self.write_marker();
    } else {
      info!(
        "Read the first list for {what} | waiting on {} more mount(s) or list(s)",
        *pending
      );
    }
  }

  fn clear_markers(&self) {
    clear_marker_at("ready", &self.ready);
    self.refused.clear();
  }

  /// Refer to [wait_settled].
  async fn wait_settled(&self) -> Settled {
    loop {
      // Register before checking, so a change between the check and
      // the await is never missed.
      let notified = self.notify.notified();
      if self.is_ready.load(Ordering::SeqCst) {
        return Settled::Ready;
      }
      if self.refused_for_good.load(Ordering::SeqCst) {
        return Settled::RefusedForGood;
      }
      notified.await;
    }
  }
}

/// The [Readiness] of this Periphery, with the markers at the
/// paths of the configuration.
static READINESS: LazyLock<Readiness> = LazyLock::new(|| {
  Readiness::at(
    marker_path(),
    refused_marker_path(),
    !crate::swarm::is_driver(),
    crate::should_shutdown,
  )
});

/// Sets how many mounts must report ready. Counted from the
/// configured specs rather than the successfully parsed mounts, so
/// a spec that cannot be parsed or mounted withholds the marker:
/// files a consumer expects will never appear, which is exactly
/// what an unhealthy container should signal. The count also has
/// each hook spec that Periphery cannot read
/// ([crate::config::refused_hook_specs]). Without the hook, a change
/// does not get to the application.
///
/// A Swarm secret driver waits for no mount. For such a Periphery,
/// this function writes the ready marker immediately.
///
/// With `kubernetes_discover`, the count also has the first list of
/// each type of workload with a necessary rule in the Role, in each
/// namespace ([crate::declared::kubernetes::first_lists],
/// [discover_listed]): without these lists, Periphery makes no
/// object.
pub fn init(total: usize) {
  READINESS.init(total + crate::declared::kubernetes::first_lists());
}

/// Removes both markers. Called at startup before anything slow
/// (onboarding, mounting) so a marker left by a previous run never
/// reports this one, and again when shutdown begins and when the
/// process ends.
pub fn clear_markers() {
  READINESS.clear_markers();
}

fn clear_marker_at(marker: &str, path: &Path) {
  match std::fs::remove_file(path) {
    Ok(()) => info!("Removed {marker} marker {path:?}"),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => {
      warn!("Failed to remove {marker} marker {path:?} | {e}")
    }
  }
}

/// Marks a mount as permanently failed (`what`, and `why`): the
/// ready marker is removed and can never be written again, keeping
/// the container unhealthy even if the remaining mounts (re)report
/// ready, and the refused marker says why from here on.
pub fn given_up(what: &str, why: &str) {
  READINESS.given_up(what, why);
}

/// Tells the markers that Periphery gave up the mount `what` of the
/// configuration, with the cause `why` ([given_up]). The markers of
/// a Swarm secret driver do not follow its mounts. For such a
/// Periphery, this function makes no change.
pub fn mount_given_up(what: &str, why: &str) {
  READINESS.mount_given_up(what, why);
}

/// Tells the refused marker that Periphery cannot use the mount spec
/// or the hook spec `what` of the configuration, with the cause
/// `why`. Such a spec has no mount or no hook, and no token reports
/// for it. As a result, Periphery does not write the ready marker
/// ([init]). The markers of a Swarm secret driver do not follow its
/// mounts, and its hooks are for these mounts. For such a Periphery,
/// this function makes no change.
pub fn spec_refused(what: &str, why: &str) {
  READINESS.spec_refused(what, why);
}

/// Tells the refused marker that Periphery cannot read the list of
/// the workloads `what` of `kubernetes_discover` (a type in a
/// namespace), with the cause `why`: its Role has no list of a type
/// with a necessary rule. Waiting does not give the rule. The marker
/// tells this until a list of `what` ([discover_listed]). The markers
/// of a Swarm secret driver do not follow this.
pub fn discover_refused(what: &str, why: &str) {
  READINESS.discover_refused(what, why);
}

/// Tells the markers that Periphery read the list of the workloads
/// `what` of `kubernetes_discover`: the refused marker does not tell
/// `what` any more ([discover_refused]). `first` is `true` for the
/// first list of `what`, which the ready marker waits for ([init]).
pub fn discover_listed(what: &str, first: bool) {
  READINESS.discover_listed(what, first);
}

/// A refused marker: what is refused right now, and the file which
/// says so, a line for each reason in the order they came. One
/// entry for each thing that can be refused: the device ([DEVICE]),
/// a mount (by its token, or by its mountpoint for one given up on),
/// a mount spec or a hook spec which could not be parsed.
struct RefusedMarker {
  path: PathBuf,
  refusals: Mutex<Vec<(String, String)>>,
}

impl RefusedMarker {
  fn at(path: PathBuf) -> RefusedMarker {
    RefusedMarker {
      path,
      refusals: Mutex::new(Vec::new()),
    }
  }

  fn refusals(&self) -> MutexGuard<'_, Vec<(String, String)>> {
    self.refusals.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// `what` is refused, `why`: the marker says so from here, until
  /// [Self::lifted]. Unless `shutting_down`, asked under the lock
  /// [Self::clear] takes: shutdown removed the marker for good, and
  /// a refusal which comes after it writes none.
  fn refused(
    &self,
    what: &str,
    why: &str,
    shutting_down: impl FnOnce() -> bool,
  ) {
    // A line of the marker each.
    let why = why.lines().collect::<Vec<_>>().join(" ");
    let mut refusals = self.refusals();
    match refusals.iter_mut().find(|(refused, _)| refused == what) {
      Some((_, known)) if *known == why => return,
      Some((_, known)) => *known = why,
      None => refusals.push((what.to_string(), why)),
    }
    if !shutting_down() {
      self.write(&refusals);
    }
  }

  /// `what` is refused no longer: the marker goes with the last of
  /// them. Unless `shutting_down`, as for [Self::refused].
  fn lifted(&self, what: &str, shutting_down: impl FnOnce() -> bool) {
    let mut refusals = self.refusals();
    let before = refusals.len();
    refusals.retain(|(refused, _)| refused != what);
    if refusals.len() != before && !shutting_down() {
      self.write(&refusals);
    }
  }

  /// Removes the file: at startup (one a run before left), and for
  /// good once the shutdown began. What is refused stays known.
  fn clear(&self) {
    let _refusals = self.refusals();
    clear_marker_at("refused", &self.path);
  }

  /// The file as `refusals` have it: their reasons, or no file
  /// without one. Under the lock on them, so the file never holds
  /// an older state than they do.
  fn write(&self, refusals: &[(String, String)]) {
    let path = &self.path;
    if refusals.is_empty() {
      return clear_marker_at("refused", path);
    }
    let first = !path.exists();
    let reasons = refusals
      .iter()
      .map(|(_, why)| format!("{why}\n"))
      .collect::<String>();
    match write_marker_at(path, &reasons) {
      Ok(()) if first => info!("Wrote refused marker {path:?}"),
      Ok(()) => {}
      Err(e) => {
        warn!("Failed to write refused marker {path:?} | {e}")
      }
    }
  }
}

/// The device itself, among what can be refused.
const DEVICE: &str = "device";

/// `what` is refused, `why`, and waiting does not change it: the
/// refused marker holds the reason until [lifted].
fn refused(what: &str, why: &str) {
  READINESS.refused.refused(what, why, crate::should_shutdown);
}

/// `what` is refused no longer.
fn lifted(what: &str) {
  READINESS.refused.lifted(what, crate::should_shutdown);
}

/// Keeps the refused marker to whether Core refuses the device
/// (`refusal`, [cicada_client::device::Device::refusal]), for the
/// process lifetime.
pub async fn follow_device(
  mut refusal: watch::Receiver<Option<Arc<str>>>,
) {
  loop {
    let refused_now = refusal.borrow_and_update().clone();
    match refused_now {
      Some(why) => refused(DEVICE, &why),
      None => lifted(DEVICE),
    }
    if refusal.changed().await.is_err() {
      return;
    }
  }
}

/// Writes the marker at `path`, unless `shutting_down`: shutdown
/// cleared it for good, the mounts are being cleared, so a first
/// sync finishing after that never reports them ready. Whether it
/// got past that (the write itself may still fail, warned about).
/// `ready` is the start of the log line.
fn write_marker_unless(
  path: &Path,
  shutting_down: bool,
  ready: &str,
) -> bool {
  if shutting_down {
    return false;
  }
  if let Err(e) = write_marker_at(path, "") {
    warn!("Failed to write ready marker {path:?} | {e}");
  } else {
    info!("{ready} | wrote ready marker {path:?}");
  }
  true
}

/// Why [wait_settled] resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
  /// Every configured mount reported ready for the first time: the
  /// point the ready marker is written, whether or not the marker
  /// file itself could be written.
  Ready,
  /// The refused marker has a cause that only a restart of
  /// Periphery clears: a spec that it cannot read ([spec_refused]),
  /// or a mount given up ([given_up], [mount_given_up]). The ready
  /// marker does not come in this run.
  RefusedForGood,
}

/// Resolves once every configured mount has reported ready
/// ([Settled::Ready]), or once the refused marker has a cause that
/// only a restart of Periphery clears ([Settled::RefusedForGood]).
/// Drives the
/// `auto_shutdown` timer: the mounts that synced keep their secrets
/// on the host until the shutdown, also when a different mount or a
/// hook cannot be set up. A cause that waiting can clear (a refusal
/// of Core, a list of `kubernetes_discover` that the Role does not
/// permit) does not end the wait.
pub async fn wait_settled() -> Settled {
  READINESS.wait_settled().await
}

/// Creates the marker's parent directories as needed: a configured
/// path like `/run/cperiphery/ready` sits outside the mount root.
fn write_marker_at(
  path: &Path,
  contents: &str,
) -> std::io::Result<()> {
  if let Some(parent) = path.parent()
    && !parent.as_os_str().is_empty()
  {
    std::fs::create_dir_all(parent)?;
  }
  std::fs::write(path, contents)
}

/// One-shot readiness of a single mount. Safe to call [Token::ready]
/// on every sync: only the first call counts down the mounts the
/// ready marker waits for.
pub struct Token {
  label: String,
  /// The mount among what can be refused: two mounts may share a
  /// label (one filesystem, mounted twice).
  key: String,
  marked: AtomicBool,
  /// Why Core refuses what the mount delivers, while it does
  /// ([Token::refused]).
  refused: Mutex<Option<String>>,
  /// The error of the last sync that stopped before the mount
  /// completed a sync ([Token::failed]). The value is `None` after
  /// the mount completes a sync.
  failure: Mutex<Option<String>>,
  /// `true` after [Token::stop]: the mount must stop, and the
  /// process continues.
  stop: AtomicBool,
  /// `true` for the token of a declared mount ([Token::detached]).
  declared: bool,
  /// The trigger that wakes the sync loop of a declared mount
  /// ([Token::woken_by]).
  trigger: Mutex<Option<crate::ws::MountTrigger>>,
  /// The number of results that the mount gave: each sync, each
  /// refusal ([Token::refused]), and each error before the first
  /// sync.
  results: AtomicUsize,
  /// `true` after [Token::retry_now], until the mount loop reads
  /// it ([Token::take_retry]).
  retry: AtomicBool,
  /// The function that gets each change of the target of a
  /// declared mount ([Token::changed]).
  observer: Option<Observer>,
  /// The readiness which is told: this periphery's, or none for a
  /// test's token ([Token::reported]), which only keeps what it is
  /// told. A mount in the configuration of a Swarm secret driver
  /// also has none ([Token::of]).
  reports_to: Option<&'static Readiness>,
}

/// The function that a declared mount gives to its token. It gets
/// the changes that a sync made to the target of the mount. The
/// first `bool` is `true` if the mount completed no sync before. The
/// second `bool` is `true` if the mount is in the refused state at
/// this time ([Token::refused]). The changes are then the clear of
/// the target.
pub type Observer =
  Box<dyn Fn(&crate::hooks::SyncChanges, bool, bool) + Send + Sync>;

impl Token {
  /// Makes the token of a declared mount (refer to
  /// [crate::declared]). The ready marker does not wait for such a
  /// mount, and the refused marker does not tell it: the token
  /// only keeps its state. `observer` gets each change of the
  /// target of the mount.
  pub fn detached(
    label: String,
    observer: Option<Observer>,
  ) -> Token {
    Token {
      key: Token::key(&label),
      label,
      marked: AtomicBool::new(false),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
      stop: AtomicBool::new(false),
      declared: true,
      trigger: Mutex::new(None),
      results: AtomicUsize::new(0),
      retry: AtomicBool::new(false),
      observer,
      reports_to: None,
    }
  }

  /// Tells the mount to stop. The sync loop of the mount ends in a
  /// short time, and the mount clears its files as in the shutdown.
  pub fn stop(&self) {
    self.stop.store(true, Ordering::SeqCst);
  }

  /// Tells if the mount must stop: after [Token::stop], or in the
  /// shutdown of the process.
  pub fn stopped(&self) -> bool {
    self.stop.load(Ordering::SeqCst) || crate::should_shutdown()
  }

  /// Tells if this is the token of a declared mount.
  pub fn declared(&self) -> bool {
    self.declared
  }

  /// Records the trigger that wakes the sync loop of the mount. Only
  /// the token of a declared mount keeps the trigger.
  pub fn woken_by(&self, trigger: &crate::ws::MountTrigger) {
    if self.declared {
      *self.trigger.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(trigger.clone());
    }
  }

  /// Makes a declared mount try again immediately. Its sync loop
  /// wakes, and a wait between two starts of the mount ends (refer to
  /// [crate::mount::keep_mounted]).
  pub fn retry_now(&self) {
    self.retry.store(true, Ordering::SeqCst);
    if let Some(trigger) =
      &*self.trigger.lock().unwrap_or_else(|e| e.into_inner())
    {
      trigger.wake();
    }
  }

  /// Tells if [Token::retry_now] was called after the last call of
  /// this function.
  pub fn take_retry(&self) -> bool {
    self.retry.swap(false, Ordering::SeqCst)
  }

  /// The number of results that the mount gave. A function that
  /// waits for the next result of the mount compares two values.
  pub fn results(&self) -> usize {
    self.results.load(Ordering::SeqCst)
  }

  /// Tells the observer of a declared mount that a sync changed the
  /// target (`changes`). `first` is `true` if the mount completed
  /// no sync before. A mount from the configuration has no
  /// observer.
  pub fn changed(
    &self,
    changes: &crate::hooks::SyncChanges,
    first: bool,
  ) {
    if let Some(observer) = &self.observer {
      observer(changes, first, self.refusal().is_some());
    }
  }

  /// Leaked to `'static`: the fuse session stores the token, and the
  /// mount retry loop outlives any one mount attempt anyway.
  pub fn new(label: String) -> &'static Self {
    Token::of(&label, LazyLock::force(&READINESS))
  }

  /// Makes the token of a mount of the configuration, for the
  /// Periphery of `readiness`. The markers of a Swarm secret driver
  /// do not follow its mounts. The token of such a mount reports to
  /// no [Readiness], and only keeps its state.
  fn of(label: &str, readiness: &'static Readiness) -> &'static Self {
    Box::leak(Box::new(Token {
      label: label.to_string(),
      key: Token::key(label),
      marked: AtomicBool::new(false),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
      stop: AtomicBool::new(false),
      declared: false,
      trigger: Mutex::new(None),
      results: AtomicUsize::new(0),
      retry: AtomicBool::new(false),
      observer: None,
      reports_to: readiness.follows_mounts.then_some(readiness),
    }))
  }

  /// `label`, and which of the tokens made so far it is.
  fn key(label: &str) -> String {
    static TOKENS: AtomicUsize = AtomicUsize::new(0);
    format!("{label} #{}", TOKENS.fetch_add(1, Ordering::SeqCst))
  }

  /// A token that reported ready already, for the tests driving a
  /// mount's sync loop: its [Token::ready] counts nothing down, so
  /// it never races the readiness test over the process global
  /// count. Nor does a refusal of it reach the refused marker: the
  /// tests read it from the token ([Token::refusal]).
  #[cfg(test)]
  pub fn reported(label: &str) -> &'static Self {
    Box::leak(Box::new(Token {
      label: label.to_string(),
      key: Token::key(label),
      marked: AtomicBool::new(true),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
      stop: AtomicBool::new(false),
      declared: false,
      trigger: Mutex::new(None),
      results: AtomicUsize::new(0),
      retry: AtomicBool::new(false),
      observer: None,
      reports_to: None,
    }))
  }

  /// A token of a mount that did not report, and that reports to no
  /// [Readiness]. The tests of the functions that read the state of
  /// a token use it.
  #[cfg(test)]
  pub fn unreported(label: &str) -> &'static Self {
    Box::leak(Box::new(Token {
      label: label.to_string(),
      key: Token::key(label),
      marked: AtomicBool::new(false),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
      stop: AtomicBool::new(false),
      declared: false,
      trigger: Mutex::new(None),
      results: AtomicUsize::new(0),
      retry: AtomicBool::new(false),
      observer: None,
      reports_to: None,
    }))
  }

  /// Why Core refuses what the mount delivers, while it does.
  pub fn refusal(&self) -> Option<String> {
    self
      .refused
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  /// Core refuses what the mount delivers, `why`: the refused
  /// marker says so until the mount syncs ([Token::ready]). Waiting
  /// does not get such a mount ready, an operator has to act. Its
  /// environments, its filesystem, or its `remote=` path in that
  /// filesystem.
  ///
  /// An environment mount with `keys=` also gets this state if its
  /// environments do not have a secret that `keys=` names. A mount
  /// gets it before its first sync if Core cannot read a request of
  /// the mount ([crate::mount::CORE_CANNOT_READ]).
  pub fn refused(&self, why: &str) {
    self.results.fetch_add(1, Ordering::SeqCst);
    *self.refused.lock().unwrap_or_else(|e| e.into_inner()) =
      Some(why.to_string());
    if let Some(readiness) = self.reports_to {
      readiness.refused.refused(
        &self.key,
        why,
        readiness.shutting_down,
      );
    }
  }

  /// Tells if the mount completed a sync after this Periphery
  /// started ([Token::ready]).
  pub fn synced(&self) -> bool {
    self.marked.load(Ordering::SeqCst)
  }

  /// Records that a sync of the mount stopped with the error `why`,
  /// and that the mount did not complete a sync before. Core did
  /// not reject the mount ([Token::refused]), and Periphery tries
  /// the mount again. The markers do not change: the ready marker
  /// continues to wait for the mount.
  ///
  /// If the mount is the mount of a secret, the Swarm secret driver
  /// rejects the secret with this error until the mount completes a
  /// sync.
  pub fn failed(&self, why: &str) {
    self.results.fetch_add(1, Ordering::SeqCst);
    *self.failure.lock().unwrap_or_else(|e| e.into_inner()) =
      Some(why.to_string());
  }

  /// Gets the error of the last sync that stopped before the mount
  /// completed a sync ([Token::failed]).
  pub fn failure(&self) -> Option<String> {
    self
      .failure
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn ready(&self) {
    self.results.fetch_add(1, Ordering::SeqCst);
    self
      .failure
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .take();
    let was_refused = self
      .refused
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .take()
      .is_some();
    if was_refused && let Some(readiness) = self.reports_to {
      readiness.refused.lifted(&self.key, readiness.shutting_down);
    }
    if self.marked.swap(true, Ordering::SeqCst) {
      return;
    }
    if let Some(readiness) = self.reports_to {
      readiness.synced(self);
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The [Readiness] of a test, with its markers in `dir`. `driver`
  /// is `true` for a Swarm secret driver.
  fn readiness(dir: &Path, driver: bool) -> &'static Readiness {
    Box::leak(Box::new(Readiness::at(
      dir.join("ready"),
      dir.join("refused"),
      !driver,
      || false,
    )))
  }

  #[test]
  fn resolves_under_mount_root_when_unconfigured() {
    assert_eq!(
      resolve_marker_path(
        Path::new(""),
        Path::new("/run/cicada"),
        READY_MARKER
      ),
      PathBuf::from("/run/cicada/.cicada-ready")
    );
    assert_eq!(
      resolve_marker_path(
        Path::new(""),
        Path::new("/run/cicada"),
        REFUSED_MARKER
      ),
      PathBuf::from("/run/cicada/.cicada-refused")
    );
    assert_eq!(
      resolve_marker_path(
        Path::new("/run/cperiphery/ready"),
        Path::new("/run/cicada"),
        READY_MARKER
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
    assert!(!write_marker_unless(&path, true, "ready"));
    assert!(!path.exists());
    assert!(write_marker_unless(&path, false, "ready"));
    assert!(path.is_file());
    std::fs::remove_dir_all(&dir).unwrap();
  }

  #[test]
  fn writes_creating_parents_and_clears() {
    let dir = crate::tests::util::temp_root("ready");
    let path = dir.join("state/deep/ready");

    write_marker_at(&path, "").unwrap();
    assert!(path.is_file());

    clear_marker_at("ready", &path);
    assert!(!path.exists());
    // Clearing an absent marker is fine (fresh start).
    clear_marker_at("ready", &path);

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// The refused marker is there while anything is refused, with a
  /// line for each reason in the order they came, and goes with the
  /// last of them: who waits on the ready marker gives up on it at
  /// once, and waits on while it is not there.
  #[test]
  fn the_refused_marker_holds_what_is_refused() {
    let dir = crate::tests::util::temp_root("refused");
    let path = dir.join("state/refused");
    let marker = RefusedMarker::at(path.clone());
    let file = || std::fs::read_to_string(&path).ok();
    let running = || false;
    let shutting_down = || true;

    // Nothing refused, nothing to lift: no marker.
    marker.lifted(DEVICE, running);
    assert_eq!(file(), None);

    marker.refused(DEVICE, "no onboarding key", running);
    assert_eq!(file().as_deref(), Some("no onboarding key\n"));
    // The same again changes nothing, another reason takes its
    // place, on one line whatever it held.
    marker.refused(DEVICE, "no onboarding key", running);
    marker.refused(DEVICE, "disabled\non Core", running);
    assert_eq!(file().as_deref(), Some("disabled on Core\n"));

    // A mount Core refuses beside it.
    marker.refused("environment app", "not granted", running);
    assert_eq!(
      file().as_deref(),
      Some("disabled on Core\nnot granted\n")
    );
    // Each goes on its own, the marker with the last.
    marker.lifted(DEVICE, running);
    assert_eq!(file().as_deref(), Some("not granted\n"));
    marker.lifted("environment app", running);
    assert_eq!(file(), None);

    // A start clears what a run before left, and what is refused
    // after it is written as ever.
    std::fs::write(&path, "left by a run before\n").unwrap();
    marker.clear();
    assert_eq!(file(), None);
    marker.refused(DEVICE, "disabled", running);
    assert_eq!(file().as_deref(), Some("disabled\n"));

    // Shutdown removes the marker for good: a refusal after it
    // writes none, and one lifted leaves what is there.
    marker.clear();
    marker.refused("environment app", "not granted", shutting_down);
    assert_eq!(file(), None);
    std::fs::write(&path, "left\n").unwrap();
    marker.lifted(DEVICE, shutting_down);
    assert_eq!(file().as_deref(), Some("left\n"));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// A mount tells its own refusal, which its next sync lifts, and
  /// no other's: two mounts of one filesystem share a label.
  #[test]
  fn a_token_keeps_its_refusal_until_it_syncs() {
    let dir = crate::tests::util::temp_root("refused-tokens");
    let path = dir.join("refused");
    let readiness = readiness(&dir, false);
    let file = || std::fs::read_to_string(&path).ok();
    let one = Token::of("filesystem app", readiness);
    let other = Token::of("filesystem app", readiness);
    readiness.init(2);

    assert_eq!(one.refusal(), None);
    one.refused("one: not granted");
    other.refused("other: not granted");
    assert_eq!(one.refusal().as_deref(), Some("one: not granted"));
    assert_eq!(
      file().as_deref(),
      Some("one: not granted\nother: not granted\n")
    );
    // The sync of one lifts its own, once.
    one.ready();
    assert_eq!(one.refusal(), None);
    assert_eq!(file().as_deref(), Some("other: not granted\n"));
    one.ready();
    assert_eq!(file().as_deref(), Some("other: not granted\n"));
    // The ready marker waits for the mount that Core rejects.
    assert!(!dir.join("ready").exists());
    other.ready();
    assert_eq!(file(), None);
    assert!(dir.join("ready").is_file());

    // A test's token of the sync loops tells no marker.
    let detached = Token::reported("filesystem app");
    detached.refused("not granted");
    assert_eq!(detached.refusal().as_deref(), Some("not granted"));
    assert_eq!(file(), None);
    detached.ready();
    assert_eq!(detached.refusal(), None);

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// A Periphery that is not a Swarm secret driver writes the ready
  /// marker only after each mount completed a sync. Each of these
  /// stops the ready marker:
  ///
  /// * a mount that Core rejects
  /// * a spec that Periphery cannot use
  /// * a mount with a first sync that stopped with an error
  /// * a mount that Periphery gave up
  #[test]
  fn each_mount_must_sync_for_the_ready_marker() {
    let dir = crate::tests::util::temp_root("ready-count");
    let ready = |name: &str| dir.join(name).join("ready").is_file();
    let refused = |name: &str| {
      std::fs::read_to_string(dir.join(name).join("refused")).ok()
    };

    // No mounts: ready immediately.
    let none = readiness(&dir.join("none"), false);
    none.init(0);
    assert!(ready("none"));

    let two = readiness(&dir.join("two"), false);
    two.init(2);
    let (app, db) = (
      Token::of("environment file app", two),
      Token::of("environment file db", two),
    );
    app.ready();
    app.ready();
    assert!(!ready("two"));
    db.refused("db: not granted");
    assert!(!ready("two"));
    assert_eq!(refused("two").as_deref(), Some("db: not granted\n"));
    db.ready();
    assert!(ready("two"));
    assert_eq!(refused("two"), None);
    // A mount that Core rejects after that time does not remove
    // the ready marker.
    db.refused("db: not granted");
    assert!(ready("two"));
    assert_eq!(refused("two").as_deref(), Some("db: not granted\n"));

    // The ready marker waits only for the first sync of each mount.
    // A mount that Core rejects after its sync does not stop it.
    let revoked = readiness(&dir.join("revoked"), false);
    revoked.init(2);
    let (app, db) = (
      Token::of("environment file app", revoked),
      Token::of("environment file db", revoked),
    );
    app.ready();
    app.refused("app: not granted");
    assert!(!ready("revoked"));
    db.ready();
    assert!(ready("revoked"));
    assert_eq!(
      refused("revoked").as_deref(),
      Some("app: not granted\n")
    );

    // A spec that Periphery cannot use has no mount.
    let unlisted = readiness(&dir.join("unlisted"), false);
    unlisted.spec_refused("filesystem spec conf", "conf: not listed");
    unlisted.init(2);
    Token::of("environment file app", unlisted).ready();
    assert!(!ready("unlisted"));
    assert_eq!(
      refused("unlisted").as_deref(),
      Some("conf: not listed\n")
    );

    // A first sync that stopped with an error: the ready marker
    // waits for the mount, and the refused marker does not tell it.
    // Periphery tries the mount again.
    let failed = readiness(&dir.join("failed"), false);
    failed.init(2);
    let (app, metrics) = (
      Token::of("environment file app", failed),
      Token::of("environment file metrics", failed),
    );
    app.ready();
    metrics.failed("metrics: 409");
    assert!(!ready("failed"));
    assert_eq!(refused("failed"), None);
    assert_eq!(metrics.failure().as_deref(), Some("metrics: 409"));
    metrics.ready();
    assert_eq!(metrics.failure(), None);
    assert!(ready("failed"));

    // A mount that Periphery gave up removes the ready marker, and
    // no sync writes it again.
    let gone = readiness(&dir.join("gone"), false);
    gone.init(1);
    let app = Token::of("environment file app", gone);
    app.ready();
    assert!(ready("gone"));
    gone.mount_given_up("environment file app", "app: gave up");
    assert!(!ready("gone"));
    assert_eq!(refused("gone").as_deref(), Some("app: gave up\n"));
    app.ready();
    assert!(!ready("gone"));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// The markers of a Swarm secret driver do not follow the mounts
  /// of its configuration. The driver writes the ready marker when
  /// the count starts, with no mount in sync. The refused marker
  /// tells a device that Core rejects. None of these changes a
  /// marker:
  ///
  /// * a spec that Periphery cannot use
  /// * a mount that Core rejects
  /// * a first sync that stopped with an error
  /// * a mount that Periphery gave up
  #[test]
  fn the_markers_of_a_swarm_secret_driver_do_not_follow_its_mounts() {
    let dir = crate::tests::util::temp_root("ready-driver");
    let ready = |name: &str| dir.join(name).join("ready").is_file();
    let refused = |name: &str| {
      std::fs::read_to_string(dir.join(name).join("refused")).ok()
    };

    // Periphery reads the specs before the count starts.
    let driver = readiness(&dir.join("driver"), true);
    driver
      .spec_refused("environment spec app|kind=dri", "app: bad kind");
    assert!(!ready("driver"));
    driver.init(4);
    assert!(ready("driver"));
    assert_eq!(refused("driver"), None);

    // Each result of a mount stays in its token.
    let (billing, metrics) = (
      Token::of("secret directory billing", driver),
      Token::of("secret directory metrics", driver),
    );
    billing.refused("billing: not granted");
    metrics.failed("metrics: 409");
    driver.mount_given_up("filesystem conf", "conf: gave up");
    assert!(ready("driver"));
    assert_eq!(refused("driver"), None);
    assert_eq!(
      billing.refusal().as_deref(),
      Some("billing: not granted")
    );
    assert_eq!(metrics.failure().as_deref(), Some("metrics: 409"));
    billing.ready();
    metrics.ready();
    assert!(billing.synced() && metrics.synced());
    assert_eq!(billing.refusal(), None);
    billing.refused("billing: revoked");
    assert!(ready("driver"));
    assert_eq!(refused("driver"), None);

    // A device that Core rejects is not a mount. The ready marker
    // stays: the images' healthcheck reads it first.
    driver
      .refused
      .refused(DEVICE, "disabled", driver.shutting_down);
    assert_eq!(refused("driver").as_deref(), Some("disabled\n"));
    assert!(ready("driver"));
    driver.refused.lifted(DEVICE, driver.shutting_down);
    assert_eq!(refused("driver"), None);

    // A driver with no mount in its configuration is the same.
    let none = readiness(&dir.join("none"), true);
    none.init(0);
    assert!(ready("none"));

    // The same steps for a Periphery that is not a driver: no ready
    // marker, and the refused marker tells each cause.
    let plain = readiness(&dir.join("plain"), false);
    plain
      .spec_refused("environment spec app|kind=dri", "app: bad kind");
    plain.init(4);
    let (billing, metrics) = (
      Token::of("secret directory billing", plain),
      Token::of("secret directory metrics", plain),
    );
    billing.refused("billing: not granted");
    metrics.failed("metrics: 409");
    plain.mount_given_up("filesystem conf", "conf: gave up");
    assert!(!ready("plain"));
    assert_eq!(
      refused("plain").as_deref(),
      Some("app: bad kind\nbilling: not granted\nconf: gave up\n")
    );

    // Something that is not a mount of the configuration stops the
    // ready marker of a driver also ([given_up]).
    driver.given_up("kubernetes_discover", "no Kubernetes API");
    assert!(!ready("driver"));
    assert_eq!(
      refused("driver").as_deref(),
      Some("no Kubernetes API\n")
    );

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// With `kubernetes_discover`, the ready marker waits for the first
  /// list of each type of workload with a necessary rule, as for the
  /// first sync of a mount. A list that the Role does not permit is in
  /// the refused marker until a list that the API gives. After the
  /// first list, a refusal is told and the ready marker stays, as for
  /// a mount after its first sync. The markers of a Swarm secret
  /// driver do not follow the lists.
  #[test]
  fn the_markers_follow_the_lists_of_kubernetes_discover() {
    let dir = crate::tests::util::temp_root("ready-discover");
    let ready = |name: &str| dir.join(name).join("ready").is_file();
    let refused = |name: &str| {
      std::fs::read_to_string(dir.join(name).join("refused")).ok()
    };
    let (deployments, statefulsets) = (
      "kubernetes_discover deployments in apps",
      "kubernetes_discover statefulsets in apps",
    );

    // One mount, and the lists of two types.
    let plain = readiness(&dir.join("plain"), false);
    plain.init(3);
    Token::of("environment app", plain).ready();
    assert!(!ready("plain"));
    plain.discover_refused(deployments, "no list of the deployments");
    assert_eq!(
      refused("plain").as_deref(),
      Some("no list of the deployments\n")
    );
    plain.discover_listed(statefulsets, true);
    assert!(!ready("plain"));
    // The Role gets the rule: the first list lifts the refusal, and
    // the marker waits for no more.
    plain.discover_listed(deployments, true);
    assert_eq!(refused("plain"), None);
    assert!(ready("plain"));
    plain.discover_refused(deployments, "no list again");
    assert_eq!(refused("plain").as_deref(), Some("no list again\n"));
    assert!(ready("plain"));
    plain.discover_listed(deployments, false);
    assert_eq!(refused("plain"), None);
    assert!(ready("plain"));

    // A driver: the ready marker at the start, and no refusal.
    let driver = readiness(&dir.join("driver"), true);
    driver.init(2);
    assert!(ready("driver"));
    driver.discover_refused(deployments, "no list");
    assert_eq!(refused("driver"), None);
    driver.discover_listed(deployments, true);
    assert!(ready("driver"));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// After the shutdown starts, the count writes no marker, and
  /// [Readiness::wait_settled] does not complete.
  #[test]
  fn the_count_writes_no_marker_in_the_shutdown() {
    let dir = crate::tests::util::temp_root("ready-count-shutdown");
    let stopping = |name: &str, driver: bool| -> &'static Readiness {
      Box::leak(Box::new(Readiness::at(
        dir.join(name).join("ready"),
        dir.join(name).join("refused"),
        !driver,
        || true,
      )))
    };

    let plain = stopping("plain", false);
    plain.init(1);
    let app = Token::of("environment file app", plain);
    app.refused("app: not granted");
    app.ready();
    assert!(!plain.is_ready.load(Ordering::SeqCst));

    // A Swarm secret driver writes no ready marker when the count
    // starts.
    let driver = stopping("driver", true);
    driver.init(2);
    assert!(!driver.is_ready.load(Ordering::SeqCst));

    // The markers have no file, and no directory.
    assert!(!dir.join("plain").exists());
    assert!(!dir.join("driver").exists());
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// The wait of the `auto_shutdown` timer ends when every mount is
  /// ready, and also when the refused marker gets a cause that only a
  /// restart clears: a spec that Periphery cannot read (a mount spec
  /// or a hook spec), or a mount given up. The synced secrets of the
  /// other mounts then do not stay on the host. A cause that waiting
  /// can clear (a refusal of Core for a mount, a refusal of the
  /// device, a list of `kubernetes_discover` that the Role does not
  /// permit) does not end the wait. A Swarm secret driver is ready at
  /// its start, and a spec changes nothing for it.
  #[tokio::test]
  async fn the_auto_shutdown_wait_ends_at_a_refusal_for_good() {
    let dir = crate::tests::util::temp_root("ready-settled");
    let settled = |readiness: &'static Readiness| async move {
      tokio::time::timeout(
        std::time::Duration::from_millis(50),
        readiness.wait_settled(),
      )
      .await
      .ok()
    };

    let plain = readiness(&dir.join("plain"), false);
    plain.init(2);
    Token::of("environment app", plain).refused("app: not granted");
    plain.refused.refused(DEVICE, "device: disabled", || false);
    plain.discover_refused(
      "kubernetes_discover deployments in apps",
      "no list of the deployments",
    );
    assert_eq!(settled(plain).await, None);
    plain.spec_refused("hook spec 1", "hook spec 1: retries=many");
    assert_eq!(settled(plain).await, Some(Settled::RefusedForGood));

    // A mount that gives up while the wait goes on.
    let gone = readiness(&dir.join("gone"), false);
    gone.init(2);
    Token::of("environment app", gone).ready();
    let waiting = tokio::spawn(gone.wait_settled());
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(!waiting.is_finished());
    gone.mount_given_up("filesystem conf", "conf: gave up");
    assert_eq!(
      tokio::time::timeout(
        std::time::Duration::from_secs(5),
        waiting
      )
      .await
      .unwrap()
      .unwrap(),
      Settled::RefusedForGood
    );

    // Every mount ready.
    let all = readiness(&dir.join("all"), false);
    all.init(1);
    Token::of("environment app", all).ready();
    assert_eq!(settled(all).await, Some(Settled::Ready));

    // A Swarm secret driver.
    let driver = readiness(&dir.join("driver"), true);
    driver.spec_refused("environment spec 1", "app: bad kind");
    assert_eq!(settled(driver).await, None);
    driver.init(1);
    assert_eq!(settled(driver).await, Some(Settled::Ready));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// With `kubernetes_discover`, a mount of the configuration that
  /// gives up keeps the ready marker withheld, also after the first
  /// lists of the workloads: the readiness probe shows the failed
  /// mount while Periphery keeps the objects of the workloads
  /// (refer to `configured_mounts_end_the_process` in crate::mount).
  #[test]
  fn a_failed_mount_of_the_configuration_withholds_the_ready_marker()
  {
    let dir = crate::tests::util::temp_root("ready-discover-failed");
    let discover = readiness(&dir, false);
    // One mount of the configuration, and the list of one type.
    discover.init(2);
    discover.mount_given_up(
      "kubernetes secret tls at \"apps/web-tls\"",
      "apps/web-tls: not managed by Periphery",
    );
    discover.discover_listed(
      "kubernetes_discover deployments in apps",
      true,
    );
    assert!(!dir.join("ready").is_file());
    assert_eq!(
      std::fs::read_to_string(dir.join("refused")).unwrap(),
      "apps/web-tls: not managed by Periphery\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
  }
}
