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
//! delivers, or a mount was given up on. Neither marker is written
//! while waiting may still help: Core can't be reached or fails, is
//! rate limiting, or goes by another time. The images' healthcheck
//! waits for the ready marker, and fails at once on this one.
//!
//! A Swarm secret driver (`swarm_secret_driver`) uses a different
//! procedure for its mounts. One Periphery gives the secrets of many
//! services, and Swarm stops a task that is not healthy. For such a
//! Periphery, the ready marker does not wait for a mount that Core
//! rejects, and the refused marker does not tell that mount. The
//! driver then rejects only the secrets of that mount. If Core
//! rejects all the mounts, the refused marker tells them, the same
//! as for a Periphery that is not a driver.
//!
//! The ready marker of a driver also does not wait for a mount with
//! a first sync that stopped with a different error. Periphery
//! tries such a mount again. The driver writes the ready marker
//! when each mount has a result and one mount is in sync.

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

/// The count of the mounts for the ready marker.
#[derive(Debug)]
struct Count {
  /// The number of mount specs in the configuration.
  total: usize,
  /// The number of mounts that the ready marker waits for. Before
  /// [Readiness::init], the value is `usize::MAX`. As a result, a
  /// token that reports before that time cannot decrease the number
  /// to zero.
  pending: usize,
  /// The number of mounts that are in sync at this time: the
  /// mount completed a sync, and Core does not reject it.
  in_sync: usize,
  /// The mounts with a first sync that stopped with an error
  /// ([Token::failed]): the mount did not complete a sync, and Core
  /// does not reject it. Each entry is the key of the token of the
  /// mount. Only a Swarm secret driver has such entries.
  failed: Vec<String>,
  /// The number of mount specs that Core rejected before
  /// [Readiness::init] ([Readiness::rejected_at_start]).
  rejected_at_start: usize,
  /// `true` after [Readiness::init].
  initialized: bool,
  /// `true` after the count started the write of the ready marker.
  /// The count does this one time.
  written: bool,
}

/// The state of the markers of one Periphery. It has the ready
/// marker, the refused marker, and the count of the mounts that the
/// ready marker waits for.
struct Readiness {
  /// The path of the ready marker.
  ready: PathBuf,
  /// The refused marker.
  refused: RefusedMarker,
  /// `true` for a Swarm secret driver. The ready marker then does
  /// not wait for a mount that Core rejects. The refused marker
  /// tells such mounts only if Core rejects all the mounts.
  isolate: bool,
  count: Mutex<Count>,
  /// Set once every mount first reported ready, and never reset:
  /// a mount giving up later still leaves the contents which were
  /// served (see [wait_ready]).
  is_ready: AtomicBool,
  notify: Notify,
  /// Tells if the shutdown of the process started.
  shutting_down: fn() -> bool,
}

impl Readiness {
  fn at(
    ready: PathBuf,
    refused: PathBuf,
    isolate: bool,
    shutting_down: fn() -> bool,
  ) -> Readiness {
    Readiness {
      ready,
      refused: RefusedMarker::at(refused),
      isolate,
      count: Mutex::new(Count {
        total: 0,
        pending: usize::MAX,
        in_sync: 0,
        failed: Vec::new(),
        rejected_at_start: 0,
        initialized: false,
        written: false,
      }),
      is_ready: AtomicBool::new(false),
      notify: Notify::new(),
      shutting_down,
    }
  }

  fn count(&self) -> MutexGuard<'_, Count> {
    self.count.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// Refer to [init].
  fn init(&self, total: usize) {
    let mut count = self.count();
    // The specs that Core rejected count only for a Swarm secret
    // driver (see rejected_at_start).
    let rejected = count.rejected_at_start.min(total);
    count.total = total;
    count.pending = total - rejected;
    count.initialized = true;
    self.settle(&mut count);
  }

  /// Does the step that is necessary when the ready marker waits
  /// for no more mounts. The function then writes the ready marker
  /// one time. A Swarm secret driver is different when no mount is
  /// in sync at that time. The function then does not write the
  /// ready marker. If Core rejects all the mounts, the refused
  /// marker tells them. If the first sync of a mount stopped with a
  /// different error, the function writes no marker: Periphery
  /// tries that mount again.
  ///
  /// After the write of the ready marker, the function makes no
  /// change: a mount that Core rejects subsequently does not change
  /// the markers.
  ///
  /// This function operates with the lock of the count. As a
  /// result, the steps of two mounts cannot occur at the same time.
  fn settle(&self, count: &mut Count) {
    if count.pending != 0 || count.written {
      return;
    }
    // Without the driver's rule no mount is counted before its
    // first sync: all of them synced.
    if !self.isolate || count.in_sync > 0 || count.total == 0 {
      count.written = true;
      self.write_marker(&count.failed);
      // A driver that is ready does not tell the mounts that Core
      // rejects (see RefusedMarker::hold).
      self.refused.withhold(self.shutting_down);
    } else if count.failed.is_empty() {
      self.refused.release(self.shutting_down);
    }
  }

  /// Writes the ready marker. `failed` gives the mounts with a
  /// first sync that stopped with an error, for the log line of a
  /// Swarm secret driver.
  fn write_marker(&self, failed: &[String]) {
    let rejected = self.refused.held();
    let failed =
      failed.iter().map(|key| label_of(key)).collect::<Vec<_>>();
    if !write_marker_unless(
      &self.ready,
      (self.shutting_down)(),
      &rejected,
      &failed,
    ) {
      return;
    }
    self.is_ready.store(true, Ordering::SeqCst);
    self.notify.notify_waiters();
  }

  /// Counts the first sync of the mount of `token`.
  fn synced(&self, token: &Token) {
    let mut count = self.count();
    count.in_sync += 1;
    let failed_before = count.failed.contains(&token.key);
    count.failed.retain(|key| *key != token.key);
    if token.counted.swap(true, Ordering::SeqCst) {
      // Only a Swarm secret driver counts a mount before its first
      // sync: Core rejected the mount, or its first sync failed.
      info!(
        "Mount of {} is ready | {} before",
        token.label,
        if failed_before {
          "its first sync failed"
        } else {
          "Core refused it"
        }
      );
    } else {
      count.pending = count.pending.saturating_sub(1);
      if count.pending != 0 {
        info!(
          "Mount of {} is ready | waiting on {} more mount(s)",
          token.label, count.pending
        );
      }
    }
    self.settle(&mut count);
  }

  /// Counts the mount of `token` as a mount that Core rejects.
  /// `newly` is `true` if Core did not reject the mount before. For
  /// a Swarm secret driver, the ready marker then does not wait for
  /// the mount.
  fn rejected(&self, token: &Token, newly: bool) {
    let mut count = self.count();
    if newly && token.marked.load(Ordering::SeqCst) {
      count.in_sync = count.in_sync.saturating_sub(1);
    }
    count.failed.retain(|key| *key != token.key);
    if self.isolate && !token.counted.swap(true, Ordering::SeqCst) {
      count.pending = count.pending.saturating_sub(1);
    }
    self.settle(&mut count);
  }

  /// Counts the mount of `token` as a mount with a first sync that
  /// stopped with an error. Only a Swarm secret driver counts such
  /// a mount: the ready marker then does not wait for it. A mount
  /// that completed a sync, or that Core rejects, is not such a
  /// mount.
  fn failed(&self, token: &Token) {
    if !self.isolate {
      return;
    }
    let mut count = self.count();
    if token.marked.load(Ordering::SeqCst)
      || token.refusal().is_some()
    {
      return;
    }
    if !count.failed.contains(&token.key) {
      count.failed.push(token.key.clone());
    }
    if !token.counted.swap(true, Ordering::SeqCst) {
      count.pending = count.pending.saturating_sub(1);
    }
    self.settle(&mut count);
  }

  /// Counts a mount that is in sync again: Core rejected the mount
  /// after a sync, and the mount completed one more sync.
  fn resumed(&self) {
    let mut count = self.count();
    count.in_sync += 1;
    self.settle(&mut count);
  }

  /// Refer to [rejected_at_start].
  fn rejected_at_start(&self, what: &str, why: &str) {
    if !self.isolate {
      return self.refused.refused(what, why, self.shutting_down);
    }
    self.refused.hold(what, why, self.shutting_down);
    let mut count = self.count();
    if count.initialized {
      count.pending = count.pending.saturating_sub(1);
      self.settle(&mut count);
    } else {
      count.rejected_at_start += 1;
    }
  }

  /// Refer to [given_up].
  fn given_up(&self, what: &str, why: &str) {
    {
      // With the lock of the count, no mount writes the ready
      // marker again after this removal.
      let mut count = self.count();
      count.pending = count.pending.saturating_add(1);
      clear_marker_at("ready", &self.ready);
    }
    self.refused.refused(what, why, self.shutting_down);
  }

  fn clear_markers(&self) {
    clear_marker_at("ready", &self.ready);
    self.refused.clear();
  }

  /// Refer to [wait_ready].
  async fn wait_ready(&self) {
    loop {
      // Register before checking, so a ready between the check and
      // the await is never missed.
      let notified = self.notify.notified();
      if self.is_ready.load(Ordering::SeqCst) {
        return;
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
    crate::swarm::is_driver(),
    crate::should_shutdown,
  )
});

/// Sets how many mounts must report ready. Counted from the
/// configured specs rather than the successfully parsed mounts, so
/// a spec that cannot be parsed or mounted withholds the marker:
/// files a consumer expects will never appear, which is exactly
/// what an unhealthy container should signal.
///
/// A Swarm secret driver does not wait for a spec that Core
/// rejected ([rejected_at_start]).
pub fn init(total: usize) {
  READINESS.init(total);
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

/// Counts a mount spec that Core rejected when Periphery read the
/// specs: `what` is the spec, and `why` is the cause. Such a spec
/// has no mount, and no token reports for it.
///
/// For a Swarm secret driver, the spec is a mount that Core
/// rejects: the ready marker does not wait for it. For a Periphery
/// that is not such a driver, the refused marker tells the spec
/// ([refused]), and Periphery does not write the ready marker.
pub fn rejected_at_start(what: &str, why: &str) {
  READINESS.rejected_at_start(what, why);
}

/// A refused marker: what is refused right now, and the file which
/// says so, a line for each reason in the order they came. One
/// entry for each thing that can be refused: the device ([DEVICE]),
/// a mount (by its token, or by its mountpoint for one given up on),
/// a mount spec which could not be parsed.
struct RefusedMarker {
  path: PathBuf,
  refusals: Mutex<Refusals>,
}

/// The entries of a refused marker. Each entry has two parts: the
/// item that Core or Periphery rejects, and the cause.
#[derive(Default)]
struct Refusals {
  /// The entries that the file always tells, in the sequence in
  /// which they came.
  told: Vec<(String, String)>,
  /// The mounts that Core rejects ([RefusedMarker::hold]), in the
  /// sequence in which they came. Only a Swarm secret driver has
  /// such entries. The file tells them only while `released` is
  /// `true`, after the entries of `told`.
  held: Vec<(String, String)>,
  /// `true` from [RefusedMarker::release] to
  /// [RefusedMarker::withhold].
  released: bool,
}

impl Refusals {
  /// Gets the entries that the file tells at this time.
  fn lines(&self) -> Vec<&(String, String)> {
    let held = self.released.then_some(&self.held);
    self.told.iter().chain(held.into_iter().flatten()).collect()
  }
}

/// Puts the entry (`what`, `why`) into `entries`, or changes the
/// cause of the entry for `what`. The result tells if `entries`
/// changed.
fn put(
  entries: &mut Vec<(String, String)>,
  what: &str,
  why: String,
) -> bool {
  match entries.iter_mut().find(|(refused, _)| refused == what) {
    Some((_, known)) if *known == why => false,
    Some((_, known)) => {
      *known = why;
      true
    }
    None => {
      entries.push((what.to_string(), why));
      true
    }
  }
}

impl RefusedMarker {
  fn at(path: PathBuf) -> RefusedMarker {
    RefusedMarker {
      path,
      refusals: Mutex::new(Refusals::default()),
    }
  }

  fn refusals(&self) -> MutexGuard<'_, Refusals> {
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
    if put(&mut refusals.told, what, why) && !shutting_down() {
      self.write(&refusals);
    }
  }

  /// Keeps the entry (`what`, `why`) for a mount that Core rejects,
  /// until [Self::lifted]. The file has a line for such an entry
  /// only from [Self::release] to [Self::withhold].
  fn hold(
    &self,
    what: &str,
    why: &str,
    shutting_down: impl FnOnce() -> bool,
  ) {
    let why = why.lines().collect::<Vec<_>>().join(" ");
    let mut refusals = self.refusals();
    if put(&mut refusals.held, what, why)
      && refusals.released
      && !shutting_down()
    {
      self.write(&refusals);
    }
  }

  /// Starts to tell the entries that [Self::hold] keeps: the file
  /// gets a line for each of them. The Swarm secret driver uses
  /// this function when Core rejects all its mounts.
  fn release(&self, shutting_down: impl FnOnce() -> bool) {
    let mut refusals = self.refusals();
    if refusals.released {
      return;
    }
    refusals.released = true;
    if !refusals.held.is_empty() && !shutting_down() {
      self.write(&refusals);
    }
  }

  /// Removes the lines of the entries that [Self::hold] keeps from
  /// the file. The Swarm secret driver uses this function when it
  /// writes the ready marker.
  fn withhold(&self, shutting_down: impl FnOnce() -> bool) {
    let mut refusals = self.refusals();
    if !refusals.released {
      return;
    }
    refusals.released = false;
    if !refusals.held.is_empty() && !shutting_down() {
      self.write(&refusals);
    }
  }

  /// Gets the names of the entries that [Self::hold] keeps. The
  /// result does not have the number that [Token::key] adds to the
  /// label of a mount.
  fn held(&self) -> Vec<String> {
    self
      .refusals()
      .held
      .iter()
      .map(|(what, _)| label_of(what))
      .collect()
  }

  /// `what` is refused no longer: the marker goes with the last of
  /// them. Unless `shutting_down`, as for [Self::refused].
  fn lifted(&self, what: &str, shutting_down: impl FnOnce() -> bool) {
    let mut refusals = self.refusals();
    let told = refusals.lines().len();
    refusals.held.retain(|(refused, _)| refused != what);
    refusals.told.retain(|(refused, _)| refused != what);
    if refusals.lines().len() != told && !shutting_down() {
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
  fn write(&self, refusals: &Refusals) {
    let path = &self.path;
    let refusals = refusals.lines();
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
pub fn refused(what: &str, why: &str) {
  READINESS.refused.refused(what, why, crate::should_shutdown);
}

/// `what` is refused no longer.
pub fn lifted(what: &str) {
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
///
/// `rejected` gives the mounts that Core rejects. `failed` gives the
/// mounts with a first sync that stopped with an error. The ready
/// marker did not wait for these mounts. Only a Swarm secret driver
/// has such mounts, and the log lines tell them.
fn write_marker_unless(
  path: &Path,
  shutting_down: bool,
  rejected: &[String],
  failed: &[String],
) -> bool {
  if shutting_down {
    return false;
  }
  if let Err(e) = write_marker_at(path, "") {
    warn!("Failed to write ready marker {path:?} | {e}");
  } else if rejected.is_empty() && failed.is_empty() {
    info!("All mounts are ready | wrote ready marker {path:?}");
  } else {
    if !rejected.is_empty() {
      warn!(
        "The Swarm secret driver is ready without {} mount(s) that Core refuses: {} | only their secrets are refused | wrote ready marker {path:?}",
        rejected.len(),
        rejected.join(", ")
      );
    }
    if !failed.is_empty() {
      warn!(
        "The Swarm secret driver is ready without {} mount(s) whose first sync failed: {} | only their secrets are refused, and Periphery tries these mounts again | wrote ready marker {path:?}",
        failed.len(),
        failed.join(", ")
      );
    }
  }
  true
}

/// Gets the label of a mount from the key of its token: the key
/// without the number that [Token::key] adds. A name with no such
/// number stays as it is.
fn label_of(key: &str) -> String {
  key
    .rsplit_once(" #")
    .map_or(key, |(label, _)| label)
    .to_string()
}

/// Resolves once every configured mount has reported ready for the
/// first time (the point the ready marker is written), whether or
/// not the marker file itself could be written. Drives the
/// `auto_shutdown` timer.
pub async fn wait_ready() {
  READINESS.wait_ready().await;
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
  /// `true` when the ready marker does not wait for the mount.
  /// This starts at the first sync of the mount. For a Swarm secret
  /// driver, it also starts when Core rejects the mount, or when
  /// the first sync of the mount stops with an error.
  counted: AtomicBool,
  /// Why Core refuses what the mount delivers, while it does
  /// ([Token::refused]).
  refused: Mutex<Option<String>>,
  /// The error of the last sync that stopped before the mount
  /// completed a sync ([Token::failed]). The value is `None` after
  /// the mount completes a sync.
  failure: Mutex<Option<String>>,
  /// The readiness which is told: this periphery's, or none for a
  /// test's token ([Token::reported]), which only keeps what it is
  /// told.
  reports_to: Option<&'static Readiness>,
}

impl Token {
  /// Leaked to `'static`: the fuse session stores the token, and the
  /// mount retry loop outlives any one mount attempt anyway.
  pub fn new(label: String) -> &'static Self {
    Box::leak(Box::new(Token {
      key: Token::key(&label),
      label,
      marked: AtomicBool::new(false),
      counted: AtomicBool::new(false),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
      reports_to: Some(LazyLock::force(&READINESS)),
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
      counted: AtomicBool::new(true),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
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
      counted: AtomicBool::new(false),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
      reports_to: None,
    }))
  }

  /// A token of a mount that reports to `readiness`, for the tests
  /// of the count and of the markers.
  #[cfg(test)]
  fn reporting_to(
    label: &str,
    readiness: &'static Readiness,
  ) -> &'static Self {
    Box::leak(Box::new(Token {
      label: label.to_string(),
      key: Token::key(label),
      marked: AtomicBool::new(false),
      counted: AtomicBool::new(false),
      refused: Mutex::new(None),
      failure: Mutex::new(None),
      reports_to: Some(readiness),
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
  /// For a Swarm secret driver, the refused marker does not tell
  /// the mount, and the ready marker does not wait for it. The
  /// marker tells the mount only if Core rejects all the mounts.
  pub fn refused(&self, why: &str) {
    let newly = self
      .refused
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .replace(why.to_string())
      .is_none();
    let Some(readiness) = self.reports_to else {
      return;
    };
    if readiness.isolate {
      readiness
        .refused
        .hold(&self.key, why, readiness.shutting_down);
    } else {
      readiness.refused.refused(
        &self.key,
        why,
        readiness.shutting_down,
      );
    }
    readiness.rejected(self, newly);
  }

  /// Tells if the mount completed a sync after this Periphery
  /// started ([Token::ready]).
  pub fn synced(&self) -> bool {
    self.marked.load(Ordering::SeqCst)
  }

  /// Records that a sync of the mount stopped with the error `why`,
  /// and that the mount did not complete a sync before. Core did
  /// not reject the mount ([Token::refused]), and Periphery tries
  /// the mount again.
  ///
  /// For a Swarm secret driver, the ready marker does not wait for
  /// such a mount. The driver rejects the secrets of the mount with
  /// this error until the mount completes a sync.
  pub fn failed(&self, why: &str) {
    *self.failure.lock().unwrap_or_else(|e| e.into_inner()) =
      Some(why.to_string());
    if let Some(readiness) = self.reports_to {
      readiness.failed(self);
    }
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
    let first = !self.marked.swap(true, Ordering::SeqCst);
    let Some(readiness) = self.reports_to else {
      return;
    };
    if first {
      readiness.synced(self);
    } else if was_refused {
      readiness.resumed();
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The [Readiness] of a test, with its markers in `dir`.
  /// `isolate` is `true` for a Swarm secret driver.
  fn readiness(dir: &Path, isolate: bool) -> &'static Readiness {
    Box::leak(Box::new(Readiness::at(
      dir.join("ready"),
      dir.join("refused"),
      isolate,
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
    assert!(!write_marker_unless(&path, true, &[], &[]));
    assert!(!path.exists());
    assert!(write_marker_unless(&path, false, &[], &[]));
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

  /// The refused marker keeps the entry of a mount that Core
  /// rejects for a Swarm secret driver. The file tells such entries
  /// only between [RefusedMarker::release] and
  /// [RefusedMarker::withhold].
  #[test]
  fn the_refused_marker_tells_a_kept_entry_only_after_its_release() {
    let dir = crate::tests::util::temp_root("refused-held");
    let path = dir.join("refused");
    let marker = RefusedMarker::at(path.clone());
    let file = || std::fs::read_to_string(&path).ok();
    let running = || false;

    marker.hold(
      "secret directory app #3",
      "app: not\ngranted",
      running,
    );
    marker.hold("filesystem spec conf", "conf: not listed", running);
    assert_eq!(file(), None);
    assert_eq!(
      marker.held(),
      ["secret directory app", "filesystem spec conf"]
    );
    // The file tells a different entry immediately, and without
    // the kept entries.
    marker.refused(DEVICE, "disabled", running);
    assert_eq!(file().as_deref(), Some("disabled\n"));
    marker.lifted(DEVICE, running);
    assert_eq!(file(), None);

    // The marker does not keep the entry of a mount that completes
    // a sync.
    marker.lifted("filesystem spec conf", running);
    assert_eq!(marker.held(), ["secret directory app"]);
    assert_eq!(file(), None);

    marker.hold("filesystem spec conf", "conf: not listed", running);
    marker.release(running);
    assert_eq!(
      file().as_deref(),
      Some("app: not granted\nconf: not listed\n")
    );
    assert_eq!(
      marker.held(),
      ["secret directory app", "filesystem spec conf"]
    );
    // After the release, the file tells a new entry and a new cause
    // immediately. The kept entries come after the other entries.
    marker.hold("environment file db #4", "db: gone", running);
    marker.hold("filesystem spec conf", "conf: gone", running);
    assert_eq!(
      file().as_deref(),
      Some("app: not granted\nconf: gone\ndb: gone\n")
    );
    marker.refused(DEVICE, "disabled", running);
    assert_eq!(
      file().as_deref(),
      Some("disabled\napp: not granted\nconf: gone\ndb: gone\n")
    );
    marker.lifted("environment file db #4", running);
    assert_eq!(
      file().as_deref(),
      Some("disabled\napp: not granted\nconf: gone\n")
    );

    // The marker withholds the kept entries again: the file tells
    // only the other entries.
    marker.withhold(running);
    assert_eq!(file().as_deref(), Some("disabled\n"));
    marker.hold("environment file db #4", "db: gone", running);
    assert_eq!(file().as_deref(), Some("disabled\n"));
    marker.lifted(DEVICE, running);
    assert_eq!(file(), None);
    assert_eq!(marker.held().len(), 3);
    marker.release(running);
    assert_eq!(
      file().as_deref(),
      Some("app: not granted\nconf: gone\ndb: gone\n")
    );
    marker.lifted("secret directory app #3", running);
    marker.lifted("filesystem spec conf", running);
    marker.lifted("environment file db #4", running);
    assert_eq!(file(), None);

    // The shutdown writes no file.
    let stopped = RefusedMarker::at(path.clone());
    stopped.hold("secret directory app #3", "not granted", running);
    stopped.release(|| true);
    assert_eq!(file(), None);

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
    let one = Token::reporting_to("filesystem app", readiness);
    let other = Token::reporting_to("filesystem app", readiness);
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
  /// marker only after each mount completed a sync. A mount that
  /// Core rejects, a spec that Core rejected at the start, and a
  /// mount that Periphery gave up stop the ready marker.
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
      Token::reporting_to("environment file app", two),
      Token::reporting_to("environment file db", two),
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
      Token::reporting_to("environment file app", revoked),
      Token::reporting_to("environment file db", revoked),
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

    // A spec that Core rejected at the start has no mount.
    let unlisted = readiness(&dir.join("unlisted"), false);
    unlisted
      .rejected_at_start("filesystem spec conf", "conf: not listed");
    unlisted.init(2);
    Token::reporting_to("environment file app", unlisted).ready();
    assert!(!ready("unlisted"));
    assert_eq!(
      refused("unlisted").as_deref(),
      Some("conf: not listed\n")
    );

    // A mount that Periphery gave up removes the ready marker, and
    // no sync writes it again.
    let gone = readiness(&dir.join("gone"), false);
    gone.init(1);
    let app = Token::reporting_to("environment file app", gone);
    app.ready();
    assert!(ready("gone"));
    gone.given_up("environment file app", "app: gave up");
    assert!(!ready("gone"));
    assert_eq!(refused("gone").as_deref(), Some("app: gave up\n"));
    app.ready();
    assert!(!ready("gone"));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// For a Swarm secret driver, the ready marker does not wait for
  /// a mount that Core rejects. The refused marker does not tell
  /// that mount. The refused marker tells a device that Core
  /// rejects immediately. A spec with an error and a mount that
  /// Periphery gave up stop the ready marker, the same as for each
  /// Periphery.
  #[test]
  fn a_swarm_secret_driver_is_ready_without_a_rejected_mount() {
    let dir = crate::tests::util::temp_root("ready-driver");
    let ready = |name: &str| dir.join(name).join("ready").is_file();
    let refused = |name: &str| {
      std::fs::read_to_string(dir.join(name).join("refused")).ok()
    };

    // One mount in sync, one mount that Core rejects, and one spec
    // that Core rejected at the start: ready, in each sequence.
    let driver = readiness(&dir.join("driver"), true);
    driver
      .rejected_at_start("filesystem spec conf", "conf: not listed");
    driver.init(3);
    let (app, billing) = (
      Token::reporting_to("secret directory app", driver),
      Token::reporting_to("secret directory billing", driver),
    );
    billing.refused("billing: not granted");
    assert!(!ready("driver"));
    assert_eq!(refused("driver"), None);
    app.ready();
    assert!(ready("driver"));
    assert_eq!(refused("driver"), None);
    assert_eq!(
      driver.refused.held(),
      ["filesystem spec conf", "secret directory billing"]
    );
    assert_eq!(
      billing.refusal().as_deref(),
      Some("billing: not granted")
    );
    // The grant comes subsequently: the mount is in sync, and the
    // driver does not keep its entry.
    billing.ready();
    assert_eq!(billing.refusal(), None);
    assert_eq!(driver.refused.held(), ["filesystem spec conf"]);
    // Core rejects a mount of a driver that is ready: the markers
    // do not change.
    app.refused("app: not granted");
    billing.refused("billing: not granted");
    assert!(ready("driver"));
    assert_eq!(refused("driver"), None);

    let late = readiness(&dir.join("late"), true);
    late.init(2);
    let (app, billing) = (
      Token::reporting_to("secret directory app", late),
      Token::reporting_to("secret directory billing", late),
    );
    app.ready();
    assert!(!ready("late"));
    billing.refused("billing: not granted");
    billing.refused("billing: not granted");
    assert!(ready("late"));
    assert_eq!(refused("late"), None);

    // A device that Core rejects is not a mount: the refused marker
    // tells it immediately.
    late.refused.refused(DEVICE, "disabled", late.shutting_down);
    assert_eq!(refused("late").as_deref(), Some("disabled\n"));
    // The same before the driver is ready, and without the mount
    // that Core rejects.
    let device = readiness(&dir.join("device"), true);
    device.init(2);
    Token::reporting_to("secret directory billing", device)
      .refused("billing: not granted");
    device
      .refused
      .refused(DEVICE, "disabled", device.shutting_down);
    assert!(!ready("device"));
    assert_eq!(refused("device").as_deref(), Some("disabled\n"));

    // A spec that Core rejects after the count started counts the
    // same as a spec that Core rejected before.
    let after = readiness(&dir.join("after"), true);
    after.init(2);
    Token::reporting_to("secret directory app", after).ready();
    assert!(!ready("after"));
    after
      .rejected_at_start("filesystem spec conf", "conf: not listed");
    assert!(ready("after"));
    assert_eq!(refused("after"), None);

    // A spec with an error stops the ready marker: no token reports
    // for it.
    let typo = readiness(&dir.join("typo"), true);
    typo.refused.refused(
      "environment spec app|kind=dri",
      "app: unknown kind",
      typo.shutting_down,
    );
    typo.init(2);
    Token::reporting_to("secret directory app", typo).ready();
    assert!(!ready("typo"));
    assert_eq!(
      refused("typo").as_deref(),
      Some("app: unknown kind\n")
    );

    // A mount that Periphery gave up stops the ready marker.
    let gone = readiness(&dir.join("gone"), true);
    gone.init(2);
    let (app, billing) = (
      Token::reporting_to("secret directory app", gone),
      Token::reporting_to("secret directory billing", gone),
    );
    billing.refused("billing: not granted");
    gone.given_up("secret directory app", "app: gave up");
    app.ready();
    assert!(!ready("gone"));
    assert_eq!(refused("gone").as_deref(), Some("app: gave up\n"));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// If Core rejects all the mounts of a Swarm secret driver, the
  /// refused marker tells them, and the driver does not write the
  /// ready marker. When one mount then completes a sync, the driver
  /// writes the ready marker.
  #[test]
  fn a_swarm_secret_driver_is_not_ready_with_all_mounts_rejected() {
    let dir = crate::tests::util::temp_root("ready-driver-all");
    let ready = |name: &str| dir.join(name).join("ready").is_file();
    let refused = |name: &str| {
      std::fs::read_to_string(dir.join(name).join("refused")).ok()
    };

    let all = readiness(&dir.join("all"), true);
    all.rejected_at_start("filesystem spec conf", "conf: not listed");
    all.init(3);
    let (app, billing) = (
      Token::reporting_to("secret directory app", all),
      Token::reporting_to("secret directory billing", all),
    );
    app.refused("app: not granted");
    assert_eq!(refused("all"), None);
    billing.refused("billing: not granted");
    assert!(!ready("all"));
    assert_eq!(
      refused("all").as_deref(),
      Some(
        "conf: not listed\napp: not granted\nbilling: not granted\n"
      )
    );
    // A new cause changes the line.
    app.refused("app: gone");
    assert_eq!(
      refused("all").as_deref(),
      Some("conf: not listed\napp: gone\nbilling: not granted\n")
    );
    // One grant: the driver is ready, and the refused marker does
    // not tell the other mounts.
    app.ready();
    assert!(ready("all"));
    assert_eq!(refused("all"), None);
    assert_eq!(
      all.refused.held(),
      ["filesystem spec conf", "secret directory billing"]
    );
    // A device that Core rejects is not a mount.
    all.refused.refused(DEVICE, "disabled", all.shutting_down);
    billing.refused("billing: gone");
    assert_eq!(refused("all").as_deref(), Some("disabled\n"));

    // A mount that Core rejects after its sync is not in sync. When
    // Core then rejects the other mount too, Core rejects all the
    // mounts.
    let revoked = readiness(&dir.join("revoked"), true);
    revoked.init(2);
    let (app, billing) = (
      Token::reporting_to("secret directory app", revoked),
      Token::reporting_to("secret directory billing", revoked),
    );
    app.ready();
    app.refused("app: not granted");
    app.refused("app: not granted");
    assert!(!ready("revoked"));
    assert_eq!(refused("revoked"), None);
    billing.refused("billing: not granted");
    assert!(!ready("revoked"));
    assert_eq!(
      refused("revoked").as_deref(),
      Some("app: not granted\nbilling: not granted\n")
    );
    // The first mount is in sync again: the driver is ready.
    app.ready();
    assert!(ready("revoked"));
    assert_eq!(refused("revoked"), None);

    // The specs that Core rejected at the start are all the mounts.
    let specs = readiness(&dir.join("specs"), true);
    specs
      .rejected_at_start("filesystem spec conf", "conf: not listed");
    specs.init(1);
    assert!(!ready("specs"));
    assert_eq!(
      refused("specs").as_deref(),
      Some("conf: not listed\n")
    );

    // A driver with no mounts is ready.
    let none = readiness(&dir.join("none"), true);
    none.init(0);
    assert!(ready("none"));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// For a Swarm secret driver, the ready marker does not wait for
  /// a mount with a first sync that stopped with an error. The
  /// driver writes the ready marker when one mount is in sync. With
  /// no mount in sync, the driver writes no marker, because
  /// Periphery tries the mount again. A Periphery that is not a
  /// driver waits for such a mount.
  #[test]
  fn a_swarm_secret_driver_is_ready_without_a_failed_mount() {
    let dir = crate::tests::util::temp_root("ready-driver-failed");
    let ready = |name: &str| dir.join(name).join("ready").is_file();
    let refused = |name: &str| {
      std::fs::read_to_string(dir.join(name).join("refused")).ok()
    };
    let tokens = |readiness: &'static Readiness| {
      (
        Token::reporting_to("secret directory app", readiness),
        Token::reporting_to("secret directory metrics", readiness),
      )
    };

    // One mount in sync, and one mount with a first sync that
    // failed: ready, in each sequence.
    let driver = readiness(&dir.join("driver"), true);
    driver.init(2);
    let (app, metrics) = tokens(driver);
    metrics.failed("metrics: 409");
    assert!(!ready("driver"));
    app.ready();
    assert!(ready("driver"));
    assert_eq!(refused("driver"), None);
    assert_eq!(metrics.failure().as_deref(), Some("metrics: 409"));
    assert_eq!(driver.count().failed.len(), 1);
    // Periphery tries the mount again. A sync removes the cause.
    metrics.failed("metrics: 409 again");
    assert_eq!(driver.count().failed.len(), 1);
    metrics.ready();
    assert_eq!(metrics.failure(), None);
    assert!(driver.count().failed.is_empty());

    let late = readiness(&dir.join("late"), true);
    late.init(2);
    let (app, metrics) = tokens(late);
    app.ready();
    assert!(!ready("late"));
    metrics.failed("metrics: 409");
    assert!(ready("late"));
    assert_eq!(refused("late"), None);

    // No mount in sync: the driver writes no marker. One sync
    // then makes the driver ready.
    let none = readiness(&dir.join("none"), true);
    none.init(2);
    let (app, metrics) = tokens(none);
    app.failed("app: Core is unreachable");
    metrics.failed("metrics: 409");
    assert!(!ready("none"));
    assert_eq!(refused("none"), None);
    app.ready();
    assert!(ready("none"));

    // A mount with a first sync that failed, and mounts that Core
    // rejects: Core does not reject all the mounts, and the refused
    // marker tells none. When Core then rejects that mount too, the
    // refused marker tells all the mounts.
    let mixed = readiness(&dir.join("mixed"), true);
    mixed
      .rejected_at_start("filesystem spec conf", "conf: not listed");
    mixed.init(3);
    let (billing, metrics) = tokens(mixed);
    billing.refused("billing: not granted");
    metrics.failed("metrics: 409");
    assert!(!ready("mixed"));
    assert_eq!(refused("mixed"), None);
    metrics.refused("metrics: not granted");
    assert!(!ready("mixed"));
    assert_eq!(
      refused("mixed").as_deref(),
      Some(
        "conf: not listed\nbilling: not granted\nmetrics: not granted\n"
      )
    );
    assert!(mixed.count().failed.is_empty());

    // A sync that fails after the first sync, and a failure of a
    // mount that Core rejects, are not in the count.
    let later = readiness(&dir.join("later"), true);
    later.init(2);
    let (app, billing) = tokens(later);
    app.ready();
    app.failed("app: 500");
    billing.refused("billing: not granted");
    billing.failed("billing: Core is unreachable");
    assert!(later.count().failed.is_empty());
    assert!(ready("later"));

    // A Periphery that is not a driver waits for the mount.
    let plain = readiness(&dir.join("plain"), false);
    plain.init(2);
    let (app, metrics) = tokens(plain);
    app.ready();
    metrics.failed("metrics: 409");
    assert!(!ready("plain"));
    assert_eq!(refused("plain"), None);
    assert_eq!(metrics.failure().as_deref(), Some("metrics: 409"));
    assert!(plain.count().failed.is_empty());
    metrics.ready();
    assert!(ready("plain"));

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// After the shutdown starts, the count writes no marker, and
  /// [Readiness::wait_ready] does not complete.
  #[test]
  fn the_count_writes_no_marker_in_the_shutdown() {
    let dir = crate::tests::util::temp_root("ready-count-shutdown");
    let stopping =
      |name: &str, isolate: bool| -> &'static Readiness {
        Box::leak(Box::new(Readiness::at(
          dir.join(name).join("ready"),
          dir.join(name).join("refused"),
          isolate,
          || true,
        )))
      };

    let plain = stopping("plain", false);
    plain.init(1);
    let app = Token::reporting_to("environment file app", plain);
    app.refused("app: not granted");
    app.ready();
    assert!(!plain.is_ready.load(Ordering::SeqCst));

    // Core rejects all the mounts of a driver: no refused marker.
    let driver = stopping("driver", true);
    driver
      .rejected_at_start("filesystem spec conf", "conf: not listed");
    driver.init(2);
    let billing =
      Token::reporting_to("secret directory billing", driver);
    billing.refused("billing: not granted");
    // One mount is in sync subsequently: no ready marker.
    billing.ready();
    assert!(!driver.is_ready.load(Ordering::SeqCst));

    // The markers have no file, and no directory.
    assert!(!dir.join("plain").exists());
    assert!(!dir.join("driver").exists());
    std::fs::remove_dir_all(&dir).unwrap();
  }
}
