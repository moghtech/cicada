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

use std::{
  path::{Path, PathBuf},
  sync::{
    Arc, LazyLock, Mutex,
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

/// Removes both markers. Called at startup before anything slow
/// (onboarding, mounting) so a marker left by a previous run never
/// reports this one, and again when shutdown begins and when the
/// process ends.
pub fn clear_markers() {
  clear_marker_at("ready", &marker_path());
  REFUSED.clear();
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
  PENDING.fetch_add(1, Ordering::SeqCst);
  clear_marker_at("ready", &marker_path());
  refused(what, why);
}

/// A refused marker: what is refused right now, and the file which
/// says so, a line for each reason in the order they came. One
/// entry for each thing that can be refused: the device ([DEVICE]),
/// a mount (by its token, or by its mountpoint for one given up on),
/// a mount spec which could not be parsed.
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

  fn refusals(
    &self,
  ) -> std::sync::MutexGuard<'_, Vec<(String, String)>> {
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

/// This periphery's refused marker, at the configured path.
static REFUSED: LazyLock<RefusedMarker> =
  LazyLock::new(|| RefusedMarker::at(refused_marker_path()));

/// The device itself, among what can be refused.
const DEVICE: &str = "device";

/// `what` is refused, `why`, and waiting does not change it: the
/// refused marker holds the reason until [lifted].
pub fn refused(what: &str, why: &str) {
  REFUSED.refused(what, why, crate::should_shutdown);
}

/// `what` is refused no longer.
pub fn lifted(what: &str) {
  REFUSED.lifted(what, crate::should_shutdown);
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

/// Set once every mount first reported ready, and never reset:
/// a mount giving up later still leaves the contents which were
/// served (see [wait_ready]).
static READY: AtomicBool = AtomicBool::new(false);
static READY_NOTIFY: LazyLock<Notify> = LazyLock::new(Notify::new);

fn write_marker() {
  if !write_marker_unless(&marker_path(), crate::should_shutdown()) {
    return;
  }
  READY.store(true, Ordering::SeqCst);
  READY_NOTIFY.notify_waiters();
}

/// Writes the marker at `path`, unless `shutting_down`: shutdown
/// cleared it for good, the mounts are being cleared, so a first
/// sync finishing after that never reports them ready. Whether it
/// got past that (the write itself may still fail, warned about).
fn write_marker_unless(path: &Path, shutting_down: bool) -> bool {
  if shutting_down {
    return false;
  }
  if let Err(e) = write_marker_at(path, "") {
    warn!("Failed to write ready marker {path:?} | {e}");
  } else {
    info!("All mounts are ready | wrote ready marker {path:?}");
  }
  true
}

/// Resolves once every configured mount has reported ready for the
/// first time (the point the ready marker is written), whether or
/// not the marker file itself could be written. Drives the
/// `auto_shutdown` timer.
pub async fn wait_ready() {
  loop {
    // Register before checking, so a ready between the check and
    // the await is never missed.
    let notified = READY_NOTIFY.notified();
    if READY.load(Ordering::SeqCst) {
      return;
    }
    notified.await;
  }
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
/// on every sync: only the first call counts down [PENDING].
pub struct Token {
  label: String,
  /// The mount among what can be refused: two mounts may share a
  /// label (one filesystem, mounted twice).
  key: String,
  marked: AtomicBool,
  /// Why Core refuses what the mount delivers, while it does
  /// ([Token::refused]).
  refused: Mutex<Option<String>>,
  /// The refused marker which is told: this periphery's, or none
  /// for a test's token ([Token::reported]), which only keeps what
  /// it is told.
  tells: Option<&'static RefusedMarker>,
}

impl Token {
  /// Leaked to `'static`: the fuse session stores the token, and the
  /// mount retry loop outlives any one mount attempt anyway.
  pub fn new(label: String) -> &'static Self {
    Box::leak(Box::new(Token {
      key: Token::key(&label),
      label,
      marked: AtomicBool::new(false),
      refused: Mutex::new(None),
      tells: Some(LazyLock::force(&REFUSED)),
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
      tells: None,
    }))
  }

  /// [Token::reported], telling `marker` what it is told as a
  /// mount's token tells this periphery's.
  #[cfg(test)]
  fn telling(
    label: &str,
    marker: &'static RefusedMarker,
  ) -> &'static Self {
    Box::leak(Box::new(Token {
      label: label.to_string(),
      key: Token::key(label),
      marked: AtomicBool::new(true),
      refused: Mutex::new(None),
      tells: Some(marker),
    }))
  }

  /// Why Core refuses what the mount delivers, while it does.
  #[cfg(test)]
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
  pub fn refused(&self, why: &str) {
    *self.refused.lock().unwrap_or_else(|e| e.into_inner()) =
      Some(why.to_string());
    if let Some(marker) = self.tells {
      marker.refused(&self.key, why, crate::should_shutdown);
    }
  }

  pub fn ready(&self) {
    let was_refused = self
      .refused
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .take()
      .is_some();
    if was_refused && let Some(marker) = self.tells {
      marker.lifted(&self.key, crate::should_shutdown);
    }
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

#[cfg(test)]
mod tests {
  use super::*;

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
    assert!(!write_marker_unless(&path, true));
    assert!(!path.exists());
    assert!(write_marker_unless(&path, false));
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
    let marker: &'static RefusedMarker =
      Box::leak(Box::new(RefusedMarker::at(path.clone())));
    let file = || std::fs::read_to_string(&path).ok();
    let one = Token::telling("filesystem app", marker);
    let other = Token::telling("filesystem app", marker);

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
    other.ready();
    assert_eq!(file(), None);

    // A test's token of the sync loops tells no marker.
    let detached = Token::reported("filesystem app");
    detached.refused("not granted");
    assert_eq!(detached.refusal().as_deref(), Some("not granted"));
    assert_eq!(file(), None);
    detached.ready();
    assert_eq!(detached.refusal(), None);

    std::fs::remove_dir_all(&dir).unwrap();
  }
}
