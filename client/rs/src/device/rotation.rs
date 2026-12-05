//! Device key rotation: a device that owns its key file replaces
//! its key pair on a schedule (`key_rotation_interval`) or on Core's
//! request (the `RotateKey` device command), with no operator
//! involved. What it buys is that a copy of the key file taken
//! earlier (a backup, a snapshot, a leaked volume) stops working at
//! the next rotation, and so does any key registered to the device
//! with it meanwhile (step 5 keeps only the new key). It does not
//! defeat whoever holds the current key right now: they can run the
//! same protocol.
//!
//! The device stays authenticated at every step, and a crash at any
//! of them resumes on the next start. The files beside the key are
//! the checkpoints (see `mogh_pki::RotatableKeyPair::begin_rotation`):
//!
//! 1. A candidate pair is generated at `<key>.next`; the live key is
//!    untouched.
//! 2. The candidate's public key is registered on Core, signed with
//!    the current key (`AddDevicePublicKey`, idempotent).
//! 3. The candidate is verified: one request signed with it must
//!    authenticate. If Core does not accept it, the candidate is
//!    dropped and the current key stays in use.
//! 4. The candidate is committed: the previous key is kept at
//!    `<key>.old`, the candidate written over the live key file (an
//!    atomic replace, or in place where the file can't be replaced,
//!    like a single file bind mount), and every request from here on
//!    signs with the new key.
//! 5. Every other key of the device is retired on Core, the
//!    previous one and any added meanwhile, in one transaction:
//!    `RetireOtherDevicePublicKeys` keeps only the key its request is
//!    signed with, so it goes over plain http under the new key (a
//!    request tunneled through the old websocket session is signed
//!    with the old one). Core closes the session admitted under the
//!    old key, and the link supervisor reconnects under the new one.
//! 6. `<key>.old` is deleted.
//!
//! The interval counts from when Core added the live key to the
//! device (`GetDevicePublicKeyInfo`, aged by Core's clock), not
//! from the key file: a copy or restore resets a file's mtime, and
//! this host's clock may be off. Core's record is also exactly
//! what a rotation replaces. When the device's keys expire
//! (`key_max_age_secs` on Core), the key also rotates once a third
//! of its lifetime is left, whatever the interval (the lifetime
//! counts from the later of the key's creation and the last change
//! of the max age), and the checks come often enough to catch that
//! window.
//!
//! On start, a leftover `<key>.old` resumes from step 5, a leftover
//! `<key>.next` from step 2, and a key already past the interval
//! rotates, all before the websocket link comes up (see
//! [Device::rotation_startup]). From there the [supervisor] checks
//! on a schedule; a process which runs none (the application loader
//! without its background) makes the same checks as it uses the
//! device, see [OnDemand].
//!
//! Shutdown starts no rotation, and one in flight stops at the next
//! checkpoint (before step 4 or step 5) for the next start to
//! finish: step 5 closes the websocket session, which during a
//! periphery shutdown carries the final push of writable mounts.

use std::{
  path::{Path, PathBuf},
  sync::{Arc, Mutex, MutexGuard, TryLockError},
  time::{Duration, Instant},
};

use mogh_error::anyhow::{self, Context as _, anyhow};
use tokio::sync::Notify;
use tracing::{debug, error, info, instrument, warn};

use super::{Device, access::may_have_gone_through};
use crate::{
  CicadaClientState,
  api::{
    read::{GetDevicePublicKeyInfo, GetDevicePublicKeyInfoResponse},
    write::{AddDevicePublicKey, RetireOtherDevicePublicKeys},
  },
  sync::CicadaClient,
};

/// How often the key's age is checked against the interval (at
/// most: a shorter interval checks on the interval itself).
const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The floor for `key_rotation_interval`: each rotation reconnects
/// the websocket, and anything below this reads as a config typo.
const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// The per-device rotation state.
#[derive(Default)]
pub(crate) struct RotationState {
  /// Core asked for a rotation (`RotateKey`), see
  /// [Device::request_rotation].
  requested: Notify,
  /// A check is due ahead of schedule, see [Device::check_key_soon].
  check: Notify,
  /// One rotation at a time: the interval and a request may
  /// coincide, and a recovery works the same key files.
  lock: Mutex<()>,
}

/// The parsed `key_rotation_interval`: `None` when empty (disabled).
/// Called by [Device::new] so a malformed value fails there.
pub(crate) fn interval(
  config: &str,
) -> anyhow::Result<Option<Duration>> {
  if config.trim().is_empty() {
    return Ok(None);
  }
  let interval = crate::entities::config::parse_duration(config)
    .with_context(|| {
      format!("Invalid key_rotation_interval: '{config}'")
    })?;
  if interval < MIN_INTERVAL {
    warn!(
      "key_rotation_interval = '{config}' is below the {}s minimum, using the minimum",
      MIN_INTERVAL.as_secs()
    );
    return Ok(Some(MIN_INTERVAL));
  }
  Ok(Some(interval))
}

/// What the device knows of its keys' max age on Core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxAge {
  /// Core has not said yet (the device not onboarded yet, its key
  /// refused, Core unreachable): ask again soon, as the shortest
  /// max age leaves a 20 minute window to rotate in.
  Unknown,
  /// Core answered: `None` when the device's keys never expire.
  Known(Option<Duration>),
}

/// The directory where Docker puts the secrets of a container. It is
/// the default `target` of a Docker Compose secret and of a Swarm
/// secret.
const DOCKER_SECRETS: &str = "/run/secrets";

/// Tells if the key file at `path` is in [DOCKER_SECRETS]. `path` is
/// the resolved path ([mogh_pki::RotatableKeyPair::path]). The
/// function compares the path components: `/run/secrets2` is a
/// different directory.
///
/// The device does not rotate such a key file, because the file can
/// be a copy of a secret. Docker Compose writes this copy each time
/// that it starts the container. After a rotation, the next copy has
/// the previous key, which Cicada does not accept.
///
/// mogh_pki 4.2.1 has the same rule (`under_docker_secrets`):
/// `RotatableKeyPair::rotate` and `RotatableKeyPair::begin_rotation`
/// give an error for such a key file. Cicada uses mogh_pki 4.2.0,
/// which does not have the rule. This function lets the device find
/// such a key file before it starts a rotation, with the two
/// versions.
fn under_docker_secrets(path: &Path) -> bool {
  path.starts_with(DOCKER_SECRETS)
}

/// Why the device cannot rotate its key
/// ([Device::key_not_rotatable]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRotatable {
  /// `private_key` is not a file: the setting contains the key.
  NotAFile,
  /// The key file is in `/run/secrets/` (`under_docker_secrets`).
  /// This is the resolved path of the key file.
  DockerSecret(PathBuf),
}

impl std::fmt::Display for NotRotatable {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      NotRotatable::NotAFile => f.write_str(
        "private_key is not a file (use `file:/path/to/key`)",
      ),
      NotRotatable::DockerSecret(path) => write!(
        f,
        "the private_key file {path:?} is in {DOCKER_SECRETS}/, where Docker Compose writes a secret again at each start of the container (which would bring back the previous key after a rotation)"
      ),
    }
  }
}

impl NotRotatable {
  /// Gives the steps that keep the access of the device, for a key
  /// that cannot rotate and that expires ([warn_unrotatable_expiry]).
  /// A new key pair keeps the access. A key file that the device can
  /// rotate also keeps the access.
  fn how_to_keep_access(&self) -> &'static str {
    match self {
      NotRotatable::NotAFile => {
        "To keep access, add the public key of a new key pair on the device page, and set private_key to its private key. Or write this key to a file that stays after a restart, and set private_key to the file. The device can rotate a key in such a file"
      }
      NotRotatable::DockerSecret(_) => {
        "To keep access, add the public key of a new key pair on the device page, and put its private key in the secret. Or write this key to a file on a volume (not in /run/secrets/), and set private_key to the file. The device can rotate a key in such a file"
      }
    }
  }
}

impl Device {
  /// Tells why the device cannot rotate its key. `None` if the
  /// device can rotate its key.
  pub fn key_not_rotatable(&self) -> Option<NotRotatable> {
    match self.keys.path() {
      None => Some(NotRotatable::NotAFile),
      Some(path) if under_docker_secrets(path) => {
        Some(NotRotatable::DockerSecret(path.to_path_buf()))
      }
      Some(_) => None,
    }
  }

  /// Rotate at the next opportunity (Core's `RotateKey` command).
  pub(crate) fn request_rotation(&self) {
    self.rotation.requested.notify_one();
  }

  /// Check the key against Core at the next opportunity: on every
  /// (re)connect, as a reconnect may follow a device update (a max
  /// age set or shortened, which the schedule cannot know about),
  /// and the first connect follows the onboarding or recovery the
  /// startup check could not ask past. Before the [supervisor]
  /// runs, the notification waits for it.
  pub(crate) fn check_key_soon(&self) {
    self.rotation.check.notify_one();
  }

  /// Holds off rotations while the caller works the key files (a
  /// recovery).
  pub(crate) fn rotation_lock(&self) -> MutexGuard<'_, ()> {
    self.rotation.lock.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// Before the websocket link comes up: finishes a rotation a
  /// previous run left half done, or rotates a key already due (past
  /// the interval, or a third of its lifetime left). It needs plain
  /// http alone, and done here no live session is kicked while the
  /// caller starts up. This is the only check a short lived process
  /// (a job container, frequent restarts) reaches, as the
  /// [supervisor]'s first comes later. A failure (Core unreachable,
  /// the device not onboarded yet) is logged, and the [supervisor]
  /// retries on its next check. Returns what it learned of the
  /// key's max age, for the [supervisor]'s schedule.
  pub async fn rotation_startup(self: &Arc<Self>) -> MaxAge {
    let device = self.clone();
    match tokio::task::spawn_blocking(move || {
      device.rotation_startup_blocking()
    })
    .await
    {
      Ok(max_age) => max_age,
      Err(e) => {
        error!("Device key startup check task failed | {e:?}");
        MaxAge::Unknown
      }
    }
  }

  /// [Self::rotation_startup] for a caller without a runtime (the
  /// loader's first load). Blocking.
  pub fn rotation_startup_blocking(&self) -> MaxAge {
    if self.key_not_rotatable().is_some() {
      // Nothing to rotate: the supervisor reports a key that will
      // expire once connected, without delaying the caller here.
      return MaxAge::Unknown;
    }
    if self.keys.rotation_pending() {
      self.rotate_logged("resuming an interrupted rotation", true);
      return MaxAge::Unknown;
    }
    self.check_blocking()
  }

  /// One check of the schedule: a rotation an earlier attempt left
  /// pending is resumed, otherwise the key is checked against Core
  /// ([Self::check_blocking]). A check Core did not answer keeps
  /// `max_age`, what an earlier one learned. Blocking.
  fn checked_blocking(&self, max_age: MaxAge) -> MaxAge {
    if self.keys.rotation_pending() {
      self.rotate_logged("resuming an interrupted rotation", true);
      return max_age;
    }
    match self.check_blocking() {
      MaxAge::Unknown => max_age,
      answered => answered,
    }
  }

  /// For a process which runs no rotation [supervisor] (the
  /// application loader without its background): warns when the
  /// device's keys expire and this one can't rotate (not a file), so
  /// the device loses access on a date. The startup check asks
  /// nothing about a key which can't rotate: Core is asked here,
  /// once. A key which can rotate is the caller's to warn about, as
  /// it rotates only while the process uses the device ([OnDemand]).
  /// Blocking.
  ///
  /// A key file in `/run/secrets/` also cannot rotate
  /// ([NotRotatable::DockerSecret]).
  pub fn warn_if_unrotatable_key_expires(&self) {
    let Some(reason) = self.key_not_rotatable() else {
      return;
    };
    if let Some(info) = self.key_info_blocking() {
      warn_unrotatable_expiry(&info, &reason);
    }
  }

  /// Asks Core for the live key's age and rotates when [due].
  /// Returns the key's max age, [MaxAge::Unknown] when Core did not
  /// answer. Blocking.
  fn check_blocking(&self) -> MaxAge {
    let Some(info) = self.key_info_blocking() else {
      return MaxAge::Unknown;
    };
    let secs = |secs: i64| Duration::from_secs(secs.max(0) as u64);
    let age = secs(info.age_seconds);
    let max_age =
      Some(secs(info.max_age_seconds)).filter(|age| !age.is_zero());
    let expires_in = info.expires_in_seconds.map(secs);
    if let Some(reason) =
      due(age, self.rotation_interval, max_age, expires_in)
    {
      self.rotate_logged(reason, false);
    }
    MaxAge::Known(max_age)
  }

  /// The live key's info by Core's record, over plain http. None
  /// when Core cannot say: a rotation needs Core anyway, and the
  /// next check asks again. Blocking.
  fn key_info_blocking(
    &self,
  ) -> Option<GetDevicePublicKeyInfoResponse> {
    // Core refused the key a moment ago (or can't know it, a key
    // generated at this start): it would refuse this request too.
    if self.refusal_stands() {
      debug!(
        "Core refuses the device key, its age is asked for once the device regained access"
      );
      return None;
    }
    let epoch = self.access_epoch();
    let info = self.client().and_then(|client| {
      client
        .read(GetDevicePublicKeyInfo {})
        .context("Failed to get the device key info")
    });
    match info {
      Ok(info) => Some(info),
      Err(e) => {
        // Core down, a device not onboarded yet (401), or a key that
        // expired (403, the connection's recovery handles it):
        // expected, and retried on the next check.
        let status = e.downcast_ref::<http::StatusCode>();
        let quiet = super::core_unreachable(&e)
          || status == Some(&http::StatusCode::UNAUTHORIZED)
          || status == Some(&http::StatusCode::FORBIDDEN);
        if quiet {
          debug!(
            "Could not get the device key's age from Core | {e:#}"
          );
        } else {
          warn!(
            "Could not get the device key's age from Core | {e:#}"
          );
        }
        // What regaining access asks next, Core just answered.
        self.note_refusal(epoch, &e);
        None
      }
    }
  }

  /// Whether shutdown began, when the rotation stops where it is and
  /// the next start takes it on from the files (module docs).
  fn shutting_down(&self, next_step: &str) -> bool {
    let stop = self.shutdown.is_triggered();
    if stop {
      info!(
        "Shutting down: the device key rotation continues on the next start ({next_step})"
      );
    }
    stop
  }

  /// One rotation, errors logged: the next interval check or
  /// request retries, from whatever step the files say. None starts
  /// once shutdown began. Blocking.
  fn rotate_logged(&self, reason: &str, resume: bool) {
    if self.shutdown.is_triggered() {
      return;
    }
    match self.rotate_resuming(reason, resume) {
      Ok(()) => {}
      // Nothing failed: it goes on once Core takes the device.
      Err(e) if e.is::<WaitsForAccess>() => {
        info!("Device key rotation waits ({reason}) | {e:#}")
      }
      Err(e) => {
        error!("Device key rotation failed ({reason}) | {e:#}")
      }
    }
  }

  /// A rotation which is due, for the tests.
  #[cfg(test)]
  pub(crate) fn rotate_now(&self) -> anyhow::Result<()> {
    self.rotate_resuming("test", false)
  }

  /// The protocol in the module docs, finishing a rotation a
  /// previous run left first. `resume` finishes what a previous run
  /// left and stops there, unless a candidate is waiting to be
  /// taken through. Blocking; one rotation at a time.
  #[instrument("RotateDeviceKey", skip_all, fields(reason))]
  fn rotate_resuming(
    &self,
    reason: &str,
    resume: bool,
  ) -> anyhow::Result<()> {
    let _one_at_a_time = self.rotation_lock();
    let keys = &self.keys;
    if let Some(reason) = self.key_not_rotatable() {
      return Err(anyhow!("{reason}, so it cannot be rotated"));
    }
    let client = self.client()?;

    // Step 5 / 6 of a rotation that committed but did not finish.
    match keys.retired()? {
      Some(retired) => {
        if self.shutting_down("retiring the previous key") {
          return Ok(());
        }
        // Signed with the live key: one Core refuses retires
        // nothing, and would only be refused again.
        if self.refusal_stands() {
          return Err(WaitsForAccess.into());
        }
        info!(
          "Retiring the previous key of an interrupted rotation | {}",
          retired.public
        );
        let epoch = self.access_epoch();
        if let Err(e) = retire(&client, retired.public.as_str()) {
          // What regaining access asks next, Core just answered.
          self.note_refusal(epoch, &e);
          return Err(e);
        }
        keys.finish_rotation()?;
        info!("Finished the interrupted device key rotation");
        if resume && !keys.rotation_pending() {
          return Ok(());
        }
      }
      // No retired key, but a `<key>.old` may still be there holding
      // the key in use (mogh_pki never reports that one as retired):
      // a commit interrupted between keeping the previous key and
      // switching to the candidate. Nothing was switched, so there
      // is nothing to retire. Settled here (a no-op without one), so
      // `resume` doesn't take it for a pending rotation: removed
      // while the live key file holds that key too, otherwise kept
      // (mogh_pki 2.0.2), as it may be the only copy on disk of the
      // key in use (a switch whose in-place write failed midway).
      // Kept, the rotation stays pending and resumes below, and its
      // commit writes the live key file again. The rotation lock
      // above keeps any commit from writing a real `.old` meanwhile.
      None => keys.finish_rotation()?,
    }
    if resume && !keys.rotation_pending() {
      return Ok(());
    }

    // Step 1, or the candidate a previous run generated. Pending
    // may also mean a kept `.old` (above) without one: then the
    // candidate is new, and never probed before it is registered
    // (a refused probe counts against Core's auth rate limiter).
    let resuming = keys.candidate_waiting();
    let rotation = keys.begin_rotation()?;
    let candidate = rotation.candidate().clone();
    let previous = rotation.previous();
    let new_public = candidate.public.as_str().to_string();
    // Registered, and logged, with the fingerprint of its ML-DSA-65
    // key: Core takes the key enrolled from the start.
    let new_hybrid = crate::hybrid_public_key(&candidate)?;

    let candidate_client =
      client.with_private_key(&candidate.private)?;
    // A resumed candidate may authenticate already, even where the
    // current key no longer does: a recovery (which makes the
    // candidate the device's only key) interrupted before the switch.
    // Then steps 2 and 3 are done. Core is asked once: what it said
    // of this candidate not long ago stands (every time it does not
    // know the key counts against the rate limit).
    let registered = resuming
      && !self.candidate_refused(&new_public)
      && match candidate_client.get_client_state() {
        CicadaClientState::Ok => true,
        CicadaClientState::NotAuthenticated => {
          self.note_candidate_refused(&new_public);
          false
        }
        // Known to Core, as a key past the device's max age: no key
        // to switch to as it is.
        CicadaClientState::OtherError(e)
          if super::access::key_expired(&e) =>
        {
          self.note_candidate_refused(&new_public);
          false
        }
        _ => false,
      };
    if registered {
      info!(
        "Rotating the device key ({reason}): the new key is registered on Core already | {new_hybrid}"
      );
    } else {
      // The current key registers the candidate, which a key Core
      // refuses can't: the request would only be refused as well.
      // The candidate waits at `<key>.next`, which keeps the
      // rotation pending (one Core asked for is not asked for
      // again), for the next check or for the device to regain
      // access (a recovery offers it to Core). Only while Core's
      // refusal stands: what it answers the key later is asked for
      // again. A candidate made just now is one Core has not heard
      // of, and need not be asked about when the rotation goes on.
      if self.refusal_stands() {
        if !resuming {
          self.note_candidate_refused(&new_public);
        }
        return Err(WaitsForAccess.into());
      }
      info!("Rotating the device key ({reason}) | {new_hybrid}");
      // Step 2: idempotent, so a resumed candidate registers cleanly.
      info!("Registering the new public key on Core");
      let epoch = self.access_epoch();
      if let Err(e) = client.write(AddDevicePublicKey {
        public_key: new_hybrid.clone(),
      }) {
        // What regaining access asks next, Core just answered.
        self.note_refusal(epoch, &e);
        // Without an answer the request may have gone through: what
        // Core said of the candidate before may not hold anymore. A
        // request Core refused, or which never left, registered
        // nothing: a candidate made just now need not be asked
        // about. (One from an earlier run may be registered by an
        // earlier request: what is known of it is left as it is.)
        if may_have_gone_through(&e) {
          self.forget_candidate_refused();
        } else if !resuming {
          self.note_candidate_refused(&new_public);
        }
        return Err(
          e.context("Failed to register the new public key on Core"),
        );
      }
      // Core knows the candidate from here, whatever it said of it
      // before.
      self.forget_candidate_refused();

      // Step 3: the new key must work before anything on disk
      // changes.
      match verified(candidate_client.get_client_state()) {
        Verified::Commit => {}
        Verified::Abort => {
          rotation.abort()?;
          return Err(anyhow!(
            "Core does not authenticate the newly registered key: dropped the candidate, the current key stays in use"
          ));
        }
        Verified::Retry(e) => return Err(e),
      }
    }

    // Step 4.
    if self.shutting_down("switching to the new key") {
      return Ok(());
    }
    rotation.commit()?;
    let client = self.swap_client(candidate_client);
    info!("The new device key is live | {new_hybrid}");

    // Step 5 / 6.
    if self.shutting_down("retiring the previous key") {
      return Ok(());
    }
    retire(&client, previous.public.as_str()).context(
      "Failed to retire the previous key on Core: kept for the retry",
    )?;
    keys.finish_rotation()?;
    info!(
      "Rotated the device key ({reason}) | retired {}",
      previous.public
    );
    Ok(())
  }
}

/// A rotation which can't go on while Core refuses the device key:
/// its next step is signed with that key.
#[derive(Debug)]
struct WaitsForAccess;

impl std::fmt::Display for WaitsForAccess {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(
      "Cicada Core refuses the device key, which the next step is signed with: the rotation goes on once the device regained access",
    )
  }
}

impl std::error::Error for WaitsForAccess {}

/// The checks of the rotation [supervisor], for a process which
/// runs none: the application loader without its background, whose
/// device works only while the application loads its
/// configuration. [OnDemand::check], called on each use of the
/// device, checks the key as often as the supervisor would (hourly,
/// at least six times across a max age, every minute while Core has
/// not said) and rotates it when due (its interval, or a third of
/// its lifetime left), so the key stays current for as long as the
/// process uses the device. One which stops using it rotates
/// nothing: a key whose lifetime ends meanwhile expires (and the
/// device needs a recovery key to come back), which is the caller's
/// to warn about.
pub struct OnDemand {
  /// When the next check is due, and the max age the checks
  /// learned.
  next: Mutex<(Instant, MaxAge)>,
}

impl OnDemand {
  /// The schedule from now on, after the startup check
  /// ([Device::rotation_startup_blocking]) learned `max_age`.
  pub fn new(device: &Device, max_age: MaxAge) -> OnDemand {
    OnDemand {
      next: Mutex::new((
        Instant::now()
          + next_check(device.rotation_interval, max_age),
        max_age,
      )),
    }
  }

  /// Checks the key when the schedule says so, rotating it when due
  /// (an error is logged, and the next check retries). Blocking: a
  /// check asks Core, and a rotation takes a few requests, which the
  /// use of the device that came at the right time waits for. A
  /// check another thread is making is not waited for, and a key
  /// which can't rotate (not a file) is not checked.
  ///
  /// A key file in `/run/secrets/` also cannot rotate
  /// ([NotRotatable::DockerSecret]).
  pub fn check(&self, device: &Device) {
    if device.key_not_rotatable().is_some() {
      return;
    }
    let mut next = match self.next.try_lock() {
      Ok(next) => next,
      Err(TryLockError::Poisoned(e)) => e.into_inner(),
      Err(TryLockError::WouldBlock) => return,
    };
    let (at, max_age) = *next;
    if Instant::now() < at {
      return;
    }
    let max_age = device.checked_blocking(max_age);
    *next = (
      Instant::now() + next_check(device.rotation_interval, max_age),
      max_age,
    );
  }

  /// The next [Self::check] checks, for the tests.
  #[cfg(test)]
  pub(crate) fn due_now(&self) {
    self.next.lock().unwrap().0 = Instant::now();
  }
}

/// What the step 3 probe of a registered candidate decides.
#[derive(Debug)]
enum Verified {
  /// Core authenticates the candidate: commit it.
  Commit,
  /// Core refuses it: drop the candidate, the current key stays in
  /// use (committing would leave the device on a key Core refuses).
  Abort,
  /// Undecided (rate limited, Core unreachable, another error): the
  /// candidate is kept for the retry, which registers it again.
  Retry(anyhow::Error),
}

fn verified(state: CicadaClientState) -> Verified {
  match state {
    CicadaClientState::Ok => Verified::Commit,
    CicadaClientState::NotAuthenticated => Verified::Abort,
    CicadaClientState::RateLimited => Verified::Retry(anyhow!(
      "Rate limited by Core while verifying the new key: the candidate is kept for the retry"
    )),
    CicadaClientState::OtherError(e) => Verified::Retry(e.context(
      "Failed to verify the new key against Core: the candidate is kept for the retry",
    )),
  }
}

/// Retires every key of the device on Core but the one `client`
/// signs with: the `previous` key, and any other registered
/// meanwhile, which is worth a warning (nothing in the rotation
/// adds one).
fn retire(
  client: &CicadaClient,
  previous: &str,
) -> anyhow::Result<()> {
  let retired = client.write(RetireOtherDevicePublicKeys {})?.retired;
  let others = retired
    .iter()
    .map(|key| key.public_key.as_str())
    .filter(|key| *key != previous)
    .collect::<Vec<_>>();
  if !others.is_empty() {
    warn!(
      "Also retired {} other public key(s) of this device | {} | registered by a user staging a replacement, a lost candidate of an earlier rotation, or someone else holding a device key (AddDevicePublicKey in the audit log)",
      others.len(),
      others.join(", ")
    );
  }
  Ok(())
}

/// Why a key rotates now, if it does: its `age` (since Core added
/// it) reached the configured `interval`, or `expires_in` (by
/// Core's clock; the lifetime counts from the later of the key's
/// creation and the last change of the device's max age) is down
/// to a third of `max_age`, the margin for downtime before the key
/// expires.
fn due(
  age: Duration,
  interval: Option<Duration>,
  max_age: Option<Duration>,
  expires_in: Option<Duration>,
) -> Option<&'static str> {
  if interval.is_some_and(|interval| age >= interval) {
    Some("the key reached its rotation interval")
  } else if let (Some(max_age), Some(left)) = (max_age, expires_in)
    && left <= max_age / 3
  {
    Some("a third of the key's lifetime is left")
  } else {
    None
  }
}

/// When to check next: hourly, sooner for a shorter `interval`, and
/// at least six times across a `max_age` (so the rotation window,
/// its last third, sees a couple), never more than once a minute.
/// Every minute while the max age is unknown.
fn next_check(
  interval: Option<Duration>,
  max_age: MaxAge,
) -> Duration {
  let MaxAge::Known(max_age) = max_age else {
    return MIN_INTERVAL;
  };
  let mut check = CHECK_INTERVAL;
  if let Some(interval) = interval {
    check = check.min(interval);
  }
  if let Some(max_age) = max_age {
    check = check.min(max_age / 6);
  }
  check.max(MIN_INTERVAL)
}

/// Runs until the device shuts down, started once the device is
/// registered and Core reachable: rotates when the key is due (see
/// [Device::rotation_startup]) and on Core's `RotateKey` command,
/// and retries a pending rotation the startup check could not
/// finish. `max_age`: what the startup check learned.
pub async fn supervisor(device: Arc<Device>, mut max_age: MaxAge) {
  if let Some(reason) = device.key_not_rotatable() {
    if device.rotation_interval.is_some() {
      warn!(
        "key_rotation_interval is set, but {reason}: automatic key rotation is disabled"
      );
    }
    return unrotatable_supervisor(&device, &reason).await;
  }
  loop {
    tokio::select! {
      _ = device.rotation.requested.notified() => {
        rotate(&device, "requested by Core", false).await;
      }
      _ = device.rotation.check.notified() => {
        max_age = checked(&device, max_age).await;
      }
      _ = tokio::time::sleep(next_check(device.rotation_interval, max_age)) => {
        max_age = checked(&device, max_age).await;
      }
      _ = device.shutdown.triggered() => return,
    }
  }
}

/// One scheduled check ([Device::checked_blocking]) on a blocking
/// thread: a pending rotation is resumed, otherwise the key is
/// checked. A check Core did not answer keeps what an earlier one
/// learned.
async fn checked(device: &Arc<Device>, max_age: MaxAge) -> MaxAge {
  if device.shutdown.is_triggered() {
    return max_age;
  }
  let checking = device.clone();
  match tokio::task::spawn_blocking(move || {
    checking.checked_blocking(max_age)
  })
  .await
  {
    Ok(max_age) => max_age,
    Err(e) => {
      error!("Device key check task failed | {e:?}");
      max_age
    }
  }
}

/// The supervisor of a key that cannot rotate (not a file): refuses
/// Core's rotation requests with the reason, and warns once, on the
/// first check Core answers, when the key will expire, while there
/// is time to act.
///
/// A key file in `/run/secrets/` also cannot rotate
/// ([NotRotatable::DockerSecret]). `reason` tells why the key cannot
/// rotate.
async fn unrotatable_supervisor(
  device: &Arc<Device>,
  reason: &NotRotatable,
) {
  let mut warned = false;
  loop {
    tokio::select! {
      _ = device.rotation.requested.notified() => {
        rotate(device, "requested by Core", false).await;
      }
      _ = device.rotation.check.notified(), if !warned => {
        let checking = device.clone();
        let info = match tokio::task::spawn_blocking(move || {
          checking.key_info_blocking()
        })
        .await
        {
          Ok(info) => info,
          Err(e) => {
            error!("Device key info task failed | {e:?}");
            None
          }
        };
        if let Some(info) = info {
          warned = true;
          warn_unrotatable_expiry(&info, reason);
        }
      }
      _ = device.shutdown.triggered() => return,
    }
  }
}

/// Warns when Core says the live key expires (`info`), for a key
/// which can't rotate. `reason` tells why the key cannot rotate.
fn warn_unrotatable_expiry(
  info: &GetDevicePublicKeyInfoResponse,
  reason: &NotRotatable,
) {
  if let Some(warning) = unrotatable_expiry_warning(info, reason) {
    warn!("{warning}");
  }
}

/// The text of [warn_unrotatable_expiry]. Gives `None` if the key
/// does not expire.
///
/// The text gives the steps that keep the access of the device
/// ([NotRotatable::how_to_keep_access]). It does not tell about a
/// recovery key. A recovery writes a new key to the key file. The
/// device does not do this for such a key
/// ([Unusable](super::recover::Unusable)).
fn unrotatable_expiry_warning(
  info: &GetDevicePublicKeyInfoResponse,
  reason: &NotRotatable,
) -> Option<String> {
  let expires_at = info.expires_at?;
  Some(format!(
    "This device's keys expire ({}s after they are added), and this one at {expires_at}, but {reason}, so it cannot rotate: the device loses access then. {}",
    info.max_age_seconds,
    reason.how_to_keep_access()
  ))
}

/// One rotation on a blocking thread (the signed client is
/// blocking), errors logged. None starts once shutdown began.
async fn rotate(
  device: &Arc<Device>,
  reason: &'static str,
  resume: bool,
) {
  if device.shutdown.is_triggered() {
    return;
  }
  let rotating = device.clone();
  if let Err(e) = tokio::task::spawn_blocking(move || {
    rotating.rotate_logged(reason, resume)
  })
  .await
  {
    error!("Device key rotation task failed | {e:?}");
  }
}

#[cfg(test)]
mod tests {
  /// A rotation under a key Core refuses waits with its new key at
  /// `<key>.next`, which keeps it pending: it goes on at the next
  /// check, also one Core asked for once. The new key is one Core
  /// has not heard of, and is not asked about then.
  #[test]
  fn a_rotation_under_a_refused_key_waits_with_its_new_key() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    use crate::device::testing::{
      device, sibling, temp_key_path, unreachable_core,
    };
    let key = temp_key_path("rotation-refused");
    let device = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      None,
    );
    device.note_refusal(
      device.access_epoch(),
      &mogh_error::anyhow::anyhow!("Invalid client credentials")
        .context(http::StatusCode::UNAUTHORIZED),
    );
    let e = device.rotate_now().unwrap_err();
    assert!(e.is::<super::WaitsForAccess>(), "{e:#}");
    assert!(device.keys().rotation_pending());
    let candidate = EncodedKeyPair::from_file(
      PkiKind::Signature,
      sibling(&key, ".next"),
    )
    .unwrap();
    assert!(device.candidate_refused(candidate.public.as_str()));
    // Once the refusal lapsed the rotation goes on (and finds no
    // Core here).
    device.time_passes();
    let e = device.rotate_now().unwrap_err();
    assert!(!e.is::<super::WaitsForAccess>(), "{e:#}");
  }

  use super::*;
  use crate::device::testing::{
    device, generate, sibling, temp_key_path, unreachable_core,
  };

  /// The step 3 probe: only a refusal drops the candidate, anything
  /// undecided keeps it for the retry.
  #[test]
  fn only_a_refused_candidate_is_dropped() {
    assert!(matches!(
      verified(CicadaClientState::Ok),
      Verified::Commit
    ));
    assert!(matches!(
      verified(CicadaClientState::NotAuthenticated),
      Verified::Abort
    ));
    let Verified::Retry(e) = verified(CicadaClientState::RateLimited)
    else {
      panic!("rate limited must retry");
    };
    assert!(e.to_string().contains("kept for the retry"));
    let Verified::Retry(e) = verified(CicadaClientState::OtherError(
      anyhow!("connection refused"),
    )) else {
      panic!("an error must retry");
    };
    assert!(format!("{e:#}").contains("connection refused"));
  }

  /// A crash between keeping the previous key and moving the
  /// candidate into place leaves `<key>.old` holding the live key:
  /// nothing was switched, so the next start deletes it without
  /// retiring anything (no Core needed).
  #[test]
  fn an_unswitched_commit_is_settled_locally() {
    let key = temp_key_path("rotation-unswitched");
    let device = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      None,
    );
    let live = std::fs::read(&key).unwrap();
    std::fs::copy(&key, sibling(&key, ".old")).unwrap();
    assert!(device.keys.rotation_pending());
    device.rotate_resuming("test", true).unwrap();
    assert!(!sibling(&key, ".old").exists());
    assert!(!device.keys.rotation_pending());
    assert_eq!(std::fs::read(&key).unwrap(), live);
  }

  /// A commit whose switch failed midway (an in-place write of a
  /// bind mounted key file) leaves the live file without the key in
  /// use, and `<key>.old` as its only copy on disk: resuming must
  /// keep it (mogh_pki 2.0.2), and take a new candidate through
  /// registration rather than probe it (no Core needed to see both).
  #[test]
  fn the_only_copy_of_the_key_in_use_is_kept() {
    let key = temp_key_path("rotation-only-copy");
    let device = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      None,
    );
    let in_use = std::fs::read(&key).unwrap();
    let old = sibling(&key, ".old");
    std::fs::copy(&key, &old).unwrap();
    std::fs::write(&key, "partially written").unwrap();
    assert!(!device.keys.candidate_waiting());
    let err = format!(
      "{:#}",
      device.rotate_resuming("test", true).unwrap_err()
    );
    assert!(err.contains("register the new public key"), "{err}");
    assert_eq!(std::fs::read(&old).unwrap(), in_use);
    assert!(device.keys.rotation_pending());
    // The candidate generated meanwhile resumes next time.
    assert!(device.keys.candidate_waiting());
  }

  /// A committed rotation whose previous key is not retired yet:
  /// shutdown leaves it for the next start, and a retire Core does
  /// not take keeps it for the retry.
  #[test]
  fn a_previous_key_waits_until_retired() {
    let key = temp_key_path("rotation-retire");
    let spec = format!("file:{}", key.display());
    let old = sibling(&key, ".old");
    let resting = device(&unreachable_core(), spec.clone(), None);
    generate().private.write_pem_sync(&old).unwrap();
    resting.shutdown.trigger();
    resting.rotate_resuming("test", true).unwrap();
    assert!(old.exists(), "shutdown retires nothing");

    let running = device(&unreachable_core(), spec, None);
    assert!(running.rotate_resuming("test", true).is_err());
    assert!(old.exists(), "kept for the retry");
  }

  /// A candidate Core never registered stays at `<key>.next` for
  /// the retry, and the live key stays in use.
  #[test]
  fn an_unregistered_candidate_is_kept() {
    let key = temp_key_path("rotation-candidate");
    let device = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      None,
    );
    let live = std::fs::read(&key).unwrap();
    let candidate = device
      .keys
      .begin_rotation()
      .unwrap()
      .candidate()
      .public
      .clone();
    let err = device
      .rotate_resuming("test", false)
      .unwrap_err()
      .to_string();
    assert!(err.contains("register the new public key"), "{err}");
    assert_eq!(std::fs::read(&key).unwrap(), live);
    // The same candidate resumes next time.
    let resumed = device.keys.begin_rotation().unwrap();
    assert_eq!(resumed.candidate().public, candidate);
  }

  #[test]
  fn an_inline_key_cannot_rotate() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let err = device
      .rotate_resuming("test", false)
      .unwrap_err()
      .to_string();
    assert!(err.contains("cannot be rotated"), "{err}");
  }

  /// The rule of mogh_pki 4.2.1: a key file in `/run/secrets/` does
  /// not rotate. The function compares the components of the
  /// resolved path. The behavior of the device with such a key file
  /// is in `core_tests` (`a_key_file_in_run_secrets_is_not_rotated`).
  #[test]
  fn docker_secrets_are_told_by_the_path() {
    for path in
      ["/run/secrets/device.key", "/run/secrets/keys/device.key"]
    {
      assert!(under_docker_secrets(Path::new(path)), "{path}");
    }
    for path in [
      "/run/device.key",
      "/run/secrets2/device.key",
      "/run/secrets.key",
      "/config/keys/cperiphery.key",
      // As resolved: where /var/run is a link to /run, this is
      // /run/secrets/device.key. Else Docker did not put it there.
      "/var/run/secrets/device.key",
      "/config/run/secrets/device.key",
    ] {
      assert!(!under_docker_secrets(Path::new(path)), "{path}");
    }
    // A key file in a different directory can rotate, an inline key
    // cannot.
    let key = temp_key_path("rotation-rotatable");
    let file = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      None,
    );
    assert_eq!(file.key_not_rotatable(), None);
    let inline = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    assert_eq!(
      inline.key_not_rotatable(),
      Some(NotRotatable::NotAFile)
    );
  }

  /// The expiry warning for a key that cannot rotate gives the steps
  /// that keep access. It does not tell about a recovery key, because
  /// the device does not use a recovery key with such a key. A key
  /// that does not expire gets no warning.
  #[test]
  fn unrotatable_expiry_warning_tells_how_to_keep_access() {
    let at = "2026-12-05T10:00:00Z"
      .parse::<chrono::DateTime<chrono::Utc>>()
      .unwrap();
    let info = |expires: bool| GetDevicePublicKeyInfoResponse {
      public_key: String::from("key"),
      post_quantum: None,
      created_at: at,
      age_seconds: 0,
      max_age_seconds: if expires { 2_592_000 } else { 0 },
      expires_at: expires.then_some(at),
      expires_in_seconds: expires.then_some(2_592_000),
    };
    assert_eq!(
      unrotatable_expiry_warning(
        &info(true),
        &NotRotatable::NotAFile
      )
      .as_deref(),
      Some(
        "This device's keys expire (2592000s after they are added), and this one at 2026-12-05 10:00:00 UTC, but private_key is not a file (use `file:/path/to/key`), so it cannot rotate: the device loses access then. To keep access, add the public key of a new key pair on the device page, and set private_key to its private key. Or write this key to a file that stays after a restart, and set private_key to the file. The device can rotate a key in such a file"
      )
    );
    let secret = NotRotatable::DockerSecret(PathBuf::from(
      "/run/secrets/device.key",
    ));
    assert_eq!(
      unrotatable_expiry_warning(&info(true), &secret).as_deref(),
      Some(
        "This device's keys expire (2592000s after they are added), and this one at 2026-12-05 10:00:00 UTC, but the private_key file \"/run/secrets/device.key\" is in /run/secrets/, where Docker Compose writes a secret again at each start of the container (which would bring back the previous key after a rotation), so it cannot rotate: the device loses access then. To keep access, add the public key of a new key pair on the device page, and put its private key in the secret. Or write this key to a file on a volume (not in /run/secrets/), and set private_key to the file. The device can rotate a key in such a file"
      )
    );
    assert_eq!(
      unrotatable_expiry_warning(
        &info(false),
        &NotRotatable::NotAFile
      ),
      None
    );
  }

  #[test]
  fn interval_parses_with_a_floor() {
    assert_eq!(interval("").unwrap(), None);
    assert_eq!(interval("  ").unwrap(), None);
    assert_eq!(
      interval("30d").unwrap(),
      Some(Duration::from_secs(30 * 24 * 60 * 60))
    );
    assert_eq!(interval("5s").unwrap(), Some(MIN_INTERVAL));
    assert!(interval("soon").is_err());
  }

  const HOUR: Duration = Duration::from_secs(60 * 60);
  const DAY: Duration = Duration::from_secs(24 * 60 * 60);

  #[test]
  fn due_by_interval_or_a_third_of_the_lifetime_left() {
    // Neither configured: never.
    assert_eq!(due(365 * DAY, None, None, None), None);
    // The interval alone.
    assert_eq!(due(29 * DAY, Some(30 * DAY), None, None), None);
    assert!(due(30 * DAY, Some(30 * DAY), None, None).is_some());
    // The max age alone: once a third of it is left, well before
    // the key expires. The age since creation does not matter, as
    // the lifetime may count from a later max age change.
    let max = Some(30 * DAY);
    assert_eq!(due(365 * DAY, None, max, Some(11 * DAY)), None);
    assert!(due(365 * DAY, None, max, Some(10 * DAY)).is_some());
    assert!(due(DAY, None, max, Some(Duration::ZERO)).is_some());
    // Whichever comes first.
    assert!(
      due(10 * DAY, Some(10 * DAY), max, Some(29 * DAY)).is_some()
    );
    assert!(
      due(5 * DAY, Some(90 * DAY), max, Some(9 * DAY)).is_some()
    );
    assert_eq!(
      due(5 * DAY, Some(10 * DAY), max, Some(25 * DAY)),
      None
    );
  }

  #[test]
  fn checks_come_often_enough_for_the_rotation_window() {
    let known = MaxAge::Known;
    // Hourly by default.
    assert_eq!(next_check(None, known(None)), HOUR);
    assert_eq!(
      next_check(Some(30 * DAY), known(Some(90 * DAY))),
      HOUR
    );
    // A shorter interval checks on the interval.
    assert_eq!(
      next_check(Some(Duration::from_secs(600)), known(None)),
      Duration::from_secs(600)
    );
    // The shortest max age (an hour) checks every 10 minutes, so
    // its last third (20 minutes) sees two.
    assert_eq!(
      next_check(None, known(Some(HOUR))),
      Duration::from_secs(600)
    );
    // Never more than once a minute.
    assert_eq!(
      next_check(
        Some(Duration::from_secs(1)),
        known(Some(Duration::from_secs(60)))
      ),
      MIN_INTERVAL
    );
    // Not known yet (a device onboarding or recovering at startup):
    // every minute until Core answers, however long the interval,
    // as the max age may be as short as an hour.
    assert_eq!(
      next_check(Some(30 * DAY), MaxAge::Unknown),
      MIN_INTERVAL
    );
  }
}
