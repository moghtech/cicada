//! Device key rotation: a periphery that owns its key file replaces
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
//!    `<key>.old`, the candidate renamed over the live path, and
//!    every request from here on signs with the new key.
//! 5. Every other key of the device is retired on Core, the
//!    previous one and any added meanwhile, in one transaction:
//!    `RetireOtherDevicePublicKeys` keeps only the key its request is
//!    signed with, so it goes over plain http under the new key (a
//!    request tunneled through the old websocket session is signed
//!    with the old one). Core closes the session admitted under the
//!    old key, and the websocket supervisor reconnects under the new
//!    one.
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
//! rotates, all before the websocket link comes up (see [startup]).
//!
//! Shutdown (a signal, or `auto_shutdown`) starts no rotation, and
//! one in flight stops at the next checkpoint (before step 4 or
//! step 5) for the next start to finish: step 5 closes the
//! websocket session, which during shutdown carries the final push
//! of writable mounts.

use std::{
  sync::{LazyLock, Mutex},
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::{
  CicadaClient, CicadaClientState,
  api::{
    read::{GetDevicePublicKeyInfo, GetDevicePublicKeyInfoResponse},
    write::{AddDevicePublicKey, RetireOtherDevicePublicKeys},
  },
};
use mogh_pki::PkiKind;
use tokio::sync::Notify;

use crate::config::periphery_keys;

/// How often the key's age is checked against the interval (at
/// most: a shorter interval checks on the interval itself).
const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The floor for `key_rotation_interval`: each rotation reconnects
/// the websocket, and anything below this reads as a config typo.
const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Core asked for a rotation (`RotateKey`), see [request].
static REQUESTED: LazyLock<Notify> = LazyLock::new(Notify::new);
/// A check is due ahead of schedule, see [check_soon].
static CHECK: LazyLock<Notify> = LazyLock::new(Notify::new);
/// One rotation at a time: the interval and a request may coincide,
/// and a recovery works the same key files ([lock]).
static ROTATING: Mutex<()> = Mutex::new(());

/// Holds off rotations while the caller works the key files (a
/// recovery, see `crate::recover`).
pub fn lock() -> std::sync::MutexGuard<'static, ()> {
  ROTATING.lock().unwrap_or_else(|e| e.into_inner())
}

/// The parsed `key_rotation_interval`: `None` when empty (disabled).
/// Called at startup so a malformed value fails there.
pub fn interval(config: &str) -> anyhow::Result<Option<Duration>> {
  if config.trim().is_empty() {
    return Ok(None);
  }
  let interval =
    crate::options::parse_duration(config).with_context(|| {
      format!(
        "Invalid key_rotation_interval in periphery config: '{config}'"
      )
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

/// Rotate at the next opportunity (Core's `RotateKey` command).
pub fn request() {
  REQUESTED.notify_one();
}

/// Check the key against Core at the next opportunity: on every
/// (re)connect, as a reconnect may follow a device update (a max
/// age set or shortened, which the schedule cannot know about),
/// and the first connect follows the onboarding or recovery the
/// [startup] check could not ask past. Before the [supervisor]
/// runs, the notification waits for it.
pub fn check_soon() {
  CHECK.notify_one();
}

/// Before the websocket link comes up: finishes a rotation a
/// previous run left half done, or rotates a key already due (past
/// `interval`, or a third of its lifetime left). It needs plain
/// http alone, and done here no live session is kicked while the
/// mounts start. This is the only check a short lived periphery
/// (`auto_shutdown`, a job container, frequent restarts) reaches,
/// as the [supervisor]'s first comes later. A failure (Core
/// unreachable, the device not onboarded yet) is logged, and the
/// [supervisor] retries on its next check. Returns what it learned
/// of the key's max age, for the [supervisor]'s schedule.
pub async fn startup(interval: Option<Duration>) -> MaxAge {
  let keys = periphery_keys();
  if !keys.rotatable() {
    // Nothing to rotate: the supervisor reports a key that will
    // expire once connected, without delaying the mounts here.
    return MaxAge::Unknown;
  }
  if keys.rotation_pending() {
    rotate("resuming an interrupted rotation", true).await;
    return MaxAge::Unknown;
  }
  check(interval).await
}

/// What the periphery knows of its keys' max age on Core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxAge {
  /// Core has not said yet (the device not onboarded yet, its key
  /// refused, Core unreachable): ask again soon, as the shortest
  /// max age leaves a 20 minute window to rotate in.
  Unknown,
  /// Core answered: `None` when the device's keys never expire.
  Known(Option<Duration>),
}

/// Runs for the process lifetime, started once the device is
/// registered and Core reachable: rotates when the key is due (see
/// [startup]) and on [request], and retries a pending rotation
/// [startup] could not finish. `max_age`: what [startup] learned.
pub async fn supervisor(
  interval: Option<Duration>,
  mut max_age: MaxAge,
) {
  if !periphery_keys().rotatable() {
    if interval.is_some() {
      warn!(
        "key_rotation_interval is set, but private_key is not a file (use `file:/path/to/key`): automatic key rotation is disabled"
      );
    }
    return unrotatable_supervisor().await;
  }
  loop {
    tokio::select! {
      _ = REQUESTED.notified() => {
        rotate("requested by Core", false).await;
      }
      _ = CHECK.notified() => {
        max_age = checked(interval, max_age).await;
      }
      _ = tokio::time::sleep(next_check(interval, max_age)) => {
        max_age = checked(interval, max_age).await;
      }
    }
  }
}

/// One scheduled check: a pending rotation is resumed, otherwise
/// the key is checked. A check Core did not answer keeps what an
/// earlier one learned.
async fn checked(
  interval: Option<Duration>,
  max_age: MaxAge,
) -> MaxAge {
  if periphery_keys().rotation_pending() {
    rotate("resuming an interrupted rotation", true).await;
    return max_age;
  }
  match check(interval).await {
    MaxAge::Unknown => max_age,
    answered => answered,
  }
}

/// The supervisor of a key that cannot rotate (not a file): refuses
/// Core's rotation requests with the reason, and warns once, on the
/// first check Core answers, when the key will expire, while there
/// is time to act.
async fn unrotatable_supervisor() {
  let mut warned = false;
  loop {
    tokio::select! {
      _ = REQUESTED.notified() => {
        rotate("requested by Core", false).await;
      }
      _ = CHECK.notified(), if !warned => {
        if let Some(info) = key_info().await {
          warned = true;
          if let Some(expires_at) = info.expires_at {
            warn!(
              "This device's keys expire ({}s after they are added), and this one at {expires_at}, but private_key is not a file (use `file:/path/to/key`), so it cannot rotate: the device loses access then, until it recovers with a recovery key",
              info.max_age_seconds
            );
          }
        }
      }
    }
  }
}

/// Asks Core for the live key's age and rotates when [due]. Returns
/// the key's max age, [MaxAge::Unknown] when Core did not answer.
async fn check(interval: Option<Duration>) -> MaxAge {
  let Some(info) = key_info().await else {
    return MaxAge::Unknown;
  };
  let secs = |secs: i64| Duration::from_secs(secs.max(0) as u64);
  let age = secs(info.age_seconds);
  let max_age =
    Some(secs(info.max_age_seconds)).filter(|age| !age.is_zero());
  let expires_in = info.expires_in_seconds.map(secs);
  if let Some(reason) = due(age, interval, max_age, expires_in) {
    rotate(reason, false).await;
  }
  MaxAge::Known(max_age)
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

/// The live key's info by Core's record, over plain http (the
/// startup check runs before the websocket link exists). None when
/// Core cannot say: a rotation needs Core anyway, and the next
/// check asks again.
async fn key_info() -> Option<GetDevicePublicKeyInfoResponse> {
  let info = tokio::task::spawn_blocking(|| {
    crate::onboard::try_cicada()?
      .read(GetDevicePublicKeyInfo {})
      .context("Failed to get the device key info")
  })
  .await;
  match info {
    Ok(Ok(info)) => Some(info),
    Ok(Err(e)) => {
      // Core down, a device not onboarded yet (401), or a key that
      // expired (403, the connection's recovery handles it):
      // expected, and retried on the next check.
      let status = e.downcast_ref::<http::StatusCode>();
      let quiet = crate::api::core_unreachable(&e)
        || status == Some(&http::StatusCode::UNAUTHORIZED)
        || status == Some(&http::StatusCode::FORBIDDEN);
      if quiet {
        debug!(
          "Could not get the device key's age from Core | {e:#}"
        );
      } else {
        warn!("Could not get the device key's age from Core | {e:#}");
      }
      None
    }
    Err(e) => {
      error!("Device key info task failed | {e:?}");
      None
    }
  }
}

/// Whether shutdown began, when the rotation stops where it is and
/// the next start takes it on from the files (module docs).
fn shutting_down(next_step: &str) -> bool {
  let stop = crate::should_shutdown();
  if stop {
    info!(
      "Shutting down: the device key rotation continues on the next start ({next_step})"
    );
  }
  stop
}

/// One rotation on a blocking thread (the signed client is
/// blocking), errors logged: the next interval check or request
/// retries, from whatever step the files say. None starts once
/// shutdown began.
async fn rotate(reason: &'static str, resume: bool) {
  if crate::should_shutdown() {
    return;
  }
  match tokio::task::spawn_blocking(move || {
    rotate_blocking(reason, resume)
  })
  .await
  {
    Ok(Ok(())) => {}
    Ok(Err(e)) => {
      error!("Device key rotation failed ({reason}) | {e:#}")
    }
    Err(e) => error!("Device key rotation task failed | {e:?}"),
  }
}

/// The protocol in the module docs. `resume` finishes what a
/// previous run left and stops there, unless a candidate is
/// waiting to be taken through.
#[instrument("RotateDeviceKey", skip_all, fields(reason))]
fn rotate_blocking(reason: &str, resume: bool) -> anyhow::Result<()> {
  let _one_at_a_time = lock();
  let keys = periphery_keys();
  if !keys.rotatable() {
    return Err(anyhow!(
      "private_key is not a file (use `file:/path/to/key`), so it cannot be rotated"
    ));
  }
  let client = crate::onboard::try_cicada()?;

  // Step 5 / 6 of a rotation that committed but did not finish.
  if let Some(retired) = keys.retired(PkiKind::OneWay)? {
    if retired.public == keys.load().public {
      // Interrupted between keeping the previous key and moving the
      // candidate into place: nothing was switched, so there is
      // nothing to retire and the candidate resumes below.
      keys.finish_rotation()?;
    } else {
      if shutting_down("retiring the previous key") {
        return Ok(());
      }
      info!(
        "Retiring the previous key of an interrupted rotation | {}",
        retired.public
      );
      retire(&client, retired.public.as_str())?;
      keys.finish_rotation()?;
      info!("Finished the interrupted device key rotation");
      if resume && !keys.rotation_pending() {
        return Ok(());
      }
    }
  }
  if resume && !keys.rotation_pending() {
    return Ok(());
  }

  // Step 1 (or the candidate a previous run generated: `.old` is
  // settled above, so a pending rotation means `.next`).
  let resuming = keys.rotation_pending();
  let rotation = keys.begin_rotation(PkiKind::OneWay)?;
  let candidate = rotation.candidate().clone();
  let previous = rotation.previous();
  let new_public = candidate.public.as_str().to_string();
  info!("Rotating the device key ({reason}) | {new_public}");

  let candidate_client =
    client.with_private_key(&candidate.private)?;
  // A resumed candidate may authenticate already, even where the
  // current key no longer does: a recovery (which makes the
  // candidate the device's only key) interrupted before the switch.
  // Then steps 2 and 3 are done.
  let registered = resuming
    && matches!(
      candidate_client.get_client_state(),
      CicadaClientState::Ok
    );
  if registered {
    info!("The new key is registered on Core already");
  } else {
    // Step 2: idempotent, so a resumed candidate registers cleanly.
    info!("Registering the new public key on Core");
    client
      .write(AddDevicePublicKey {
        public_key: new_public.clone(),
      })
      .context("Failed to register the new public key on Core")?;

    // Step 3: the new key must work before anything on disk
    // changes.
    match candidate_client.get_client_state() {
      CicadaClientState::Ok => {}
      CicadaClientState::NotAuthenticated => {
        rotation.abort()?;
        return Err(anyhow!(
          "Core does not authenticate the newly registered key: dropped the candidate, the current key stays in use"
        ));
      }
      CicadaClientState::RateLimited => {
        return Err(anyhow!(
          "Rate limited by Core while verifying the new key: the candidate is kept for the retry"
        ));
      }
      CicadaClientState::OtherError(e) => {
        return Err(e.context(
          "Failed to verify the new key against Core: the candidate is kept for the retry",
        ));
      }
    }
  }

  // Step 4.
  if shutting_down("switching to the new key") {
    return Ok(());
  }
  rotation.commit()?;
  let client = crate::onboard::swap_cicada(candidate_client);
  info!("The new device key is live | {new_public}");

  // Step 5 / 6.
  if shutting_down("retiring the previous key") {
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
      "Also retired {} other public key(s) of this device | {} | registered by an admin staging a replacement, a lost candidate of an earlier rotation, or someone else holding a device key (AddDevicePublicKey in the audit log)",
      others.len(),
      others.join(", ")
    );
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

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
