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
//! what a rotation replaces.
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
    read::GetDevicePublicKeyInfo,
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
/// One rotation at a time: the interval and a request may coincide.
static ROTATING: Mutex<()> = Mutex::new(());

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

/// Before the websocket link comes up: finishes a rotation a
/// previous run left half done, or rotates a key already past
/// `interval`. It needs plain http alone, and done here no live
/// session is kicked while the mounts start. This is the only
/// interval check a short lived periphery (`auto_shutdown`, a job
/// container, frequent restarts) reaches, as the [supervisor]'s
/// first check comes `min(interval, 1h)` after start. A failure
/// (Core unreachable, the device not onboarded yet) is logged, and
/// the [supervisor] retries on its next check.
pub async fn startup(interval: Option<Duration>) {
  let keys = periphery_keys();
  if !keys.rotatable() {
    return;
  }
  if keys.rotation_pending() {
    rotate("resuming an interrupted rotation", true).await;
  } else if due(interval).await {
    rotate("the key reached its rotation interval", false).await;
  }
}

/// Runs for the process lifetime, started once the device is
/// registered and Core reachable: rotates when the key is older
/// than `interval` and on [request], and retries a pending
/// rotation [startup] could not finish.
pub async fn supervisor(interval: Option<Duration>) {
  let keys = periphery_keys();
  if !keys.rotatable() && interval.is_some() {
    warn!(
      "key_rotation_interval is set, but private_key is not a file (use `file:/path/to/key`): automatic key rotation is disabled"
    );
  }
  let check = interval
    .map(|interval| interval.min(CHECK_INTERVAL))
    .unwrap_or(CHECK_INTERVAL);
  loop {
    tokio::select! {
      _ = REQUESTED.notified() => {
        rotate("requested by Core", false).await;
      }
      _ = tokio::time::sleep(check) => {
        if !keys.rotatable() {
          continue;
        }
        if keys.rotation_pending() {
          rotate("resuming an interrupted rotation", true).await;
        } else if due(interval).await {
          rotate("the key reached its rotation interval", false).await;
        }
      }
    }
  }
}

/// Whether the live key is at least `interval` old, asking Core
/// (module docs). Every rotation adds a fresh key there, so the age
/// restarts with each one and survives restarts. `false` when Core
/// cannot answer: a rotation needs Core anyway, and the next check
/// asks again.
async fn due(interval: Option<Duration>) -> bool {
  let Some(interval) = interval else {
    return false;
  };
  match tokio::task::spawn_blocking(key_age).await {
    Ok(Ok(age)) => age >= interval,
    Ok(Err(e)) => {
      // Core down, or (at startup) a device not onboarded yet:
      // expected, and retried on the next check.
      let quiet = crate::api::core_unreachable(&e)
        || e.downcast_ref::<http::StatusCode>()
          == Some(&http::StatusCode::UNAUTHORIZED);
      if quiet {
        debug!(
          "Could not get the device key's age from Core | {e:#}"
        );
      } else {
        warn!("Could not get the device key's age from Core | {e:#}");
      }
      false
    }
    Err(e) => {
      error!("Device key age task failed | {e:?}");
      false
    }
  }
}

/// The live key's age by Core's record, over plain http (the check
/// runs before the websocket link exists). Blocking.
fn key_age() -> anyhow::Result<Duration> {
  let info = crate::onboard::try_cicada()?
    .read(GetDevicePublicKeyInfo {})
    .context("Failed to get the device key info")?;
  Ok(Duration::from_secs(info.age_seconds.max(0) as u64))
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
  let _one_at_a_time =
    ROTATING.lock().unwrap_or_else(|e| e.into_inner());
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

  // Step 1 (or the candidate a previous run generated).
  let rotation = keys.begin_rotation(PkiKind::OneWay)?;
  let candidate = rotation.candidate().clone();
  let previous = rotation.previous();
  let new_public = candidate.public.as_str().to_string();
  info!(
    "Rotating the device key ({reason}) | registering the new public key on Core | {new_public}"
  );

  // Step 2: idempotent, so a resumed candidate registers cleanly.
  client
    .write(AddDevicePublicKey {
      public_key: new_public.clone(),
    })
    .context("Failed to register the new public key on Core")?;

  // Step 3: the new key must work before anything on disk changes.
  let candidate_client =
    client.with_private_key(&candidate.private)?;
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
}
