//! Device recovery with a single-use recovery key: when Core
//! refuses the device's own key (expired, or unknown because it
//! was lost with its volume or replaced), a recovery key an admin
//! created for the device (`recovery_key` / `CICADA_RECOVERY_KEY`)
//! restores access. The device generates a new key pair and signs
//! `RecoverDevice` with the recovery key, carrying the new public
//! key: Core makes it the device's only key and consumes the
//! recovery key, in one transaction.
//!
//! The new key goes through the rotation's files
//! (`mogh_pki::RotatableKeyPair::begin_rotation`), so a crash
//! anywhere resumes: before Core recovered, the candidate at
//! `<key>.next` is simply offered again; after it, the candidate
//! already authenticates, and the next attempt (or the startup
//! rotation resume) switches to it without the recovery key.

use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_pki::{Pkcs8PrivateKey, PkiKind};
use tracing::{info, instrument, warn};

use super::Device;
use crate::{
  CicadaClient, CicadaClientState,
  api::write::{RecoverDevice, RetireOtherDevicePublicKeys},
  entities::ClientType,
};

impl Device {
  /// The configured recovery key, if any.
  fn recovery_key(&self) -> Option<&str> {
    self
      .config
      .recovery_key
      .as_deref()
      .map(str::trim)
      .filter(|key| !key.is_empty())
  }

  pub(crate) fn recovery_key_configured(&self) -> bool {
    self.recovery_key().is_some()
  }

  /// Called once the device's key authenticates: a recovery key
  /// left in the configuration is then unused (or consumed already,
  /// after a recovery), and a standing credential for this device.
  /// Warns once per device.
  pub(crate) fn warn_if_recovery_key_unused(&self) {
    if self.recovery_key_configured() {
      self.recovery_warned.call_once(|| {
        warn!(
          "recovery_key (CICADA_RECOVERY_KEY) is set, but the device key authenticates: remove it from the configuration, recovery keys work once"
        )
      });
    }
  }

  /// Restores the device's access with the recovery key (module
  /// docs), leaving the new key live. Blocking.
  #[instrument("RecoverDevice", skip_all)]
  pub(crate) fn recover(&self) -> anyhow::Result<()> {
    let recovery_key = self
      .recovery_key()
      .context("No recovery_key is configured")?;
    let _one_at_a_time = self.rotation_lock();
    let keys = &self.keys;
    if !keys.rotatable() {
      return Err(anyhow!(
        "Recovery writes a new private key, but private_key is not a file (use `file:/path/to/key`)"
      ));
    }
    let client = self.client()?;
    // Another path (the http probe and the websocket supervisor both
    // regain access) may have got here first: then the live key works
    // and a second recovery would only burn a candidate.
    if matches!(client.get_client_state(), CicadaClientState::Ok) {
      info!("The device key authenticates again, nothing to recover");
      return Ok(());
    }
    // The previous key of an unfinished rotation dies with the live
    // one (recovery replaces every key), so there is nothing left to
    // retire. A candidate stays, to be offered below.
    keys.finish_rotation()?;
    let rotation = keys.begin_rotation(PkiKind::OneWay)?;
    let candidate = rotation.candidate().clone();
    let new_public = candidate.public.as_str().to_string();
    let candidate_client =
      client.with_private_key(&candidate.private)?;

    // An earlier attempt may have recovered on Core and stopped
    // before switching here, or a rotation registered the candidate
    // before the live key was refused: the candidate authenticates
    // already, and any other key of the device (the refused one) is
    // retired under it below.
    let registered = matches!(
      candidate_client.get_client_state(),
      CicadaClientState::Ok
    );
    if registered {
      info!(
        "The new key authenticates already, switching to it | {new_public}"
      );
    } else {
      let recovery_client = CicadaClient::builder(
        &self.config.core_address,
        ClientType::RecoveryKey,
        &Pkcs8PrivateKey::from_maybe_raw_bytes(recovery_key)
          .context("Invalid recovery_key")?,
      )
      .core_public_key(self.core_public_key())
      .reqwest(self.reqwest_client()?)
      .build()?;
      info!(
        "Recovering the device with the recovery key | new public key {new_public}"
      );
      // On failure the candidate stays at `<key>.next`: if Core
      // recovered but the response was lost, it is the device's only
      // key now, and the next attempt finds it authenticating.
      recovery_client
        .write(RecoverDevice {
          public_key: new_public.clone(),
        })
        .context(
          "Core refused the recovery (the recovery key is unknown, used, or expired, or the device is disabled)",
        )?;
    }

    // The dead key is kept at `<key>.old` by the commit, but has
    // nothing to retire: finish right away.
    rotation.commit()?;
    keys.finish_rotation()?;
    let client = self.swap_client(candidate_client);
    if registered {
      // Core recovered (only the new key is left: a no-op), or the
      // refused key is still listed beside it: tidy up, best effort.
      match client.write(RetireOtherDevicePublicKeys {}) {
        Ok(res) if !res.retired.is_empty() => info!(
          "Retired the device's other key(s) | {}",
          res
            .retired
            .iter()
            .map(|key| key.public_key.as_str())
            .collect::<Vec<_>>()
            .join(", ")
        ),
        Ok(_) => {}
        Err(e) => warn!(
          "Failed to retire the device's other keys (the next rotation will) | {e:#}"
        ),
      }
    }
    info!("Recovered the device | {new_public}");
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use crate::device::testing::{
    device, generate, sibling, temp_key_path, unreachable_core,
  };

  #[test]
  fn recovery_needs_a_key_and_a_key_file() {
    let file = temp_key_path("recover-needs");
    let err = device(
      &unreachable_core(),
      format!("file:{}", file.display()),
      None,
    )
    .recover()
    .unwrap_err()
    .to_string();
    assert!(err.contains("No recovery_key"), "{err}");
    let err = device(
      &unreachable_core(),
      generate().private.into_inner(),
      Some("R_recover_R"),
    )
    .recover()
    .unwrap_err()
    .to_string();
    assert!(err.contains("not a file"), "{err}");
  }

  /// A recovery Core did not answer keeps the live key and the new
  /// candidate at `<key>.next`: if Core recovered and only the
  /// response was lost, that candidate is the device's key now.
  #[test]
  fn a_recovery_core_did_not_take_keeps_the_candidate() {
    let key = temp_key_path("recover-candidate");
    let device = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      Some("R_recover_R"),
    );
    let live = std::fs::read(&key).unwrap();
    assert!(device.recover().is_err());
    assert_eq!(std::fs::read(&key).unwrap(), live);
    assert!(sibling(&key, ".next").exists());
  }
}
