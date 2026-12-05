//! Device recovery with a single-use recovery key: when Core
//! refuses the device's own key (expired, or unknown because it
//! was lost with its volume or replaced), a recovery key created
//! for the device (`recovery_key` / `CICADA_RECOVERY_KEY`)
//! restores access. A device created on Core without a key gets
//! its first key the same way: Core holds no key of it, so the
//! key this device starts with is refused like a lost one. The
//! device generates a new key pair and signs `RecoverDevice` with
//! the recovery key, carrying the new public key: Core makes it
//! the device's only key and consumes the recovery key, in one
//! transaction.
//!
//! The new key goes through the rotation's files
//! (`mogh_pki::RotatableKeyPair::begin_rotation`), so a crash
//! anywhere resumes: before Core recovered, the candidate at
//! `<key>.next` is simply offered again; after it, the candidate
//! already authenticates, and the next attempt (or the startup
//! rotation resume) switches to it without the recovery key.

use mogh_error::anyhow::{self, anyhow};
use mogh_pki::{Pkcs8PrivateKey, PkiKind};
use tracing::{info, instrument, warn};

use super::{
  Device,
  access::{
    MayHaveGoneThrough, Present, key_expired, may_have_gone_through,
    post_quantum_key_refused,
  },
};
use crate::{
  CicadaClientState,
  api::write::{RecoverDevice, RetireOtherDevicePublicKeys},
  entities::ClientType,
  sync::CicadaClient,
};

/// A recovery which can't be attempted with what is configured:
/// the recovery key is no key, or the device key is no file a new
/// one could be written to. Nothing was asked of Core, and
/// onboarding may still help.
///
/// The device also does not write a new key to a key file in
/// `/run/secrets/`
/// ([NotRotatable::DockerSecret](super::rotation::NotRotatable::DockerSecret)).
#[derive(Debug)]
pub(crate) struct Unusable(pub(crate) anyhow::Error);

impl std::fmt::Display for Unusable {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{:#}", self.0)
  }
}

impl std::error::Error for Unusable {}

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
  /// docs), leaving the new key live. For a device whose key Core
  /// refuses: the caller found that out when the access epoch was
  /// `epoch`, and holds the lock which keeps two recoveries apart
  /// ([Device::regain_access]). Blocking.
  ///
  /// Unless `present` says so the recovery key is not presented
  /// (there is none, or Core refused it not long ago): only a new
  /// key Core knows already is switched to, which needs none.
  ///
  /// Core counts every refused request against this device's ip, so
  /// none is made which can't succeed: the recovery request itself,
  /// and before it a probe of the new key only when that key is
  /// from an earlier attempt, and Core was not asked about it a
  /// moment ago.
  #[instrument("RecoverDevice", skip_all)]
  pub(crate) fn recover(
    &self,
    epoch: u64,
    present: Present,
  ) -> anyhow::Result<()> {
    let _one_at_a_time = self.rotation_lock();
    // A rotation which held the lock may have switched to a key Core
    // takes: the one Core refused is then not in use anymore, and
    // the recovery key would be spent for nothing.
    if self.access_epoch() != epoch {
      return Ok(());
    }
    let keys = &self.keys;
    // Why the recovery key is not presented, where it isn't.
    let not_presented = || {
      Unusable(match present {
        Present::RefusedBefore => anyhow!(
          "Core refused the configured recovery key before: recovery keys work once, create a new one on the device page"
        ),
        _ => anyhow!("No recovery_key is configured"),
      })
    };
    let recovery_key = match present {
      Present::Yes => Some(self.recovery_key().ok_or_else(|| {
        Unusable(anyhow!("No recovery_key is configured"))
      })?),
      Present::RefusedBefore | Present::NotConfigured => None,
    };
    // A candidate left by an earlier attempt may be known to Core
    // already (below). One made now can't be.
    let resumed = keys.candidate_waiting();
    if recovery_key.is_none() && !resumed {
      return Err(not_presented().into());
    }
    // Checked for a candidate of an earlier attempt too: its switch
    // writes the key file, as a new key does.
    if let Some(reason) = self.key_not_rotatable() {
      return Err(
        Unusable(anyhow!(
          "Recovery writes a new private key, but {reason}"
        ))
        .into(),
      );
    }
    let recovery_key = recovery_key
      .map(|recovery_key| {
        Pkcs8PrivateKey::from_maybe_raw_bytes(
          PkiKind::Signature,
          recovery_key,
        )
        .map_err(|e| Unusable(e.context("Invalid recovery_key")))
      })
      .transpose()?;
    let client = self.client()?;
    // The previous key of an unfinished rotation dies with the live
    // one (recovery replaces every key), so there is nothing left to
    // retire. A candidate stays, to be offered below.
    keys.finish_rotation()?;
    let rotation = keys.begin_rotation()?;
    let candidate = rotation.candidate().clone();
    let new_public = candidate.public.as_str().to_string();
    // Registered, and logged, with the fingerprint of its ML-DSA-65
    // key: Core takes the key enrolled from the start.
    let new_hybrid = crate::hybrid_public_key(&candidate)?;
    let candidate_client =
      client.with_private_key(&candidate.private)?;

    // An earlier attempt may have recovered on Core and stopped
    // before switching here, or a rotation registered the candidate
    // before the live key was refused: the candidate authenticates
    // already, and any other key of the device (the refused one) is
    // retired under it below.
    let registered = if resumed
      && !self.candidate_refused(&new_public)
    {
      match candidate_client.get_client_state() {
        CicadaClientState::Ok => true,
        CicadaClientState::NotAuthenticated => {
          self.note_candidate_refused(&new_public);
          false
        }
        // Core knows the candidate, as a key past the device's max
        // age (a rotation registered it, and the device was down
        // since), or not with its post-quantum key (it was saved by
        // hand): no key to switch to as it is. A recovery makes it
        // the device's only key, with a lifetime from then, and with
        // its post-quantum key.
        CicadaClientState::OtherError(e)
          if key_expired(&e) || post_quantum_key_refused(&e) =>
        {
          self.note_candidate_refused(&new_public);
          false
        }
        // No answer about the candidate. It may be the device's only
        // key by now (a recovery whose answer was lost), which the
        // recovery key, used up by it, would never tell: the key is
        // not presented on a guess.
        CicadaClientState::RateLimited => {
          return Err(
            anyhow!(
              "Rate limited by Cicada Core while asking whether it knows the new key of an earlier attempt"
            )
            .context(http::StatusCode::TOO_MANY_REQUESTS),
          );
        }
        CicadaClientState::OtherError(e) => {
          return Err(e.context(
            "Failed to ask Cicada Core whether it knows the new key of an earlier attempt",
          ));
        }
      }
    } else {
      false
    };
    if registered {
      info!(
        "The new key authenticates already, switching to it | {new_hybrid}"
      );
    } else {
      let Some(recovery_key) = recovery_key else {
        return Err(not_presented().into());
      };
      let recovery_client = CicadaClient::builder(
        &self.config.address,
        ClientType::RecoveryKey,
        &recovery_key,
      )
      .reqwest(self.reqwest_client()?)
      .build()?;
      info!(
        "Recovering the device with the recovery key | new public key {new_hybrid}"
      );
      // On failure the candidate stays at `<key>.next`: if Core
      // recovered but the response was lost, it is the device's only
      // key now, and the next attempt finds it authenticating.
      if let Err(e) = recovery_client.write(RecoverDevice {
        public_key: new_hybrid.clone(),
      }) {
        let e = e.context("Failed to recover the device");
        if may_have_gone_through(&e) {
          // Without an answer the request may have gone through: the
          // candidate is asked about before anything else, next time.
          self.forget_candidate_refused();
          return Err(e.context(MayHaveGoneThrough));
        }
        // A request Core refused, or which never left (no connection
        // to Core), registered nothing: Core knows the candidate no
        // better than before, and need not be asked.
        self.note_candidate_refused(&new_public);
        return Err(e);
      }
      // Core knows the candidate from here, as the device's only
      // key, whatever it said of it before: should the switch below
      // fail, the next attempt asks about it first.
      self.forget_candidate_refused();
    }

    // From the commit on the key file holds the new key, the only
    // one Core takes: every request signs with it, whatever fails
    // after. The dead key is kept at `<key>.old` by the commit, but
    // has nothing to retire: finished right away.
    rotation.commit()?;
    let client = self.swap_client(candidate_client);
    keys.finish_rotation()?;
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
    info!("Recovered the device | {new_hybrid}");
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use crate::device::{
    access::Present,
    testing::{
      device, generate, sibling, temp_key_path, unreachable_core,
    },
  };

  #[test]
  fn recovery_needs_a_key_and_a_key_file() {
    let file = temp_key_path("recover-needs");
    let err = device(
      &unreachable_core(),
      format!("file:{}", file.display()),
      None,
    )
    .recover(0, Present::Yes)
    .unwrap_err()
    .to_string();
    assert!(err.contains("No recovery_key"), "{err}");
    let err = device(
      &unreachable_core(),
      generate().private.into_inner(),
      Some("R_recover_R"),
    )
    .recover(0, Present::Yes)
    .unwrap_err()
    .to_string();
    assert!(err.contains("not a file"), "{err}");
  }

  /// A recovery key Core refused is not presented: without a new key
  /// from an earlier attempt nothing is asked, and no candidate is
  /// written.
  #[test]
  fn a_refused_recovery_key_writes_no_candidate() {
    let key = temp_key_path("recover-refused-before");
    let device = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      Some("R_recover_R"),
    );
    let err = device.recover(0, Present::RefusedBefore).unwrap_err();
    assert!(err.is::<super::Unusable>(), "{err:#}");
    assert!(err.to_string().contains("refused"), "{err:#}");
    assert!(!sibling(&key, ".next").exists());
    // Nor is one written without a recovery key.
    let err = device.recover(0, Present::NotConfigured).unwrap_err();
    assert!(err.is::<super::Unusable>(), "{err:#}");
    assert!(err.to_string().contains("No recovery_key"), "{err:#}");
    assert!(!sibling(&key, ".next").exists());
  }

  /// A rotation which switched keys while the recovery waited for
  /// its turn: the key Core refused is not in use anymore, and the
  /// recovery key is kept.
  #[test]
  fn a_recovery_after_the_key_changed_does_nothing() {
    let key = temp_key_path("recover-epoch");
    let device = device(
      &unreachable_core(),
      format!("file:{}", key.display()),
      Some("R_recover_R"),
    );
    let epoch = device.access_epoch();
    device.access_changed();
    device.recover(epoch, Present::Yes).unwrap();
    assert!(!sibling(&key, ".next").exists());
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
    assert!(device.recover(0, Present::Yes).is_err());
    assert_eq!(std::fs::read(&key).unwrap(), live);
    assert!(sibling(&key, ".next").exists());
  }
}
