//! Whether the device's key authenticates, and regaining access
//! when it does not: an unknown device onboards, an expired or
//! replaced key recovers with a recovery key.

use std::time::Duration;

use http::StatusCode;
use mogh_error::anyhow::{self, anyhow};
use tracing::{debug, error, info};

use super::Device;
use crate::{
  CicadaClientState, entities::device::DEVICE_KEY_EXPIRED,
};

/// Whether Core refused the device key as expired (403 starting
/// with [DEVICE_KEY_EXPIRED], the contract with Core's auth), which
/// only a recovery key can fix.
pub(crate) fn key_expired(e: &anyhow::Error) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&StatusCode::FORBIDDEN)
    && format!("{e:#}").contains(DEVICE_KEY_EXPIRED)
}

/// Whether the error means "Core is unreachable" (the websocket
/// being down, or an http connect / timeout failure), as opposed to
/// a request-level failure. Unreachability is logged quietly and
/// retried; everything else is a real error.
pub fn core_unreachable(e: &anyhow::Error) -> bool {
  e.downcast_ref::<crate::ws::WsDisconnected>().is_some()
    || e
      .downcast_ref::<crate::reqwest::Error>()
      .is_some_and(|e| e.is_connect() || e.is_timeout())
}

/// Why the device's key does not authenticate. Sits in an anyhow
/// chain (`downcast_ref::<Denied>()`) like the crate's status codes.
#[derive(Debug)]
pub(crate) enum Denied {
  /// 401: Core does not know the key. Never onboarded, or the key
  /// was replaced (a recovery, an admin). Onboarding (or a recovery
  /// key) helps.
  Unknown,
  /// 403 with [DEVICE_KEY_EXPIRED]: the key aged past the device's
  /// max age. Only a recovery key helps.
  KeyExpired,
  /// Any other 403: the device is disabled (or outside its ip
  /// whitelist). Onboarding cannot help; an operator must act.
  Disabled,
  /// 429: rate limited by ip, not necessarily bad credentials.
  RateLimited,
  /// Core could not be reached ([core_unreachable]).
  Unreachable(anyhow::Error),
  /// Anything else Core answered.
  Other(anyhow::Error),
}

impl std::fmt::Display for Denied {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Denied::Unknown => {
        f.write_str("Core does not know this device's key")
      }
      Denied::KeyExpired => {
        f.write_str("This device's key expired on Core")
      }
      Denied::Disabled => {
        f.write_str("This device is disabled on Cicada Core")
      }
      Denied::RateLimited => f.write_str(
        "Cicada Core is rate limiting this client, retry later",
      ),
      Denied::Unreachable(e) => {
        write!(f, "Failed to reach Cicada Core: {e:#}")
      }
      Denied::Other(e) => write!(f, "{e:#}"),
    }
  }
}

impl std::error::Error for Denied {}

impl Denied {
  /// Maps the auth probe's outcome.
  pub(crate) fn classify(
    state: CicadaClientState,
  ) -> Result<(), Denied> {
    match state {
      CicadaClientState::Ok => Ok(()),
      CicadaClientState::NotAuthenticated => Err(Denied::Unknown),
      CicadaClientState::RateLimited => Err(Denied::RateLimited),
      CicadaClientState::OtherError(e) => Err(Denied::from_error(e)),
    }
  }

  /// Classifies a failed request or client build.
  fn from_error(e: anyhow::Error) -> Denied {
    if key_expired(&e) {
      Denied::KeyExpired
    } else if e.downcast_ref::<StatusCode>()
      == Some(&StatusCode::FORBIDDEN)
    {
      Denied::Disabled
    } else if core_unreachable(&e) {
      Denied::Unreachable(e)
    } else {
      Denied::Other(e)
    }
  }
}

impl Device {
  /// Whether the device's key authenticates right now (one
  /// `GetVersion` under it). Blocking.
  pub(crate) fn probe(&self) -> Result<(), Denied> {
    // Building the client fetches Core's public key: not a refusal
    // of the device's key, so it is never classified as one (a
    // proxy's 403 on `/public_key` is not a disabled device).
    let client = self.client().map_err(|e| {
      if core_unreachable(&e) {
        Denied::Unreachable(e)
      } else {
        Denied::Other(e.context("Failed to initialize Cicada client"))
      }
    })?;
    Denied::classify(client.get_client_state())
  }

  /// Makes sure the device authenticates, in one pass: an unknown
  /// device onboards (or recovers), an expired key recovers, then
  /// the key is probed again. Anything else (disabled, rate
  /// limited, unreachable) is an error saying why. Blocking.
  pub fn ensure_access(&self) -> anyhow::Result<()> {
    match self.probe() {
      Ok(()) => {
        info!("Authenticated with Cicada Core");
        self.authenticated();
        return Ok(());
      }
      Err(Denied::Unknown) => {
        info!(
          "Not authenticated with Cicada Core, attempting onboarding..."
        );
        self.regain_access(false)?;
      }
      Err(Denied::KeyExpired) => {
        info!(
          "This device's key expired on Cicada Core, attempting recovery..."
        );
        self.regain_access(true)?;
      }
      Err(denied) => return Err(denied.into()),
    }
    match self.probe() {
      Ok(()) => {
        info!("Authenticated with Cicada Core");
        self.authenticated();
        Ok(())
      }
      Err(denied) => Err(anyhow::Error::from(denied).context(
        "The device key still does not authenticate after regaining access",
      )),
    }
  }

  /// What a fresh authentication tells us: a recovery key left in
  /// the configuration is unused, and the key's age is worth a
  /// check (a max age may have been set meanwhile).
  fn authenticated(&self) {
    self.warn_if_recovery_key_unused();
    self.check_key_soon();
  }

  /// Waits until the device authenticates over plain http, for
  /// callers that cannot rely on the websocket (whose 401 at the
  /// upgrade normally drives onboarding): a periphery without any
  /// websocket-transport mount. Retries every 3s, regaining access
  /// as needed, until authenticated or shutdown.
  pub async fn wait_for_access(
    self: &std::sync::Arc<Self>,
  ) -> anyhow::Result<()> {
    let device = self.clone();
    tokio::task::spawn_blocking(move || loop {
      match device.probe() {
        Ok(()) => {
          info!("Authenticated with Cicada Core over http");
          device.authenticated();
          return Ok(());
        }
        // Unknown device: recover or onboard, then loop to
        // re-probe.
        Err(Denied::Unknown) => {
          if let Err(e) = device.regain_access(false) {
            error!("Will retry in 3s. {e:#}");
          }
        }
        Err(Denied::RateLimited) => {
          error!(
            "Will retry in 3s. Client is getting rate limited by Cicada Core"
          );
        }
        // An expired key (403): recovery, then loop to re-probe.
        Err(Denied::KeyExpired) => {
          if let Err(e) = device.regain_access(true) {
            error!("Will retry in 3s. {e:#}");
          }
        }
        // Known but disabled (403): onboarding cannot help.
        Err(Denied::Disabled) => {
          info!("This device is disabled on Core, waiting to retry...");
        }
        // Core simply down: quiet wait, like the mount loops.
        Err(Denied::Unreachable(_)) => {
          debug!("Core is unreachable, retrying in 3s");
        }
        Err(Denied::Other(e)) => {
          error!(
            "Will retry in 3s. There was an issue reaching Cicada Core: {e:#}"
          );
        }
      }
      if device.shutdown.sleep_unless_triggered(Duration::from_secs(3))
      {
        return Err(anyhow!("Shutdown requested during onboarding"));
      }
    })
    .await?
  }

  /// Regains access after Core refused the device key: unknown
  /// (401, `expired` false) or expired (403, `expired` true). A
  /// configured recovery key is tried first (see [Self::recover]);
  /// an unknown device it could not recover (none configured, or
  /// the device was deleted with its recovery keys) onboards. Ok
  /// when the next attempt should authenticate. Blocking.
  pub(crate) fn regain_access(
    &self,
    expired: bool,
  ) -> anyhow::Result<()> {
    if self.recovery_key_configured() {
      match self.recover() {
        Ok(()) => return Ok(()),
        Err(e) if expired => {
          return Err(e.context("Device recovery failed"));
        }
        Err(e) => {
          error!("Device recovery failed, trying onboarding | {e:#}")
        }
      }
    } else if expired {
      return Err(anyhow!(
        "The device key expired: an admin can create a recovery key on the device page, for this device's recovery_key (CICADA_RECOVERY_KEY)"
      ));
    }
    self.onboard()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::device::testing::{device, generate, unreachable_core};

  /// Refusals that no local step can fix say what an operator must
  /// do, before any request is made.
  #[test]
  fn regaining_access_explains_what_is_missing() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    // Expired, no recovery key: never onboards.
    let err = device.regain_access(true).unwrap_err().to_string();
    assert!(err.contains("recovery key"), "{err}");
    // Unknown, no recovery and no onboarding key.
    let err = device.regain_access(false).unwrap_err().to_string();
    assert!(err.contains("no onboarding key"), "{err}");
  }

  #[test]
  fn expired_keys_are_told_apart_from_other_refusals() {
    let refused = |status, message: &str| {
      anyhow!(message.to_string()).context(status)
    };
    assert!(key_expired(&refused(
      StatusCode::FORBIDDEN,
      &format!(
        "{DEVICE_KEY_EXPIRED}: an admin can create a recovery key"
      ),
    )));
    // Disabled, outside the whitelist: not recoverable this way.
    assert!(!key_expired(&refused(
      StatusCode::FORBIDDEN,
      "Device is disabled"
    )));
    assert!(!key_expired(&refused(
      StatusCode::UNAUTHORIZED,
      "public key expired"
    )));
  }

  #[test]
  fn refusals_classify() {
    let refused = |status, message: &str| {
      CicadaClientState::OtherError(
        anyhow!(message.to_string()).context(status),
      )
    };
    assert!(Denied::classify(CicadaClientState::Ok).is_ok());
    assert!(matches!(
      Denied::classify(CicadaClientState::NotAuthenticated),
      Err(Denied::Unknown)
    ));
    assert!(matches!(
      Denied::classify(CicadaClientState::RateLimited),
      Err(Denied::RateLimited)
    ));
    assert!(matches!(
      Denied::classify(refused(
        StatusCode::FORBIDDEN,
        &format!("{DEVICE_KEY_EXPIRED}: recover")
      )),
      Err(Denied::KeyExpired)
    ));
    assert!(matches!(
      Denied::classify(refused(
        StatusCode::FORBIDDEN,
        "Device is disabled"
      )),
      Err(Denied::Disabled)
    ));
    assert!(matches!(
      Denied::classify(CicadaClientState::OtherError(
        crate::ws::WsDisconnected.into()
      )),
      Err(Denied::Unreachable(_))
    ));
    assert!(matches!(
      Denied::classify(refused(
        StatusCode::INTERNAL_SERVER_ERROR,
        "boom"
      )),
      Err(Denied::Other(_))
    ));
  }
}
