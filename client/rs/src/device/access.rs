//! Whether the device's key authenticates, and regaining access
//! when it does not: an unknown device onboards, an expired or
//! replaced key recovers with a recovery key.

use std::time::Duration;

use http::StatusCode;
use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_pki::SpkiPublicKey;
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

  /// After Core refused the device's signature (401), with Core's
  /// public key fetched rather than pinned (`core_public_key`
  /// unset): fetch it again, and when it changed (Core runs with
  /// another key pair now), sign for the new one. True when it
  /// changed: the next attempt authenticates, with no recovery or
  /// onboarding. Blocking.
  fn refresh_core_public_key(&self) -> anyhow::Result<bool> {
    if self.core_public_key.is_some() {
      return Ok(false);
    }
    let client = self.client()?;
    let fetched = client
      .public_key()
      .context("Failed to fetch Cicada Core's public key")?;
    let fetched = SpkiPublicKey::maybe_pem_to_raw_bytes(&fetched)
      .context("Cicada Core's /public_key is not an X25519 key")?;
    if fetched == client.core_public_key() {
      return Ok(false);
    }
    info!(
      "Cicada Core's public key changed, signing for the new one"
    );
    self.adopt_core_public_key(fetched);
    Ok(true)
  }

  /// Regains access after Core refused the device key: unknown
  /// (401, `expired` false) or expired (403, `expired` true). An
  /// unknown key first checks Core's public key (see
  /// [Self::refresh_core_public_key]). A configured recovery key is
  /// tried next (see [Self::recover]); an unknown device it could
  /// not recover (none configured, or the device was deleted with
  /// its recovery keys) onboards. Ok when the next attempt should
  /// authenticate. Blocking.
  pub(crate) fn regain_access(
    &self,
    expired: bool,
  ) -> anyhow::Result<()> {
    // An unknown signature may be Core's doing, not the device's:
    // Core runs with another key pair now, and signing for its new
    // public key is all it takes.
    if !expired {
      match self.refresh_core_public_key() {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => {
          debug!(
            "Failed to fetch Cicada Core's public key again | {e:#}"
          )
        }
      }
    }
    if self.recovery_key_configured() {
      // The single-use recovery key is spent only when the key
      // still does not authenticate: a concurrent attempt (the http
      // probe and the websocket supervisor both regain access) may
      // have adopted Core's new public key meanwhile.
      if !expired
        && self.client().is_ok_and(|client| {
          matches!(client.get_client_state(), CicadaClientState::Ok)
        })
      {
        return Ok(());
      }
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

  /// A Core stand-in: `/public_key` answers the key it currently
  /// holds (swappable), counting the fetches; every other request is
  /// refused with 401, like a signature made for another key.
  struct FakeCore {
    address: String,
    key: std::sync::Arc<std::sync::Mutex<String>>,
    fetches: std::sync::Arc<std::sync::atomic::AtomicUsize>,
  }

  impl FakeCore {
    fn start(key: &str) -> FakeCore {
      use std::io::{Read as _, Write as _};
      let listener =
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
      let address =
        format!("http://{}", listener.local_addr().unwrap());
      let key =
        std::sync::Arc::new(std::sync::Mutex::new(key.to_string()));
      let fetches =
        std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
      let (served, counted) = (key.clone(), fetches.clone());
      std::thread::spawn(move || {
        for stream in listener.incoming() {
          let Ok(mut stream) = stream else { continue };
          // The request head (these requests carry no body worth
          // reading: the answer never depends on it).
          let mut head = Vec::new();
          let mut byte = [0u8; 1];
          while !head.ends_with(b"\r\n\r\n")
            && stream.read(&mut byte).is_ok_and(|n| n == 1)
          {
            head.push(byte[0]);
          }
          let head = String::from_utf8_lossy(&head);
          let (status, body) = if head.starts_with("GET /public_key ")
          {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ("200 OK", served.lock().unwrap().clone())
          } else {
            (
              "401 Unauthorized",
              String::from(
                r#"{"error":"Invalid client credentials","trace":[]}"#,
              ),
            )
          };
          let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\n\
            connection: close\r\n\r\n{body}",
            body.len()
          );
        }
      });
      FakeCore {
        address,
        key,
        fetches,
      }
    }

    fn serve(&self, key: &str) {
      *self.key.lock().unwrap() = key.to_string();
    }

    fn fetches(&self) -> usize {
      self.fetches.load(std::sync::atomic::Ordering::SeqCst)
    }
  }

  fn raw(public_key: &mogh_pki::SpkiPublicKey) -> [u8; 32] {
    SpkiPublicKey::maybe_pem_to_raw_bytes(public_key.as_str())
      .unwrap()
  }

  /// Core restarted with another key pair: the device's signatures
  /// are refused (401), and regaining access fetches Core's public
  /// key again and signs for the new one, with no onboarding (none
  /// is configured here) or recovery. A key that did not change
  /// leaves it to them.
  #[test]
  fn a_changed_core_public_key_is_adopted() {
    let (old, new) = (generate(), generate());
    let core = FakeCore::start(old.public.as_str());
    let device = Device::new(
      super::super::DeviceConfig {
        core_address: core.address.clone(),
        private_key: generate().private.into_inner(),
        ..Default::default()
      },
      super::super::Shutdown::new(),
    )
    .unwrap();
    assert_eq!(
      device.client().unwrap().core_public_key(),
      raw(&old.public)
    );
    assert_eq!(core.fetches(), 1);

    core.serve(new.public.as_str());
    device.regain_access(false).unwrap();
    assert_eq!(
      device.client().unwrap().core_public_key(),
      raw(&new.public)
    );
    assert_eq!(core.fetches(), 2);

    // Unchanged: onboarding's turn, which has no key to go on.
    let err = device.regain_access(false).unwrap_err().to_string();
    assert!(err.contains("no onboarding key"), "{err}");
    assert_eq!(core.fetches(), 3);
    assert_eq!(
      device.client().unwrap().core_public_key(),
      raw(&new.public)
    );
  }

  /// A pinned `core_public_key` is never fetched again.
  #[test]
  fn a_pinned_core_public_key_is_never_fetched() {
    let core = FakeCore::start(generate().public.as_str());
    let device =
      device(&core.address, generate().private.into_inner(), None);
    let err = device.regain_access(false).unwrap_err().to_string();
    assert!(err.contains("no onboarding key"), "{err}");
    assert_eq!(core.fetches(), 0);
  }
}
