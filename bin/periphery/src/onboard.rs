use std::{
  sync::{Arc, RwLock},
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::entities::device::DEVICE_KEY_EXPIRED;
use cicada_client::{
  CicadaClient, api::write::CreateDevice, entities::ClientType,
  reqwest,
};
use mogh_pki::Pkcs8PrivateKey;

use crate::config::{
  core_public_key, periphery_config, periphery_keys,
};

/// The underlying signed HTTP client: connection bootstrap (public
/// key fetch, the websocket upgrade), onboarding, and the request
/// path of `transport=http` mounts. A key rotation swaps it for a
/// client signing with the new key ([swap_cicada]); callers take
/// the current one per request ([try_cicada]).
static CICADA: RwLock<Option<Arc<CicadaClient>>> = RwLock::new(None);

fn cicada() -> Option<Arc<CicadaClient>> {
  CICADA.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Replaces the client: from here every http request (and the next
/// websocket upgrade) signs with the new client's key.
pub fn swap_cicada(cicada: CicadaClient) -> Arc<CicadaClient> {
  let cicada = Arc::new(cicada);
  *CICADA.write().unwrap_or_else(|e| e.into_inner()) =
    Some(cicada.clone());
  cicada
}

/// Initializes the Cicada client on first call. Building it fetches
/// Core's public key when `core_public_key` is not configured, so this
/// fails while Core is unreachable and the caller should retry.
/// Blocking (the key fetch is a blocking HTTP request).
pub fn try_cicada() -> anyhow::Result<Arc<CicadaClient>> {
  if let Some(cicada) = cicada() {
    return Ok(cicada);
  }
  let config = periphery_config();
  let reqwest = reqwest_client()?;
  let cicada = CicadaClient::builder(
    &config.core_address,
    ClientType::Device,
    &periphery_keys().load().private,
  )
  .core_public_key(core_public_key())
  .reqwest(reqwest)
  .build()
  .context("Failed to build Cicada client")?;
  // A concurrent initializer may have won, in which case
  // this client is simply dropped in favor of the stored one.
  let mut slot = CICADA.write().unwrap_or_else(|e| e.into_inner());
  Ok(match &*slot {
    Some(stored) => stored.clone(),
    None => {
      let cicada = Arc::new(cicada);
      *slot = Some(cicada.clone());
      cicada
    }
  })
}

/// The HTTP client every periphery request (that is not tunneled
/// over the websocket) uses. So the bootstrap public key fetch, the
/// onboarding request, and `transport=http` mounts. Bounded by the
/// configured timeouts (nothing may hang the supervisor or a
/// mount thread) and honoring `core_tls_insecure_skip_verify`, so
/// that a self-signed Core can be onboarded against.
pub fn reqwest_client() -> anyhow::Result<reqwest::blocking::Client> {
  let config = periphery_config();
  reqwest::blocking::Client::builder()
    .connect_timeout(Duration::from_secs(
      config.core_connect_timeout_secs,
    ))
    .timeout(Duration::from_secs(config.core_request_timeout_secs))
    .danger_accept_invalid_certs(config.core_tls_insecure_skip_verify)
    .build()
    .context("Failed to build reqwest client")
}

/// Ensures the device is onboarded over plain HTTP, for
/// configurations without any websocket-transport mount. There the
/// socket (whose 401-at-upgrade normally drives onboarding) may
/// never connect. Such configs exist exactly for environments
/// that cannot carry websockets, so the old probe flow runs
/// before mounting instead. Retries until authenticated or
/// shutdown.
pub async fn ensure_onboarded_http() -> anyhow::Result<()> {
  tokio::task::spawn_blocking(|| {
    loop {
      match try_cicada().map(|cicada| cicada.get_client_state()) {
        Ok(cicada_client::CicadaClientState::Ok) => {
          info!("Authenticated with Cicada Core over http");
          crate::recover::warn_if_unused();
          crate::rotate::check_soon();
          return Ok(());
        }
        // Unknown device: recover or onboard, then loop to
        // re-probe.
        Ok(cicada_client::CicadaClientState::NotAuthenticated) => {
          if let Err(e) = regain_access(false) {
            error!("Will retry in 3s. {e:#}");
          }
        }
        Ok(cicada_client::CicadaClientState::RateLimited) => {
          error!(
            "Will retry in 3s. Client is getting rate limited by Cicada Core"
          );
        }
        Ok(cicada_client::CicadaClientState::OtherError(e)) => {
          // An expired key (403): recovery, then loop to re-probe.
          if key_expired(&e) {
            if let Err(e) = regain_access(true) {
              error!("Will retry in 3s. {e:#}");
            }
          // Known but disabled (403): onboarding cannot help.
          } else if e.downcast_ref::<http::StatusCode>()
            == Some(&http::StatusCode::FORBIDDEN)
          {
            info!(
              "This device is disabled on Core, waiting to retry..."
            );
          } else if crate::api::core_unreachable(&e) {
            // Core simply down: quiet wait, like the mount loops.
            debug!("Core is unreachable, retrying in 3s");
          } else {
            error!(
              "Will retry in 3s. There was an issue reaching Cicada Core: {e:#}"
            );
          }
        }
        Err(e) => {
          if crate::api::core_unreachable(&e) {
            debug!("Core is unreachable, retrying in 3s");
          } else {
            error!(
              "Will retry in 3s. Failed to initialize Cicada client: {e:#}"
            );
          }
        }
      }
      if crate::sleep_unless_shutdown(Duration::from_secs(3)) {
        return Err(anyhow!("Shutdown requested during onboarding"));
      }
    }
  })
  .await?
}

/// Whether Core refused the device key as expired (403 starting
/// with [DEVICE_KEY_EXPIRED], the contract with Core's auth), which
/// only a recovery key can fix.
pub fn key_expired(e: &anyhow::Error) -> bool {
  e.downcast_ref::<http::StatusCode>()
    == Some(&http::StatusCode::FORBIDDEN)
    && format!("{e:#}").contains(DEVICE_KEY_EXPIRED)
}

/// Regains access after Core refused the device key: unknown (401,
/// `expired` false) or expired (403, `expired` true). A configured
/// recovery key is tried first (see [crate::recover]); an unknown
/// device it could not recover (none configured, or the device was
/// deleted with its recovery keys) onboards. Ok when the next
/// attempt should authenticate. Blocking.
pub fn regain_access(expired: bool) -> anyhow::Result<()> {
  if crate::recover::configured() {
    match crate::recover::recover_device() {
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
      "The device key expired: an admin can create a recovery key on the device page, for this Periphery's recovery_key (CICADA_RECOVERY_KEY)"
    ));
  }
  onboard_device()
}

/// Creates this device on Core with the configured onboarding key.
/// Called by the websocket supervisor when the upgrade came back
/// UNAUTHORIZED — the signal that the device is not (or no longer)
/// known and enabled. Blocking.
#[instrument(
  "OnboardDevice",
  skip_all,
  fields(device = periphery_config().device_name)
)]
pub fn onboard_device() -> anyhow::Result<()> {
  info!("Attempting onboarding...");

  let config = periphery_config();

  let onboarding_key = match &config.onboarding_key {
    Some(key) if !key.trim().is_empty() => key,
    _ => {
      return Err(anyhow!(
        "Unable to authenticate with Cicada Core and no onboarding key is configured."
      ));
    }
  };

  let onboarding_key =
    Pkcs8PrivateKey::from_maybe_raw_bytes(onboarding_key)?;
  let onboarding_client = CicadaClient::builder(
    &config.core_address,
    ClientType::OnboardingKey,
    &onboarding_key,
  )
  .core_public_key(core_public_key())
  // The same bounded, tls-flag-honoring client as every other
  // request. With the default client, onboarding against a
  // self-signed Core can never succeed, and an unresponsive Core
  // hangs the (blocking) onboarding call with no timeout at all.
  .reqwest(reqwest_client()?)
  .build()?;

  match onboarding_client.write(CreateDevice {
    name: config.device_name.clone(),
    enabled: true,
    public_keys: vec![
      periphery_keys().load().public.clone().into_inner(),
    ],
    groups: Vec::new(),
    // Empty inherits the onboarding key's whitelist on Core.
    cidr_whitelist: config.device_cidr_whitelist.clone(),
    // Core applies the onboarding key's device_key_max_age_secs.
    key_max_age_secs: 0,
  }) {
    Ok(_) => {
      info!(
        device_name = config.device_name,
        "Device onboarded successfully"
      );
      Ok(())
    }
    // Conflict: the device already exists. Either a concurrent
    // onboarding (the http probe and the ws supervisor can race),
    // after which this key authenticates, or the name is taken by
    // the device under another key: this one was lost or replaced,
    // and onboarding can never help (reporting success would loop
    // the caller straight back here).
    Err(e)
      if e.downcast_ref::<http::StatusCode>()
        == Some(&http::StatusCode::CONFLICT) =>
    {
      if matches!(
        try_cicada()?.get_client_state(),
        cicada_client::CicadaClientState::Ok
      ) {
        info!(
          device_name = config.device_name,
          "Device already exists on Core (onboarded concurrently)"
        );
        Ok(())
      } else {
        Err(anyhow!(
          "A device named '{}' already exists on Core under another key: this Periphery's key was lost or replaced. An admin can create a recovery key on the device page for recovery_key (CICADA_RECOVERY_KEY), or delete the device so it onboards anew",
          config.device_name
        ))
      }
    }
    Err(e) => Err(e.context("Failed to create device")),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn expired_keys_are_told_apart_from_other_refusals() {
    let refused = |status, message: &str| {
      anyhow!(message.to_string()).context(status)
    };
    assert!(key_expired(&refused(
      http::StatusCode::FORBIDDEN,
      &format!(
        "{DEVICE_KEY_EXPIRED}: an admin can create a recovery key"
      ),
    )));
    // Disabled, outside the whitelist: not recoverable this way.
    assert!(!key_expired(&refused(
      http::StatusCode::FORBIDDEN,
      "Device is disabled"
    )));
    assert!(!key_expired(&refused(
      http::StatusCode::UNAUTHORIZED,
      "public key expired"
    )));
  }
}
