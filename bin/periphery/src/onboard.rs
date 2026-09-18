use std::{
  sync::{Arc, RwLock},
  time::Duration,
};

use anyhow::{Context as _, anyhow};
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
fn reqwest_client() -> anyhow::Result<reqwest::blocking::Client> {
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
          return Ok(());
        }
        // Unknown device: onboard, then loop to re-probe.
        Ok(cicada_client::CicadaClientState::NotAuthenticated) => {
          if let Err(e) = onboard_device() {
            error!("Will retry in 3s. Onboarding failed | {e:#}");
          }
        }
        Ok(cicada_client::CicadaClientState::RateLimited) => {
          error!(
            "Will retry in 3s. Client is getting rate limited by Cicada Core"
          );
        }
        Ok(cicada_client::CicadaClientState::OtherError(e)) => {
          // Known but disabled (403): onboarding cannot help.
          if e.downcast_ref::<http::StatusCode>()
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
  }) {
    Ok(_) => {
      info!(
        device_name = config.device_name,
        "Device onboarded successfully"
      );
      Ok(())
    }
    // Conflict: the device already exists — usually a concurrent
    // onboarding (the http probe and the ws supervisor can race),
    // possibly the name taken by a different key. Not an error
    // here either way: the caller's next probe / connect attempt
    // resolves which (authenticates, or 401s again).
    Err(e)
      if e.downcast_ref::<http::StatusCode>()
        == Some(&http::StatusCode::CONFLICT) =>
    {
      info!(
        device_name = config.device_name,
        "Device already exists on Core (onboarded concurrently, or the name is taken)"
      );
      Ok(())
    }
    Err(e) => Err(e.context("Failed to create device")),
  }
}
