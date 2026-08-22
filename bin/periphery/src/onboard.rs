use std::time::Duration;

use anyhow::{Context as _, anyhow};
use cicada_client::{
  CicadaClient, api::write::CreateDevice, entities::ClientType,
  reqwest,
};
use mogh_pki::Pkcs8PrivateKey;

use crate::config::{
  core_public_key, periphery_config, periphery_keys,
};

/// Initializes the Cicada client on first call. Building it fetches
/// Core's public key when `core_public_key` is not configured, so this
/// fails while Core is unreachable and the caller should retry.
fn try_cicada() -> anyhow::Result<&'static CicadaClient> {
  if let Some(cicada) = crate::CICADA.get() {
    return Ok(cicada);
  }
  let config = periphery_config();
  // Filesystem requests are served by synchronous calls to Core,
  // so bound them: a hung Core must degrade into fast EIOs instead
  // of leaving filesystem users in uninterruptible sleep.
  let reqwest = reqwest::blocking::Client::builder()
    .connect_timeout(Duration::from_secs(
      config.core_connect_timeout_secs,
    ))
    .timeout(Duration::from_secs(config.core_request_timeout_secs))
    .danger_accept_invalid_certs(config.core_tls_insecure_skip_verify)
    .build()
    .context("Failed to build reqwest client")?;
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
  Ok(crate::CICADA.get_or_init(|| cicada))
}

/// Make sure auth is valid, if not then try onboarding device.
pub async fn ensure_onboarded() -> anyhow::Result<()> {
  tokio::task::spawn_blocking(|| {
    loop {
      match try_cicada().map(|cicada| cicada.get_client_state()) {
        Ok(cicada_client::CicadaClientState::Ok) => {
          info!("Authenticated with Cicada Core");
          return Ok(());
        }
        // Attempt onboarding immediately
        Ok(cicada_client::CicadaClientState::NotAuthenticated) => break,

        // Sleep and try again cases
        Ok(cicada_client::CicadaClientState::RateLimited) => {
          error!("Will retry in 3s. Client is getting rate limited by Cicada Core");
        },
        Ok(cicada_client::CicadaClientState::OtherError(e)) => {
          error!("Will retry in 3s. There was an issue reaching Cicada Core: {e:#}");
        },
        Err(e) => {
          error!("Will retry in 3s. Failed to initialize Cicada client: {e:#}");
        }
      }
      if crate::sleep_unless_shutdown(Duration::from_secs(3)) {
        return Err(anyhow!("Shutdown requested during onboarding"));
      }
    }

    info!("Attempting onboarding...");

    let config = periphery_config();

    let onboarding_key = match &config.onboarding_key {
      Some(key) if !key.trim().is_empty() => key,
      _ => return Err(anyhow!("Unable to authenticate with Cicada Core and no onboarding key is configured."))
    };

    let onboarding_key = Pkcs8PrivateKey::from_maybe_raw_bytes(onboarding_key)?;
    let onboarding_client = CicadaClient::builder(
      &config.core_address,
      ClientType::OnboardingKey,
      &onboarding_key,
    )
    .core_public_key(core_public_key())
    .build()?;

    onboarding_client.write(
      CreateDevice {
        name: config.device_name.clone(),
        enabled: true,
        public_key: periphery_keys().load().public.clone().into_inner(),
        groups: Vec::new()
      }
    ).context("Failed to create device")?;

    info!(device_name = config.device_name, "Device onboarded successfully");

    Ok(())
  }).await??;
  Ok(())
}
