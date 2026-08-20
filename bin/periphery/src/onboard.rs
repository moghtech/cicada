use std::time::Duration;

use anyhow::{Context as _, anyhow};
use cicada_client::{
  CicadaClient, api::write::CreateDevice, entities::ClientType,
};
use mogh_pki::Pkcs8PrivateKey;

use crate::{
  cicada,
  config::{core_public_key, periphery_config, periphery_keys},
};

/// Make sure auth is valid, if not then try onboarding device.
pub async fn ensure_onboarded() -> anyhow::Result<()> {
  tokio::task::spawn_blocking(|| {
    loop {
      match cicada().get_client_state() {
        cicada_client::CicadaClientState::Ok => {
          info!("Authenticated with Cicada Core");
          return Ok(());
        }
        // Attempt onboarding immediately
        cicada_client::CicadaClientState::NotAuthenticated => break,

        // Sleep and try again cases
        cicada_client::CicadaClientState::RateLimited => {
          error!("Will retry in 3s. Client is getting rate limited by Cicada Core");
        },
        cicada_client::CicadaClientState::OtherError(e) => {
          error!("Will retry in 3s. There was an issue reaching Cicada Core: {e:#}");
        },
      }
      std::thread::sleep(Duration::from_secs(3));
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
