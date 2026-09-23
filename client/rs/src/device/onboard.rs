//! Registering the device on Core with an onboarding key.

use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_pki::Pkcs8PrivateKey;
use tracing::{info, instrument};

use super::Device;
use crate::{
  CicadaClient, CicadaClientState, api::write::CreateDevice,
  entities::ClientType,
};

impl Device {
  /// Creates this device on Core with the configured onboarding
  /// key. Called when Core does not know the device (401 at the
  /// websocket upgrade or the http probe). Blocking.
  #[instrument(
    "OnboardDevice",
    skip_all,
    fields(device = %self.config.device_name)
  )]
  pub(crate) fn onboard(&self) -> anyhow::Result<()> {
    info!("Attempting onboarding...");

    let onboarding_key = match &self.config.onboarding_key {
      Some(key) if !key.trim().is_empty() => key.trim(),
      _ => {
        return Err(anyhow!(
          "Unable to authenticate with Cicada Core and no onboarding key is configured."
        ));
      }
    };
    if self.config.device_name.trim().is_empty() {
      return Err(anyhow!(
        "Unable to authenticate with Cicada Core and no device name is configured (CICADA_DEVICE_NAME)."
      ));
    }

    let onboarding_key =
      Pkcs8PrivateKey::from_maybe_raw_bytes(onboarding_key)
        .context("Invalid onboarding key")?;
    let onboarding_client = CicadaClient::builder(
      &self.config.core_address,
      ClientType::OnboardingKey,
      &onboarding_key,
    )
    .core_public_key(self.core_public_key())
    // The same bounded, tls-flag-honoring client as every other
    // request. With the default client, onboarding against a
    // self-signed Core can never succeed, and an unresponsive Core
    // hangs the (blocking) onboarding call with no timeout at all.
    .reqwest(self.reqwest_client()?)
    .build()?;

    match onboarding_client.write(CreateDevice {
      name: self.config.device_name.clone(),
      enabled: true,
      public_keys: vec![self.keys.load().public.clone().into_inner()],
      groups: Vec::new(),
      // Empty inherits the onboarding key's whitelist on Core.
      cidr_whitelist: self.config.device_cidr_whitelist.clone(),
      // Core applies the onboarding key's device_key_max_age_secs.
      key_max_age_secs: 0,
    }) {
      Ok(_) => {
        info!(
          device_name = self.config.device_name,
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
          self.client()?.get_client_state(),
          CicadaClientState::Ok
        ) {
          info!(
            device_name = self.config.device_name,
            "Device already exists on Core (onboarded concurrently)"
          );
          Ok(())
        } else {
          Err(anyhow!(
            "A device named '{}' already exists on Core under another key: this device's key was lost or replaced. An admin can create a recovery key on the device page for recovery_key (CICADA_RECOVERY_KEY), or delete the device so it onboards anew",
            self.config.device_name
          ))
        }
      }
      Err(e) => Err(e.context("Failed to create device")),
    }
  }
}
