//! Registering the device on Core with an onboarding key.

use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_pki::{Pkcs8PrivateKey, PkiKind};
use tracing::{info, instrument};

use super::{
  Device,
  access::{Denied, core_unreachable},
};
use crate::{
  CicadaClientState, api::write::CreateDevice, entities::ClientType,
  sync::CicadaClient,
};

impl Device {
  /// Creates this device on Core with the configured onboarding
  /// key. Called when Core does not know the device (401 to the
  /// http probe, see [Device::regain_access]). Blocking.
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

    let onboarding_key = Pkcs8PrivateKey::from_maybe_raw_bytes(
      PkiKind::Signature,
      onboarding_key,
    )
    .context("Invalid onboarding key")?;
    let onboarding_client = CicadaClient::builder(
      &self.config.core_address,
      ClientType::OnboardingKey,
      &onboarding_key,
    )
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
        self.access_changed();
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
        let name = &self.config.device_name;
        match self.client()?.get_client_state() {
          CicadaClientState::Ok => {
            info!(
              device_name = name,
              "Device already exists on Core (onboarded concurrently)"
            );
            // Core takes the key: what it refused before stands no
            // longer.
            self.access_granted();
            Ok(())
          }
          CicadaClientState::NotAuthenticated => Err(anyhow!(
            "A device named '{name}' already exists on Core under another key: this device's key was lost or replaced. An admin can create a recovery key on the device page for recovery_key (CICADA_RECOVERY_KEY), or delete the device so it onboards anew"
          )),
          // Whether it is this device, Core did not say.
          CicadaClientState::RateLimited => Err(
            anyhow!(
              "A device named '{name}' already exists on Core, and Core is rate limiting this client: whether it is this device is asked again later"
            )
            .context(http::StatusCode::TOO_MANY_REQUESTS),
          ),
          CicadaClientState::OtherError(e) => Err(e.context(format!(
            "A device named '{name}' already exists on Core, and whether it is this device could not be asked"
          ))),
        }
      }
      Err(e) => Err(onboarding_failed(e)),
    }
  }
}

/// The error of an onboarding request Core did not take. What is
/// not about the onboarding key says what it is about, as it does
/// for the device's own key: an address Core is not configured
/// with, clocks which differ, the rate limit, a Core which can't be
/// reached. A new device asks nothing before it onboards, so this
/// is where it finds out.
fn onboarding_failed(e: anyhow::Error) -> anyhow::Error {
  const CONTEXT: &str = "Failed to create device";
  match Denied::answer(&e) {
    Some(
      denied @ (Denied::UnknownHost(_)
      | Denied::ClockSkew(_)
      | Denied::RateLimited),
    ) => anyhow::Error::from(denied).context(CONTEXT),
    _ if core_unreachable(&e) => {
      anyhow::Error::from(Denied::Unreachable(e)).context(CONTEXT)
    }
    _ => e.context(CONTEXT),
  }
}
