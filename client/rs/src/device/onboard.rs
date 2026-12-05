//! Registering the device on Core with an onboarding key.

use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_pki::{Pkcs8PrivateKey, PkiKind};
use tracing::{info, instrument};

use super::{
  Device,
  access::{
    Denied, core_unreachable, post_quantum_key_refused, save_again,
  },
};
use crate::{
  CicadaClientState, api::write::CreateDevice, entities::ClientType,
  sync::CicadaClient,
};

/// What a device onboards with, see [DeviceConfig].
enum OnboardingCredential<'a> {
  /// An onboarding key pair, signing the request.
  Key(&'a str),
  /// A platform token, as configured (the token, or `file:<path>`).
  Token(&'a str),
}

impl Device {
  /// Creates this device on Core with the configured onboarding
  /// key or platform token. Called when Core does not know the
  /// device (401 to the http probe, see [Device::regain_access]).
  /// Blocking.
  #[instrument(
    "OnboardDevice",
    skip_all,
    fields(device = %self.config.device_name)
  )]
  pub(crate) fn onboard(&self) -> anyhow::Result<()> {
    info!("Attempting onboarding...");

    let credential = self.onboarding_credential()?;
    if self.config.device_name.trim().is_empty() {
      return Err(anyhow!(
        "Unable to authenticate with Cicada Core and no device name is configured (CICADA_DEVICE_NAME)."
      ));
    }
    let request = CreateDevice {
      name: self.config.device_name.clone(),
      enabled: true,
      // With the fingerprint of its ML-DSA-65 key: Core takes the
      // key enrolled from the start.
      public_keys: vec![crate::hybrid_public_key(&self.keys.load())?],
      groups: Vec::new(),
      // Empty inherits the onboarding key's whitelist on Core.
      cidr_whitelist: self.config.device_cidr_whitelist.clone(),
      // Core applies the onboarding key's device_key_max_age_secs
      // and device_delete_after_disconnect_secs.
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    };
    let created = match credential {
      OnboardingCredential::Key(onboarding_key) => {
        self.create_device_with_key(onboarding_key, request)
      }
      OnboardingCredential::Token(configured) => {
        self.create_device_with_token(configured, request)
      }
    };

    match created {
      Ok(()) => {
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
      // a device which does not hold this key: it was created
      // without one, or this one was lost or replaced, and onboarding
      // can never help (reporting success would loop the caller
      // straight back here).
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
            "A device named '{name}' already exists on Core without this device's key: it was created without a key, or this key was lost or replaced. Create a recovery key on the device page for recovery_key (CICADA_RECOVERY_KEY), or delete the device so it onboards anew"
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

  /// The configured credential: the onboarding key when set (both
  /// set is refused when the device is built), else the token.
  fn onboarding_credential(
    &self,
  ) -> anyhow::Result<OnboardingCredential<'_>> {
    fn set(value: &Option<String>) -> Option<&str> {
      value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    }
    match (
      set(&self.config.onboarding_key),
      set(&self.config.onboarding_token),
    ) {
      (Some(key), _) => Ok(OnboardingCredential::Key(key)),
      (None, Some(token)) => Ok(OnboardingCredential::Token(token)),
      (None, None) => Err(anyhow!(
        "Unable to authenticate with Cicada Core and no onboarding key or token is configured."
      )),
    }
  }

  /// `CreateDevice` signed with the onboarding key.
  fn create_device_with_key(
    &self,
    onboarding_key: &str,
    request: CreateDevice,
  ) -> anyhow::Result<()> {
    let onboarding_key = Pkcs8PrivateKey::from_maybe_raw_bytes(
      PkiKind::Signature,
      onboarding_key,
    )
    .context("Invalid onboarding key")?;
    let onboarding_client = CicadaClient::builder(
      &self.config.address,
      ClientType::OnboardingKey,
      &onboarding_key,
    )
    // The same bounded, tls-flag-honoring client as every other
    // request. With the default client, onboarding against a
    // self-signed Core can never succeed, and an unresponsive Core
    // hangs the (blocking) onboarding call with no timeout at all.
    .reqwest(self.reqwest_client()?)
    .build()?;
    onboarding_client.write(request).map(|_| ()).map_err(|e| {
      if post_quantum_key_refused(&e) {
        save_again(e, "the onboarding key", &onboarding_key)
      } else {
        e
      }
    })
  }

  /// `CreateDevice` presenting the platform token: a bearer
  /// request typed as the onboarding key the token stands for
  /// (`X-API-TYPE: OnboardingKey`), which Core verifies through
  /// its trusted issuers. The token is read right before, from its
  /// file for a `file:` one: the platform rotates it.
  fn create_device_with_token(
    &self,
    configured: &str,
    request: CreateDevice,
  ) -> anyhow::Result<()> {
    let token = onboarding_token(configured)?;
    let address = crate::http_address(&self.config.address);
    let res = self
      .reqwest_client()?
      .post(format!("{address}/write"))
      .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
      .header(crate::API_TYPE_HEADER, "OnboardingKey")
      .json(&crate::request::request_body("CreateDevice", &request))
      .send()
      .context("Failed to reach Cicada API")?;
    mogh_auth_client::request::blocking::json_response::<
      crate::entities::device::DeviceRecord,
    >(res, crate::request::MAX_RESPONSE_BODY_BYTES)
    .map(|_| ())
  }
}

/// The token as configured: the value itself, or the trimmed
/// contents of the file a `file:<path>` names, which has to hold
/// one.
fn onboarding_token(configured: &str) -> anyhow::Result<String> {
  let Some(path) = configured.strip_prefix("file:") else {
    return Ok(configured.to_string());
  };
  let path = path.trim();
  let token = std::fs::read_to_string(path).with_context(|| {
    format!("Failed to read the onboarding token file {path:?}")
  })?;
  let token = token.trim();
  if token.is_empty() {
    return Err(anyhow!(
      "The onboarding token file {path:?} is empty: the platform has not written the token (yet)"
    ));
  }
  Ok(token.to_string())
}

/// The error of an onboarding request Core did not take. What is
/// not about the onboarding key says what it is about, as it does
/// for the device's own key: an address Core is not configured
/// with, clocks which differ, the rate limit, a Core which can't be
/// reached. A new device asks nothing before it onboards, so this
/// is where it finds out. The same applies if Core did not get the
/// post-quantum half of the signature.
fn onboarding_failed(e: anyhow::Error) -> anyhow::Error {
  const CONTEXT: &str = "Failed to create device";
  match Denied::answer(&e) {
    Some(
      denied @ (Denied::UnknownHost(_)
      | Denied::ClockSkew(_)
      | Denied::PostQuantumLost(_)
      | Denied::RateLimited),
    ) => anyhow::Error::from(denied).context(CONTEXT),
    _ if core_unreachable(&e) => {
      anyhow::Error::from(Denied::Unreachable(e)).context(CONTEXT)
    }
    _ => e.context(CONTEXT),
  }
}

#[cfg(test)]
mod tests {
  use super::onboarding_token;

  /// A token is sent as configured; a `file:` one is read, trimmed,
  /// at the call (the platform rotates it), and has to be there.
  #[test]
  fn the_token_is_read_from_its_file_at_the_call() {
    assert_eq!(onboarding_token("eyJ.inline").unwrap(), "eyJ.inline");
    let dir =
      super::super::testing::temp_key_path("onboarding-token");
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::fs::write(&dir, " first \n").unwrap();
    let configured = format!("file:{}", dir.display());
    assert_eq!(onboarding_token(&configured).unwrap(), "first");
    std::fs::write(&dir, "second\n").unwrap();
    assert_eq!(onboarding_token(&configured).unwrap(), "second");
    std::fs::write(&dir, "\n").unwrap();
    let e = onboarding_token(&configured).unwrap_err();
    assert!(format!("{e:#}").contains("is empty"), "{e:#}");
    std::fs::remove_file(&dir).unwrap();
    let e = onboarding_token(&configured).unwrap_err();
    assert!(format!("{e:#}").contains("Failed to read"), "{e:#}");
  }
}
