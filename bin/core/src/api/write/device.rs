use cicada_client::api::write::{
  AddDevicePublicKey, BatchDeleteDevices, CreateDevice, DeleteDevice,
  RetireOtherDevicePublicKeys, RetireOtherDevicePublicKeysResponse,
  SendDeviceCommand, SendDeviceCommandResponse, UpdateDevice,
};
use cicada_client::api::ws::{
  CoreWsFrame, KICK_KEY_REMOVED, WsCommand,
};
use cicada_client::entities::device::DeviceRecord;
use mogh_auth_server::middleware::check_cidr_whitelist;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order},
  auth::{
    middleware::Client, normalize_cidr_whitelist,
    normalize_opt_cidr_whitelist,
  },
  db::query,
  names::{normalize_groups, validate_label},
  ws::registry,
};

impl Resolve<WriteArgs> for CreateDevice {
  #[instrument(
    "CreateDevice",
    skip_all,
    fields(
      operator = %client,
      device = self.name,
      enabled = self.enabled,
      groups = self.groups.join(","),
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Only allow onboarding keys and admin level users
    client.not_device()?;
    client.not_recovery_key()?;
    client.only_admin_users()?;
    // The device's public keys are credentials: from a session, a
    // recent login (D16; an onboarding key has no login).
    client.can_mint_credentials()?;
    args.require_recent_login()?;
    // Also the name a periphery onboarding picks for itself
    // (CICADA_DEVICE_NAME).
    self.name = validate_label("device", &self.name)?;
    // If called by onboarding key, make sure it gets exactly
    // these groups, and if no specific whitelist passed then also the
    // onboarding key's source ip whitelist.
    if let Client::OnboardingKey(key) = client {
      // ⚠️ IMPORTANT: When called with onboarding key,
      // ⚠️ MUST override the groups coming from the client,
      // ⚠️ otherwise client can set arbitrary groups.
      self.groups = key.groups.clone();
      // ⚠️ Same for the key lifetime: a device must not opt its
      // ⚠️ own keys out of expiring, nor out of being deleted once
      // ⚠️ gone.
      self.key_max_age_secs = key.device_key_max_age_secs;
      self.delete_after_disconnect_secs =
        key.device_delete_after_disconnect_secs;
      // If incoming request cidr whitelist is empty,
      // use the onboarding key cidr whitelist.
      if self.cidr_whitelist.is_empty()
        && !key.cidr_whitelist.is_empty()
      {
        self.cidr_whitelist = key.cidr_whitelist.clone();
      }
    }
    self.groups = normalize_groups(std::mem::take(&mut self.groups));
    self.cidr_whitelist = normalize_cidr_whitelist(std::mem::take(
      &mut self.cidr_whitelist,
    ))?;
    // No self-lockout: a periphery onboarding with its own
    // whitelist must be inside it, otherwise the device it creates
    // is refused (403) on its very next request and it waits on a
    // registration that can never work. (Admin-created devices are
    // configured for some other machine, so they are exempt.)
    if matches!(client, Client::OnboardingKey(_))
      && check_cidr_whitelist(*ip, &self.cidr_whitelist).is_err()
    {
      return Err(
        anyhow!(
          "The device whitelist does not include the onboarding ip \
          ({ip}): refusing to register a device that could not \
          connect"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    query::device::create_device(self).await
  }
}

//

impl Resolve<WriteArgs> for UpdateDevice {
  #[instrument(
    "UpdateDevice",
    skip_all,
    fields(
      operator = %client,
      device = self.id.0,
      name = self.name,
      enabled = self.enabled,
      groups = ?self.groups,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // New public keys are credentials (eg. the caller's own key on
    // an existing device): from a session, a recent login (D16).
    if self.public_keys.is_some() {
      client.can_mint_credentials()?;
      args.require_recent_login()?;
    }
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_label("device", name)?);
    }
    self.groups = self.groups.take().map(normalize_groups);
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    let device = query::device::update_device(self).await?;
    // Any update can affect the session (enabled, groups → policy
    // resolution, the key it was signed with): kick the live
    // connection so the reconnect re-authenticates against the
    // fresh row.
    registry::kick(&device.id.0, "device updated");
    Ok(device)
  }
}

//

impl Resolve<WriteArgs> for DeleteDevice {
  #[instrument(
    "DeleteDevice",
    skip_all,
    fields(
      operator = %client,
      device = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let device = query::device::delete_device(self.id.0).await?;
    registry::kick(&device.id.0, "device deleted");
    Ok(device)
  }
}

impl Resolve<WriteArgs> for BatchDeleteDevices {
  #[instrument(
    "BatchDeleteDevices",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let mut devices =
      query::device::batch_delete_devices(self.ids.clone()).await?;
    for device in &devices {
      registry::kick(&device.id.0, "device deleted");
    }
    in_request_order(&mut devices, &self.ids, |device| &device.id);
    Ok(devices)
  }
}

//

impl Resolve<WriteArgs> for SendDeviceCommand {
  #[instrument(
    "SendDeviceCommand",
    skip_all,
    fields(
      operator = %client,
      device = self.device.0,
      command = ?self.command,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // 404 on an unknown device id, distinct from a known device
    // that just is not connected.
    let device = query::device::get_device(&self.device.0).await?;
    let delivered = match registry::get(&device.id.0) {
      Some(conn) => conn
        .outbound
        .try_send(CoreWsFrame::Command(WsCommand {
          command: self.command,
        }))
        .is_ok(),
      None => false,
    };
    Ok(SendDeviceCommandResponse { delivered })
  }
}

//

/// The device self-ops act on the device the request authenticated
/// as: no id is taken, so a device (or whoever holds one of its
/// keys) can never touch another device's keys. Admins manage a
/// device's keys through [UpdateDevice].
fn own_device(client: &Client) -> mogh_error::Result<&DeviceRecord> {
  match client {
    Client::Device(device) => Ok(device),
    _ => Err(
      anyhow!(
        "This method is only for device clients (admins set a \
        device's public keys with UpdateDevice)"
      )
      .status_code(StatusCode::FORBIDDEN),
    ),
  }
}

impl Resolve<WriteArgs> for AddDevicePublicKey {
  #[instrument(
    "AddDevicePublicKey",
    skip_all,
    fields(operator = %client)
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let device = own_device(client)?;
    // Adding a key changes nothing for the live session (it keeps
    // its own key), so no kick: the rotation must not drop the
    // mounts' connection before the new key is even in use.
    query::device::add_device_public_key(&device.id, &self.public_key)
      .await
  }
}

impl Resolve<WriteArgs> for RetireOtherDevicePublicKeys {
  #[instrument(
    "RetireOtherDevicePublicKeys",
    skip_all,
    fields(operator = %client)
  )]
  async fn resolve(
    self,
    WriteArgs {
      client, device_key, ..
    }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let device = own_device(client)?;
    // The key that signed this request is the one kept (for a
    // websocket-tunneled request: the session's key, which is why a
    // rotation sends this over plain http under its new key).
    let keep = &device_key
      .as_ref()
      .context("Device request without its signing key")?
      .public_key;
    let retired = query::device::retire_other_device_public_keys(
      &device.id, keep,
    )
    .await?;
    // Only a session admitted under a retired key: the rotating
    // periphery's own socket (which reconnects under the new key),
    // or one opened with a key someone else added.
    for key in &retired {
      registry::kick_key(
        &device.id.0,
        &key.public_key,
        KICK_KEY_REMOVED,
      );
    }
    Ok(RetireOtherDevicePublicKeysResponse { retired })
  }
}
