use cicada_client::api::write::{
  BatchDeleteDevices, CreateDevice, DeleteDevice, SendDeviceCommand,
  SendDeviceCommandResponse, UpdateDevice,
};
use cicada_client::api::ws::{CoreWsFrame, WsCommand};
use mogh_auth_server::middleware::check_cidr_whitelist;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::{middleware::Client, normalize_cidr_whitelist},
  db::query,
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
    WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Only allow onboarding keys and admin level users
    client.not_device()?;
    client.only_admin_users()?;
    // If called by onboarding key, make sure it gets exactly
    // these groups, and if no specific whitelist passed then also the
    // onboarding key's source ip whitelist.
    if let Client::OnboardingKey(key) = client {
      // ⚠️ IMPORTANT: When called with onboarding key,
      // ⚠️ MUST override the groups coming from the client,
      // ⚠️ otherwise client can set arbitrary groups.
      self.groups = key.groups.clone();
      // If incoming request cidr whitelist is empty,
      // use the onboarding key cidr whitelist.
      if self.cidr_whitelist.is_empty()
        && !key.cidr_whitelist.is_empty()
      {
        self.cidr_whitelist = key.cidr_whitelist.clone();
      }
    }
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
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    if let Some(cidr_whitelist) = self.cidr_whitelist.take() {
      self.cidr_whitelist =
        Some(normalize_cidr_whitelist(cidr_whitelist)?);
    }
    let device = query::device::update_device(self).await?;
    // Any update can affect the session (enabled, groups → policy
    // resolution): kick the live connection so the reconnect
    // re-authenticates against the fresh row.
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
    let devices =
      query::device::batch_delete_devices(self.ids).await?;
    for device in &devices {
      registry::kick(&device.id.0, "device deleted");
    }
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
