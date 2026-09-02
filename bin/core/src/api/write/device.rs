use cicada_client::api::write::{
  BatchDeleteDevices, CreateDevice, DeleteDevice, SendDeviceCommand,
  SendDeviceCommandResponse, UpdateDevice,
};
use cicada_client::api::ws::{CoreWsFrame, WsCommand};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs, auth::middleware::Client, db::query,
  ws::registry,
};

impl Resolve<WriteArgs> for CreateDevice {
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Only allow onboarding keys and admin level users
    client.not_device()?;
    client.only_admin_users()?;
    // If called by onboarding key, make sure
    // it gets exactly these groups.
    if let Client::OnboardingKey(key) = client {
      self.groups = key.groups.clone();
    }
    query::device::create_device(self).await
  }
}

//

impl Resolve<WriteArgs> for UpdateDevice {
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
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
