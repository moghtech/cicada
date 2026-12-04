use cicada_client::api::read::{
  GetDevice, GetDevicePublicKeyInfo, GetDevicePublicKeyInfoResponse,
  ListDevices, ListHookRuns,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_resolver::Resolve;

use cicada_client::entities::capability::Capability;

use crate::{
  api::read::{ReadArgs, redact_unreached},
  auth::middleware::Client,
  db::{
    query,
    sql::{Page, Sort, id_uuid},
  },
  permission::Access,
  ws::registry,
};

impl Resolve<ReadArgs> for ListDevices {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The devices within the groups the caller's `device:list`
    // reaches, their public keys where `device:read` does.
    let access = Access::of(client).await?;
    access.require(Capability::DeviceList)?;
    let mut devices = query::device::list_all_devices(
      &self.terms,
      &self.groups,
      &registry::connected_ids(),
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      access.group_entries(Capability::DeviceList),
    )
    .await?;
    for device in &mut devices {
      registry::overlay_connection(device);
    }
    redact_unreached(&access, &mut devices);
    Ok(devices)
  }
}

impl Resolve<ReadArgs> for GetDevice {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::DeviceList)?;
    let mut device = query::device::get_device(&self.id.0).await?;
    access.ensure_reaches_target(
      Capability::DeviceList,
      &device.groups,
    )?;
    registry::overlay_connection(&mut device);
    redact_unreached(&access, std::slice::from_mut(&mut device));
    Ok(device)
  }
}

impl Resolve<ReadArgs> for ListHookRuns {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The runs are the device record's read, like its public and
    // recovery keys: `device:read` reaching the device.
    let access = Access::of(client).await?;
    access.require(Capability::DeviceRead)?;
    // 404 on an unknown device, not an empty list.
    let device = query::device::get_device(&self.device.0).await?;
    access.ensure_reaches_target(
      Capability::DeviceRead,
      &device.groups,
    )?;
    query::hook_run::list_hook_runs(
      id_uuid(&device.id)?,
      self.failed,
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetDevicePublicKeyInfo {
  async fn resolve(
    self,
    ReadArgs {
      client, device_key, ..
    }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let Client::Device(device) = client else {
      return Err(
        anyhow!("This method is only for device clients")
          .status_code(StatusCode::FORBIDDEN),
      );
    };
    let public_key = &device_key
      .as_ref()
      .context("Device request without its signing key")?
      .public_key;
    // Read fresh: a websocket session outlives its key being
    // retired (until the kick lands), and its device snapshot is
    // from connect time.
    let (key, max_age) =
      query::device::find_device_public_key(&device.id, public_key)
        .await?
        .context(
          "The key this request was signed with is no longer on the device",
        )
        .status_code(StatusCode::NOT_FOUND)?;
    Ok(GetDevicePublicKeyInfoResponse {
      age_seconds: (chrono::Utc::now() - key.created_at)
        .num_seconds()
        .max(0),
      max_age_seconds: max_age as i64,
      public_key: key.public_key,
      post_quantum: key.post_quantum,
      created_at: key.created_at,
      expires_in_seconds: key.expires_at.map(|expires| {
        (expires - chrono::Utc::now()).num_seconds().max(0)
      }),
      expires_at: key.expires_at,
    })
  }
}
