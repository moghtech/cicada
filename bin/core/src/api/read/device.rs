use cicada_client::api::read::{GetDevice, ListDevices};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
  ws::registry,
};

impl Resolve<ReadArgs> for ListDevices {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let mut devices = query::device::list_all_devices(
      &self.terms,
      &registry::connected_ids(),
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await?;
    for device in &mut devices {
      registry::overlay_connection(device);
    }
    Ok(devices)
  }
}

impl Resolve<ReadArgs> for GetDevice {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let mut device = query::device::get_device(&self.id.0).await?;
    registry::overlay_connection(&mut device);
    Ok(device)
  }
}
