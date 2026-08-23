use cicada_client::api::read::{GetDevice, ListDevices};
use mogh_resolver::Resolve;

use crate::{api::read::ReadArgs, db::query};

impl Resolve<ReadArgs> for ListDevices {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::device::list_all_devices().await
  }
}

impl Resolve<ReadArgs> for GetDevice {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::device::get_device(&self.id.0).await
  }
}
