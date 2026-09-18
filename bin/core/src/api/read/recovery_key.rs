use cicada_client::api::read::ListRecoveryKeys;
use mogh_resolver::Resolve;

use crate::{api::read::ReadArgs, db::query};

impl Resolve<ReadArgs> for ListRecoveryKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // 404 on an unknown device, not an empty list.
    let device = query::device::get_device(&self.device.0).await?;
    query::recovery_key::list_recovery_keys(&device.id).await
  }
}
