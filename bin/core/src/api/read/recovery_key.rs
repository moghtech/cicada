use cicada_client::api::read::ListRecoveryKeys;
use cicada_client::entities::capability::Capability;
use mogh_resolver::Resolve;

use crate::{api::read::ReadArgs, db::query, permission::Access};

impl Resolve<ReadArgs> for ListRecoveryKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The keys are the device record's read, like its public
    // keys: `device:read` reaching the device.
    let access = Access::of(client).await?;
    access.require(Capability::DeviceRead)?;
    // 404 on an unknown device, not an empty list.
    let device = query::device::get_device(&self.device.0).await?;
    access.ensure_reaches_target(
      Capability::DeviceRead,
      &device.groups,
    )?;
    query::recovery_key::list_recovery_keys(&device.id).await
  }
}
