use cicada_client::api::read::{
  GetRole, ListCapabilities, ListRoles,
};
use cicada_client::entities::capability::{
  Capability, CapabilityEntity,
};
use mogh_resolver::Resolve;
use strum::IntoEnumIterator as _;

use crate::{api::read::ReadArgs, db::query};

impl Resolve<ReadArgs> for ListRoles {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::RoleRead).await?;
    query::role::list_roles().await
  }
}

impl Resolve<ReadArgs> for GetRole {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::RoleRead).await?;
    query::role::get_role(&self.id.0).await
  }
}

/// The catalog is static and public (the docs and the clients
/// carry it): every client may read it, so whatever shows a
/// capability can label it.
impl Resolve<ReadArgs> for ListCapabilities {
  async fn resolve(
    self,
    _: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    Ok(Capability::iter().map(CapabilityEntity::from).collect())
  }
}
