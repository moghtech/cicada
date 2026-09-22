use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::{read::ReadArgs, write::login_provider::super_admin_only},
  db::query,
};

/// Super admin only, like the providers' management: the records
/// carry the providers' configuration.
impl Resolve<ReadArgs> for ListLoginProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    super_admin_only(client)?;
    query::login_provider::list_login_providers().await
  }
}
