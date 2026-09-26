use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::{read::ReadArgs, write::login_provider::super_admin_only},
  db::query,
};

/// Super admin only, like the issuers' management (and
/// ListLoginProviders): the records carry the issuers'
/// configuration.
impl Resolve<ReadArgs> for ListTrustedIssuers {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    super_admin_only(client)?;
    query::trusted_issuer::list_trusted_issuer_records().await
  }
}
