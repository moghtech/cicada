use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{api::read::ReadArgs, db::query};

/// Super admin only, like the issuers' management (and
/// ListLoginProviders): the records carry the issuers'
/// configuration.
impl Resolve<ReadArgs> for ListTrustedIssuers {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.super_admin_only()?;
    query::trusted_issuer::list_trusted_issuer_records().await
  }
}
