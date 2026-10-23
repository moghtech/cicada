use cicada_client::api::read::{GetPolicy, ListPolicies};
use cicada_client::entities::capability::Capability;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query::{self, policy::list_all_policies},
    sql::{Page, Sort},
  },
};

impl Resolve<ReadArgs> for ListPolicies {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::PolicyRead).await?;
    list_all_policies(
      &self.terms,
      &self.groups,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetPolicy {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::PolicyRead).await?;
    query::policy::get_policy(self.id).await
  }
}
