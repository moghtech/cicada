use cicada_client::api::read::ListGroups;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::Page},
};

impl Resolve<ReadArgs> for ListGroups {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Groups are the access model's wiring (which users, devices
    // and policies share a name): an admin surface, like the
    // users, devices and policies they join.
    client.admin_only()?;
    query::group::list_groups(
      &self.terms,
      Page::api(self.limit, self.page),
      // The groups' implied targets, while they grant users or
      // devices anything.
      crate::permission::implied_group_access().any(),
    )
    .await
  }
}
