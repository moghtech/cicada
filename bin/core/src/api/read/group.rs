use cicada_client::api::read::ListGroups;
use mogh_error::AddStatusCodeError as _;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::Page},
  permission::Access,
};

impl Resolve<ReadArgs> for ListGroups {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Groups are the access model's wiring (which users, devices
    // and policies share a name): listed within the groups the
    // client manages through any capability scoped by them, which
    // its group pickers offer (every group to one held on `*`).
    let access = Access::of(client).await?;
    let Some(within) = access.managed_groups() else {
      return Err(
        mogh_error::anyhow::anyhow!(
          "Permission denied: listing groups takes a capability \
          scoped by managed groups ('user:read', 'policy:read', \
          'device:update', ...)"
        )
        .status_code(mogh_error::StatusCode::FORBIDDEN),
      );
    };
    query::group::list_groups_within(
      &self.terms,
      &self.names,
      Page::api(self.limit, self.page),
      // The groups' implied targets, while they grant users or
      // devices anything.
      crate::permission::implied_group_access().any(),
      within.as_ref(),
    )
    .await
  }
}
