use cicada_client::api::read::{GetPolicy, ListPolicies};
use cicada_client::entities::capability::Capability;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query::{self, policy::list_all_policies},
    sql::{Page, Sort},
  },
  permission::{Access, find_target},
};

/// The managed groups `policy:read` reaches: None for an admin (no
/// filter), `Some(None)` for every group, else the groups.
fn policy_scope(
  access: &Access,
) -> Option<Option<std::collections::HashSet<String>>> {
  match access {
    Access::Admin => None,
    Access::Granted(_) => {
      Some(access.group_entries(Capability::PolicyRead))
    }
  }
}

impl Resolve<ReadArgs> for ListPolicies {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::PolicyRead)?;
    list_all_policies(
      &self.terms,
      &self.groups,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      policy_scope(&access),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetPolicy {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // Before the lookup: a caller without the capability cannot
    // tell which policies exist. Then the reach, like GetUser.
    access.require(Capability::PolicyRead)?;
    // A reader of limited scope cannot probe which policy names
    // exist outside its managed groups (see find_target).
    let policy = find_target(
      &access,
      Capability::PolicyRead,
      query::policy::get_policy(self.id),
    )
    .await?;
    // The same text as a missing one's: the refusal names none of
    // the policy's groups.
    access.ensure_reaches_target(
      Capability::PolicyRead,
      &policy.groups,
    )?;
    Ok(policy)
  }
}
