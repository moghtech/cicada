use cicada_client::api::read::{GetPolicy, ListPolicies};
use cicada_client::entities::capability::Capability;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query::{self, policy::list_all_policies},
    sql::{Page, Sort},
  },
  permission::Access,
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
    let policy = match query::policy::get_policy(self.id).await {
      // A reader of limited scope (named groups, not `*`, whose
      // holder reaches every policy anyway) cannot probe which
      // policy names exist outside its managed groups: a missing
      // name (or id) answers the out-of-scope 403, like the other
      // name lookups.
      Err(e)
        if matches!(policy_scope(&access), Some(Some(_)))
          && e.status == StatusCode::NOT_FOUND =>
      {
        return Err(
          anyhow!(
            "Permission denied: the policy's groups are outside \
            your managed groups"
          )
          .status_code(StatusCode::FORBIDDEN),
        );
      }
      policy => policy?,
    };
    access.ensure_reaches_policy(
      Capability::PolicyRead,
      &policy.groups,
    )?;
    Ok(policy)
  }
}
