use cicada_client::api::read::{GetUser, ListUsers};
use cicada_client::entities::capability::Capability;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query::user::{find_user_entity, list_all_users},
    sql::{Page, Sort},
  },
  permission::Access,
};

/// How `user:read` narrows what a client sees of the users: an
/// admin sees them all; anyone else the users without admin within
/// the groups its `user:read` reaches. (`user:list` shows names and
/// avatars alone, see GetUsername.)
fn user_scope(
  access: &Access,
) -> Option<Option<std::collections::HashSet<String>>> {
  match access {
    Access::Admin => None,
    Access::Granted(_) => Some(access.ids(Capability::UserRead)),
  }
}

impl Resolve<ReadArgs> for ListUsers {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::UserRead)?;
    list_all_users(
      &self.terms,
      &self.groups,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      user_scope(&access),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetUser {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::UserRead)?;
    let user = find_user_entity(self.id).await?;
    if user_scope(&access).is_some()
      && (user.admin
        || !access.reaches(Capability::UserRead, &user.groups))
    {
      return Err(
        anyhow!("Permission denied: outside your managed groups")
          .status_code(StatusCode::FORBIDDEN),
      );
    }
    Ok(user)
  }
}
