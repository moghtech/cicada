use cicada_client::api::read::{
  GetUser, ListGroupMembers, ListUsers,
};
use cicada_client::entities::capability::Capability;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query::user::{
      find_user_entity, list_all_users, list_group_members,
    },
    sql::{Page, Sort},
  },
  permission::{Access, find_target, outside},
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
    Access::Granted(_) => {
      Some(access.group_entries(Capability::UserRead))
    }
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
    let scoped = user_scope(&access).is_some();
    // A reader of limited scope cannot probe which usernames exist
    // outside its managed groups (see find_target).
    let user = find_target(
      &access,
      Capability::UserRead,
      find_user_entity(self.id),
    )
    .await?;
    if scoped
      && (user.admin
        || !access.reaches(Capability::UserRead, &user.groups))
    {
      return Err(outside());
    }
    Ok(user)
  }
}

/// `user:assign` lists the members of a managed group at the
/// membership tier (see [ListGroupMembers]): the group's users
/// without admin, each with the caller's managed groups it is in.
impl Resolve<ReadArgs> for ListGroupMembers {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::UserAssign)?;
    let group = self.group.trim().to_string();
    if group.is_empty() {
      return Err(
        anyhow!("Name the group to list")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    access.ensure_reaches(
      Capability::UserAssign,
      std::slice::from_ref(&group),
    )?;
    list_group_members(
      &group,
      access
        .group_entries(Capability::UserAssign)
        .map(|managed| managed.into_iter().collect()),
    )
    .await
  }
}
