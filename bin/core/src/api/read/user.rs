use cicada_client::api::read::{GetUser, ListUsers};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query::user::{find_user_entity, list_all_users},
    sql::{Page, Sort},
  },
};

impl Resolve<ReadArgs> for ListUsers {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    list_all_users(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetUser {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    find_user_entity(self.id).await
  }
}
