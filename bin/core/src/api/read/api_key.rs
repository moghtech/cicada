use cicada_client::api::read::ListApiKeys;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
};

impl Resolve<ReadArgs> for ListApiKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    query::api_key::list_api_keys(
      client.as_user()?.id.clone(),
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}
