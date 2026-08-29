use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::Page},
};

impl Resolve<ReadArgs> for ListSecretMappings {
  async fn resolve(
    self,
    _: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    query::secret_mapping::list_all_secret_mappings(
      &self.terms,
      Page::api(self.limit, self.page),
      self.provider.as_ref(),
      self.environment.as_ref(),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetSecretMapping {
  async fn resolve(
    self,
    _: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    query::secret_mapping::get_secret_mapping(&self.id.0).await
  }
}
