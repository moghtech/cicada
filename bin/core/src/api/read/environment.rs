use cicada_client::api::read::{
  GetEnvironment, ListArchivedEnvironments, ListEnvironments,
};
use cicada_client::entities::environment::EnvironmentId;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::parse_id,
    sql::{Page, Sort},
  },
  permission::client_secret_access,
};

impl Resolve<ReadArgs> for ListEnvironments {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = client_secret_access(client).await?;
    let mut environments = query::environment::list_all_environments(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await?;
    for environment in &mut environments {
      environment.read = access.can_read(&environment.id);
      environment.write = access.can_write(&environment.id);
    }
    Ok(environments)
  }
}

impl Resolve<ReadArgs> for GetEnvironment {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = client_secret_access(client).await?;
    let mut environment =
      query::environment::get_environment(&self.environment).await?;
    environment.read = access.can_read(&environment.id);
    environment.write = access.can_write(&environment.id);
    Ok(environment)
  }
}

impl Resolve<ReadArgs> for ListArchivedEnvironments {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Non admin clients only see archived environments their
    // policies grant them.
    let access = client_secret_access(client).await?;
    let ids = access
      .read
      .as_ref()
      .map(|environments| {
        environments
          .iter()
          .map(|id| parse_id::<EnvironmentId>(id))
          .collect::<mogh_error::Result<Vec<_>>>()
      })
      .transpose()?;
    let mut environments =
      query::environment::list_archived_environments(
        ids,
        &self.terms,
        Page::api(self.limit, self.page),
      )
      .await?;
    for item in &mut environments {
      // Every listed environment passed the read narrowing above.
      item.environment.read = true;
      item.environment.write = access.can_write(&item.environment.id);
    }
    Ok(environments)
  }
}
