use cicada_client::api::read::{
  GetEnvironment, ListArchivedEnvironments, ListEnvironments,
};
use cicada_client::entities::environment::ArchivedEnvironmentListItem;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort, ids_uuid},
  },
  permission::{SecretAccess, client_secret_access},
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
    let ids =
      access.granted().as_deref().map(ids_uuid).transpose()?;
    let mut environments =
      query::environment::list_archived_environments(
        ids,
        &self.terms,
        Page::api(self.limit, self.page),
      )
      .await?;
    mark_archived_access(&mut environments, &access);
    Ok(environments)
  }
}

/// Fills the per-client access flags on an archived listing scoped
/// to the client's granted environments (see
/// [ListArchivedEnvironments]): every listed environment passed the
/// read narrowing, write follows the access.
pub(crate) fn mark_archived_access(
  environments: &mut [ArchivedEnvironmentListItem],
  access: &SecretAccess,
) {
  for item in environments {
    item.environment.read = true;
    item.environment.write = access.can_write(&item.environment.id);
  }
}
