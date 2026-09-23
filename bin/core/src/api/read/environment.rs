use cicada_client::api::read::{
  GetEnvironment, ListArchivedEnvironments, ListEnvironments,
};
use cicada_client::entities::environment::ArchivedEnvironmentListItem;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort, id_uuid, ids_uuid},
  },
  permission::{SecretAccess, client_secret_access},
};

impl Resolve<ReadArgs> for ListEnvironments {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Non admin clients only see the environments their policies
    // grant (all of them with `all_environments`): every listed
    // environment is readable, write follows the access.
    let access = client_secret_access(client).await?;
    let page = Page::api(self.limit, self.page);
    let sort = Sort::api(self.sort_by, self.sort_desc);
    // The children of one environment: the parent is resolved
    // (id or path) but not itself permission checked — its
    // children are narrowed like every listing. An unknown parent
    // is a 404 for unscoped clients only: a scoped client gets the
    // same empty listing an existing parent it is granted nothing
    // under yields, so paths outside its grants cannot be probed.
    let parent = match &self.parent {
      Some(parent) => {
        match query::environment::get_environment(&parent.0).await {
          Ok(parent) => Some(id_uuid(&parent.id)?),
          Err(e)
            if e.status == StatusCode::NOT_FOUND
              && access.read.is_some() =>
          {
            return Ok(Vec::new());
          }
          Err(e) => return Err(e),
        }
      }
      None => None,
    };
    let mut environments = match access.granted() {
      None => {
        query::environment::list_all_environments(
          parent,
          &self.terms,
          page,
          sort,
        )
        .await?
      }
      Some(ids) => {
        query::environment::list_environments_by_ids(
          ids_uuid(&ids)?,
          parent,
          &self.terms,
          page,
          sort,
        )
        .await?
      }
    };
    for environment in &mut environments {
      environment.read = true;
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
    // An environment the client is not granted is FORBIDDEN, like
    // its secrets are: the record (name, description, key) is
    // only served to clients that may read in it.
    if !access.can_read(&environment.id) {
      return Err(
        anyhow!("Permission denied")
          .status_code(StatusCode::FORBIDDEN),
      );
    }
    environment.read = true;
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
