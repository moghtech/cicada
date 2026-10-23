use cicada_client::api::read::{
  GetEnvironment, ListArchivedEnvironments, ListEnvironments,
};
use cicada_client::entities::{
  capability::Capability,
  environment::{ArchivedEnvironmentListItem, EnvironmentId},
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort, id_uuid, ids_uuid},
  },
  permission::{Access, permitted_environment},
};

impl Resolve<ReadArgs> for ListEnvironments {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Clients see the environments they list (`environment:list`,
    // implied by any capability on one), each with what they may do
    // there.
    let access = Access::of(client).await?;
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
              && access
                .ids(Capability::EnvironmentList)
                .is_some() =>
          {
            return Ok(Vec::new());
          }
          Err(e) => return Err(e),
        }
      }
      None => None,
    };
    let mut environments = match access
      .granted::<EnvironmentId>(Capability::EnvironmentList)
    {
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
    access.mark_environments(&mut environments);
    Ok(environments)
  }
}

impl Resolve<ReadArgs> for GetEnvironment {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // An environment the client does not list is FORBIDDEN, like
    // its secrets are. To a scoped client, one that does not exist
    // is the same FORBIDDEN (bar an id it is granted, see
    // Access::hides_missing).
    let mut environment = permitted_environment(
      &access,
      Capability::EnvironmentList,
      &self.environment,
    )
    .await?;
    access.mark_environments([&mut environment]);
    Ok(environment)
  }
}

impl Resolve<ReadArgs> for ListArchivedEnvironments {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Clients only see the archived environments they list.
    let access = Access::of(client).await?;
    let ids = access
      .granted::<EnvironmentId>(Capability::EnvironmentList)
      .as_deref()
      .map(ids_uuid)
      .transpose()?;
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

/// Fills the per-client capabilities on an archived listing (see
/// [ListArchivedEnvironments]).
pub(crate) fn mark_archived_access(
  environments: &mut [ArchivedEnvironmentListItem],
  access: &Access,
) {
  access.mark_environments(
    environments.iter_mut().map(|item| &mut item.environment),
  );
}
