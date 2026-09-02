use cicada_client::{
  api::read::ListLogs, entities::typeid::decode_any,
};
use mogh_resolver::Resolve;
use uuid::Uuid;

use crate::{
  api::read::ReadArgs,
  db::{
    query::{self, log::LogFilters},
    sql::{Page, Sort},
  },
};

/// The database ids for a wire id filter. Malformed ids can't
/// match anything, so they are dropped rather than erroring, but
/// a filter left with no ids must still match nothing (an empty
/// filter means "no filter"), so it keeps the nil uuid.
fn filter_ids(ids: &[String]) -> Vec<Uuid> {
  let decoded = ids
    .iter()
    .filter_map(|id| decode_any(id).map(Uuid::from_u128))
    .collect::<Vec<_>>();
  if decoded.is_empty() && !ids.is_empty() {
    vec![Uuid::nil()]
  } else {
    decoded
  }
}

impl Resolve<ReadArgs> for ListLogs {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::log::list_logs(
      LogFilters {
        operations: self.operations,
        actors: filter_ids(&self.actors),
        targets: filter_ids(&self.targets),
        target_kinds: self.target_kinds,
      },
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}
