use std::collections::HashSet;

use cicada_client::api::read::Search;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::query::{self, policy::list_policies_for_client},
};

impl Resolve<ReadArgs> for Search {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Admins search everything. Others only see filesystems /
    // nodes their policies grant, and no policies at all — the
    // narrowing happens inside the search queries, before the per
    // category limit, so permitted matches are never crowded out.
    let (filesystems, include_policies) =
      if client.is_admin_user() {
        (None, true)
      } else {
        let filesystems = list_policies_for_client(client)
          .await?
          .into_iter()
          .flat_map(|p| p.filesystems)
          .collect::<HashSet<_>>();
        (Some(filesystems.into_iter().collect()), false)
      };
    query::search::search(self.keyword, filesystems, include_policies)
      .await
  }
}
