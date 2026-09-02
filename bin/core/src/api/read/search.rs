use std::collections::HashSet;

use cicada_client::api::read::Search;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::query::{self, policy::list_policies_for_client},
  permission::client_secret_access,
};

impl Resolve<ReadArgs> for Search {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Search spans every category, including the instance
    // metadata devices are refused on — a UI surface, users only.
    client.users_only()?;
    // Admins search everything. Others only see filesystems /
    // nodes their policies grant, and no policies at all. The
    // narrowing happens inside the search queries, before the per
    // category limit, so permitted matches are never crowded out.
    let (filesystems, include_policies) = if client.is_admin_user() {
      (None, true)
    } else {
      let filesystems = list_policies_for_client(client)
        .await?
        .into_iter()
        .flat_map(|p| p.filesystems)
        .collect::<HashSet<_>>();
      (Some(filesystems.into_iter().collect()), false)
    };
    let mut response = query::search::search(
      self.keyword,
      filesystems,
      include_policies,
    )
    .await?;
    // The per-client environment flags are filled by the api
    // layer, like ListEnvironments.
    let access = client_secret_access(client).await?;
    for environment in &mut response.environments {
      environment.read = access.can_read(&environment.id);
      environment.write = access.can_write(&environment.id);
    }
    // The same tier the direct reads apply: non-admins get the
    // metadata families with connection config redacted, and only
    // the mappings of their granted environments. Search results
    // must never serve more than the list endpoints do.
    if !client.is_admin_user() {
      for key in &mut response.encryption_keys {
        key.redact_config();
      }
      for provider in &mut response.key_providers {
        provider.redact_config();
      }
      for provider in &mut response.secret_providers {
        provider.redact_config();
      }
      for provider in &mut response.filesystem_providers {
        provider.redact_config();
      }
      response
        .secret_mappings
        .retain(|mapping| access.can_read(&mapping.environment));
    }
    Ok(response)
  }
}
