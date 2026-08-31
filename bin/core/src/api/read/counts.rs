use std::collections::HashSet;

use cicada_client::api::read::{GetCounts, GetCountsResponse};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query::{self, policy::list_policies_for_client},
    sql::ids_uuid,
  },
};

impl Resolve<ReadArgs> for GetCounts {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Non admin clients only count the filesystems their policies
    // grant, matching what ListFilesystems shows them.
    let filesystems = if client.is_admin_user() {
      None
    } else {
      let ids = list_policies_for_client(client)
        .await?
        .into_iter()
        .flat_map(|p| p.filesystems)
        .collect::<HashSet<_>>();
      Some(ids_uuid(&ids.into_iter().collect::<Vec<_>>())?)
    };
    let (
      filesystems,
      environments,
      secrets,
      secret_providers,
      filesystem_providers,
      secret_mappings,
      encryption_keys,
      key_providers,
    ) = tokio::try_join!(
      query::filesystem::count_filesystems(filesystems),
      query::environment::count_environments(),
      query::secret::count_secrets(),
      query::secret_provider::count_secret_providers(),
      query::filesystem_provider::count_filesystem_providers(),
      query::secret_mapping::count_secret_mappings(),
      query::encryption_key::count_encryption_keys(),
      query::key_provider::count_key_providers(),
    )?;
    Ok(GetCountsResponse {
      filesystems: filesystems as u32,
      environments: environments as u32,
      secrets: secrets as u32,
      secret_providers: secret_providers as u32,
      filesystem_providers: filesystem_providers as u32,
      secret_mappings: secret_mappings as u32,
      encryption_keys: encryption_keys as u32,
      key_providers: key_providers as u32,
    })
  }
}
