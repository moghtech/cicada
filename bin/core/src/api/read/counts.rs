use cicada_client::api::read::{GetCounts, GetCountsResponse};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::ids_uuid},
  permission::client_access,
  ws::registry,
};

impl Resolve<ReadArgs> for GetCounts {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A dashboard surface: devices and onboarding keys have no
    // use for instance-wide counts (and count families their
    // reads are refused on).
    client.users_only()?;
    // Non admin clients only count the filesystems they are
    // granted, matching what ListFilesystems shows them — and only
    // the environments, secrets and secret mappings of their
    // granted environments (the mappings of active ones), matching
    // the scoped listings (a global count would be an oracle
    // against them).
    // Both from one resolution of the client's grants.
    let (filesystems, environments) = client_access(client).await?;
    let filesystems =
      filesystems.granted().as_deref().map(ids_uuid).transpose()?;
    let granted_environments = environments
      .granted()
      .as_deref()
      .map(ids_uuid)
      .transpose()?;
    // The access control counts are an admin surface (the lists
    // they summarize are admin only).
    let access = async {
      if client.is_admin_user() {
        query::dashboard::access_counts(&registry::connected_ids())
          .await
          .map(Some)
      } else {
        Ok(None)
      }
    };
    // Two batches of five, like Search. The dashboard polls this
    // next to GetActivity, and one page load must not hold every
    // pool connection while periphery requests wait.
    let (filesystems, files, environments, secrets, providers) = tokio::try_join!(
      query::filesystem::count_filesystems(filesystems.clone()),
      query::dashboard::count_files(filesystems),
      query::environment::count_environments(
        granted_environments.clone()
      ),
      query::secret::count_secrets(granted_environments.clone()),
      query::provider::count_providers(),
    )?;
    let (secret_mappings, encryption_keys, access) = tokio::try_join!(
      query::secret_mapping::count_secret_mappings(
        granted_environments,
        !client.is_admin_user(),
      ),
      query::encryption_key::count_encryption_keys(),
      access,
    )?;
    Ok(GetCountsResponse {
      filesystems: filesystems as u32,
      files: files as u32,
      environments: environments as u32,
      secrets: secrets as u32,
      providers: providers as u32,
      secret_mappings: secret_mappings as u32,
      encryption_keys: encryption_keys as u32,
      access,
    })
  }
}
