use cicada_client::api::read::{GetCounts, GetCountsResponse};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::ids_uuid},
  permission::{granted_environments, granted_filesystems},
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
    // Non admin clients only count the filesystems their policies
    // grant, matching what ListFilesystems shows them — and only
    // the environments, secrets and secret mappings of their
    // granted environments (the mappings of active ones), matching
    // the scoped listings (a global count would be an oracle
    // against them).
    let (filesystems, environments) = tokio::try_join!(
      granted_filesystems(client),
      granted_environments(client),
    )?;
    let filesystems =
      filesystems.as_deref().map(ids_uuid).transpose()?;
    let granted_environments =
      environments.as_deref().map(ids_uuid).transpose()?;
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
    let (filesystems, files, environments, secrets, secret_providers) =
      tokio::try_join!(
        query::filesystem::count_filesystems(filesystems.clone()),
        query::dashboard::count_files(filesystems),
        query::environment::count_environments(
          granted_environments.clone()
        ),
        query::secret::count_secrets(granted_environments.clone()),
        query::secret_provider::count_secret_providers(),
      )?;
    let (
      filesystem_providers,
      secret_mappings,
      encryption_keys,
      key_providers,
      access,
    ) = tokio::try_join!(
      query::filesystem_provider::count_filesystem_providers(),
      query::secret_mapping::count_secret_mappings(
        granted_environments,
        !client.is_admin_user(),
      ),
      query::encryption_key::count_encryption_keys(),
      query::key_provider::count_key_providers(),
      access,
    )?;
    Ok(GetCountsResponse {
      filesystems: filesystems as u32,
      files: files as u32,
      environments: environments as u32,
      secrets: secrets as u32,
      secret_providers: secret_providers as u32,
      filesystem_providers: filesystem_providers as u32,
      secret_mappings: secret_mappings as u32,
      encryption_keys: encryption_keys as u32,
      key_providers: key_providers as u32,
      access,
    })
  }
}
