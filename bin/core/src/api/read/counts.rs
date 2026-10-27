use cicada_client::api::read::{GetCounts, GetCountsResponse};
use cicada_client::entities::{
  capability::Capability, encryption_key::EncryptionKeyId,
  environment::EnvironmentId, filesystem::FilesystemId,
  provider::ProviderId,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, query::dashboard::AccessCountScope, sql::ids_uuid},
  permission::Access,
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
    // Clients count what their listings show them, matching the
    // scoped listings (a global count would be an oracle against
    // them), from one resolution of the client's grants. Each count
    // as its own listing shows it: the containers by their `list`
    // (`filesystem:list`, `environment:list`), their contents by
    // theirs (`file:list`, `secret:list`, `mapping:list`; the
    // mappings of active environments).
    let grants = Access::of(client).await?;
    grants.require(Capability::CountRead)?;
    let filesystems_of = |capability| {
      grants
        .granted::<FilesystemId>(capability)
        .as_deref()
        .map(ids_uuid)
        .transpose()
    };
    let environments_of = |capability| {
      grants
        .granted::<EnvironmentId>(capability)
        .as_deref()
        .map(ids_uuid)
        .transpose()
    };
    let filesystems = filesystems_of(Capability::FilesystemList)?;
    // The files: those of the filesystems held whole, and the nodes
    // the path entries cover elsewhere.
    let files = grants.file_scope(Capability::FileList);
    let file_filesystems =
      files.filesystems.as_deref().map(ids_uuid).transpose()?;
    let file_nodes = files.covered_nodes().await?;
    let environments = environments_of(Capability::EnvironmentList)?;
    let secret_environments =
      environments_of(Capability::SecretList)?;
    let mapping_environments =
      environments_of(Capability::MappingList)?;
    let providers =
      grants.granted::<ProviderId>(Capability::ProviderList);
    let encryption_keys = grants
      .granted::<EncryptionKeyId>(Capability::EncryptionKeyList);
    // The access control counts too: each family as its listing
    // shows it, none at all for a client seeing none of them.
    let scope = AccessCountScope {
      users: grants.principals_reached(Capability::UserRead),
      devices: grants.principals_reached(Capability::DeviceList),
      onboarding_keys: grants
        .principals_reached(Capability::OnboardingKeyList),
      policies: grants.principals_reached(Capability::PolicyRead),
      credentials: grants
        .principals_reached(Capability::UserCredential),
    };
    let access = async {
      if scope.users.is_none()
        && scope.devices.is_none()
        && scope.onboarding_keys.is_none()
        && scope.policies.is_none()
      {
        return Ok(None);
      }
      query::dashboard::access_counts_in(
        &registry::connected_ids(),
        scope,
      )
      .await
      .map(Some)
    };
    // Two batches of five, like Search. The dashboard polls this
    // next to GetActivity, and one page load must not hold every
    // pool connection while periphery requests wait.
    let (filesystems, files, environments, secrets, providers) = tokio::try_join!(
      query::filesystem::count_filesystems(filesystems),
      query::dashboard::count_files(file_filesystems, file_nodes),
      query::environment::count_environments(environments),
      query::secret::count_secrets(secret_environments),
      query::provider::count_providers(providers.as_deref()),
    )?;
    let (secret_mappings, encryption_keys, access) = tokio::try_join!(
      query::secret_mapping::count_secret_mappings(
        mapping_environments,
        !client.is_admin_user(),
      ),
      query::encryption_key::count_encryption_keys(
        encryption_keys.as_deref()
      ),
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
