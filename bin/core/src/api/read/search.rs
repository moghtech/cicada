use cicada_client::api::read::Search;
use cicada_client::entities::capability::Capability;
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, redact_unreached, redact_unread},
  db::query::{self, search::SearchScope},
  permission::Access,
  ws::registry,
};

impl Resolve<ReadArgs> for Search {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Search spans every category, including the instance
    // metadata devices are refused on — a UI surface, users only.
    client.users_only()?;
    // One resolution of the client's grants narrows every category
    // to what its listings show (in SQL, before the per category
    // limit, so permitted matches are never crowded out), and fills
    // the per-client capabilities below. Every category takes
    // exactly its own `:list`: a content list (`secret:list`,
    // `file:list`) does not imply its container's.
    let access = Access::of(client).await?;
    access.require(Capability::SearchRead)?;
    // For the node results: the filesystems the client lists files
    // in held whole, plus the nodes its path entries cover.
    let files = access.file_scope(Capability::FileList);
    let nodes = files.covered_nodes().await?;
    let mut response = query::search::search_in(
      self.keyword,
      SearchScope {
        filesystems: access.granted(Capability::FilesystemList),
        node_filesystems: files.filesystems.clone(),
        nodes,
        environments: access.granted(Capability::EnvironmentList),
        secret_environments: access.granted(Capability::SecretList),
        mapping_environments: access.granted(Capability::MappingList),
        encryption_keys: access
          .granted(Capability::EncryptionKeyList),
        providers: access.granted(Capability::ProviderList),
        policies: access.principals_reached(Capability::PolicyRead),
        devices: access.principals_reached(Capability::DeviceList),
        onboarding_keys: access
          .principals_reached(Capability::OnboardingKeyList),
        users: access.principals_reached(Capability::UserRead),
      },
    )
    .await?;
    // Live connection state, like ListDevices.
    for device in &mut response.devices {
      registry::overlay_connection(device);
    }
    // The per-client capabilities are filled by the api layer,
    // like ListFilesystems / ListEnvironments.
    access.mark_filesystems(&mut response.filesystems);
    access.mark_environments(&mut response.environments);
    // The tier the direct reads apply: connection config redacted
    // without the record's `:read`. Search results must never
    // serve more than the list endpoints do.
    redact_unread(&access, &mut response.encryption_keys);
    redact_unread(&access, &mut response.providers);
    // The devices' public keys and the onboarding keys' public key
    // take their `:read`, like the direct reads.
    redact_unreached(&access, &mut response.devices);
    redact_unreached(&access, &mut response.onboarding_keys);
    Ok(response)
  }
}
