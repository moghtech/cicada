use cicada_client::api::read::{ArchiveItem, ListArchive};
use cicada_client::entities::{
  Iso8601Timestamp, capability::Capability,
  encryption_key::EncryptionKeyId, environment::EnvironmentId,
  filesystem::FilesystemId, provider::ProviderId,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, environment::mark_archived_access},
  db::{
    query,
    sql::{Page, ids_uuid},
  },
  encryption::convert_encryption_key,
  permission::Access,
};

/// The whole archive in one request, merged most recently archived
/// first. The policy scoped kinds (filesystems, nodes,
/// environments, secrets) are listed with exactly the narrowing of
/// their ListArchived* resolvers, from the client's access resolved
/// once instead of once per resolver, and so are the providers and
/// encryption keys.
impl Resolve<ReadArgs> for ListArchive {
  async fn resolve(
    self,
    args: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let client = &args.client;
    // Like the other cross-family aggregate reads (Search,
    // GetCounts): a user surface, not for devices.
    client.users_only()?;
    // Clients only see the archived filesystems / environments
    // they list (`filesystem:list`, `environment:list`), and the
    // archived nodes / secrets of the filesystems / environments
    // whose contents they list (`file:list`, `secret:list`), like
    // ListArchivedFilesystems, ListArchivedEnvironments,
    // ListArchivedNodes and ListArchivedSecrets, from one resolution
    // of the client's grants.
    let access = Access::of(client).await?;
    access.require(Capability::ArchiveList)?;
    let filesystems =
      access.granted::<FilesystemId>(Capability::FilesystemList);
    // The filesystems whose files the client lists, whole, and the
    // archived nodes its path entries cover.
    let files = access.file_scope(Capability::FileList);
    let nodes = files.covered_nodes().await?;
    let environment_ids = |capability| {
      access
        .granted::<EnvironmentId>(capability)
        .as_deref()
        .map(ids_uuid)
        .transpose()
    };
    let environments = environment_ids(Capability::EnvironmentList)?;
    let secret_environments =
      environment_ids(Capability::SecretList)?;
    // Unpaginated: the archive page renders and filters the whole
    // listing client side.
    let (mut filesystems, nodes, mut environments, secrets) = tokio::try_join!(
      query::filesystem::list_archived_filesystems(
        filesystems,
        &[],
        Page::ALL,
      ),
      query::node::list_archived_nodes(
        files.filesystems.clone(),
        nodes,
        &[],
        Page::ALL
      ),
      query::environment::list_archived_environments(
        environments,
        &[],
        Page::ALL,
      ),
      query::secret::list_archived_secrets(
        secret_environments,
        &[],
        Page::ALL
      ),
    )?;
    access.mark_filesystems(
      filesystems.iter_mut().map(|item| &mut item.filesystem),
    );
    mark_archived_access(&mut environments, &access);
    let mut items = Vec::new();
    items
      .extend(filesystems.into_iter().map(ArchiveItem::Filesystem));
    items.extend(nodes.into_iter().map(ArchiveItem::Node));
    items
      .extend(environments.into_iter().map(ArchiveItem::Environment));
    items.extend(secrets.into_iter().map(ArchiveItem::Secret));
    // The provider / encryption key archives: those the client
    // holds the `:read` of (see ListArchivedProviders /
    // ListArchivedEncryptionKeys), omitted without it, not an error.
    let provider_ids =
      access.granted::<ProviderId>(Capability::ProviderRead);
    let key_ids = access
      .granted::<EncryptionKeyId>(Capability::EncryptionKeyRead);
    let (providers, encryption_keys) = tokio::try_join!(
      async {
        if !access.holds(Capability::ProviderRead) {
          return Ok(Vec::new());
        }
        query::provider::list_archived_providers(
          &[],
          Page::ALL,
          provider_ids.as_deref(),
        )
        .await
      },
      async {
        if !access.holds(Capability::EncryptionKeyRead) {
          return Ok(Vec::new());
        }
        query::encryption_key::list_archived_encryption_keys(
          &[],
          Page::ALL,
          None,
          key_ids.as_deref(),
        )
        .await
      },
    )?;
    items.extend(providers.into_iter().map(ArchiveItem::Provider));
    // Archived keys never load: `self_loading` stays false.
    items.extend(
      encryption_keys
        .into_iter()
        .map(convert_encryption_key)
        .map(ArchiveItem::EncryptionKey),
    );
    items.sort_by_key(|item| std::cmp::Reverse(archived(item)));
    Ok(items)
  }
}

/// The archive stamp behind each variant, for the merged sort.
pub(crate) fn archived(
  item: &ArchiveItem,
) -> Option<Iso8601Timestamp> {
  match item {
    ArchiveItem::Filesystem(i) => i.filesystem.archived,
    ArchiveItem::Node(i) => i.node.archived,
    ArchiveItem::Environment(i) => i.environment.archived,
    ArchiveItem::Secret(i) => i.archived,
    ArchiveItem::Provider(i) => i.archived,
    ArchiveItem::EncryptionKey(i) => i.archived,
  }
}
