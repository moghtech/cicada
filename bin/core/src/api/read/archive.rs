use cicada_client::api::read::{
  ArchiveItem, ListArchive, ListArchivedEncryptionKeys,
  ListArchivedFilesystemProviders, ListArchivedKeyProviders,
  ListArchivedSecretProviders,
};
use cicada_client::entities::Iso8601Timestamp;
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, environment::mark_archived_access},
  db::{
    query,
    sql::{Page, ids_uuid},
  },
  permission::{client_filesystem_access, client_secret_access},
};

/// The whole archive in one request, merged most recently archived
/// first. The policy scoped kinds (filesystems, nodes,
/// environments, secrets) are listed with exactly the narrowing of
/// their ListArchived* resolvers, from the client's filesystem /
/// secret access resolved once each instead of once per resolver;
/// the admin-only kinds delegate to theirs.
impl Resolve<ReadArgs> for ListArchive {
  async fn resolve(
    self,
    args: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let client = &args.client;
    // Like the other cross-family aggregate reads (Search,
    // GetCounts): a user surface, not for devices.
    client.users_only()?;
    // Non admin clients only see the archives of filesystems /
    // environments their policies grant them (see
    // ListArchivedFilesystems, ListArchivedNodes,
    // ListArchivedEnvironments and ListArchivedSecrets).
    let (filesystem_access, secret_access) = tokio::try_join!(
      client_filesystem_access(client),
      client_secret_access(client),
    )?;
    let filesystems = filesystem_access.granted();
    let environments = secret_access
      .granted()
      .as_deref()
      .map(ids_uuid)
      .transpose()?;
    // Unpaginated: the archive page renders and filters the whole
    // listing client side.
    let (mut filesystems, nodes, mut environments, secrets) = tokio::try_join!(
      query::filesystem::list_archived_filesystems(
        filesystems.clone(),
        &[],
        Page::ALL,
      ),
      query::node::list_archived_nodes(filesystems, &[], Page::ALL),
      query::environment::list_archived_environments(
        environments.clone(),
        &[],
        Page::ALL,
      ),
      query::secret::list_archived_secrets(
        environments,
        &[],
        Page::ALL
      ),
    )?;
    filesystem_access
      .mark(filesystems.iter_mut().map(|item| &mut item.filesystem));
    mark_archived_access(&mut environments, &secret_access);
    let mut items = Vec::new();
    items
      .extend(filesystems.into_iter().map(ArchiveItem::Filesystem));
    items.extend(nodes.into_iter().map(ArchiveItem::Node));
    items
      .extend(environments.into_iter().map(ArchiveItem::Environment));
    items.extend(secrets.into_iter().map(ArchiveItem::Secret));
    // The provider / encryption key archives are admin surfaces:
    // omitted for everyone else, not an error.
    if client.is_admin_user() {
      let all = Some(0);
      let (
        secret_providers,
        filesystem_providers,
        key_providers,
        encryption_keys,
      ) = tokio::try_join!(
        ListArchivedSecretProviders {
          terms: Vec::new(),
          limit: all,
          page: None,
        }
        .resolve(args),
        ListArchivedFilesystemProviders {
          terms: Vec::new(),
          limit: all,
          page: None,
        }
        .resolve(args),
        ListArchivedKeyProviders {
          terms: Vec::new(),
          limit: all,
          page: None,
        }
        .resolve(args),
        ListArchivedEncryptionKeys {
          terms: Vec::new(),
          limit: all,
          page: None,
        }
        .resolve(args),
      )?;
      items.extend(
        secret_providers
          .into_iter()
          .map(ArchiveItem::SecretProvider),
      );
      items.extend(
        filesystem_providers
          .into_iter()
          .map(ArchiveItem::FilesystemProvider),
      );
      items.extend(
        key_providers.into_iter().map(ArchiveItem::KeyProvider),
      );
      items.extend(
        encryption_keys.into_iter().map(ArchiveItem::EncryptionKey),
      );
    }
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
    ArchiveItem::SecretProvider(i) => i.archived,
    ArchiveItem::FilesystemProvider(i) => i.archived,
    ArchiveItem::KeyProvider(i) => i.archived,
    ArchiveItem::EncryptionKey(i) => i.archived,
  }
}
