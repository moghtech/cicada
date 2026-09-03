use cicada_client::api::read::{
  ArchiveItem, ListArchive, ListArchivedEncryptionKeys,
  ListArchivedEnvironments, ListArchivedFilesystemProviders,
  ListArchivedFilesystems, ListArchivedKeyProviders,
  ListArchivedNodes, ListArchivedSecretProviders,
  ListArchivedSecrets,
};
use cicada_client::entities::Iso8601Timestamp;
use mogh_resolver::Resolve;

use crate::api::read::ReadArgs;

/// The whole archive in one request: delegates to the per-kind
/// ListArchived* resolvers, so each kind keeps its exact
/// permission behavior, and merges most recently archived first.
impl Resolve<ReadArgs> for ListArchive {
  async fn resolve(
    self,
    args: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Like the other cross-family aggregate reads (Search,
    // GetCounts): a user surface, not for devices.
    args.client.users_only()?;
    // Unpaginated: the archive page renders and filters the whole
    // listing client side.
    let all = Some(0);
    let (filesystems, nodes, environments, secrets) = tokio::try_join!(
      ListArchivedFilesystems {
        terms: Vec::new(),
        limit: all,
        page: None,
      }
      .resolve(args),
      ListArchivedNodes {
        filesystem: None,
        terms: Vec::new(),
        limit: all,
        page: None,
      }
      .resolve(args),
      ListArchivedEnvironments {
        terms: Vec::new(),
        limit: all,
        page: None,
      }
      .resolve(args),
      ListArchivedSecrets {
        terms: Vec::new(),
        limit: all,
        page: None,
      }
      .resolve(args),
    )?;
    let mut items = Vec::new();
    items
      .extend(filesystems.into_iter().map(ArchiveItem::Filesystem));
    items.extend(nodes.into_iter().map(ArchiveItem::Node));
    items
      .extend(environments.into_iter().map(ArchiveItem::Environment));
    items.extend(secrets.into_iter().map(ArchiveItem::Secret));
    // The provider / encryption key archives are admin surfaces:
    // omitted for everyone else, not an error.
    if args.client.is_admin_user() {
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
