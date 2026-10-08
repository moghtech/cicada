use cicada_client::api::read::Search;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::query,
  permission::{client_filesystem_access, client_secret_access},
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
    // Admins search everything. Others only see filesystems /
    // nodes their policies grant, and none of the admin-only
    // categories (policies, devices, onboarding keys, users). The
    // narrowing happens inside the search queries, before the per
    // category limit, so permitted matches are never crowded out.
    let include_admin = client.is_admin_user();
    // Each access is resolved once: the filesystem grants scope
    // the filesystem / node search, the secret grants the
    // environment / secret / mapping search (all in SQL), and the
    // secret access fills the environment flags below.
    let (filesystem_access, access) = tokio::try_join!(
      client_filesystem_access(client),
      client_secret_access(client),
    )?;
    let mut response = query::search::search(
      self.keyword,
      filesystem_access.granted(),
      access.granted(),
      include_admin,
    )
    .await?;
    // Live connection state, like ListDevices.
    for device in &mut response.devices {
      registry::overlay_connection(device);
    }
    // The per-client flags are filled by the api layer, like
    // ListFilesystems / ListEnvironments: every returned
    // filesystem / environment passed the read narrowing.
    filesystem_access.mark(&mut response.filesystems);
    for environment in &mut response.environments {
      environment.read = true;
      environment.write = access.can_write(&environment.id);
    }
    // The same tier the direct reads apply: non-admins get the
    // metadata families with connection config redacted. Search
    // results must never serve more than the list endpoints do.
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
    }
    Ok(response)
  }
}
