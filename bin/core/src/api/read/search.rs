use cicada_client::api::read::Search;
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, redact_for_client},
  db::query,
  permission::client_access,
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
    // nodes they are granted, and none of the admin-only
    // categories (policies, devices, onboarding keys, users). The
    // narrowing happens inside the search queries, before the per
    // category limit, so permitted matches are never crowded out.
    let include_admin = client.is_admin_user();
    // Both accesses from one resolution of the client's grants: the
    // filesystem grants scope the filesystem / node search, the
    // secret grants the environment / secret / mapping search (all
    // in SQL), and the secret access fills the environment flags
    // below.
    let (filesystem_access, access) = client_access(client).await?;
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
    // The tier the direct reads apply: non-admins get the metadata
    // families with connection config redacted. Search results
    // must never serve more than the list endpoints do.
    redact_for_client(client, &mut response.encryption_keys);
    redact_for_client(client, &mut response.key_providers);
    redact_for_client(client, &mut response.secret_providers);
    redact_for_client(client, &mut response.filesystem_providers);
    Ok(response)
  }
}
