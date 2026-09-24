use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    pool, query,
    sql::{Page, Sort},
  },
  encryption::{
    convert_encryption_key, encryption_key_entities,
    encryption_key_entity, set_self_loading,
  },
};

impl Resolve<ReadArgs> for ListArchivedEncryptionKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let keys = query::encryption_key::list_archived_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await?
    .into_iter()
    // Archived keys never load: `self_loading` stays false.
    .map(convert_encryption_key)
    .collect();
    Ok(keys)
  }
}

impl Resolve<ReadArgs> for ListEncryptionKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let redact = !client.is_admin_user();
    let records = query::encryption_key::list_all_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      self.provider.as_ref(),
    )
    .await?;
    let keys = if redact {
      let mut keys = records
        .into_iter()
        .map(|key| {
          let mut key = convert_encryption_key(key);
          key.redact_config();
          key
        })
        .collect::<Vec<_>>();
      // Not secret: the Memory warnings need it.
      set_self_loading(&mut keys).await?;
      keys
    } else {
      encryption_key_entities(records).await?
    };
    Ok(keys)
  }
}

//

impl Resolve<ReadArgs> for GetEncryptionKey {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    if !client.is_admin_user() {
      let mut key = convert_encryption_key(key);
      key.redact_config();
      set_self_loading(std::slice::from_mut(&mut key)).await?;
      return Ok(key);
    }
    encryption_key_entity(key).await
  }
}

//

impl Resolve<ReadArgs> for GetEncryptionKeyUsage {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // Ensure 404 on a bad id rather than empty usage.
    query::encryption_key::get_encryption_key(&self.id.0).await?;
    let (
      in_use,
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      secret_providers,
      filesystem_providers,
      key_providers,
      login_providers,
      users,
    ) = tokio::try_join!(
      query::encryption_key::encryption_key_in_use(pool(), &self.id),
      query::encryption_key::list_filesystems_by_encryption_key(
        &self.id
      ),
      query::environment::list_environments_by_encryption_key(
        &self.id
      ),
      query::encryption_key::list_nodes_by_encryption_key(&self.id),
      query::encryption_key::list_secrets_by_encryption_key(&self.id),
      query::encryption_key::list_checkpoints_by_encryption_key(
        &self.id
      ),
      query::encryption_key::list_secret_providers_by_encryption_key(
        &self.id
      ),
      query::filesystem_provider::list_filesystem_providers_by_encryption_key(
        &self.id
      ),
      query::key_provider::list_key_providers_by_encryption_key(
        &self.id
      ),
      query::login_provider::list_login_providers_by_encryption_key(
        &self.id
      ),
      query::user::list_users_by_totp_encryption_key(&self.id),
    )?;
    // The configuration is the super admins' (ListLoginProviders is
    // theirs); an admin sees where the secret rests, nothing else.
    let login_providers = if client.as_user()?.super_admin {
      login_providers
    } else {
      login_providers
        .into_iter()
        .map(|mut record| {
          record.config = None;
          record
        })
        .collect()
    };
    Ok(GetEncryptionKeyUsageResponse {
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      secret_providers,
      filesystem_providers,
      key_providers,
      login_providers,
      users,
      in_use,
    })
  }
}
