use cicada_client::{
  api::read::*,
  entities::encryption_key::{
    EncryptionKeyEntity, EncryptionKeyRecord,
  },
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::Page},
  encryption::encryption_keys,
};

pub fn convert_encryption_key(
  key: EncryptionKeyRecord,
) -> EncryptionKeyEntity {
  // Remote KMS kinds load themselves on first use, so
  // uninitialized means not-yet-loaded rather than unusable.
  let initialized = if key.kind.tracks_initialization() {
    encryption_keys().contains(&key.id.0)
  } else {
    true
  };
  EncryptionKeyEntity {
    id: key.id,
    name: key.name,
    kind: key.kind,
    path: key.path,
    endpoint: key.endpoint,
    auth_endpoint: key.auth_endpoint,
    kms_id: key.kms_id,
    key_id: key.key_id,
    token_path: key.token_path,
    certificate_path: key.certificate_path,
    certificate_key_path: key.certificate_key_path,
    credential_set: key.credential_set,
    credential_encryption_key: key.credential_encryption_key,
    default: key.default,
    archived: key.archived,
    created_at: key.created_at,
    updated_at: key.updated_at,
    initialized: Some(initialized),
  }
}

impl Resolve<ReadArgs> for ListArchivedEncryptionKeys {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let keys = query::encryption_key::list_archived_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await?
    .into_iter()
    .map(convert_encryption_key)
    .collect();
    Ok(keys)
  }
}

impl Resolve<ReadArgs> for ListEncryptionKeys {
  async fn resolve(
    self,
    _: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let keys = query::encryption_key::list_all_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await?
    .into_iter()
    .map(convert_encryption_key)
    .collect();
    Ok(keys)
  }
}

//

impl Resolve<ReadArgs> for GetEncryptionKey {
  async fn resolve(
    self,
    _: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    Ok(convert_encryption_key(key))
  }
}

//

impl Resolve<ReadArgs> for GetEncryptionKeyUsage {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // Ensure 404 on a bad id rather than empty usage.
    query::encryption_key::get_encryption_key(&self.id.0).await?;
    let (
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      secret_providers,
      filesystem_providers,
      encryption_keys,
    ) = tokio::try_join!(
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
      query::encryption_key::list_encryption_keys_by_credential_key(
        &self.id
      ),
    )?;
    Ok(GetEncryptionKeyUsageResponse {
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      secret_providers,
      filesystem_providers,
      encryption_keys: encryption_keys
        .into_iter()
        .map(convert_encryption_key)
        .collect(),
    })
  }
}
