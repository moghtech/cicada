use cicada_client::{
  api::read::*,
  entities::encryption_key::{
    EncryptionKeyEntity, EncryptionKeyKind, EncryptionKeyRecord,
  },
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs, db::query, encryption::encryption_keys,
};

pub fn convert_encryption_key(
  key: EncryptionKeyRecord,
) -> EncryptionKeyEntity {
  let initialized = if matches!(key.kind, EncryptionKeyKind::Memory) {
    encryption_keys().contains(&key.id.0)
  } else {
    true
  };
  EncryptionKeyEntity {
    id: key.id,
    name: key.name,
    kind: key.kind,
    path: key.path,
    created_at: key.created_at,
    updated_at: key.updated_at,
    initialized: Some(initialized),
  }
}

impl Resolve<ReadArgs> for ListEncryptionKeys {
  async fn resolve(
    self,
    _: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let keys = query::encryption_key::list_all_encryption_keys()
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
    let (filesystems, nodes, secrets, checkpoints) = tokio::try_join!(
      query::encryption_key::list_filesystems_by_encryption_key(
        &self.id
      ),
      query::encryption_key::list_nodes_by_encryption_key(&self.id),
      query::encryption_key::list_secrets_by_encryption_key(&self.id),
      query::encryption_key::list_checkpoints_by_encryption_key(
        &self.id
      ),
    )?;
    Ok(GetEncryptionKeyUsageResponse {
      filesystems,
      nodes,
      secrets,
      checkpoints,
    })
  }
}
