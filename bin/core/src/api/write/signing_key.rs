use cicada_client::api::write::{
  BatchDeleteSigningKeys, UpdateSigningKey,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs,
    owned_credential::{
      check_owned_credential_update,
      ensure_owned_credential_permission,
    },
  },
  db::query,
  permission::filter_permitted,
};

// Managed like api keys: by the owner or an admin, see
// ensure_owned_credential_permission.

impl Resolve<WriteArgs> for UpdateSigningKey {
  #[instrument(
    "UpdateSigningKey",
    skip_all,
    fields(
      operator = %client,
      signing_key = self.id.0,
      name = self.name,
      enabled = self.enabled,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    check_owned_credential_update(
      client,
      &self.id,
      self.name.as_deref(),
      self.enabled,
      &mut self.cidr_whitelist,
    )
    .await?;
    query::signing_key::update_signing_key(self).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteSigningKeys {
  #[instrument(
    "BatchDeleteSigningKeys",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Keys the caller may not manage are dropped from the batch
    // rather than failing it, see [filter_permitted].
    let ids = filter_permitted(self.ids, |id| async move {
      ensure_owned_credential_permission(client, &id, true).await?;
      Ok(id)
    })
    .await?;
    query::signing_key::batch_delete_signing_keys(ids).await
  }
}
