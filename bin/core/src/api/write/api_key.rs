use cicada_client::api::write::{BatchDeleteApiKeys, UpdateApiKey};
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

// Managed by the owner or an admin, see
// ensure_owned_credential_permission.

impl Resolve<WriteArgs> for UpdateApiKey {
  #[instrument(
    "UpdateApiKey",
    skip_all,
    fields(
      operator = %client,
      api_key = self.id.0,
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
    query::api_key::update_api_key(self).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteApiKeys {
  #[instrument(
    "BatchDeleteApiKeys",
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
    query::api_key::batch_delete_api_keys(ids).await
  }
}
