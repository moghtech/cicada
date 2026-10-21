use cicada_client::api::write::{BatchDeleteApiKeys, UpdateApiKey};
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs, in_request_order,
    owned_credential::{
      check_owned_credential_update, permitted_owned_credentials,
      widening_gate,
    },
  },
  db::query,
};

// Managed by the owner, by an admin when the owner is not one, and
// by a super admin, see ensure_owned_credential_permission.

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
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    check_owned_credential_update(
      client,
      &self.id,
      self.name.as_deref(),
      &mut self.cidr_whitelist,
    )
    .await?;
    // What the update grants is decided on the locked row.
    let whitelist = self.cidr_whitelist.clone();
    let gate =
      widening_gate(args, self.enabled, whitelist.as_deref());
    query::api_key::update_api_key_checked(self, gate).await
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
    // rather than failing it, see [permitted_owned_credentials].
    let ids = permitted_owned_credentials(client, self.ids).await?;
    let mut deleted =
      query::api_key::batch_delete_api_keys(ids.clone()).await?;
    in_request_order(&mut deleted, &ids, |key| &key.id);
    Ok(deleted)
  }
}
