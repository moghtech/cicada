use cicada_client::api::write::{
  BatchDeleteSigningKeys, UpdateSigningKey,
};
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

// Managed like api keys: by the owner, by an admin when the owner
// is not one, and by a super admin, see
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
    query::signing_key::update_signing_key_checked(self, gate).await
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
    // rather than failing it, see [permitted_owned_credentials].
    let ids = permitted_owned_credentials(client, self.ids).await?;
    let mut deleted =
      query::signing_key::batch_delete_signing_keys(ids.clone())
        .await?;
    in_request_order(&mut deleted, &ids, |key| &key.id);
    Ok(deleted)
  }
}
