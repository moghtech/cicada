use cicada_client::api::write::{
  BatchDeleteSigningKeys, UpdateSigningKey,
};
use cicada_client::entities::signing_key::SigningKeyId;
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs, in_request_order,
    owned_credential::{
      batch_delete_rule, check_owned_credential_update, update_gate,
    },
  },
  db::query,
};

// Managed like api keys: by the owner, by an admin when the owner
// is not one, and by an admin, see
// ensure_owned_credential_permission.

impl Resolve<WriteArgs> for UpdateSigningKey {
  #[instrument(
    "UpdateSigningKey",
    skip_all,
    fields(
      operator = %client,
      signing_key = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      enabled = self.enabled,
      cidr_whitelist = super::span::debug(&self.cidr_whitelist),
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = check_owned_credential_update(
      client,
      &self.id,
      self.name.as_deref(),
      &mut self.cidr_whitelist,
    )
    .await?;
    // Who may make the update, and what it grants, is decided again
    // on the locked rows.
    let whitelist = self.cidr_whitelist.clone();
    let gate = update_gate::<SigningKeyId>(
      args,
      access,
      self.enabled,
      whitelist.as_deref(),
    );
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
    // Keys the caller may not manage are left out of the batch
    // rather than failing it, decided on their owners as the delete
    // locks them, see [batch_delete_rule].
    let Some(permitted) =
      batch_delete_rule::<SigningKeyId>(client).await?
    else {
      return Ok(Vec::new());
    };
    let mut deleted =
      query::signing_key::batch_delete_signing_keys_checked(
        &self.ids, permitted,
      )
      .await?;
    in_request_order(&mut deleted, &self.ids, |key| &key.id);
    Ok(deleted)
  }
}
