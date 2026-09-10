use cicada_client::{
  api::write::{BatchDeleteApiKeys, UpdateApiKey},
  entities::api_key::ApiKeyId,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::{middleware::Client, normalize_cidr_whitelist},
  db::query,
  permission::filter_permitted,
};

/// Api keys are managed by the user who owns them or by an admin.
/// The user's profile page has to be able to rename, disable, restrict
/// and delete the keys a user minted for themselves, while admins can
/// manage every key on the instance.
///
/// A key the caller does not own is FORBIDDEN whether it exists or
/// not. A 404 would tell a user which of another user's key ids
/// are real. Devices and onboarding keys are not users at all
/// ([Client::as_user] refuses them first).
async fn ensure_api_key_permission(
  client: &Client,
  id: &ApiKeyId,
) -> mogh_error::Result<()> {
  let user = client.as_user()?;
  if user.admin {
    return Ok(());
  }
  let owner = query::api_key::find_api_key_owner(id).await?;
  if owner.is_some_and(|owner| owner.0 == user.id.0) {
    Ok(())
  } else {
    Err(
      anyhow!("This api key belongs to another user")
        .status_code(StatusCode::FORBIDDEN),
    )
  }
}

//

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
    ensure_api_key_permission(client, &self.id).await?;
    if let Some(cidr_whitelist) = self.cidr_whitelist.take() {
      self.cidr_whitelist =
        Some(normalize_cidr_whitelist(cidr_whitelist)?);
    }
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
      ensure_api_key_permission(client, &id).await?;
      Ok(id)
    })
    .await?;
    query::api_key::batch_delete_api_keys(ids).await
  }
}
