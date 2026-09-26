use cicada_client::{
  api::write::{BatchDeleteSigningKeys, UpdateSigningKey},
  entities::signing_key::SigningKeyId,
};
use mogh_auth_server::AuthImpl as _;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::{
    CicadaAuthImpl, middleware::Client, normalize_cidr_whitelist,
  },
  db::query,
  permission::filter_permitted,
};

/// Signing keys are managed like api keys: by the user who owns
/// them or by an admin. The user's profile page has to be able to
/// rename, disable, restrict and delete the keys a user created for
/// themselves, while admins can manage every key on the instance.
///
/// Except a super admin's keys: they are what manages the login
/// providers and trusted issuers over `/auth/manage` (Terraform),
/// so only a super admin may change one, like any edit of a super
/// admin is a super admin's (UpdateUser). A plain admin may still
/// `revoke` one (disable or delete it): taking a credential away
/// never grants anything.
///
/// A key the caller does not own is FORBIDDEN whether it exists or
/// not. A 404 would tell a user which of another user's key ids
/// are real. Devices and onboarding keys are not users at all
/// ([Client::as_user] refuses them first).
async fn ensure_signing_key_permission(
  client: &Client,
  id: &SigningKeyId,
  revoke: bool,
) -> mogh_error::Result<()> {
  let user = client.as_user()?;
  let owner =
    query::signing_key::find_signing_key_owner_role(id).await?;
  match owner {
    Some((owner, _)) if owner.0 == user.id.0 => Ok(()),
    Some((_, true)) if user.admin && !user.super_admin && !revoke => {
      Err(
        anyhow!(
          "Only a super admin can update a super admin's signing key: it \
          can manage login providers and trusted issuers. Disabling \
          or deleting it stays any admin's"
        )
        .status_code(StatusCode::FORBIDDEN),
      )
    }
    _ if user.admin => Ok(()),
    _ => Err(
      anyhow!("This signing key belongs to another user")
        .status_code(StatusCode::FORBIDDEN),
    ),
  }
}

//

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
    // Only disabling revokes: a name or whitelist change alongside
    // it is an update like any other.
    let revoke = self.enabled == Some(false)
      && self.name.is_none()
      && self.cidr_whitelist.is_none();
    ensure_signing_key_permission(client, &self.id, revoke).await?;
    // The create's rule (the auth server runs it on CreateSigningKey):
    // not empty, at most 200 characters, no control characters. A
    // taken name is the unique index's 409.
    if let Some(name) = &self.name {
      CicadaAuthImpl.validate_api_key_name(name)?;
    }
    if let Some(cidr_whitelist) = self.cidr_whitelist.take() {
      self.cidr_whitelist =
        Some(normalize_cidr_whitelist(cidr_whitelist)?);
    }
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
      ensure_signing_key_permission(client, &id, true).await?;
      Ok(id)
    })
    .await?;
    query::signing_key::batch_delete_signing_keys(ids).await
  }
}
