//! What UpdateApiKey / UpdateSigningKey and their batch deletes
//! share: api keys and signing keys are credentials a user owns,
//! managed by the same rule.

use mogh_auth_server::AuthImpl as _;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

use crate::{
  auth::{
    CicadaAuthImpl, middleware::Client, normalize_opt_cidr_whitelist,
  },
  db::query::owned_credential::{OwnedCredentialId, find_owner_role},
};

/// Api keys and signing keys are managed by the user who owns them
/// or by an admin. The user's profile page has to be able to
/// rename, disable, restrict and delete the keys a user minted for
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
pub(crate) async fn ensure_owned_credential_permission<
  Id: OwnedCredentialId,
>(
  client: &Client,
  id: &Id,
  revoke: bool,
) -> mogh_error::Result<()> {
  let user = client.as_user()?;
  let owner = find_owner_role(id).await?;
  match owner {
    Some((owner, _)) if owner.0 == user.id.0 => Ok(()),
    Some((_, true)) if user.admin && !user.super_admin && !revoke => {
      Err(
        anyhow!(
          "Only a super admin can update a super admin's {}: it \
          can manage login providers and trusted issuers. Disabling \
          or deleting it stays any admin's",
          Id::LABEL
        )
        .status_code(StatusCode::FORBIDDEN),
      )
    }
    _ if user.admin => Ok(()),
    _ => Err(
      anyhow!("This {} belongs to another user", Id::LABEL)
        .status_code(StatusCode::FORBIDDEN),
    ),
  }
}

/// The checks of an update of an owned credential, before its
/// write: the caller's permission (see
/// [ensure_owned_credential_permission]), the create's name rule
/// (the auth server runs it on CreateApiKey / CreateSigningKey):
/// not empty, at most 200 characters, no control characters, and
/// the whitelist normalized. A taken name is the unique index's
/// 409.
pub(crate) async fn check_owned_credential_update<
  Id: OwnedCredentialId,
>(
  client: &Client,
  id: &Id,
  name: Option<&str>,
  enabled: Option<bool>,
  cidr_whitelist: &mut Option<Vec<String>>,
) -> mogh_error::Result<()> {
  // Only disabling revokes: a name or whitelist change alongside
  // it is an update like any other.
  let revoke = enabled == Some(false)
    && name.is_none()
    && cidr_whitelist.is_none();
  ensure_owned_credential_permission(client, id, revoke).await?;
  if let Some(name) = name {
    CicadaAuthImpl.validate_api_key_name(name)?;
  }
  *cidr_whitelist =
    normalize_opt_cidr_whitelist(cidr_whitelist.take())?;
  Ok(())
}
