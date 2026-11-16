//! What UpdateApiKey / UpdateSigningKey and their batch deletes
//! share: api keys and signing keys are credentials a user owns,
//! managed by the same rule.

use cicada_client::entities::capability::Capability;
use mogh_auth_server::{
  AuthImpl as _, request_ip::cidr::whitelist_widened,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

use crate::{
  api::write::WriteArgs,
  auth::{
    CicadaAuthImpl, middleware::Client, normalize_opt_cidr_whitelist,
  },
  db::query::owned_credential::{
    CredentialAccess, OwnedCredentialId, Owner, find_owner_role,
  },
  permission::Access,
};

/// Api keys and signing keys are managed by the user who owns them,
/// by a client holding `user:credential` on the owner (within its
/// managed groups) when the owner is not an admin, and by an
/// admin. The user's profile page has to be able to rename,
/// disable, restrict and delete the keys a user minted for
/// themselves.
///
/// An admin's keys are an admin's alone, disabling and deleting
/// included: no capability reaches an admin, like the admin flag
/// itself is an admin's (UpdateUser). An admin's keys also manage
/// the login providers and trusted issuers over `/auth/manage`
/// (Terraform).
///
/// A key the caller may not manage is FORBIDDEN whether it exists
/// or not. A 404 would tell a user which of another user's key ids
/// are real. Devices and onboarding keys are not users at all
/// ([Client::as_user] refuses them first).
///
/// The check before the write. The write checks again, with the
/// access returned, on the owner's row as it locked it
/// ([owned_credential_rule] on [CredentialAccess::owner]): an owner
/// promoted to admin (or regrouped out of the caller's reach) while
/// the request ran is not one the caller manages any more. The
/// caller's own key, and an admin, need no grants resolved: the
/// rule passes them before it looks at the grants, so an access
/// granting nothing stands in (a key's owner never changes).
pub(crate) async fn ensure_owned_credential_permission<
  Id: OwnedCredentialId,
>(
  client: &Client,
  id: &Id,
) -> mogh_error::Result<Access> {
  let user = client.as_user()?;
  let owner = find_owner_role(id).await?;
  if owner.as_ref().is_some_and(|owner| owner.id.0 == user.id.0)
    || client.is_admin_user()
  {
    return Ok(Access::Granted(Default::default()));
  }
  let access = Access::of(client).await?;
  owned_credential_rule::<Id>(client, &access, owner.as_ref())?;
  Ok(access)
}

/// The rule of a batch delete (a revoke) of owned credentials:
/// [ensure_owned_credential_permission]'s, for the delete to apply
/// to each credential's owner as it locked the owner's row (see
/// [batch_delete_permitted]). `Ok(false)` for a credential the
/// caller may not manage, left alone (the batch rule: only
/// permission failures are skipped). None for a client that is not
/// a user, which manages none.
///
/// [batch_delete_permitted]: crate::db::query::owned_credential::batch_delete_permitted
pub(crate) async fn batch_delete_rule<Id: OwnedCredentialId>(
  client: &Client,
) -> mogh_error::Result<
  Option<impl Fn(&Owner) -> mogh_error::Result<bool> + '_>,
> {
  if client.as_user().is_err() {
    return Ok(None);
  }
  // The rule passes an admin before it looks at the grants.
  let access = if client.is_admin_user() {
    Access::Granted(Default::default())
  } else {
    Access::of(client).await?
  };
  Ok(Some(move |owner: &Owner| {
    match owned_credential_rule::<Id>(client, &access, Some(owner)) {
      Ok(()) => Ok(true),
      Err(e) if e.status == StatusCode::FORBIDDEN => Ok(false),
      Err(e) => Err(e),
    }
  }))
}

/// [ensure_owned_credential_permission]'s rule on the credential's
/// owner (None: no such credential).
fn owned_credential_rule<Id: OwnedCredentialId>(
  client: &Client,
  access: &Access,
  owner: Option<&Owner>,
) -> mogh_error::Result<()> {
  let user = client.as_user()?;
  match owner {
    Some(owner) if owner.id.0 == user.id.0 => Ok(()),
    _ if client.is_admin_user() => Ok(()),
    Some(owner)
      if owner.admin && access.holds(Capability::UserCredential) =>
    {
      Err(
        anyhow!(
          "Only an admin can manage another admin's {}. Others \
          manage their own keys and those of users without admin",
          Id::LABEL
        )
        .status_code(StatusCode::FORBIDDEN),
      )
    }
    Some(owner)
      if !owner.admin
        && access
          .reaches(Capability::UserCredential, &owner.groups) =>
    {
      Ok(())
    }
    _ => Err(
      anyhow!("This {} belongs to another user", Id::LABEL)
        .status_code(StatusCode::FORBIDDEN),
    ),
  }
}

/// The checks of an update of an owned credential, before its
/// write: the caller's permission (see
/// [ensure_owned_credential_permission], whose access the write's
/// own check takes, see [update_gate]), the create's name rule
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
  cidr_whitelist: &mut Option<Vec<String>>,
) -> mogh_error::Result<Access> {
  let access = ensure_owned_credential_permission(client, id).await?;
  if let Some(name) = name {
    CicadaAuthImpl.validate_api_key_name(name)?;
  }
  *cidr_whitelist =
    normalize_opt_cidr_whitelist(cidr_whitelist.take())?;
  Ok(access)
}

/// The check an update of an owned credential runs on the
/// credential's access and owner as it locks their rows
/// ([query::api_key::update_api_key_checked] /
/// [query::signing_key::update_signing_key_checked]):
///
/// - The owner rule again ([owned_credential_rule]), with the
///   `access` [check_owned_credential_update] returned, on the
///   owner as of the write: an owner promoted to admin, or regrouped
///   out of the caller's reach, since the check before the write is
///   one the caller manages no more (403).
/// - The recent login rule (D16): an update widening what the key
///   lets in (`enabled: true` on a disabled key, a whitelist
///   letting in a network the stored one does not, see
///   [whitelist_widened]) needs, from a session, a login within the
///   reauthentication window, as the auth management api asks of a
///   new key; from the key itself, or another api key or signing
///   key, it does not (no login: what an automation credential may
///   do is unchanged). Narrowing (disabling, a stricter whitelist)
///   never asks.
///
/// [query::api_key::update_api_key_checked]: crate::db::query::api_key::update_api_key_checked
/// [query::signing_key::update_signing_key_checked]: crate::db::query::signing_key::update_signing_key_checked
pub(crate) fn update_gate<'a, Id: OwnedCredentialId>(
  args: &'a WriteArgs,
  access: Access,
  enabled: Option<bool>,
  cidr_whitelist: Option<&'a [String]>,
) -> impl FnOnce(&CredentialAccess) -> mogh_error::Result<()> + 'a {
  move |stored| {
    owned_credential_rule::<Id>(
      &args.client,
      &access,
      Some(&stored.owner),
    )?;
    let widens = (enabled == Some(true) && !stored.enabled)
      || cidr_whitelist.is_some_and(|new| {
        whitelist_widened(&stored.cidr_whitelist, new)
      });
    if widens {
      args.require_recent_login()?;
    }
    Ok(())
  }
}
