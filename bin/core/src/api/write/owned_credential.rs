//! What UpdateApiKey / UpdateSigningKey and their batch deletes
//! share: api keys and signing keys are credentials a user owns,
//! managed by the same rule.

use cicada_client::entities::user::UserId;
use mogh_auth_server::AuthImpl as _;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

use crate::{
  api::write::{WriteArgs, whitelist_widened},
  auth::{
    CicadaAuthImpl, middleware::Client, normalize_opt_cidr_whitelist,
  },
  db::{
    query::owned_credential::{
      CredentialAccess, OwnedCredentialId, find_owner_role,
      find_owner_roles,
    },
    sql::id_uuid,
  },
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
  client.as_user()?;
  let owner = find_owner_role(id).await?;
  owned_credential_rule::<Id>(client, owner.as_ref(), revoke)
}

/// The ids of a batch delete (a revoke) the caller may manage, in
/// request order, by [ensure_owned_credential_permission]'s rule:
/// the owners of the whole batch resolved in one query, the ids the
/// caller may not manage dropped (the batch rule: only permission
/// failures are skipped), a malformed id refused (400) as the
/// single request would. A client that is not a user manages none.
pub(crate) async fn permitted_owned_credentials<
  Id: OwnedCredentialId,
>(
  client: &Client,
  ids: Vec<Id>,
) -> mogh_error::Result<Vec<Id>> {
  if client.as_user().is_err() {
    return Ok(Vec::new());
  }
  let owners = find_owner_roles(&ids).await?;
  let mut permitted = Vec::with_capacity(ids.len());
  for id in ids {
    let owner = owners.get(&id_uuid(&id)?);
    match owned_credential_rule::<Id>(client, owner, true) {
      Ok(()) => permitted.push(id),
      Err(e) if e.status == StatusCode::FORBIDDEN => {}
      Err(e) => return Err(e),
    }
  }
  Ok(permitted)
}

/// [ensure_owned_credential_permission]'s rule on the credential's
/// owner and whether the owner is a super admin (None: no such
/// credential).
fn owned_credential_rule<Id: OwnedCredentialId>(
  client: &Client,
  owner: Option<&(UserId, bool)>,
  revoke: bool,
) -> mogh_error::Result<()> {
  let user = client.as_user()?;
  match owner {
    Some((owner, _)) if owner.0 == user.id.0 => Ok(()),
    Some((_, true))
      if user.admin && !client.is_super_admin_user() && !revoke =>
    {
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

/// The recent login rule of an update of an owned credential (D16),
/// for the update to run on the credential's access as it locks the
/// row ([query::api_key::update_api_key_checked] /
/// [query::signing_key::update_signing_key_checked]): an update
/// widening what the key lets in (`enabled: true` on a disabled
/// key, a whitelist letting in a network the stored one does not,
/// see [whitelist_widened]) needs, from a session, a login within
/// the reauthentication window, as the auth management api asks of
/// a new key; from the key itself, or another api key or signing
/// key, it does not (no login: what an automation credential may do
/// is unchanged). Narrowing (disabling, a stricter whitelist) never
/// asks.
///
/// [query::api_key::update_api_key_checked]: crate::db::query::api_key::update_api_key_checked
/// [query::signing_key::update_signing_key_checked]: crate::db::query::signing_key::update_signing_key_checked
pub(crate) fn widening_gate<'a>(
  args: &'a WriteArgs,
  enabled: Option<bool>,
  cidr_whitelist: Option<&'a [String]>,
) -> impl FnOnce(&CredentialAccess) -> mogh_error::Result<()> + 'a {
  move |stored| {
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
