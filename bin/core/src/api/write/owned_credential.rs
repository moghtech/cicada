//! What UpdateApiKey / UpdateSigningKey and their batch deletes
//! share: api keys and signing keys are credentials a user owns,
//! managed by the same rule.

use cicada_client::entities::capability::Capability;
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
      CredentialAccess, OwnedCredentialId, Owner, find_owner_role,
      find_owner_roles,
    },
    sql::id_uuid,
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
pub(crate) async fn ensure_owned_credential_permission<
  Id: OwnedCredentialId,
>(
  client: &Client,
  id: &Id,
) -> mogh_error::Result<()> {
  let user = client.as_user()?;
  let owner = find_owner_role(id).await?;
  // The caller's own key, and an admin, need no grants resolved.
  if owner.as_ref().is_some_and(|owner| owner.id.0 == user.id.0)
    || client.is_admin_user()
  {
    return Ok(());
  }
  let access = Access::of(client).await?;
  owned_credential_rule::<Id>(client, &access, owner.as_ref())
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
  let Ok(user) = client.as_user() else {
    return Ok(Vec::new());
  };
  let owners = find_owner_roles(&ids).await?;
  // Only another user's keys need the grants resolved: the rule
  // passes the caller's own and an admin's before it looks at them,
  // so an access granting nothing stands in.
  let others = !client.is_admin_user()
    && ids.iter().any(|id| {
      id_uuid(id)
        .ok()
        .and_then(|uuid| owners.get(&uuid))
        .is_none_or(|owner| owner.id.0 != user.id.0)
    });
  let access = if others {
    Access::of(client).await?
  } else {
    Access::Granted(Default::default())
  };
  let mut permitted = Vec::with_capacity(ids.len());
  for id in ids {
    let owner = owners.get(&id_uuid(&id)?);
    match owned_credential_rule::<Id>(client, &access, owner) {
      Ok(()) => permitted.push(id),
      Err(e) if e.status == StatusCode::FORBIDDEN => {}
      Err(e) => return Err(e),
    }
  }
  Ok(permitted)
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
  cidr_whitelist: &mut Option<Vec<String>>,
) -> mogh_error::Result<()> {
  ensure_owned_credential_permission(client, id).await?;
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
