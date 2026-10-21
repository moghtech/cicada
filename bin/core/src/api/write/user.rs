use cicada_client::{
  api::write::{
    BatchDeleteUsers, CreateUser, DeleteUser, EndUserSessions,
    UpdateUser,
  },
  entities::NoData,
};
use mogh_auth_server::{AuthImpl, middleware::check_cidr_whitelist};
use mogh_encryption::Zeroizing;
use mogh_error::{AddStatusCodeError, StatusCode, anyhow::anyhow};
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs, in_request_order, same_id, whitelist_widened,
  },
  auth::{
    CicadaAuthImpl, middleware::Client, normalize_opt_cidr_whitelist,
  },
  db::{query, records::UserRecord},
  names::normalize_groups,
};

/// Whether the user is an admin, a super admin counting as one.
/// Admins manage the users without admin; any other admin is a
/// super admin's to manage.
fn is_admin(user: &UserRecord) -> bool {
  user.admin || user.super_admin
}

/// Only a super admin may delete an admin, a super admin included
/// (as only a super admin may grant or revoke the flags): FORBIDDEN
/// otherwise.
fn ensure_deletable(
  client: &Client,
  target: &UserRecord,
) -> mogh_error::Result<()> {
  if is_admin(target) && !client.is_super_admin_user() {
    return Err(
      anyhow!("Only a super admin can delete an admin")
        .status_code(StatusCode::FORBIDDEN),
    );
  }
  Ok(())
}

/// The rules of an update that depend on the target's row. They
/// run on the row read up front (the early refusal), and again on
/// the row the update locks under the super admin guard
/// ([query::user::update_user_checked]): a target promoted in
/// between must not let a plain admin's edit through.
/// `rule_fields`: the update sets `enabled`, `groups`, `admin` or
/// `super_admin`.
fn ensure_may_update_target(
  client: &Client,
  rule_fields: bool,
  target: &UserRecord,
) -> mogh_error::Result<()> {
  let caller = client.as_user()?;
  // Any edit of another admin, a super admin included, is the super
  // admin's privilege: admins manage the users without admin.
  // Disabling (or renaming / regrouping) an admin would otherwise
  // be a lockout by the back door. The last super admin can only be
  // demoted or disabled by another super admin, and never by
  // themselves (self edits strip the flags).
  if !same_id(&target.id, &caller.id)
    && !client.is_super_admin_user()
    && is_admin(target)
  {
    return Err(
      anyhow!("Only a super admin can update another admin")
        .status_code(StatusCode::FORBIDDEN),
    );
  }
  // What a workload user can do is defined by its rule alone,
  // applied again on every token exchange and whenever the rule
  // is saved: an edit here would silently last until the next
  // one. That includes `enabled`, the state of the rule and its
  // issuer (disable the rule to stop its workloads): a user
  // disabled here would be enabled again by the next save of any
  // rule of its issuer. The super admin flag is never a
  // workload's. Renaming it and its ip whitelist stay the
  // admin's.
  if target.workload.is_some() && rule_fields {
    return Err(
      anyhow!(
        "The groups, admin flag and enabled state of a workload \
        user are set by its trusted issuer rule"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Granting the admin / super admin flags is the super admin's
/// privilege, on creation as on update: FORBIDDEN otherwise.
fn ensure_can_grant_flags(
  client: &Client,
  admin: Option<bool>,
  super_admin: Option<bool>,
) -> mogh_error::Result<()> {
  if (admin == Some(true) || super_admin == Some(true))
    && !client.is_super_admin_user()
  {
    return Err(
      anyhow!(
        "Only a super admin can grant the admin or super admin flags"
      )
      .status_code(StatusCode::FORBIDDEN),
    );
  }
  Ok(())
}

impl Resolve<WriteArgs> for CreateUser {
  #[instrument(
    "CreateUser",
    skip_all,
    fields(
      operator = %client,
      username = self.username,
      enabled = self.enabled,
      groups = ?self.groups,
      admin = self.admin,
      super_admin = self.super_admin,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // A password is a credential.
    if self.password.is_some() {
      client.can_mint_credentials()?;
    }
    // Otherwise a plain admin mints a super admin and acts
    // through it.
    ensure_can_grant_flags(client, self.admin, self.super_admin)?;
    // An admin outlives the session creating it: from a session, a
    // recent login (D16).
    if self.admin == Some(true) || self.super_admin == Some(true) {
      args.require_recent_login()?;
    }

    // The rules of a sign up's name, the app's own for new names
    // included (the auth server leaves them to the app where an
    // admin names a user).
    CicadaAuthImpl.validate_username(&self.username)?;
    CicadaAuthImpl.validate_new_username(&self.username)?;
    self.groups = self.groups.take().map(normalize_groups);
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;

    // Without a password (the empty hash: no password login) the
    // user cannot log in at all: no request sets another user's
    // password, and an external login only reaches a user it is
    // linked to, a link only the logged in user makes. An SSO login
    // under the same name signs up a user of its own.
    // The plaintext is wiped once hashed. Hashed as the auth server
    // hashes a sign up's: off the async runtime (a bcrypt takes tens
    // to hundreds of milliseconds, which on a worker would stall the
    // device websockets scheduled on it), within the budget logins
    // share (one hash per available core).
    self.password = match self
      .password
      .take()
      .map(Zeroizing::new)
      .filter(|password| !password.is_empty())
    {
      Some(password) => {
        CicadaAuthImpl.validate_password(&password)?;
        Some(
          mogh_auth_server::hash_password(
            &password,
            CicadaAuthImpl.local_auth_bcrypt_cost(),
          )
          .await?,
        )
      }
      None => None,
    };

    let user = query::user::create_user(self).await?;
    query::user::user_entity(user).await
  }
}

//

impl Resolve<WriteArgs> for UpdateUser {
  #[instrument(
    "UpdateUser",
    skip_all,
    fields(
      operator = %client,
      user = self.id.0,
      username = self.username,
      enabled = self.enabled,
      groups = ?self.groups,
      admin = self.admin,
      super_admin = self.super_admin,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // A rename follows CreateUser's rule, as the auth surface's
    // own rename does.
    if let Some(username) = &self.username {
      CicadaAuthImpl.validate_username(username)?;
      CicadaAuthImpl.validate_new_username(username)?;
    }
    self.groups = self.groups.take().map(normalize_groups);
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    let caller = client.as_user()?;
    let target = query::user::get_user(&self.id.0).await?;
    if same_id(&self.id, &caller.id) {
      // Users cannot disable themselves or change their own admin
      // / super admin flags: silently dropped, the rest applies.
      self.enabled = None;
      self.admin = None;
      self.super_admin = None;
      // ...nor whitelist themselves out: the request would be the
      // last one to get through (no self-lockout, like the flags,
      // but refused rather than dropped, since a partial list is
      // not what was asked for).
      if let Some(cidr_whitelist) = &self.cidr_whitelist
        && check_cidr_whitelist(*ip, cidr_whitelist).is_err()
      {
        return Err(
          anyhow!(
            "The whitelist does not include your current ip \
            ({ip}): refusing to lock you out"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    } else if !client.is_super_admin_user()
      && (self.admin.is_some() || self.super_admin.is_some())
    {
      // Granting and revoking another user's admin / super admin
      // flags is the super admin's privilege (and so is any edit
      // of another admin, see ensure_may_update_target).
      return Err(
        anyhow!(
          "Only a super admin can change another user's admin or \
          super admin flags"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
    let rule_fields = self.enabled.is_some()
      || self.groups.is_some()
      || self.admin.is_some()
      || self.super_admin.is_some();
    // What the update grants: from a session, widening the user's
    // reach needs a recent login (D16), decided on the stored user
    // (again on the row the update locks). Enabling a disabled user,
    // granting admin or super admin, letting a new network in: a
    // self update only has its whitelist left (the flags are
    // dropped above). Narrowing stays open.
    let (enables, grants_admin, grants_super_admin) = (
      self.enabled == Some(true),
      self.admin == Some(true),
      self.super_admin == Some(true),
    );
    let new_whitelist = self.cidr_whitelist.clone();
    let check = |target: &UserRecord| {
      ensure_may_update_target(client, rule_fields, target)?;
      let widens = (enables && !target.enabled)
        || (grants_admin && !target.admin)
        || (grants_super_admin && !target.super_admin)
        || new_whitelist.as_deref().is_some_and(|new| {
          whitelist_widened(&target.cidr_whitelist, new)
        });
      if widens {
        args.require_recent_login()?;
      }
      Ok(())
    };
    check(&target)?;
    let user = query::user::update_user_checked(self, check).await?;
    query::user::user_entity(user).await
  }
}

//

impl Resolve<WriteArgs> for DeleteUser {
  #[instrument(
    "DeleteUser",
    skip_all,
    fields(
      operator = %client,
      user = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let caller = client.as_user()?;
    if same_id(&caller.id, &self.id) {
      return Err(
        anyhow!("User not allowed to delete self")
          .status_code(StatusCode::FORBIDDEN),
      );
    }
    // Checked on the row read now for the early refusal, and again
    // on the row the delete locks (see ensure_may_update_target).
    let check =
      |target: &UserRecord| ensure_deletable(client, target);
    check(&query::user::get_user(&self.id.0).await?)?;
    let user =
      query::user::delete_user_checked(self.id, check).await?;
    Ok(query::user::deleted_user_entity(user))
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteUsers {
  #[instrument(
    "BatchDeleteUsers",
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
    client.admin_only()?;
    let caller = client.as_user()?;
    // Ensure user doesn't delete self
    let ids = self
      .ids
      .into_iter()
      .filter(|id| !same_id(id, &caller.id))
      .collect::<Vec<_>>();
    // Like the other batch deletes, ids the caller cannot delete —
    // admins, for a caller who is not a super admin — are filtered
    // out rather than refusing the batch, by the delete itself on
    // the rows it finds under the super admin guard (see
    // ensure_deletable). Ids matching no user stay ignored by the
    // delete.
    let users = query::user::batch_delete_users(
      ids.clone(),
      !client.is_super_admin_user(),
    )
    .await?;
    let mut users = users
      .into_iter()
      .map(query::user::deleted_user_entity)
      .collect::<Vec<_>>();
    in_request_order(&mut users, &ids, |user| &user.id);
    Ok(users)
  }
}

//

impl Resolve<WriteArgs> for EndUserSessions {
  #[instrument(
    "EndUserSessions",
    skip_all,
    fields(
      operator = %client,
      user = self.id.as_ref().map(|id| id.0.as_str()),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let caller = client.as_user()?;
    let target = match self.id {
      None => caller.id.clone(),
      Some(id) if same_id(&id, &caller.id) => caller.id.clone(),
      Some(id) => {
        client.admin_only().map_err(|_| {
          anyhow!("Only an admin can end another user's sessions")
            .status_code(StatusCode::FORBIDDEN)
        })?;
        let target = query::user::get_user(&id.0).await?;
        if is_admin(&target) && !client.is_super_admin_user() {
          return Err(
            anyhow!(
              "Only a super admin can end another admin's sessions"
            )
            .status_code(StatusCode::FORBIDDEN),
          );
        }
        target.id
      }
    };
    query::user::end_user_sessions(&target.0, None).await?;
    Ok(NoData {})
  }
}
