use cicada_client::{
  api::write::{
    BatchDeleteUsers, CreateUser, DeleteUser, UpdateUser,
  },
  entities::user::UserEntity,
};
use mogh_auth_server::{AuthImpl, middleware::check_cidr_whitelist};
use mogh_error::{AddStatusCodeError, StatusCode, anyhow::anyhow};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::{CicadaAuthImpl, normalize_opt_cidr_whitelist},
  db::{query, records::UserRecord},
  names::normalize_groups,
};

/// Only a super admin may delete a super admin (as only a super
/// admin may grant or revoke the flag): FORBIDDEN otherwise.
fn ensure_super_admin_deletable(
  caller: &UserEntity,
  target_super_admin: bool,
) -> mogh_error::Result<()> {
  if target_super_admin && !caller.super_admin {
    return Err(
      anyhow!("Only a super admin can delete a super admin")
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
  caller: &UserEntity,
  rule_fields: bool,
  target: &UserRecord,
) -> mogh_error::Result<()> {
  // Any edit of a super admin by another user is the super
  // admin's privilege: disabling (or renaming / regrouping) one
  // would otherwise be a lockout by the back door. The last super
  // admin can only be demoted or disabled by another super admin,
  // and never by themselves (self edits strip the flags).
  if target.id != caller.id
    && !caller.super_admin
    && target.super_admin
  {
    return Err(
      anyhow!("Only a super admin can update a super admin")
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
  caller: &UserEntity,
  admin: Option<bool>,
  super_admin: Option<bool>,
) -> mogh_error::Result<()> {
  if (admin == Some(true) || super_admin == Some(true))
    && !caller.super_admin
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
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // Otherwise a plain admin mints a super admin and acts
    // through it.
    ensure_can_grant_flags(
      client.as_user()?,
      self.admin,
      self.super_admin,
    )?;

    CicadaAuthImpl.validate_username(&self.username)?;
    self.groups = self.groups.take().map(normalize_groups);
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;

    // Without a password the user can only log in through an
    // external provider (the empty hash means password login is
    // not set up), until they set one from their profile.
    self.password = match self
      .password
      .take()
      .filter(|password| !password.is_empty())
    {
      Some(password) => {
        CicadaAuthImpl.validate_password(&password)?;
        Some(bcrypt::hash(
          password.as_bytes(),
          CicadaAuthImpl.local_auth_bcrypt_cost(),
        )?)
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
    WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // A rename follows CreateUser's rule, as the auth surface's
    // own rename does.
    if let Some(username) = &self.username {
      CicadaAuthImpl.validate_username(username)?;
    }
    self.groups = self.groups.take().map(normalize_groups);
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    let caller = client.as_user()?;
    let target = query::user::get_user(&self.id.0).await?;
    if self.id == caller.id {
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
    } else if !caller.super_admin
      && (self.admin.is_some() || self.super_admin.is_some())
    {
      // Granting and revoking another user's admin / super admin
      // flags is the super admin's privilege (and so is any edit
      // of a super admin, see ensure_may_update_target).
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
    let check = |target: &UserRecord| {
      ensure_may_update_target(caller, rule_fields, target)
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
    if caller.id == self.id {
      return Err(
        anyhow!("User not allowed to delete self")
          .status_code(StatusCode::FORBIDDEN),
      );
    }
    // Checked on the row read now for the early refusal, and again
    // on the row the delete locks (see ensure_may_update_target).
    let check = |target: &UserRecord| {
      ensure_super_admin_deletable(caller, target.super_admin)
    };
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
      .filter(|id| *id != caller.id)
      .collect::<Vec<_>>();
    // Like the other batch deletes, ids the caller cannot delete —
    // super admins, for a caller who is not one — are filtered out
    // rather than refusing the batch, by the delete itself on the
    // rows it finds under the super admin guard (see
    // ensure_super_admin_deletable). Ids matching no user stay
    // ignored by the delete.
    let users =
      query::user::batch_delete_users(ids, !caller.super_admin)
        .await?;
    Ok(
      users
        .into_iter()
        .map(query::user::deleted_user_entity)
        .collect(),
    )
  }
}
