use cicada_client::{
  api::write::{
    AssignUserGroups, BatchDeleteUsers, CreateUser, DeleteUser,
    EndUserSessions, UpdateUser,
  },
  entities::{NoData, capability::Capability, user::UserMembership},
};
use mogh_auth_server::{
  AuthImpl, middleware::check_cidr_whitelist,
  request_ip::cidr::whitelist_widened,
};
use mogh_encryption::Zeroizing;
use mogh_error::{AddStatusCodeError, StatusCode, anyhow::anyhow};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order, same_id},
  auth::{
    CicadaAuthImpl, middleware::Client, normalize_opt_cidr_whitelist,
  },
  db::{query, records::UserRecord},
  names::principal_groups,
  permission::{Access, ensure_may_assign_groups, reaches_group},
};

/// The 409 of a principal whose groups changed between the check of
/// a group assignment and the write's lock on its row: the
/// assignment was checked against groups it no longer holds.
pub(super) fn groups_changed() -> mogh_error::Error {
  anyhow!("The groups changed concurrently, try again")
    .status_code(StatusCode::CONFLICT)
}

/// Only an admin may delete an admin (as only an admin may grant or
/// revoke the flag): the identity capabilities never reach one.
/// FORBIDDEN otherwise.
fn ensure_deletable(
  client: &Client,
  target: &UserRecord,
) -> mogh_error::Result<()> {
  if target.admin && !client.is_admin_user() {
    return Err(
      anyhow!("Only an admin can delete an admin")
        .status_code(StatusCode::FORBIDDEN),
    );
  }
  Ok(())
}

/// The rules of an update that depend on the target's row. They
/// run on the row read up front (the early refusal), and again on
/// the row the update locks under the admin guard
/// ([query::user::update_user_checked]): a target promoted in
/// between must not let a non-admin's edit through.
/// `rule_fields`: the update sets `enabled`, `groups` or `admin`.
fn ensure_may_update_target(
  client: &Client,
  rule_fields: bool,
  target: &UserRecord,
) -> mogh_error::Result<()> {
  let caller = client.as_user()?;
  // Any edit of an admin is an admin's privilege: the identity
  // capabilities manage the users without admin. Disabling (or
  // renaming / regrouping) an admin would otherwise be a lockout by
  // the back door. The last admin can only be demoted or disabled
  // by another admin, and never by themselves (self edits strip the
  // flag).
  if !same_id(&target.id, &caller.id)
    && !client.is_admin_user()
    && target.admin
  {
    return Err(
      anyhow!("Only an admin can update another admin")
        .status_code(StatusCode::FORBIDDEN),
    );
  }
  // What a workload user can do is defined by its rule alone,
  // applied again on every token exchange and whenever the rule
  // is saved: an edit here would silently last until the next
  // one. That includes `enabled`, the state of the rule and its
  // issuer (disable the rule to stop its workloads): a user
  // disabled here would be enabled again by the next save of any
  // rule of its issuer. The admin flag is never a workload's (by
  // CHECK). Renaming it and its ip whitelist stay editable.
  if target.workload.is_some() && rule_fields {
    return Err(
      anyhow!(
        "The groups and enabled state of a workload user are set \
        by its trusted issuer rule, and it is never an admin"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Granting the admin flag is an admin's privilege, on creation as
/// on update: FORBIDDEN otherwise.
fn ensure_can_grant_admin(
  client: &Client,
  admin: Option<bool>,
) -> mogh_error::Result<()> {
  if admin == Some(true) && !client.is_admin_user() {
    return Err(
      anyhow!("Only an admin can grant the admin flag")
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
      username = super::span::text(&self.username),
      enabled = self.enabled,
      groups = super::span::debug(&self.groups),
      admin = self.admin,
      cidr_whitelist = super::span::debug(&self.cidr_whitelist),
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::UserCreate)?;
    // A password is a credential.
    if self.password.is_some() {
      client.can_mint_credentials()?;
    }
    // Otherwise a user manager mints an admin and acts through it.
    ensure_can_grant_admin(client, self.admin)?;
    // An admin outlives the session creating it: from a session, a
    // recent login (D16).
    if self.admin == Some(true) {
      args.require_recent_login()?;
    }

    // The rules of a sign up's name, the app's own for new names
    // included (the auth server leaves them to the app where an
    // admin names a user).
    CicadaAuthImpl.validate_username(&self.username)?;
    CicadaAuthImpl.validate_new_username(&self.username)?;
    self.groups = self
      .groups
      .take()
      .map(|groups| principal_groups("groups", groups))
      .transpose()?;
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    // Created within the caller's managed groups, granted nothing
    // the caller does not hold.
    let groups = self.groups.as_deref().unwrap_or_default();
    access.ensure_reaches(Capability::UserCreate, groups)?;
    ensure_may_assign_groups(&access, groups, true).await?;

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
      user = super::span::id(&self.id),
      username = super::span::opt_text(&self.username),
      enabled = self.enabled,
      groups = super::span::debug(&self.groups),
      admin = self.admin,
      cidr_whitelist = super::span::debug(&self.cidr_whitelist),
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::UserUpdate)?;
    // A rename follows CreateUser's rule, as the auth surface's
    // own rename does.
    if let Some(username) = &self.username {
      CicadaAuthImpl.validate_username(username)?;
      CicadaAuthImpl.validate_new_username(username)?;
    }
    self.groups = self
      .groups
      .take()
      .map(|groups| principal_groups("groups", groups))
      .transpose()?;
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    let caller = client.as_user()?;
    let target = query::user::get_user(&self.id.0).await?;
    if same_id(&self.id, &caller.id) {
      // Users cannot disable themselves or change their own admin
      // flag: silently dropped, the rest applies.
      self.enabled = None;
      self.admin = None;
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
    } else if !client.is_admin_user() && self.admin.is_some() {
      // Granting and revoking another user's admin flag is an
      // admin's privilege (and so is any edit of another admin, see
      // ensure_may_update_target).
      return Err(
        anyhow!("Only an admin can change another user's admin flag")
          .status_code(StatusCode::FORBIDDEN),
      );
    }
    let rule_fields = self.enabled.is_some()
      || self.groups.is_some()
      || self.admin.is_some();
    // What the update grants: from a session, widening the user's
    // reach needs a recent login (D16), decided on the stored user
    // (again on the row the update locks). Enabling a disabled user,
    // granting admin, letting a new network in: a self update only
    // has its whitelist left (the flag is dropped above). Narrowing
    // stays open.
    let (enables, grants_admin) =
      (self.enabled == Some(true), self.admin == Some(true));
    let new_whitelist = self.cidr_whitelist.clone();
    // The user is within the caller's managed groups, before and
    // after; the groups it gains grant nothing the caller does not
    // hold. Checked against the groups read now, which the locked
    // row must still hold (409 otherwise).
    let new_groups = self.groups.clone();
    if let Some(groups) = &new_groups {
      access.ensure_reaches(Capability::UserUpdate, groups)?;
    }
    let read_groups = target.groups.clone();
    let check = |target: &UserRecord| {
      access.ensure_reaches_target(
        Capability::UserUpdate,
        &target.groups,
      )?;
      if new_groups.is_some() && target.groups != read_groups {
        return Err(groups_changed());
      }
      ensure_may_update_target(client, rule_fields, target)?;
      let widens = (enables && !target.enabled)
        || (grants_admin && !target.admin)
        || new_whitelist.as_deref().is_some_and(|new| {
          whitelist_widened(&target.cidr_whitelist, new)
        });
      if widens {
        args.require_recent_login()?;
      }
      Ok(())
    };
    // The user reached first: the groups it gains are told from
    // the ones it is in, which a caller outside them is not to
    // learn through the subset rule's answer.
    check(&target)?;
    if let Some(groups) = &new_groups {
      let added = groups
        .iter()
        .filter(|group| !target.groups.contains(group))
        .cloned()
        .collect::<Vec<_>>();
      ensure_may_assign_groups(&access, &added, true).await?;
    }
    let user = query::user::update_user_checked(self, check).await?;
    query::user::user_entity(user).await
  }
}

//

/// `user:assign` reaches groups, not users: the caller's managed
/// groups are added to or removed from a user whatever else it
/// belongs to, and nothing else of the user changes. Each named
/// group must be managed, each gained group must grant nothing the
/// caller lacks (the subset rule), and an admin user or a workload
/// user is refused like any identity edit (ensure_may_update_target).
/// The groups are computed from the row read now and written under
/// the lock (409 when the row moved meanwhile, like UpdateUser).
impl Resolve<WriteArgs> for AssignUserGroups {
  #[instrument(
    "AssignUserGroups",
    skip_all,
    fields(
      operator = %client,
      user = super::span::text(&self.user),
      add = super::span::debug(&self.add),
      remove = super::span::debug(&self.remove),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::UserAssign)?;
    let add = principal_groups("add", self.add)?;
    let remove = principal_groups("remove", self.remove)?;
    if add.is_empty() && remove.is_empty() {
      return Err(
        anyhow!("Name a group to add or remove")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if let Some(group) =
      add.iter().find(|group| remove.contains(group))
    {
      return Err(
        anyhow!("The group '{group}' is both added and removed")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Every named group is one the caller manages: the refusal
    // comes before the lookup, so it tells nothing of the user.
    for group in add.iter().chain(&remove) {
      access.ensure_reaches(
        Capability::UserAssign,
        std::slice::from_ref(group),
      )?;
    }
    let found = query::user::find_user_entity(self.user).await?;
    let target = query::user::get_user(&found.id.0).await?;
    ensure_may_update_target(client, true, &target)?;
    let added = add
      .iter()
      .filter(|group| !target.groups.contains(group))
      .cloned()
      .collect::<Vec<_>>();
    ensure_may_assign_groups(&access, &added, true).await?;
    let groups = target
      .groups
      .iter()
      .filter(|group| !remove.contains(group))
      .cloned()
      .chain(added)
      .collect::<Vec<_>>();
    let read_groups = target.groups.clone();
    let check = |locked: &UserRecord| {
      if locked.groups != read_groups {
        return Err(groups_changed());
      }
      ensure_may_update_target(client, true, locked)
    };
    let user = query::user::update_user_checked(
      UpdateUser {
        id: target.id.clone(),
        username: None,
        enabled: None,
        groups: Some(groups),
        admin: None,
        cidr_whitelist: None,
      },
      check,
    )
    .await?;
    Ok(membership(&access, user))
  }
}

/// A user at the membership tier of `user:assign`: its groups among
/// the caller's managed ones, nothing else of the record.
fn membership(access: &Access, user: UserRecord) -> UserMembership {
  let managed = access.group_entries(Capability::UserAssign);
  UserMembership {
    groups: user
      .groups
      .into_iter()
      .filter(|group| {
        managed
          .as_ref()
          .is_none_or(|managed| reaches_group(managed, group))
      })
      .collect(),
    id: user.id,
    username: user.username,
    avatar: user.avatar,
    enabled: user.enabled,
  }
}

impl Resolve<WriteArgs> for DeleteUser {
  #[instrument(
    "DeleteUser",
    skip_all,
    fields(
      operator = %client,
      user = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::UserDelete)?;
    let caller = client.as_user()?;
    if same_id(&caller.id, &self.id) {
      return Err(
        anyhow!("User not allowed to delete self")
          .status_code(StatusCode::FORBIDDEN),
      );
    }
    // Checked on the row read now for the early refusal, and again
    // on the row the delete locks (see ensure_may_update_target).
    let check = |target: &UserRecord| {
      access.ensure_reaches_target(
        Capability::UserDelete,
        &target.groups,
      )?;
      ensure_deletable(client, target)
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
    let access = Access::of(client).await?;
    access.require(Capability::UserDelete)?;
    let caller = client.as_user()?;
    // Ensure user doesn't delete self
    let ids = self
      .ids
      .into_iter()
      .filter(|id| !same_id(id, &caller.id))
      .collect::<Vec<_>>();
    // Like the other batch deletes, ids the caller cannot delete —
    // admins, for a caller who is not one — are filtered out rather
    // than refusing the batch, by the delete itself on the rows it
    // finds under the admin guard (see ensure_deletable). Ids
    // matching no user stay ignored by the delete.
    // So are the users outside the caller's managed groups.
    let users = query::user::batch_delete_users(
      ids.clone(),
      !client.is_admin_user(),
      access.group_entries(Capability::UserDelete),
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
      user = super::span::opt_id(&self.id),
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
        let access = Access::of(client).await?;
        access.require(Capability::UserSession)?;
        let target = query::user::get_user(&id.0).await?;
        access.ensure_reaches_target(
          Capability::UserSession,
          &target.groups,
        )?;
        if target.admin && !client.is_admin_user() {
          return Err(
            anyhow!("Only an admin can end another admin's sessions")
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
