//! User reads and lookups, the creates (the sign ups, the init
//! admin, CreateUser: every one through [user_insert]), and the
//! auth surface's own-profile edits.

use cicada_client::{
  api::write::CreateUser,
  entities::{
    external_login::ExternalLoginRecord,
    typeid::ResourceId as _,
    user::{UserEntity, UserId, UserListItem, UserSortBy},
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use uuid::Uuid;

use super::{
  dedupe,
  external_login::{ExternalLoginLink, lock_login_provider},
  guarded::SuperAdminGuard,
};
use crate::db::{
  pool,
  records::UserRecord,
  row::{external_login_record, user_list_item, user_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, conflict_on_unique_violation, id_uuid,
    maybe_id, parse_id, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for UserSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      UserSortBy::Username => SortKeys {
        keys: &["LOWER(username)", "username"],
        tiebreak: &[],
        natural_desc: false,
      },
      UserSortBy::Enabled => SortKeys {
        keys: &["enabled"],
        tiebreak: &["LOWER(username)", "username"],
        natural_desc: true,
      },
      UserSortBy::Admin => SortKeys {
        keys: &["admin"],
        tiebreak: &["LOWER(username)", "username"],
        natural_desc: true,
      },
      UserSortBy::SuperAdmin => SortKeys {
        keys: &["super_admin"],
        tiebreak: &["LOWER(username)", "username"],
        natural_desc: true,
      },
      UserSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      UserSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_users(
  terms: &[String],
  page: Page,
  sort: Sort<UserSortBy>,
) -> mogh_error::Result<Vec<UserListItem>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("username", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM users WHERE TRUE{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for Users")?
  .iter()
  .map(user_list_item)
  .collect()
}

pub async fn get_user_entity(
  user_id: String,
) -> mogh_error::Result<UserEntity> {
  user_entity(get_user(&user_id).await?).await
}

/// Find a user entity by id or username (API lookups only,
/// authentication must go through [get_user_entity]). A username
/// can spell another user's id: the id match wins, so the lookup
/// never resolves to the other user.
pub async fn find_user_entity(
  id_or_username: String,
) -> mogh_error::Result<UserEntity> {
  let user = sqlx::query(
    "SELECT * FROM users WHERE id = $1 OR username = $2
       ORDER BY (id = $1) IS TRUE DESC
       LIMIT 1",
  )
  .bind(maybe_id::<UserId>(&id_or_username))
  .bind(&id_or_username)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for user")?
  .as_ref()
  .map(user_record)
  .context("Failed to find User with given parameters.")
  .status_code(StatusCode::NOT_FOUND)??;
  user_entity(user).await
}

/// The api shape of a user row — no password hash, 2FA secret
/// or passkey config, only whether each is set — with the
/// external logins attached. Every user leaving the api goes
/// through here (or [deleted_user_entity]).
pub(crate) async fn user_entity(
  user: UserRecord,
) -> mogh_error::Result<UserEntity> {
  let external_logins =
    sqlx::query("SELECT * FROM external_logins WHERE user_id = $1")
      .bind(id_uuid(&user.id)?)
      .fetch_all(pool())
      .await
      .context("Failed to query database for external logins")?
      .iter()
      .map(external_login_record)
      .collect::<mogh_error::Result<Vec<ExternalLoginRecord>>>()?;
  Ok(entity(user, external_logins))
}

/// [user_entity] for a row already deleted: its external logins
/// cascaded away with it.
pub(crate) fn deleted_user_entity(user: UserRecord) -> UserEntity {
  entity(user, Vec::new())
}

/// The caller a request authenticated as, from its row alone: the
/// [UserEntity] without its external logins, which no permission
/// check reads, so authenticating a request costs one query, not
/// two. The one place the caller's own entity leaves the api
/// (`GET /user`) loads them ([get_user_entity]).
pub(crate) fn authenticated_user(user: UserRecord) -> UserEntity {
  entity(user, Vec::new())
}

fn entity(
  user: UserRecord,
  external_logins: Vec<ExternalLoginRecord>,
) -> UserEntity {
  UserEntity {
    id: user.id,
    username: user.username,
    avatar: user.avatar,
    enabled: user.enabled,
    password: !user.password.is_empty(),
    external_logins,
    passkey: user.passkey.is_some(),
    totp: user.totp_encryption_key.is_some(),
    groups: user.groups,
    external_skip_2fa: user.external_skip_2fa,
    admin: user.admin,
    super_admin: user.super_admin,
    cidr_whitelist: user.cidr_whitelist,
    workload: user.workload,
    created_at: user.created_at,
    updated_at: user.updated_at,
  }
}

pub async fn get_user(
  user_id: &str,
) -> mogh_error::Result<UserRecord> {
  sqlx::query("SELECT * FROM users WHERE id = $1")
    .bind(parse_id::<UserId>(user_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for user")?
    .as_ref()
    .map(user_record)
    .context("No user found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// Ends the user's login sessions issued until now: from the next
/// whole second (session jwts carry whole second `iat`s, a token of
/// this second may predate the change), but the one whose SHA-256
/// (hex) is `kept`, if any. NOT_FOUND for no such user.
pub async fn end_user_sessions(
  user_id: &str,
  kept: Option<String>,
) -> mogh_error::Result<()> {
  let valid_after = chrono::DateTime::from_timestamp(
    chrono::Utc::now().timestamp().saturating_add(1),
    0,
  )
  .context("The time is out of range")?;
  let updated = sqlx::query(
    "UPDATE users SET sessions_valid_after = $2, sessions_kept = $3 \
     WHERE id = $1",
  )
  .bind(parse_id::<UserId>(user_id)?)
  .bind(valid_after)
  .bind(kept.unwrap_or_default())
  .execute(pool())
  .await
  .context("Failed to end the user's sessions")?
  .rows_affected();
  if updated == 0 {
    return Err(
      anyhow!("No user found with given ID")
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  Ok(())
}

/// Counts the users who can sign in. The users of workload identity
/// rules are left out: a CI job exchanging a token on a fresh
/// instance (a trusted issuer from the Core config) must not take
/// the place of the first sign up, who becomes the super admin.
const COUNT_SIGN_IN_USERS: &str =
  "SELECT COUNT(*) FROM users WHERE workload_issuer IS NULL";

pub async fn no_users_exist() -> mogh_error::Result<bool> {
  let count: i64 = sqlx::query_scalar(COUNT_SIGN_IN_USERS)
    .fetch_one(pool())
    .await
    .context("Failed to query database for user")?;
  Ok(count == 0)
}

pub async fn find_user_with_username(
  username: String,
) -> mogh_error::Result<Option<UserRecord>> {
  sqlx::query("SELECT * FROM users WHERE username = $1")
    .bind(username)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for user")?
    .as_ref()
    .map(user_record)
    .transpose()
}

/// The registration insert behind the sign up flows of the auth
/// surface (local, and every external login provider), together
/// with the external login row when the flow has one. The groups
/// an external login maps onto the user belong in `body` as well
/// as on the link (see [sync_external_user]).
///
/// The first user of an instance becomes its super admin, which can race.
/// The insert therefore runs inside the [SuperAdminGuard]'s advisory lock
/// and counts the users again inside its transaction. `body` is handed that
/// authoritative answer, so the loser of the race is created as a
/// plain user, and only when the flow's registration is open: with
/// `registration_disabled` (the auth server let the sign up through
/// on its own pre-check that no users exist, which two simultaneous
/// first sign ups both pass) a sign up which is not the first is
/// refused (401 "User registration is disabled", as the auth server
/// refuses one when users exist), never created.
///
/// [sync_external_user]: super::external_login::sync_external_user
pub async fn sign_up_user(
  body: impl FnOnce(bool) -> CreateUser,
  external_login: Option<ExternalLoginLink>,
  registration_disabled: bool,
) -> mogh_error::Result<String> {
  let mut guard = SuperAdminGuard::begin().await?;
  if let Some(link) = &external_login {
    lock_login_provider(
      &mut guard.tx,
      &link.provider_id,
      link.stored_provider,
    )
    .await?;
  }
  let users: i64 = sqlx::query_scalar(COUNT_SIGN_IN_USERS)
    .fetch_one(&mut *guard.tx)
    .await
    .context("Failed to query database for user")?;
  if users != 0 && registration_disabled {
    return Err(
      anyhow!("User registration is disabled")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }
  let insert = user_insert(body(users == 0));
  // These run outside the /write dispatcher (the /auth surface),
  // so a signup race on the unique columns maps to 409 here.
  let user_row = insert
    .fetch_created(&mut *guard.tx)
    .await
    .context("Failed to create User on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))?;
  let user_id: Uuid = sqlx::Row::try_get(&user_row, "id")
    .context("Failed to read created user id")?;
  if let Some(link) = external_login {
    let mut insert = InsertBuilder::new("external_logins");
    insert
      .set("user_id", user_id)
      .set("provider_id", link.provider_id)
      .set("kind", link.kind.as_ref().to_string())
      .set("external_id", link.external_id)
      .set("groups", dedupe(link.report.groups.unwrap_or_default()))
      .set("admin", link.report.admin == Some(true));
    insert
      .fetch_created(&mut *guard.tx)
      .await
      .context("Failed to create ExternalLogin on database")
      .map_err(|e| conflict_on_unique_violation(e.into()))?;
  }
  // A sign up never stands a super admin down, so the guard's
  // check always passes here; it is taken for the lock.
  guard.commit().await?;
  Ok(UserId::from_u128(user_id.as_u128()).0)
}

/// The auth surface's own-profile edits, see [update_user_fields].
/// No `enabled` and no flags: those go through
/// [update_user_checked], under the [SuperAdminGuard].
///
/// [update_user_checked]: super::guarded::update_user_checked
#[derive(Default)]
pub struct UpdateUserFields {
  pub name: Option<String>,
  pub password: Option<String>,
  pub external_skip_2fa: Option<bool>,
}

pub async fn update_user_fields(
  id: String,
  body: UpdateUserFields,
) -> mogh_error::Result<UserRecord> {
  let mut update = UpdateBuilder::new("users");
  set_opt_fields!(update, body: {
    username => body.name,
    password,
    external_skip_2fa,
  });
  update
    .fetch_updated(parse_id::<UserId>(&id)?, pool())
    .await
    .context("Failed to update user")
    .map_err(|e| conflict_on_unique_violation(e.into()))?
    .as_ref()
    .map(user_record)
    .context("Failed to find user with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

/// The insert of a user from a [CreateUser] body (its password
/// already hashed), as every way of creating one runs it.
fn user_insert(body: CreateUser) -> InsertBuilder {
  let mut insert = InsertBuilder::new("users");
  set_fields!(insert, body: {
    username,
    avatar => body.avatar.unwrap_or_default(),
    enabled,
    password => body.password.unwrap_or_default(),
    groups => body.groups.unwrap_or_default(),
    admin => body.admin.unwrap_or_default(),
    super_admin => body.super_admin.unwrap_or_default(),
    cidr_whitelist => body.cidr_whitelist.unwrap_or_default(),
  });
  insert
}

/// Creates the first user of a new install from the config (the
/// init admin, see [crate::auth::init_admin]): an enabled super
/// admin with the username and the (hashed) password, inserted
/// only while no user who can sign in exists ([no_users_exist]:
/// workload users aside, as for a sign up). `None` when one does.
///
/// The check runs inside the insert's transaction, under
/// [SuperAdminGuard]'s lock like every sign up, so a sign up
/// racing Core's start never makes a second first user: whichever
/// the lock lets in first takes the flags, and the init admin is
/// then not created at all rather than created as a plain user.
pub async fn create_first_user(
  username: String,
  hashed_password: String,
) -> mogh_error::Result<Option<UserRecord>> {
  let mut guard = SuperAdminGuard::begin().await?;
  let users: i64 = sqlx::query_scalar(COUNT_SIGN_IN_USERS)
    .fetch_one(&mut *guard.tx)
    .await
    .context("Failed to query database for user")?;
  if users > 0 {
    // Nothing to commit: the transaction rolls back with the guard.
    return Ok(None);
  }
  let user = user_insert(CreateUser {
    username,
    password: Some(hashed_password),
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
  })
  .fetch_created(&mut *guard.tx)
  .await
  .context("Failed to create User on database")
  .map_err(|e| conflict_on_unique_violation(e.into()))
  .map(|row| user_record(&row))??;
  // Nothing stands a super admin down here: the guard is taken
  // for its lock.
  guard.commit().await?;
  Ok(Some(user))
}

pub async fn create_user(
  body: CreateUser,
) -> mogh_error::Result<UserRecord> {
  user_insert(body)
    .fetch_created(pool())
    .await
    .context("Failed to create User on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| user_record(&row))?
}
