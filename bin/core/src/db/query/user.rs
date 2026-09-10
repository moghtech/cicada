use cicada_client::{
  api::write::{CreateUser, UpdateUser},
  entities::{
    external_login::{ExternalLoginKind, ExternalLoginRecord},
    user::{
      UserEntity, UserId, UserListItem, UserRecord, UserSortBy,
    },
  },
};
use mogh_auth_client::passkey::Passkey;
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};

use crate::db::sql::{
  conflict_on_unique_violation, id_uuid, ids_uuid, maybe_id, parse_id,
};
use crate::db::{
  pool,
  row::{external_login_record, user_list_item, user_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};
use cicada_client::entities::typeid::ResourceId as _;
use uuid::Uuid;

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
/// authentication must go through [get_user_entity]).
pub async fn find_user_entity(
  id_or_username: String,
) -> mogh_error::Result<UserEntity> {
  let user =
    sqlx::query("SELECT * FROM users WHERE id = $1 OR username = $2")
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
    totp: !user.totp_secret.is_empty(),
    groups: user.groups,
    external_skip_2fa: user.external_skip_2fa,
    admin: user.admin,
    super_admin: user.super_admin,
    cidr_whitelist: user.cidr_whitelist,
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

/// The users among `ids` (unknown ids are simply absent), for the
/// batch delete's permission narrowing.
pub async fn list_users_by_ids(
  ids: &[UserId],
) -> mogh_error::Result<Vec<UserRecord>> {
  sqlx::query("SELECT * FROM users WHERE id = ANY($1)")
    .bind(ids_uuid(ids)?)
    .fetch_all(pool())
    .await
    .context("Failed to query database for users")?
    .iter()
    .map(user_record)
    .collect()
}

pub async fn no_users_exist() -> mogh_error::Result<bool> {
  let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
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

pub async fn find_user_with_external_login(
  kind: ExternalLoginKind,
  external_id: String,
) -> mogh_error::Result<Option<UserRecord>> {
  sqlx::query(
    "SELECT u.* FROM users u
     JOIN external_logins e ON e.user_id = u.id
     WHERE e.kind = $1 AND e.external_id = $2",
  )
  .bind(kind.as_ref())
  .bind(external_id)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for user")?
  .as_ref()
  .map(user_record)
  .transpose()
}

/// The registration insert behind all four sign up flows of the
/// auth surface (local, OIDC, GitHub, Google), together with the
/// external login row when the flow has one.
///
/// The first user of an instance becomes its super admin, which can race.
/// The insert therefore runs inside the [SuperAdminGuard]'s advisory lock
/// and counts the users again inside its transaction. `body` is handed that
/// authoritative answer, so the loser of the race is created as a
/// plain user.
pub async fn sign_up_user(
  body: impl FnOnce(bool) -> CreateUser,
  external_login: Option<(ExternalLoginKind, String)>,
) -> mogh_error::Result<String> {
  let mut guard = SuperAdminGuard::begin().await?;
  let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
    .fetch_one(&mut *guard.tx)
    .await
    .context("Failed to query database for user")?;
  let body = body(users == 0);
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
  // These run outside the /write dispatcher (the /auth surface),
  // so a signup race on the unique columns maps to 409 here.
  let user_row = insert
    .fetch_created(&mut *guard.tx)
    .await
    .context("Failed to create User on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))?;
  let user_id: Uuid = sqlx::Row::try_get(&user_row, "id")
    .context("Failed to read created user id")?;
  if let Some((kind, external_id)) = external_login {
    let mut insert = InsertBuilder::new("external_logins");
    insert
      .set("user_id", user_id)
      .set("kind", kind.as_ref().to_string())
      .set("external_id", external_id);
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

pub async fn link_external_login(
  user: UserId,
  kind: ExternalLoginKind,
  external_id: String,
) -> mogh_error::Result<ExternalLoginRecord> {
  let mut insert = InsertBuilder::new("external_logins");
  insert
    .set("user_id", id_uuid(&user)?)
    .set("kind", kind.as_ref().to_string())
    .set("external_id", external_id);
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create external login")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| external_login_record(&row))?
}

pub async fn unlink_external_login(
  user_id: String,
  kind: ExternalLoginKind,
) -> mogh_error::Result<ExternalLoginRecord> {
  sqlx::query(
    "DELETE FROM external_logins
     WHERE user_id = $1 AND kind = $2
     RETURNING *",
  )
  .bind(parse_id::<UserId>(&user_id)?)
  .bind(kind.as_ref())
  .fetch_optional(pool())
  .await
  .context("Failed to delete external login")?
  .as_ref()
  .map(external_login_record)
  .context("Missing external login deletion response.")
  .status_code(StatusCode::NOT_FOUND)?
}

#[derive(Default)]
pub struct UpdateUserFields {
  pub name: Option<String>,
  pub enabled: Option<bool>,
  pub password: Option<String>,
  pub totp_secret: Option<String>,
  pub external_skip_2fa: Option<bool>,
}

pub async fn update_user_fields(
  id: String,
  body: UpdateUserFields,
) -> mogh_error::Result<UserRecord> {
  let mut update = UpdateBuilder::new("users");
  set_opt_fields!(update, body: {
    username => body.name,
    enabled,
    password,
    totp_secret,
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

pub async fn update_user_passkey(
  id: String,
  passkey: Option<Passkey>,
) -> mogh_error::Result<UserRecord> {
  let passkey: Option<serde_json::Value> =
    if let Some(passkey) = passkey {
      serde_json::from_str(&serde_json::to_string(&passkey)?)?
    } else {
      None
    };
  sqlx::query(
    "UPDATE users SET passkey = $1 WHERE id = $2 RETURNING *",
  )
  .bind(passkey)
  .bind(parse_id::<UserId>(&id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to update user passkey")?
  .as_ref()
  .map(user_record)
  .context("No user update result")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn create_user(
  body: CreateUser,
) -> mogh_error::Result<UserRecord> {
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
    .fetch_created(pool())
    .await
    .context("Failed to create User on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| user_record(&row))?
}

/// The writes that can stand a super admin down — [update_user]
/// (demoting, disabling), [delete_user] and [batch_delete_users]
/// — run inside this guard, which refuses to commit a write that
/// took the number of *acting* super admins (enabled, admin — the
/// gate every write sits behind — and super admin) from some to
/// none: with none left, nobody could grant the flags again. The
/// resolvers already keep a caller from standing themselves
/// down, so this catches the remaining way there: two super
/// admins demoting or deleting each other at once. An advisory
/// lock serializes the guarded writes, otherwise each would see
/// the other still standing and both would commit.
///
/// [update_user_fields] (the auth surface's own-profile edits)
/// never touches the flags or `enabled`, so it stays unguarded.
///
/// [sign_up_user] takes the guard for its lock alone: the write
/// that hands the first user the flags has to be serialized
/// against every other sign up, not just against the ones that
/// could remove them.
struct SuperAdminGuard {
  tx: Transaction<'static, Postgres>,
  /// Acting super admins before the write.
  before: i64,
}

impl SuperAdminGuard {
  /// Any constant: the key only has to be the same for every
  /// guarded write.
  const LOCK: i64 = 0x5375_7065_7241_646d;

  async fn begin() -> mogh_error::Result<SuperAdminGuard> {
    let mut tx = pool()
      .begin()
      .await
      .context("Failed to begin database transaction")?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
      .bind(Self::LOCK)
      .execute(&mut *tx)
      .await
      .context("Failed to lock super admin writes")?;
    let before = Self::acting_super_admins(&mut tx).await?;
    Ok(SuperAdminGuard { tx, before })
  }

  async fn acting_super_admins(
    tx: &mut Transaction<'static, Postgres>,
  ) -> mogh_error::Result<i64> {
    let count = sqlx::query_scalar(
      "SELECT COUNT(*) FROM users
       WHERE enabled AND admin AND super_admin",
    )
    .fetch_one(&mut **tx)
    .await
    .context("Failed to count super admins")?;
    Ok(count)
  }

  /// Commits, unless the write stood the last super admin down:
  /// CONFLICT, and the write rolls back with the dropped
  /// transaction.
  async fn commit(mut self) -> mogh_error::Result<()> {
    if self.before > 0
      && Self::acting_super_admins(&mut self.tx).await? == 0
    {
      return Err(
        anyhow!(
          "Refusing to remove the last super admin: at least one \
          enabled admin with the super admin flag must remain"
        )
        .status_code(StatusCode::CONFLICT),
      );
    }
    self
      .tx
      .commit()
      .await
      .context("Failed to commit user write")?;
    Ok(())
  }
}

/// Guarded: see [SuperAdminGuard].
pub async fn update_user(
  body: UpdateUser,
) -> mogh_error::Result<UserRecord> {
  let mut update = UpdateBuilder::new("users");
  set_opt_fields!(update, body: {
    username,
    enabled,
    groups,
    admin,
    super_admin,
    cidr_whitelist,
  });
  let mut guard = SuperAdminGuard::begin().await?;
  let user = update
    .fetch_updated(id_uuid(&body.id)?, &mut *guard.tx)
    .await
    .context("Failed to update user")?
    .as_ref()
    .map(user_record)
    .context("Failed to find user with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  guard.commit().await?;
  Ok(user)
}

/// Guarded: see [SuperAdminGuard].
pub async fn delete_user(
  id: UserId,
) -> mogh_error::Result<UserRecord> {
  let mut guard = SuperAdminGuard::begin().await?;
  let user =
    sqlx::query("DELETE FROM users WHERE id = $1 RETURNING *")
      .bind(id_uuid(&id)?)
      .fetch_optional(&mut *guard.tx)
      .await
      .context("Failed to delete user")?
      .as_ref()
      .map(user_record)
      .context("No User matching given ID")
      .status_code(StatusCode::NOT_FOUND)??;
  guard.commit().await?;
  Ok(user)
}

/// Guarded: see [SuperAdminGuard]. A batch holding the last super
/// admin is refused whole (nothing is deleted), like the other
/// all-or-nothing batch refusals.
pub async fn batch_delete_users(
  ids: Vec<UserId>,
) -> mogh_error::Result<Vec<UserRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut guard = SuperAdminGuard::begin().await?;
  let users =
    sqlx::query("DELETE FROM users WHERE id = ANY($1) RETURNING *")
      .bind(ids)
      .fetch_all(&mut *guard.tx)
      .await
      .context("Failed to delete users")?
      .iter()
      .map(user_record)
      .collect::<mogh_error::Result<Vec<_>>>()?;
  guard.commit().await?;
  Ok(users)
}
