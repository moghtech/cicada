use cicada_client::{
  api::write::{CreateUser, UpdateUser},
  entities::{
    external_login::{ExternalLoginKind, ExternalLoginRecord},
    user::{UserEntity, UserId, UserListItem, UserRecord},
  },
};
use mogh_auth_client::passkey::Passkey;
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool,
  row::{external_login_record, user_list_item, user_record},
  sql::UpdateBuilder,
};

pub async fn list_all_users() -> mogh_error::Result<Vec<UserListItem>>
{
  sqlx::query(
    "SELECT * FROM users ORDER BY LOWER(username), username",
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
  let user = get_user(&user_id).await?;
  let external_logins =
    sqlx::query("SELECT * FROM external_logins WHERE user_id = $1")
      .bind(&user_id)
      .fetch_all(pool())
      .await
      .context("Failed to query database for external logins")?
      .iter()
      .map(external_login_record)
      .collect::<mogh_error::Result<Vec<ExternalLoginRecord>>>()?;
  Ok(UserEntity {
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
    created_at: user.created_at,
    updated_at: user.updated_at,
  })
}

pub async fn get_user(
  user_id: &str,
) -> mogh_error::Result<UserRecord> {
  sqlx::query("SELECT * FROM users WHERE id = $1")
    .bind(user_id)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for user")?
    .as_ref()
    .map(user_record)
    .context("No user found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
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

pub async fn sign_up_external_user(
  body: CreateUser,
  kind: ExternalLoginKind,
  external_id: String,
) -> mogh_error::Result<String> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let user_id = ulid::Ulid::new().to_string();
  let now = chrono::Utc::now();
  sqlx::query(
    "INSERT INTO users
      (id, username, avatar, enabled, password, groups, admin, super_admin, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)",
  )
  .bind(&user_id)
  .bind(&body.username)
  .bind(body.avatar.as_deref().unwrap_or_default())
  .bind(body.enabled)
  .bind(body.password.as_deref().unwrap_or_default())
  .bind(body.groups.clone().unwrap_or_default())
  .bind(body.admin.unwrap_or_default())
  .bind(body.super_admin.unwrap_or_default())
  .bind(now)
  .execute(&mut *tx)
  .await
  .context("Failed to create User on database")?;
  sqlx::query(
    "INSERT INTO external_logins
      (id, user_id, kind, external_id, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $5)",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(&user_id)
  .bind(kind.as_ref())
  .bind(external_id)
  .bind(now)
  .execute(&mut *tx)
  .await
  .context("Failed to create ExternalLogin on database")?;
  tx.commit()
    .await
    .context("Failed to commit external user sign up")?;
  Ok(user_id)
}

pub async fn link_external_login(
  user: UserId,
  kind: ExternalLoginKind,
  external_id: String,
) -> mogh_error::Result<ExternalLoginRecord> {
  sqlx::query(
    "INSERT INTO external_logins
      (id, user_id, kind, external_id, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $5)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(user.0)
  .bind(kind.as_ref())
  .bind(external_id)
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create external login")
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
  .bind(user_id)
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
  update
    .set_opt("username", body.name)
    .set_opt("enabled", body.enabled)
    .set_opt("password", body.password)
    .set_opt("totp_secret", body.totp_secret)
    .set_opt("external_skip_2fa", body.external_skip_2fa);
  update
    .fetch_updated(id, pool())
    .await
    .context("Failed to update user")?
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
    "UPDATE users SET passkey = $1, updated_at = $2
     WHERE id = $3 RETURNING *",
  )
  .bind(passkey)
  .bind(chrono::Utc::now())
  .bind(id)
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
  sqlx::query(
    "INSERT INTO users
      (id, username, avatar, enabled, password, groups, admin, super_admin, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(body.username)
  .bind(body.avatar.unwrap_or_default())
  .bind(body.enabled)
  .bind(body.password.unwrap_or_default())
  .bind(body.groups.unwrap_or_default())
  .bind(body.admin.unwrap_or_default())
  .bind(body.super_admin.unwrap_or_default())
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create User on database")
  .map(|row| user_record(&row))?
}

pub async fn update_user(
  body: UpdateUser,
) -> mogh_error::Result<UserRecord> {
  let mut update = UpdateBuilder::new("users");
  update
    .set_opt("username", body.username)
    .set_opt("enabled", body.enabled)
    .set_opt("groups", body.groups)
    .set_opt("admin", body.admin)
    .set_opt("super_admin", body.super_admin);
  update
    .fetch_updated(body.id.0, pool())
    .await
    .context("Failed to update user")?
    .as_ref()
    .map(user_record)
    .context("Failed to find user with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_user(
  id: UserId,
) -> mogh_error::Result<UserRecord> {
  sqlx::query("DELETE FROM users WHERE id = $1 RETURNING *")
    .bind(id.0)
    .fetch_optional(pool())
    .await
    .context("Failed to delete user")?
    .as_ref()
    .map(user_record)
    .context("No User matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_users(
  ids: Vec<UserId>,
) -> mogh_error::Result<Vec<UserRecord>> {
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
  sqlx::query("DELETE FROM users WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete users")?
    .iter()
    .map(user_record)
    .collect()
}
