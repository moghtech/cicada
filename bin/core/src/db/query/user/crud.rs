//! User reads and lookups, the creates (the sign ups, the init
//! admin, CreateUser: every one through [user_insert]), and the
//! auth surface's own-profile edits.

use cicada_client::{
  api::write::CreateUser,
  entities::{
    Iso8601Timestamp,
    external_login::ExternalLoginRecord,
    signing_key::SigningKeyRecord,
    typeid::ResourceId as _,
    user::{
      UserEntity, UserId, UserListItem, UserMembership, UserSortBy,
    },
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
  guarded::AdminGuard,
};
use crate::db::query::signing_key::{
  CreateSigningKeyQuery, created_signing_key, signing_key_insert,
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

/// The users, narrowed for a client holding user capabilities on
/// some groups only: with `scope`, the users without admin whose
/// groups all fall within the managed groups (None: every group).
pub async fn list_all_users(
  terms: &[String],
  groups: &[String],
  page: Page,
  sort: Sort<UserSortBy>,
  scope: Option<Option<std::collections::HashSet<String>>>,
) -> mogh_error::Result<Vec<UserListItem>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("username", 6, terms);
  let scoped = scope.is_some();
  let managed_groups = scope
    .flatten()
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM users
       WHERE NOT ($3 AND admin)
         AND ($4::text[] IS NULL
         OR within_groups(groups, $4))
         AND (cardinality($5::text[]) = 0 OR groups && $5){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(scoped)
    .bind(managed_groups)
    .bind(groups),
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
/// the place of the first sign up, who becomes the admin.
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
/// The first user of an instance becomes its admin, which can race.
/// The insert therefore runs inside the [AdminGuard]'s advisory lock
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
  let mut guard = AdminGuard::begin().await?;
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
      .set("groups", dedupe(link.report.groups.unwrap_or_default()));
    insert
      .fetch_created(&mut *guard.tx)
      .await
      .context("Failed to create ExternalLogin on database")
      .map_err(|e| conflict_on_unique_violation(e.into()))?;
  }
  // A sign up never stands an admin down, so the guard's check
  // always passes here; it is taken for the lock.
  guard.commit().await?;
  Ok(UserId::from_u128(user_id.as_u128()).0)
}

/// The auth surface's own-profile edits, see [update_user_fields].
/// No `enabled` and no flags: those go through
/// [update_user_checked], under the [AdminGuard].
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
    cidr_whitelist => body.cidr_whitelist.unwrap_or_default(),
  });
  insert
}

/// What the init admin gets with its user: its signing key from the
/// config, validated already as `CreateSigningKey` validates one
/// (the name, the public key as base64 spki, the whitelist), see
/// [create_first_user].
#[derive(Debug, Clone)]
pub struct FirstUserSigningKey {
  pub name: String,
  pub public_key: String,
  /// The fingerprint of its ML-DSA-65 key, when the config gives the
  /// key with it: enrolled from the start.
  pub post_quantum: Option<String>,
  pub expires_at: Option<Iso8601Timestamp>,
  pub cidr_whitelist: Vec<String>,
}

/// The init admin as created: the user, and its signing key when
/// the config gave it one.
#[derive(Debug, Clone)]
pub struct FirstUser {
  pub user: UserRecord,
  pub signing_key: Option<SigningKeyRecord>,
}

/// Creates the first user of a new install from the config (the
/// init admin, see [crate::auth::init_admin]): an enabled admin
/// with the username and the (hashed) password, and its
/// `signing_key` when the config gives it one, both in one
/// transaction (no user without its key, and no retry once the user
/// exists). Inserted only while no user who can sign in exists
/// ([no_users_exist]: workload users aside, as for a sign up).
/// `None`, and nothing created, when one does.
///
/// The check runs inside the insert's transaction, under
/// [AdminGuard]'s lock like every sign up, so a sign up
/// racing Core's start never makes a second first user: whichever
/// the lock lets in first takes the flags, and the init admin is
/// then not created at all rather than created as a plain user.
pub async fn create_first_user(
  username: String,
  hashed_password: String,
  signing_key: Option<FirstUserSigningKey>,
) -> mogh_error::Result<Option<FirstUser>> {
  let mut guard = AdminGuard::begin().await?;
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
    cidr_whitelist: None,
  })
  .fetch_created(&mut *guard.tx)
  .await
  .context("Failed to create User on database")
  .map_err(|e| conflict_on_unique_violation(e.into()))
  .map(|row| user_record(&row))??;
  let signing_key = match signing_key {
    Some(key) => Some(created_signing_key(
      signing_key_insert(CreateSigningKeyQuery {
        user: user.id.clone(),
        name: key.name,
        public_key: key.public_key,
        post_quantum: key.post_quantum,
        enabled: true,
        expires_at: key.expires_at,
        cidr_whitelist: key.cidr_whitelist,
      })?
      .fetch_created(&mut *guard.tx)
      .await,
    )?),
    None => None,
  };
  // Nothing stands an admin down here: the guard is taken
  // for its lock.
  guard.commit().await?;
  Ok(Some(FirstUser { user, signing_key }))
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

/// The users of `group` without admin, at the membership tier (see
/// `ListGroupMembers`): each with its groups among `managed` (named
/// or below a prefix entry), None for every group. Sorted by
/// username.
pub async fn list_group_members(
  group: &str,
  managed: Option<Vec<String>>,
) -> mogh_error::Result<Vec<UserMembership>> {
  sqlx::query(
    "SELECT id, username, avatar, enabled,
      ARRAY(
        SELECT g FROM unnest(groups) AS g
        WHERE $2::text[] IS NULL OR within_groups(ARRAY[g], $2)
      )::text[] AS groups
    FROM users
    WHERE $1 = ANY(groups) AND NOT admin
    ORDER BY username",
  )
  .bind(group)
  .bind(managed)
  .fetch_all(pool())
  .await
  .context("Failed to query group members")?
  .iter()
  .map(|r| {
    use sqlx::Row as _;
    Ok(UserMembership {
      id: crate::db::row::get_id::<UserId>(r, "id")?,
      username: r.try_get("username")?,
      avatar: r.try_get("avatar")?,
      enabled: r.try_get("enabled")?,
      groups: r.try_get("groups")?,
    })
  })
  .collect()
}
