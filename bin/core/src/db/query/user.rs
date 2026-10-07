use cicada_client::{
  api::write::{CreateUser, UpdateUser},
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    external_login::{ExternalLoginKind, ExternalLoginRecord},
    user::{
      UserEntity, UserId, UserListItem, UserRecord, UserSortBy,
    },
  },
};
use mogh_auth_client::passkey::Passkey;
use mogh_auth_server::provider::workload::WorkloadAccess;
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Row as _, Transaction};

use crate::db::sql::{
  conflict_on_unique_violation, id_uuid, ids_uuid, maybe_id, new_id,
  parse_id,
};
use crate::db::{
  pool,
  row::{external_login_record, get_id, user_list_item, user_record},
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

/// A user's identity at an external login provider, as stored on
/// the `external_logins` row linking the two.
pub struct ExternalLoginLink {
  /// The provider's auth id (see `external_logins.provider_id`).
  pub provider_id: String,
  pub kind: ExternalLoginKind,
  pub external_id: String,
  /// What the provider reported about the user (OIDC group
  /// mapping), recorded on the link by [sign_up_user]: a new user
  /// holds nothing otherwise, so everything reported is the
  /// link's. [link_external_login] ignores it, the auth server
  /// follows a link with [sync_external_user].
  pub report: ExternalUserReport,
  /// Whether the provider is a stored one (a `login_providers` row)
  /// rather than one of the Core config's: its row is locked while
  /// the link is written, see [lock_login_provider].
  pub stored_provider: bool,
}

/// Holds a stored login provider's row `FOR KEY SHARE` in the
/// caller's transaction while a link to it is written (a sign up,
/// a link) or followed ([sync_external_user]): 401 when it is gone. The provider's delete
/// (`delete_login_provider`) deletes the row first, which waits for
/// the lock, and only then takes the links (and what they granted)
/// away, so it sees the new link. Without the lock a sign up or
/// link racing the delete left an orphan link to the deleted
/// provider, whose grants were never revoked. A provider update
/// (no key change) does not conflict with it.
async fn lock_login_provider(
  tx: &mut Transaction<'_, Postgres>,
  provider_id: &str,
  stored_provider: bool,
) -> mogh_error::Result<()> {
  if !stored_provider {
    return Ok(());
  }
  let found = sqlx::query_scalar::<_, i32>(
    "SELECT 1 FROM login_providers WHERE provider_id = $1
     FOR KEY SHARE",
  )
  .bind(provider_id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to lock login provider")?;
  if found.is_none() {
    return Err(
      anyhow!("The login provider was deleted during the login")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }
  Ok(())
}

/// What an external login provider reported about a user on a
/// successful authentication (OIDC group mapping).
#[derive(Default)]
pub struct ExternalUserReport {
  /// The user's full list of groups at the provider. None: no
  /// group information, the user's groups are left as they are.
  pub groups: Option<Vec<String>>,
  /// Whether the user is in one of the provider's admin groups.
  /// None: not configured / unknown, the flag is left as it is.
  pub admin: Option<bool>,
}

/// External ids are only unique per provider: the lookup matches
/// the provider as well, or another provider issuing the same id
/// would log in as the user.
pub async fn find_user_with_external_login(
  provider_id: String,
  external_id: String,
) -> mogh_error::Result<Option<UserRecord>> {
  sqlx::query(
    "SELECT u.* FROM users u
     JOIN external_logins e ON e.user_id = u.id
     WHERE e.provider_id = $1 AND e.external_id = $2",
  )
  .bind(provider_id)
  .bind(external_id)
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
/// plain user.
pub async fn sign_up_user(
  body: impl FnOnce(bool) -> CreateUser,
  external_login: Option<ExternalLoginLink>,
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

/// Links the login to the user. The link starts out having mapped
/// nothing: the auth server follows a link with
/// [sync_external_user], which maps the provider's report onto
/// the user and records on the link what that changed. A stored
/// provider is held while the link is written
/// ([lock_login_provider]).
pub async fn link_external_login(
  user: UserId,
  link: ExternalLoginLink,
) -> mogh_error::Result<ExternalLoginRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  lock_login_provider(
    &mut tx,
    &link.provider_id,
    link.stored_provider,
  )
  .await?;
  let mut insert = InsertBuilder::new("external_logins");
  insert
    .set("user_id", id_uuid(&user)?)
    .set("provider_id", link.provider_id)
    .set("kind", link.kind.as_ref().to_string())
    .set("external_id", link.external_id);
  let login = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create external login")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| external_login_record(&row))??;
  tx.commit()
    .await
    .context("Failed to commit external login")?;
  Ok(login)
}

/// Removes the user's link to the provider, taking what it mapped
/// onto the user with it (see [remove_link_grants]).
pub async fn unlink_external_login(
  user_id: String,
  provider_id: String,
) -> mogh_error::Result<ExternalLoginRecord> {
  let user_id = parse_id::<UserId>(&user_id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  // The user first, as a login's sync locks it (before the link):
  // a sync in flight commits its grants before they are counted
  // here, and a later one waits and finds the link gone. The grant
  // removal alone only waits on the users its WHERE already
  // matches, which misses what the sync is about to grant.
  sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .context("Failed to lock user")?;
  remove_link_grants(&mut tx, Some(user_id), &provider_id).await?;
  let login = sqlx::query(
    "DELETE FROM external_logins
     WHERE user_id = $1 AND provider_id = $2
     RETURNING *",
  )
  .bind(user_id)
  .bind(provider_id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to delete external login")?
  .as_ref()
  .map(external_login_record)
  .context("Missing external login deletion response.")
  .status_code(StatusCode::NOT_FOUND)??;
  tx.commit()
    .await
    .context("Failed to commit external login delete")?;
  Ok(login)
}

/// Takes what a provider's links mapped onto their users off those
/// users again, ahead of the links' removal: of `user` alone (an
/// unlink), or of every user linked to the provider (the
/// provider's deletion). Access a login provider granted must not
/// outlive the link it was granted through: deleting a provider
/// (a compromised one, say) revokes what it handed out.
///
/// - The groups the link put on the user (`external_logins.groups`),
///   except the ones another of the user's links maps too.
/// - The admin flag, when the link's provider had the user in its
///   admin groups and no other link's does. Never a super admin's
///   (see [sync_external_user]), so no [SuperAdminGuard] either.
pub async fn remove_link_grants(
  tx: &mut Transaction<'_, Postgres>,
  user: Option<Uuid>,
  provider_id: &str,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE users u SET groups = ARRAY(
       SELECT g FROM unnest(u.groups) WITH ORDINALITY AS t(g, n)
       WHERE g <> ALL(l.groups)
          OR EXISTS(
            SELECT 1 FROM external_logins o
            WHERE o.user_id = u.id
              AND o.provider_id <> l.provider_id
              AND g = ANY(o.groups)
          )
       ORDER BY n
     )
     FROM external_logins l
     WHERE l.user_id = u.id
       AND l.provider_id = $1
       AND ($2::uuid IS NULL OR u.id = $2)
       AND u.groups && l.groups",
  )
  .bind(provider_id)
  .bind(user)
  .execute(&mut **tx)
  .await
  .context("Failed to remove the external login's groups")?;
  sqlx::query(
    "UPDATE users u SET admin = FALSE
     FROM external_logins l
     WHERE l.user_id = u.id
       AND l.provider_id = $1
       AND ($2::uuid IS NULL OR u.id = $2)
       AND l.admin AND u.admin AND NOT u.super_admin
       AND NOT EXISTS(
         SELECT 1 FROM external_logins o
         WHERE o.user_id = u.id
           AND o.provider_id <> l.provider_id
           AND o.admin
       )",
  )
  .bind(provider_id)
  .bind(user)
  .execute(&mut **tx)
  .await
  .context("Failed to remove the external login's admin flag")?;
  Ok(())
}

/// Maps what the provider reported onto the user, on every
/// external login (and directly after a sign up / link):
///
/// - **groups**: the reported groups are added to the user's, and
///   the ones this link added on an earlier login which the
///   provider no longer reports are removed. The link remembers
///   what it put there (`external_logins.groups`, see
///   [link_owned_groups]): a group the user holds otherwise,
///   granted inside Cicada, is never recorded, and so never taken
///   away, and neither is one another of the user's links maps.
/// - **admin**: the flag follows the provider, and the link
///   remembers the report, with one exception: a super admin is
///   never demoted. The super admin flag is only managed inside
///   Cicada, and demoting its holder could leave the instance
///   without an acting super admin. It also means the writes here
///   can not stand a super admin down, so they do not need the
///   [SuperAdminGuard].
///
/// The user row is locked for the duration, so two logins of the
/// same user can not interleave their group math. Returns whether
/// the user changed (the audit log records the logins that did).
///
/// A stored provider (`stored_provider`, see
/// [ExternalLoginLink::stored_provider]) is held first
/// ([lock_login_provider]), 401 when gone: its delete deletes the
/// row first, so it waits for this sync, and its grant removal then
/// sees what the sync granted. Holding the link alone was not
/// enough: the delete's grant removal only waits on the users its
/// WHERE already matches, which misses a link recording nothing
/// yet, or groups the sync is adding, so those outlived the
/// provider.
pub async fn sync_external_user(
  user_id: String,
  provider_id: String,
  stored_provider: bool,
  report: ExternalUserReport,
) -> mogh_error::Result<bool> {
  if report.groups.is_none() && report.admin.is_none() {
    return Ok(false);
  }
  let mut changed = false;
  let user_id = parse_id::<UserId>(&user_id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  lock_login_provider(&mut tx, &provider_id, stored_provider).await?;
  let current: Vec<String> = sqlx::query_scalar(
    "SELECT groups FROM users WHERE id = $1 FOR UPDATE",
  )
  .bind(user_id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query database for user")?
  .context("No user found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  // The link this login came through, locked: an unlink (or a
  // provider delete) committing since the auth server found the
  // user by it removed it with what it granted, and this sync must
  // not grant it all back without a link to ever revoke it again.
  // An unlink locks the user first too, so the two serialize; a
  // stored provider's delete waits on the provider lock above.
  let linked = sqlx::query_scalar::<_, i32>(
    "SELECT 1 FROM external_logins
     WHERE user_id = $1 AND provider_id = $2
     FOR UPDATE",
  )
  .bind(user_id)
  .bind(&provider_id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query database for external login")?;
  if linked.is_none() {
    return Err(
      anyhow!(
        "The external login was removed (its provider deleted, or \
        unlinked) during the login"
      )
      .status_code(StatusCode::UNAUTHORIZED),
    );
  }

  if let Some(reported) = report.groups {
    let reported = dedupe(reported);
    let links: Vec<(String, Vec<String>)> = sqlx::query_as(
      "SELECT provider_id, groups FROM external_logins
       WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await
    .context("Failed to query database for external logins")?;
    let mut previous = &Vec::new();
    let mut others = Vec::new();
    for (link_provider_id, groups) in &links {
      if *link_provider_id == provider_id {
        previous = groups;
      } else {
        others.extend(groups);
      }
    }
    let groups =
      merge_link_groups(&current, previous, &others, &reported);
    if groups != current {
      sqlx::query("UPDATE users SET groups = $2 WHERE id = $1")
        .bind(user_id)
        .bind(groups)
        .execute(&mut *tx)
        .await
        .context("Failed to update user groups")?;
      changed = true;
    }
    let owned =
      link_owned_groups(&current, previous, &others, reported);
    if owned != *previous {
      sqlx::query(
        "UPDATE external_logins SET groups = $3
         WHERE user_id = $1 AND provider_id = $2",
      )
      .bind(user_id)
      .bind(&provider_id)
      .bind(owned)
      .execute(&mut *tx)
      .await
      .context("Failed to update external login groups")?;
    }
  }

  if let Some(admin) = report.admin {
    let flagged = sqlx::query(
      "UPDATE users SET admin = $2
       WHERE id = $1 AND admin <> $2 AND ($2 OR NOT super_admin)",
    )
    .bind(user_id)
    .bind(admin)
    .execute(&mut *tx)
    .await
    .context("Failed to update user admin flag")?
    .rows_affected();
    changed |= flagged > 0;
    sqlx::query(
      "UPDATE external_logins SET admin = $3
       WHERE user_id = $1 AND provider_id = $2 AND admin <> $3",
    )
    .bind(user_id)
    .bind(&provider_id)
    .bind(admin)
    .execute(&mut *tx)
    .await
    .context("Failed to update external login admin flag")?;
  }

  tx.commit()
    .await
    .context("Failed to commit external user sync")?;
  Ok(changed)
}

fn dedupe(groups: Vec<String>) -> Vec<String> {
  let mut deduped = Vec::with_capacity(groups.len());
  for group in groups {
    if !deduped.contains(&group) {
      deduped.push(group);
    }
  }
  deduped
}

/// The user's groups after a link's sync: `current` without the
/// groups the link put there before (`previous`) that are neither
/// `reported` any more nor mapped by another link (`others`),
/// then the newly reported ones appended. Order is kept.
fn merge_link_groups(
  current: &[String],
  previous: &[String],
  others: &[&String],
  reported: &[String],
) -> Vec<String> {
  let mut groups = current
    .iter()
    .filter(|group| {
      !previous.contains(group)
        || reported.contains(group)
        || others.contains(group)
    })
    .cloned()
    .collect::<Vec<_>>();
  for group in reported {
    if !groups.contains(group) {
      groups.push(group.clone());
    }
  }
  groups
}

// =====================
// = WORKLOAD IDENTITY =
// =====================

/// The user of a workload identity rule, as the verified token
/// exchange defines it.
pub struct WorkloadUser {
  /// The auth ids of the trusted issuer and its matched rule,
  /// which identify the user.
  pub issuer_id: String,
  pub rule_id: String,
  /// The name of the rule, to name a new user after.
  pub rule_name: String,
  /// The full definition of what the user can do.
  pub groups: Vec<String>,
  pub admin: bool,
  /// The subject of the exchanged token.
  pub subject: String,
  /// Whether the issuer is a stored one (a `trusted_issuers` row)
  /// rather than one of the Core config's. A stored issuer can be
  /// updated or deleted while the exchange is in flight, so its row
  /// is locked and the rule read again (see
  /// [get_or_create_workload_user]); the config's only change with
  /// a restart.
  pub stored_issuer: bool,
}

/// Subjects are as long as the issuer likes.
const MAX_WORKLOAD_SUBJECT_LENGTH: usize = 512;

/// The workload user of an issuer's rule, if any. The tests' read:
/// production goes through [get_or_create_workload_user].
#[cfg(test)]
pub async fn find_workload_user(
  issuer_id: &str,
  rule_id: &str,
) -> mogh_error::Result<Option<UserRecord>> {
  fetch_workload_user(pool(), issuer_id, rule_id).await
}

async fn fetch_workload_user<'e, E>(
  executor: E,
  issuer_id: &str,
  rule_id: &str,
) -> mogh_error::Result<Option<UserRecord>>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  sqlx::query(
    "SELECT * FROM users
     WHERE workload_issuer = $1 AND workload_rule = $2",
  )
  .bind(issuer_id)
  .bind(rule_id)
  .fetch_optional(executor)
  .await
  .context("Failed to query database for workload user")?
  .as_ref()
  .map(user_record)
  .transpose()
}

/// The user of the rule, created on its first use, with the rule's
/// groups and admin flag applied, on every exchange: they are the
/// full definition of what the user can do, whatever the row said
/// before. Unchanged rows are not written.
///
/// None of the sign up logic applies: the user is created enabled
/// (the rule is the approval `enable_new_users` stands for) and
/// never takes the first user's super admin flag. `enabled` is
/// never written here: it follows the rule and its issuer, set
/// whenever the rule is saved ([apply_workload_rules]), so a
/// disabled user is refused here (403, untouched), rather than
/// handed a token every request would then reject as bad
/// credentials. The user never holds the super admin
/// flag (by CHECK), so none of these writes can stand a super admin
/// down and they need no [SuperAdminGuard].
pub async fn get_or_create_workload_user(
  workload: WorkloadUser,
) -> mogh_error::Result<(UserRecord, bool)> {
  let subject = workload
    .subject
    .chars()
    .take(MAX_WORKLOAD_SUBJECT_LENGTH)
    .collect::<String>();
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  // A stored issuer's row is locked FOR SHARE until the user is
  // written, and the rule applied as the locked row has it, not as
  // the auth server matched it a moment ago. An issuer update or
  // delete (which rewrites or deletes the row, applying the change
  // to the rule's users in the same transaction) either commits
  // first, and is seen here, or waits for this write and then
  // applies to the user it made. Without the lock an exchange in
  // flight wrote the old rule's groups and admin flag back over the
  // update, or re-created a deleted rule's user.
  let (groups, admin) = if workload.stored_issuer {
    let grant = super::trusted_issuer::lock_rule_grant(
      &mut tx,
      &workload.issuer_id,
      &workload.rule_id,
    )
    .await?
    .context(
      "The trusted issuer or its rule was removed or disabled during \
      the token exchange",
    )
    .status_code(StatusCode::UNAUTHORIZED)?;
    (dedupe(grant.groups), grant.admin)
  } else {
    (dedupe(workload.groups), workload.admin)
  };

  if let Some(user) = fetch_workload_user(
    &mut *tx,
    &workload.issuer_id,
    &workload.rule_id,
  )
  .await?
  {
    if !user.enabled {
      return Err(
        anyhow!(
          "The user of this workload ('{}') is disabled",
          user.username
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
    let last_subject = user
      .workload
      .as_ref()
      .map(|workload| workload.last_subject.as_str());
    if user.groups == groups
      && user.admin == admin
      && last_subject == Some(subject.as_str())
    {
      return Ok((user, false));
    }
    // Still guarded on `enabled`: disabling the user in between
    // wins (the refusal then comes with the next exchange).
    let user = sqlx::query(
      "UPDATE users
       SET groups = $2, admin = $3, workload_subject = $4
       WHERE id = $1 AND enabled
       RETURNING *",
    )
    .bind(id_uuid(&user.id)?)
    .bind(groups)
    .bind(admin)
    .bind(subject)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to apply workload rule to its user")?
    .as_ref()
    .map(user_record)
    .unwrap_or(Ok(user))?;
    tx.commit()
      .await
      .context("Failed to commit workload user update")?;
    return Ok((user, false));
  }

  // `workload-{rule name}`, made unique with the rule id if it is
  // taken (by a sign in user, or a rule of the same name on another
  // issuer), and with a random tail should even that be.
  let base = workload_username(&workload.rule_name, "");
  let suffix = format!("-{}", username_chars(&workload.rule_id));
  let candidates = [
    base,
    workload_username(&workload.rule_name, &suffix),
    workload_username(
      &workload.rule_name,
      &format!("{suffix}-{}", &new_id().simple().to_string()[24..]),
    ),
  ];
  let mut conflict = None;
  for username in candidates {
    let mut insert = InsertBuilder::new("users");
    insert
      .set("username", username)
      .set("enabled", true)
      .set("groups", groups.clone())
      .set("admin", admin)
      .set("workload_issuer", workload.issuer_id.clone())
      .set("workload_rule", workload.rule_id.clone())
      .set("workload_subject", subject.clone());
    // Each attempt in its own savepoint: a unique violation rolls
    // back the attempt, not the transaction holding the issuer.
    let mut attempt = sqlx::Acquire::begin(&mut *tx)
      .await
      .context("Failed to begin workload user insert")?;
    let e = match insert.fetch_created(&mut *attempt).await {
      Ok(row) => {
        let user = user_record(&row)?;
        attempt
          .commit()
          .await
          .context("Failed to release workload user insert")?;
        tx.commit()
          .await
          .context("Failed to commit workload user create")?;
        return Ok((user, true));
      }
      Err(e) => conflict_on_unique_violation(
        mogh_error::Error::from(e)
          .error
          .context("Failed to create workload user on database")
          .into(),
      ),
    };
    attempt
      .rollback()
      .await
      .context("Failed to roll back workload user insert")?;
    if e.status != StatusCode::CONFLICT {
      return Err(e);
    }
    // Which unique index? Another first exchange of the rule won
    // (issuer, rule): its user is ours. Otherwise the username is
    // taken: on to the next one.
    if let Some(user) = fetch_workload_user(
      &mut *tx,
      &workload.issuer_id,
      &workload.rule_id,
    )
    .await?
    {
      tx.commit()
        .await
        .context("Failed to commit workload user lookup")?;
      return Ok((user, false));
    }
    conflict = Some(e);
  }
  Err(conflict.expect("at least one username was tried"))
}

/// Usernames allow `a-z A-Z 0-9 . _ @ -`; the rest becomes `-`.
fn username_chars(value: &str) -> String {
  value
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect::<String>()
    .to_lowercase()
}

/// `workload-{rule name}{suffix}` in the characters and the length
/// usernames allow, the name giving way to the suffix.
fn workload_username(rule_name: &str, suffix: &str) -> String {
  const PREFIX: &str = "workload-";
  // mogh_auth_server::validations::MAX_USERNAME_LENGTH
  const MAX_LENGTH: usize = 100;
  let name = username_chars(rule_name.trim());
  let room = MAX_LENGTH.saturating_sub(PREFIX.len() + suffix.len());
  format!("{PREFIX}{}{suffix}", &name[..name.len().min(room)])
}

/// What a rule currently grants its user: its groups and admin
/// flag while the rule and its issuer are enabled. Disabled, the
/// user is disabled (its tokens are refused) and, belt and braces,
/// granted nothing: re-enabling the rule gives both back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadRuleGrant {
  pub rule_id: String,
  pub groups: Vec<String>,
  pub admin: bool,
  pub enabled: bool,
}

impl From<&WorkloadAccess> for WorkloadRuleGrant {
  fn from(access: &WorkloadAccess) -> Self {
    WorkloadRuleGrant {
      rule_id: access.rule_id.clone(),
      groups: if access.enabled {
        access.groups.clone()
      } else {
        Vec::new()
      },
      admin: access.enabled && access.admin,
      enabled: access.enabled,
    }
  }
}

/// A workload user a sync changed or deleted, for its audit
/// record: the username is taken from the statement, since a
/// deleted row is gone by the time the record is written.
#[derive(Debug, Clone)]
pub struct WorkloadUserChange {
  pub id: UserId,
  pub username: String,
}

/// What a sync of workload users with their rules did (see
/// [apply_workload_rules], [delete_workload_users]): each list from
/// the statement which made the change, so a user is only ever
/// reported by the sync which changed it.
#[derive(Debug, Default)]
pub struct WorkloadSync {
  /// Deleted with a rule (or issuer) that no longer exists.
  pub deleted: Vec<WorkloadUserChange>,
  /// Disabled with their rule or issuer.
  pub disabled: Vec<WorkloadUserChange>,
  /// Enabled again with their rule and issuer.
  pub enabled: Vec<WorkloadUserChange>,
  /// Only their groups or admin flag changed: counted, not recorded
  /// (exchanges apply those too, unrecorded).
  pub regranted: u64,
}

impl WorkloadSync {
  pub fn is_empty(&self) -> bool {
    self.deleted.is_empty()
      && self.disabled.is_empty()
      && self.enabled.is_empty()
      && self.regranted == 0
  }
}

fn workload_user_change(
  row: &sqlx::postgres::PgRow,
) -> mogh_error::Result<WorkloadUserChange> {
  Ok(WorkloadUserChange {
    id: get_id::<UserId>(row, "id")?,
    username: row.try_get("username")?,
  })
}

/// Applies the issuer's rules to the users they already have, when
/// the rules change (a stored issuer's update, the Core config at
/// startup) rather than on the user's next exchange: a rule that
/// lost its admin flag or a group, or was disabled, must take
/// effect on the tokens its user already holds, and a disabled
/// rule's user never comes back for another exchange at all.
/// `enabled` is the rule's too: a disabled rule's user is disabled
/// (its tokens refused at once), and enabled again with the rule.
/// No workload user is a super admin (by CHECK), so disabling one
/// needs no [SuperAdminGuard]. Returns the users it disabled and
/// enabled, and how many only had their grants changed
/// ([WorkloadSync::deleted] stays empty).
///
/// Whether a user was enabled before is read from the row as the
/// statement found it (a self join: RETURNING has no OLD before
/// Postgres 18). Every writer of a workload user's `enabled` is
/// serialized with it (the syncs of a stored issuer hold its row
/// lock, UpdateUser refuses `enabled` on workload users, and a
/// concurrent sync's update is re-checked by Postgres and skips a
/// row already in line), so that is the state the change was made
/// from.
pub async fn apply_workload_rules<'e, E>(
  executor: E,
  issuer_id: &str,
  grants: &[WorkloadRuleGrant],
) -> mogh_error::Result<WorkloadSync>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  let mut sync = WorkloadSync::default();
  if grants.is_empty() {
    return Ok(sync);
  }
  let rules = grants
    .iter()
    .map(|grant| grant.rule_id.clone())
    .collect::<Vec<_>>();
  // Arrays of arrays must be rectangular: the groups travel as json.
  let groups = grants
    .iter()
    .map(|grant| serde_json::json!(dedupe(grant.groups.clone())))
    .collect::<Vec<_>>();
  let admins =
    grants.iter().map(|grant| grant.admin).collect::<Vec<_>>();
  let enabled =
    grants.iter().map(|grant| grant.enabled).collect::<Vec<_>>();
  let rows = sqlx::query(
    "UPDATE users u
     SET groups = g.groups, admin = g.admin, enabled = g.enabled
     FROM (
       SELECT rule, admin, enabled, ARRAY(
         SELECT jsonb_array_elements_text(groups)
       ) AS groups
       FROM UNNEST($2::text[], $3::jsonb[], $4::bool[], $5::bool[])
         AS t(rule, groups, admin, enabled)
     ) g, users was
     WHERE was.id = u.id
       AND u.workload_issuer = $1
       AND u.workload_rule = g.rule
       AND (u.groups, u.admin, u.enabled)
         IS DISTINCT FROM (g.groups, g.admin, g.enabled)
     RETURNING u.id, u.username, was.enabled AS was_enabled,
       u.enabled",
  )
  .bind(issuer_id)
  .bind(rules)
  .bind(groups)
  .bind(admins)
  .bind(enabled)
  .fetch_all(executor)
  .await
  .context("Failed to apply workload rules to their users")?;
  for row in &rows {
    let was_enabled: bool = row.try_get("was_enabled")?;
    let enabled: bool = row.try_get("enabled")?;
    match (was_enabled, enabled) {
      (true, false) => sync.disabled.push(workload_user_change(row)?),
      (false, true) => sync.enabled.push(workload_user_change(row)?),
      _ => sync.regranted += 1,
    }
  }
  Ok(sync)
}

/// Deletes the users of the issuer's rules which are not among
/// `keep_rules` (none: every user of the issuer), when the rules
/// (or the issuer) are removed. Api keys and logins cascade, though
/// a workload user never has any. Audit records keep the actor's
/// name. Returns the users deleted.
pub async fn delete_workload_users(
  tx: &mut Transaction<'_, Postgres>,
  issuer_id: &str,
  keep_rules: &[String],
) -> mogh_error::Result<Vec<WorkloadUserChange>> {
  sqlx::query(
    "DELETE FROM users
     WHERE workload_issuer = $1 AND workload_rule <> ALL($2)
     RETURNING id, username",
  )
  .bind(issuer_id)
  .bind(keep_rules)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to delete workload users")?
  .iter()
  .map(workload_user_change)
  .collect()
}

/// Deletes the workload users whose rule exists nowhere anymore:
/// not on a stored trusted issuer (those are cleaned up by their
/// own writes, this covers rows edited behind the api), and not
/// among `static_rules`, the (issuer id, rule id) pairs of the
/// Core config, which can only be compared at startup. Such a user
/// can do nothing (no rule issues it tokens), it is only clutter.
/// Returns the users deleted.
pub async fn prune_workload_users(
  static_rules: &[(String, String)],
) -> mogh_error::Result<Vec<WorkloadUserChange>> {
  let (issuers, rules): (Vec<_>, Vec<_>) =
    static_rules.iter().cloned().unzip();
  sqlx::query(
    "DELETE FROM users u
     WHERE u.workload_issuer IS NOT NULL
       AND NOT EXISTS(
         SELECT 1 FROM UNNEST($1::text[], $2::text[]) AS s(issuer, rule)
         WHERE s.issuer = u.workload_issuer
           AND s.rule = u.workload_rule
       )
       AND NOT EXISTS(
         SELECT 1 FROM trusted_issuers t,
           jsonb_array_elements(
             CASE WHEN jsonb_typeof(t.config->'rules') = 'array'
               THEN t.config->'rules' ELSE '[]'::jsonb END
           ) AS r
         WHERE t.issuer_id = u.workload_issuer
           AND r->>'id' = u.workload_rule
       )
     RETURNING u.id, u.username",
  )
  .bind(issuers)
  .bind(rules)
  .fetch_all(pool())
  .await
  .context("Failed to prune workload users")?
  .iter()
  .map(workload_user_change)
  .collect()
}

#[derive(Default)]
pub struct UpdateUserFields {
  pub name: Option<String>,
  pub enabled: Option<bool>,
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
    enabled,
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

/// Stores a TOTP enrollment (`Some`: the sealed secret and the key
/// it rests under) or clears it (`None`), with the recovery codes'
/// bcrypt hashes in the same statement: an enrollment replaces
/// both, an unenrollment clears both.
pub async fn update_user_totp(
  id: &str,
  totp: Option<(&EncryptionKeyId, EncryptedData)>,
  recovery_codes: Vec<String>,
) -> mogh_error::Result<UserRecord> {
  let (encryption_key, secret) = match totp {
    Some((encryption_key, secret)) => {
      (Some(id_uuid(encryption_key)?), Some(secret))
    }
    None => (None, None),
  };
  let (key, key_nonce, data, data_nonce) = match secret {
    Some(secret) => (
      Some(secret.key),
      Some(secret.key_nonce),
      Some(secret.data),
      Some(secret.data_nonce),
    ),
    None => (None, None, None, None),
  };
  sqlx::query(
    "UPDATE users SET totp_encryption_key = $2, \
    totp_key = $3, totp_key_nonce = $4, \
    totp_data = $5, totp_data_nonce = $6, \
    totp_recovery_codes = $7 \
    WHERE id = $1 RETURNING *",
  )
  .bind(parse_id::<UserId>(id)?)
  .bind(encryption_key)
  .bind(key)
  .bind(key_nonce)
  .bind(data)
  .bind(data_nonce)
  .bind(recovery_codes)
  .fetch_optional(pool())
  .await
  .context("Failed to update user TOTP")
  .map_err(|e| conflict_on_unique_violation(e.into()))?
  .as_ref()
  .map(user_record)
  .context("No user found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Writes a rotated TOTP envelope back under `encryption_key`,
/// guarded on the wrapped DEK `expected_key` it was read with: an
/// enrollment (or unenrollment) since the read keeps its own
/// envelope. False when the guard failed.
pub async fn update_user_totp_if(
  id: &UserId,
  encryption_key: &EncryptionKeyId,
  secret: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE users SET totp_encryption_key = $2, \
      totp_key = $3, totp_key_nonce = $4, \
      totp_data = $5, totp_data_nonce = $6 \
      WHERE id = $1 AND totp_key = $7",
    )
    .bind(id_uuid(id)?)
    .bind(id_uuid(encryption_key)?)
    .bind(secret.key)
    .bind(secret.key_nonce)
    .bind(secret.data)
    .bind(secret.data_nonce)
    .bind(expected_key)
    .execute(pool())
    .await
    .context("Failed to rotate user TOTP secret")
    .map_err(|e| conflict_on_unique_violation(e.into()))?
    .rows_affected()
      > 0,
  )
}

/// Users whose TOTP secret is encrypted with the key.
pub async fn list_users_by_totp_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<UserListItem>> {
  sqlx::query(
    "SELECT * FROM users \
    WHERE totp_encryption_key = $1 ORDER BY username ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query users by TOTP encryption key")?
  .iter()
  .map(user_list_item)
  .collect()
}

/// Full user records whose TOTP secret is encrypted with the key,
/// for key-wide rotation.
pub async fn list_user_records_by_totp_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<UserRecord>> {
  sqlx::query("SELECT * FROM users WHERE totp_encryption_key = $1")
    .bind(id_uuid(id)?)
    .fetch_all(pool())
    .await
    .context("Failed to query user records by TOTP encryption key")?
    .iter()
    .map(user_record)
    .collect()
}

/// Full user records whose TOTP secret rests under another key
/// than `key`: the users' part of moving every app secret onto the
/// app key.
pub async fn list_user_records_with_totp_off_key(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<UserRecord>> {
  sqlx::query(
    "SELECT * FROM users \
    WHERE totp_encryption_key IS NOT NULL \
      AND totp_encryption_key <> $1 \
    ORDER BY username ASC",
  )
  .bind(id_uuid(key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query users with TOTP under another key")?
  .iter()
  .map(user_record)
  .collect()
}

/// Consumes one of the user's TOTP recovery codes, named by its
/// stored bcrypt hash: every code logs in once. The removal is
/// conditional on the hash still being there, so of two concurrent
/// recovery logins with the same code only one passes, the other
/// gets the 401 of an invalid code.
pub async fn remove_totp_recovery_code(
  id: &str,
  hashed_code: &str,
) -> mogh_error::Result<()> {
  let removed = sqlx::query(
    "UPDATE users
     SET totp_recovery_codes = array_remove(totp_recovery_codes, $2)
     WHERE id = $1 AND $2 = ANY(totp_recovery_codes)",
  )
  .bind(parse_id::<UserId>(id)?)
  .bind(hashed_code)
  .execute(pool())
  .await
  .context("Failed to remove TOTP recovery code")?
  .rows_affected();
  if removed == 0 {
    return Err(
      anyhow!("Invalid recovery code")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }
  Ok(())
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
  .context("Failed to update user passkey")
  .map_err(|e| conflict_on_unique_violation(e.into()))?
  .as_ref()
  .map(user_record)
  .context("No user update result")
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

/// The reported groups the link owns after its sync, ie. may take
/// away again: the ones it owned before (`previous`), the ones it
/// adds right now (not among the user's `current` groups), and the
/// ones another link owns too (`others`, so either link going
/// leaves the group in place). What is left out is a reported
/// group the user already held without any link: it was granted
/// inside Cicada, and stays when the provider drops it.
fn link_owned_groups(
  current: &[String],
  previous: &[String],
  others: &[&String],
  reported: Vec<String>,
) -> Vec<String> {
  reported
    .into_iter()
    .filter(|group| {
      previous.contains(group)
        || others.contains(&group)
        || !current.contains(group)
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn groups(groups: &[&str]) -> Vec<String> {
    groups.iter().map(|group| group.to_string()).collect()
  }

  #[test]
  fn link_groups_follow_the_provider_but_spare_local_grants() {
    // The user holds 'local' and 'ops' from inside Cicada, the link
    // put 'devs' there earlier, another link maps 'shared'.
    let current = groups(&["local", "ops", "devs", "shared"]);
    let previous = groups(&["devs"]);
    let shared = String::from("shared");
    let others = vec![&shared];
    // The provider now reports 'ops' (held locally), 'shared'
    // (the other link's) and 'sec' (new), and no longer 'devs'.
    let reported = groups(&["ops", "shared", "sec"]);

    assert_eq!(
      merge_link_groups(&current, &previous, &others, &reported),
      ["local", "ops", "shared", "sec"]
    );
    // 'ops' is not the link's to take away later.
    let owned =
      link_owned_groups(&current, &previous, &others, reported);
    assert_eq!(owned, ["shared", "sec"]);

    // Next login the provider reports nothing: only what the link
    // owns goes ('shared' stays, the other link still maps it).
    let current = groups(&["local", "ops", "shared", "sec"]);
    assert_eq!(
      merge_link_groups(&current, &owned, &others, &[]),
      ["local", "ops", "shared"]
    );
    assert!(
      link_owned_groups(&current, &owned, &others, Vec::new())
        .is_empty()
    );
  }

  #[test]
  fn dedupe_keeps_first_occurrences_in_order() {
    assert_eq!(
      dedupe(groups(&["b", "a", "b", "c", "a"])),
      ["b", "a", "c"]
    );
  }
}
