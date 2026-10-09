//! External logins: the links between users and login providers,
//! and what a provider's report maps onto a linked user (its groups
//! and admin flag), granted and taken away with the link.

use cicada_client::entities::{
  external_login::{ExternalLoginKind, ExternalLoginRecord},
  user::UserId,
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::dedupe;
use crate::db::{
  pool,
  records::UserRecord,
  row::{external_login_record, user_record},
  sql::{
    InsertBuilder, UpdateBuilder, conflict_on_unique_violation,
    id_uuid, parse_id,
  },
};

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
  ///
  /// [sign_up_user]: super::crud::sign_up_user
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
pub(super) async fn lock_login_provider(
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

/// The refusal of an unlink which would leave the user without a
/// way to log in (no password, no other linked provider), as the
/// auth server words it.
fn only_way_to_log_in() -> mogh_error::Error {
  anyhow!("Cannot remove the only way to log in")
    .status_code(StatusCode::BAD_REQUEST)
}

/// Removes the user's local login (its password), refused (400)
/// unless a linked provider remains to log in with. Decided on the
/// locked user row, so it can't race an unlink of the last provider
/// ([unlink_external_login]) into leaving the account without a
/// login: of two such requests sent at once, the second sees what
/// the first left.
pub async fn unlink_local_login(
  user_id: String,
) -> mogh_error::Result<UserRecord> {
  let user_id = parse_id::<UserId>(&user_id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .context("Failed to lock user")?;
  let linked: bool = sqlx::query_scalar(
    "SELECT EXISTS (SELECT 1 FROM external_logins WHERE user_id = $1)",
  )
  .bind(user_id)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to query the user's external logins")?;
  if !linked {
    return Err(only_way_to_log_in());
  }
  let mut update = UpdateBuilder::new("users");
  // The empty hash means password login is not set up.
  update.set("password", String::new());
  let user = update
    .fetch_updated(user_id, &mut *tx)
    .await
    .context("Failed to remove the user's password")?
    .as_ref()
    .map(user_record)
    .context("No user found with given ID")
    .status_code(StatusCode::NOT_FOUND)??;
  tx.commit()
    .await
    .context("Failed to commit the local login removal")?;
  Ok(user)
}

/// Removes the user's link to the provider, taking what it mapped
/// onto the user with it (see [remove_link_grants]). Refused (400)
/// when it is the user's only way to log in (no password, no other
/// linked provider), decided on the locked user row (see
/// [unlink_local_login]).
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
  let keeps_a_login: Option<bool> = sqlx::query_scalar(
    "SELECT password <> '' OR EXISTS (
       SELECT 1 FROM external_logins
       WHERE user_id = $1 AND provider_id <> $2
     )
     FROM users WHERE id = $1 FOR UPDATE",
  )
  .bind(user_id)
  .bind(&provider_id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to lock user")?;
  if keeps_a_login == Some(false) {
    return Err(only_way_to_log_in());
  }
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
///
/// [SuperAdminGuard]: super::guarded::SuperAdminGuard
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
///
/// [SuperAdminGuard]: super::guarded::SuperAdminGuard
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
}
