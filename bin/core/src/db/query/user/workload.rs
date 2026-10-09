//! Workload identity: the users of trusted issuers' rules, created
//! on a rule's first token exchange and kept in line with the rule.

use cicada_client::entities::user::UserId;
use mogh_auth_server::provider::workload::WorkloadAccess;
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Row as _, Transaction};

use super::dedupe;
use crate::db::{
  pool,
  records::UserRecord,
  row::{get_id, user_record},
  sql::{
    InsertBuilder, conflict_on_unique_violation, id_uuid, new_id,
  },
};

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
///
/// [SuperAdminGuard]: super::guarded::SuperAdminGuard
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
    let grant = crate::db::query::trusted_issuer::lock_rule_grant(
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
///
/// [SuperAdminGuard]: super::guarded::SuperAdminGuard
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
/// not among `live_rules`, the (issuer id, rule id) pairs in effect
/// (the auth server's listing of the Core config's and the stored
/// issuers), and not on a stored trusted issuer either (one saved
/// since that listing, or a row edited behind the api). Such a user
/// can do nothing (no rule issues it tokens), it is only clutter.
/// Returns the users deleted.
pub async fn prune_workload_users(
  live_rules: &[(String, String)],
) -> mogh_error::Result<Vec<WorkloadUserChange>> {
  let (issuers, rules): (Vec<_>, Vec<_>) =
    live_rules.iter().cloned().unzip();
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
