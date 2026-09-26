use cicada_client::entities::trusted_issuer::{
  TrustedIssuerId, TrustedIssuerRecord,
};
use mogh_auth_client::config::TrustedIssuer;
use mogh_auth_server::provider::workload::WorkloadAccess;
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Row as _, postgres::PgRow};

use crate::db::{
  pool,
  query::user::{
    WorkloadRuleGrant, WorkloadSync, WorkloadUserChange,
    apply_workload_rules, delete_workload_users,
  },
  row::{get_id, get_ts},
  sql::{InsertBuilder, conflict_on_unique_violation},
};

/// The auth server's TrustedIssuer of a stored row. The `issuer_id`
/// column is the identity: the json's own copy is never trusted
/// over it.
fn trusted_issuer(row: &PgRow) -> mogh_error::Result<TrustedIssuer> {
  let issuer_id: String = row.try_get("issuer_id")?;
  let config = row.try_get::<serde_json::Value, _>("config")?;
  let mut issuer: TrustedIssuer = serde_json::from_value(config)
    .with_context(|| {
      format!("Invalid trusted issuer '{issuer_id}' in database")
    })?;
  issuer.id = issuer_id;
  Ok(issuer)
}

fn issuer_json(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<serde_json::Value> {
  Ok(
    serde_json::to_value(issuer)
      .context("Failed to serialize trusted issuer")?,
  )
}

/// The stored trusted issuers in creation order. A row that no
/// longer maps (a shape the auth server no longer understands) is
/// logged and left out rather than failing the listing: one bad
/// row must not stop every other issuer's workloads.
pub async fn list_trusted_issuers()
-> mogh_error::Result<Vec<TrustedIssuer>> {
  Ok(
    sqlx::query(
      "SELECT * FROM trusted_issuers ORDER BY created_at, id",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query for TrustedIssuers")?
    .iter()
    .filter_map(|row| {
      trusted_issuer(row)
        .inspect_err(|e| {
          warn!("Skipping trusted issuer | {:#}", e.error)
        })
        .ok()
    })
    .collect(),
  )
}

/// The stored issuers as Cicada's records of them, in creation
/// order: the row id the audit log names an issuer by, next to the
/// auth id. Rows that no longer map are left out, as in
/// [list_trusted_issuers].
pub async fn list_trusted_issuer_records()
-> mogh_error::Result<Vec<TrustedIssuerRecord>> {
  Ok(
    sqlx::query(
      "SELECT * FROM trusted_issuers ORDER BY created_at, id",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query for TrustedIssuers")?
    .iter()
    .filter_map(|row| {
      (|| -> mogh_error::Result<TrustedIssuerRecord> {
        let issuer = trusted_issuer(row)?;
        Ok(TrustedIssuerRecord {
          id: get_id::<TrustedIssuerId>(row, "id")?,
          issuer_id: issuer.id.clone(),
          issuer,
          created_at: get_ts(row, "created_at")?,
          updated_at: get_ts(row, "updated_at")?,
        })
      })()
      .inspect_err(|e| {
        warn!("Skipping trusted issuer | {:#}", e.error)
      })
      .ok()
    })
    .collect(),
  )
}

/// The row id of the stored issuer with the auth id, if it is one
/// (issuers from the Core config are not stored).
pub async fn find_trusted_issuer_id(
  issuer_id: &str,
) -> mogh_error::Result<Option<TrustedIssuerId>> {
  let row = sqlx::query(
    "SELECT id FROM trusted_issuers WHERE issuer_id = $1",
  )
  .bind(issuer_id)
  .fetch_optional(pool())
  .await
  .context("Failed to query for TrustedIssuer")?;
  Ok(match row {
    Some(row) => Some(get_id::<TrustedIssuerId>(&row, "id")?),
    None => None,
  })
}

/// Returns the id of the stored row (the audit log's name for it).
pub async fn create_trusted_issuer(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<TrustedIssuerId> {
  let mut insert = InsertBuilder::new("trusted_issuers");
  insert
    .set("issuer_id", issuer.id.clone())
    .set("config", issuer_json(issuer)?);
  let row = insert
    .fetch_created(pool())
    .await
    .context("Failed to create TrustedIssuer on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))?;
  Ok(get_id::<TrustedIssuerId>(&row, "id")?)
}

/// The current grant of a stored issuer's rule, with the issuer's
/// row locked `FOR SHARE` in the caller's transaction (the token
/// exchange's, see
/// [get_or_create_workload_user](crate::db::query::user::get_or_create_workload_user)):
/// [update_trusted_issuer] / [delete_trusted_issuer] wait for it.
/// None when the issuer is gone, no longer has the rule, or either
/// is disabled: the token no longer earns a user.
pub async fn lock_rule_grant(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  issuer_id: &str,
  rule_id: &str,
) -> mogh_error::Result<Option<WorkloadRuleGrant>> {
  let Some(row) = sqlx::query(
    "SELECT * FROM trusted_issuers WHERE issuer_id = $1 FOR SHARE",
  )
  .bind(issuer_id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to lock trusted issuer")?
  else {
    return Ok(None);
  };
  Ok(
    rule_grants(&trusted_issuer(&row)?)
      .into_iter()
      .find(|grant| grant.rule_id == rule_id)
      .filter(|grant| grant.enabled),
  )
}

/// What each rule of the issuer currently grants its user, from
/// the auth server's [WorkloadAccess::of_issuer] (what it hands
/// `sync_workload_users`), so Cicada's own syncs can't diverge from
/// the library's: the rule's groups and admin flag while the rule
/// and the whole issuer are enabled, else a disabled user granted
/// nothing. A rule without a valid id is left out (its user is
/// removed), and rules sharing an id get one disabled grant.
pub fn rule_grants(issuer: &TrustedIssuer) -> Vec<WorkloadRuleGrant> {
  WorkloadAccess::of_issuer(issuer)
    .iter()
    .map(WorkloadRuleGrant::from)
    .collect()
}

/// Brings the users of the issuer's rules in line with `grants`,
/// in the caller's transaction: the users of rules not among them
/// are deleted, the others get their rule's groups, admin flag and
/// enabled state ([apply_workload_rules]). No user is created.
/// Returns what changed.
async fn sync_rule_users(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  issuer_id: &str,
  grants: &[WorkloadRuleGrant],
) -> mogh_error::Result<WorkloadSync> {
  let rules = grants
    .iter()
    .map(|grant| grant.rule_id.clone())
    .collect::<Vec<_>>();
  // Disjoint from the apply below, which only reaches kept rules.
  let deleted = delete_workload_users(tx, issuer_id, &rules).await?;
  let mut sync =
    apply_workload_rules(&mut **tx, issuer_id, grants).await?;
  sync.deleted = deleted;
  Ok(sync)
}

/// The auth server's `sync_workload_users` for the issuer with the
/// auth id, in one transaction. Returns what changed.
///
/// - `static_grants`: the issuer is one of the Core config's, whose
///   rules only change with a restart: applied as given.
/// - None: a stored issuer. Its row is locked `FOR UPDATE` and its
///   rules applied as stored, not as the caller saw them: the
///   caller's may be stale by now (another Core instance saved the
///   issuer since), and applying them would revert that save's
///   users. Exchanges ([lock_rule_grant]) and updates
///   ([update_trusted_issuer]) wait meanwhile. A stored issuer's
///   own writes already sync in their transaction, so after an
///   update this is an idempotent re-apply which writes nothing.
///   An issuer gone meanwhile takes its users along.
pub async fn sync_workload_users(
  issuer_id: &str,
  static_grants: Option<Vec<WorkloadRuleGrant>>,
) -> mogh_error::Result<WorkloadSync> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let grants = match static_grants {
    Some(grants) => grants,
    None => sqlx::query(
      "SELECT * FROM trusted_issuers WHERE issuer_id = $1 FOR UPDATE",
    )
    .bind(issuer_id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to lock trusted issuer")?
    .map(|row| trusted_issuer(&row))
    .transpose()?
    .as_ref()
    .map(rule_grants)
    .unwrap_or_default(),
  };
  let synced = sync_rule_users(&mut tx, issuer_id, &grants).await?;
  tx.commit()
    .await
    .context("Failed to commit workload user sync")?;
  Ok(synced)
}

/// Replaces the stored issuer, in one transaction with what the
/// change means for the users of its rules, since it must reach
/// the tokens they already hold (issued minutes ago, valid for up
/// to `jwt_ttl`) and not just their next exchange:
///
/// - the users of rules it no longer has are deleted,
/// - the users of the rules it keeps get the rule's groups, admin
///   flag and enabled state as they are now: disabled (and granted
///   nothing) while the rule or the issuer is disabled, the way to
///   stop a compromised workload.
///
/// The auth server then calls `sync_workload_users`
/// ([sync_workload_users]), which finds nothing left to do.
///
/// Returns the id of the stored row and what changed for the users.
pub async fn update_trusted_issuer(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<(TrustedIssuerId, WorkloadSync)> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let id = sqlx::query(
    "UPDATE trusted_issuers SET config = $2 WHERE issuer_id = $1 \
    RETURNING id",
  )
  .bind(&issuer.id)
  .bind(issuer_json(issuer)?)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to update trusted issuer")?
  .map(|row| get_id::<TrustedIssuerId>(&row, "id"))
  .transpose()?
  .ok_or_else(|| anyhow!("No trusted issuer found with given ID"))
  .status_code(StatusCode::NOT_FOUND)?;
  let sync =
    sync_rule_users(&mut tx, &issuer.id, &rule_grants(issuer))
      .await?;
  tx.commit()
    .await
    .context("Failed to commit trusted issuer update")?;
  Ok((id, sync))
}

/// Deletes the stored issuer with the auth id and the users of its
/// rules. Returns the row's id and name (the record's, once the
/// row is gone) and the users which went with it.
pub async fn delete_trusted_issuer(
  issuer_id: &str,
) -> mogh_error::Result<(
  TrustedIssuerId,
  String,
  Vec<WorkloadUserChange>,
)> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // The name comes along for the audit record: the row is gone.
  let (id, name) = sqlx::query(
    "DELETE FROM trusted_issuers WHERE issuer_id = $1 \
    RETURNING id, config->>'name' AS name",
  )
  .bind(issuer_id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to delete trusted issuer")?
  .map(|row| -> mogh_error::Result<_> {
    Ok((
      get_id::<TrustedIssuerId>(&row, "id")?,
      row
        .try_get::<Option<String>, _>("name")?
        .unwrap_or_default(),
    ))
  })
  .transpose()?
  .ok_or_else(|| anyhow!("No trusted issuer found with given ID"))
  .status_code(StatusCode::NOT_FOUND)?;
  let deleted =
    delete_workload_users(&mut tx, issuer_id, &[]).await?;
  tx.commit()
    .await
    .context("Failed to commit trusted issuer delete")?;
  Ok((id, name, deleted))
}
