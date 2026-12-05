use cicada_client::entities::{
  EncryptedData,
  encryption_key::EncryptionKeyId,
  trusted_issuer::{TrustedIssuerId, TrustedIssuerRecord},
};
use mogh_auth_client::config::TrustedIssuer;
use mogh_auth_server::provider::workload::WorkloadAccess;
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::db::{
  pool,
  query::{
    credential::ProviderTable,
    login_provider::UpdateSecret,
    user::{
      WorkloadRuleGrant, WorkloadSync, WorkloadUserChange,
      apply_workload_rules, delete_workload_users,
    },
  },
  row::{get_id, get_opt_id, get_ts, opt_envelope},
  sql::{
    InsertBuilder, conflict_on_unique_violation, id_uuid,
    set_credential_envelope,
  },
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

/// A stored issuer as the rows hold it: the config json (reviewer
/// credential blanked) and the credential envelope beside it, for
/// the loader to decrypt ([crate::auth::trusted_issuer]).
pub struct StoredTrustedIssuer {
  /// The row id: the associated data of the credential envelope,
  /// and the audit log's name for the issuer.
  pub id: TrustedIssuerId,
  /// The issuer as stored, with the reviewer credential blanked.
  pub issuer: TrustedIssuer,
  /// The key the credential envelope rests under, if one is stored.
  pub encryption_key: Option<EncryptionKeyId>,
  /// The encrypted reviewer credential, if one is stored.
  pub secret: Option<EncryptedData>,
}

fn stored_trusted_issuer(
  row: &PgRow,
) -> mogh_error::Result<StoredTrustedIssuer> {
  Ok(StoredTrustedIssuer {
    id: get_id::<TrustedIssuerId>(row, "id")?,
    issuer: trusted_issuer(row)?,
    encryption_key: get_opt_id::<EncryptionKeyId>(
      row,
      "encryption_key",
    )?,
    secret: opt_envelope(row, "credential")?,
  })
}

/// The stored issuers with their credential envelopes, one Result
/// per row, in creation order: the loader lists what maps and
/// skips (with a log) what no longer does.
pub async fn list_stored_trusted_issuers()
-> mogh_error::Result<Vec<mogh_error::Result<StoredTrustedIssuer>>> {
  Ok(
    sqlx::query(
      "SELECT * FROM trusted_issuers ORDER BY created_at, id",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query for TrustedIssuers")?
    .iter()
    .map(stored_trusted_issuer)
    .collect(),
  )
}

/// The stored issuer with the auth id, envelope included, for the
/// update to tell a kept credential from a new one.
pub async fn find_stored_trusted_issuer(
  issuer_id: &str,
) -> mogh_error::Result<Option<StoredTrustedIssuer>> {
  sqlx::query("SELECT * FROM trusted_issuers WHERE issuer_id = $1")
    .bind(issuer_id)
    .fetch_optional(pool())
    .await
    .context("Failed to query for TrustedIssuer")?
    .as_ref()
    .map(stored_trusted_issuer)
    .transpose()
}

/// The stored issuer by its row id (404 for an unknown one),
/// envelope included.
pub async fn get_stored_trusted_issuer(
  id: &str,
) -> mogh_error::Result<StoredTrustedIssuer> {
  let id = crate::db::sql::parse_id::<TrustedIssuerId>(id)?;
  sqlx::query("SELECT * FROM trusted_issuers WHERE id = $1")
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query for TrustedIssuer")?
    .as_ref()
    .map(stored_trusted_issuer)
    .transpose()?
    .ok_or_else(|| anyhow!("No trusted issuer found with given ID"))
    .status_code(StatusCode::NOT_FOUND)
}

/// The stored issuer's record by its row id (404 for an unknown
/// one).
pub async fn get_trusted_issuer_record(
  id: &str,
) -> mogh_error::Result<TrustedIssuerRecord> {
  let id = crate::db::sql::parse_id::<TrustedIssuerId>(id)?;
  sqlx::query("SELECT * FROM trusted_issuers WHERE id = $1")
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query for TrustedIssuer")?
    .as_ref()
    .map(trusted_issuer_record)
    .transpose()?
    .ok_or_else(|| anyhow!("No trusted issuer found with given ID"))
    .status_code(StatusCode::NOT_FOUND)
}

/// The stored issuers as Cicada's records of them, in creation
/// order: the row id the audit log names an issuer by, next to the
/// auth id. Rows that no longer map are left out, as in
/// [list_issuers](crate::auth::trusted_issuer::list_issuers).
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
      trusted_issuer_record(row)
        .inspect_err(|e| {
          warn!("Skipping trusted issuer | {:#}", e.error)
        })
        .ok()
    })
    .collect(),
  )
}

fn trusted_issuer_record(
  row: &PgRow,
) -> mogh_error::Result<TrustedIssuerRecord> {
  let issuer = trusted_issuer(row)?;
  let encryption_key =
    get_opt_id::<EncryptionKeyId>(row, "encryption_key")?;
  Ok(TrustedIssuerRecord {
    id: get_id::<TrustedIssuerId>(row, "id")?,
    issuer_id: issuer.id.clone(),
    issuer,
    secret_set: encryption_key.is_some(),
    encryption_key,
    created_at: get_ts(row, "created_at")?,
    updated_at: get_ts(row, "updated_at")?,
  })
}

/// Trusted issuers (as records) whose reviewer credential is
/// encrypted with the key, for the key's usage read.
pub async fn list_trusted_issuer_records_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<TrustedIssuerRecord>> {
  sqlx::query(
    "SELECT * FROM trusted_issuers \
    WHERE encryption_key = $1 ORDER BY created_at, id",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query trusted issuers by encryption key")?
  .iter()
  .map(trusted_issuer_record)
  .collect()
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

/// The devices (decoded ids) the stored issuers review their tokens
/// through: the `device` of every TokenReview source, enabled or
/// not (an admin may enable the issuer again), see
/// [ensure_review_device_admin](crate::auth::trusted_issuer::ensure_review_device_admin).
/// With `changed_since`, only the issuers stored or changed at or
/// after it count, see
/// [ensure_recovery_minted_since](crate::auth::trusted_issuer::ensure_recovery_minted_since).
/// The ids compare decoded, as a device id decodes in any letter
/// case; a `device` that does not decode names no device row.
pub async fn review_devices(
  changed_since: Option<chrono::DateTime<chrono::Utc>>,
) -> mogh_error::Result<std::collections::HashSet<u128>> {
  use cicada_client::entities::{
    device::DeviceId, typeid::ResourceId as _,
  };
  let devices: Vec<String> = sqlx::query_scalar(
    "SELECT config->'keys'->'params'->>'device' FROM trusted_issuers \
    WHERE config->'keys'->>'source' = 'TokenReview' \
      AND COALESCE(config->'keys'->'params'->>'device', '') <> '' \
      AND ($1::timestamptz IS NULL OR updated_at >= $1)",
  )
  .bind(changed_since)
  .fetch_all(pool())
  .await
  .context("Failed to query the review devices of trusted issuers")?;
  Ok(
    devices
      .into_iter()
      .filter_map(|device| DeviceId(device).to_u128().ok())
      .collect(),
  )
}

/// Returns the id of the stored row (the audit log's name for it).
/// The row id is caller generated, so the reviewer credential can
/// be encrypted (with the id as associated data) before the insert;
/// `issuer` arrives with the credential already blanked.
pub async fn create_trusted_issuer(
  id: Uuid,
  issuer: &TrustedIssuer,
  secret: Option<(Uuid, EncryptedData)>,
) -> mogh_error::Result<TrustedIssuerId> {
  let mut insert = InsertBuilder::with_id("trusted_issuers", id);
  insert
    .set("issuer_id", issuer.id.clone())
    .set("config", issuer_json(issuer)?);
  if let Some((encryption_key, secret)) = secret {
    insert.set("encryption_key", encryption_key);
    set_credential_envelope(&mut insert, secret);
  }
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
/// the library's: the rule's groups while the rule and the whole
/// issuer are enabled, else a disabled user granted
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
/// are deleted, the others get their rule's groups and enabled
/// state ([apply_workload_rules]). No user is created.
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
/// The issuer's row is locked `FOR UPDATE` and its rules applied as
/// stored, not as the caller saw them: the caller's may be stale by
/// now (another Core instance saved the issuer since), and applying
/// them would revert that save's users. Exchanges
/// ([lock_rule_grant]) and updates ([update_trusted_issuer]) wait
/// meanwhile. The issuer's own writes already sync in their
/// transaction, so after an update this is an idempotent re-apply
/// which writes nothing. An issuer gone meanwhile takes its users
/// along.
pub async fn sync_workload_users(
  issuer_id: &str,
) -> mogh_error::Result<WorkloadSync> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let grants = sqlx::query(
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
  .unwrap_or_default();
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
/// - the users of the rules it keeps get the rule's groups and
///   enabled state as they are now: disabled (and granted
///   nothing) while the rule or the issuer is disabled, the way to
///   stop a compromised workload.
///
/// The auth server then calls `sync_workload_users`
/// ([sync_workload_users]), which finds nothing left to do.
///
/// Returns the id of the stored row and what changed for the users.
pub async fn update_trusted_issuer(
  issuer: &TrustedIssuer,
  secret: UpdateSecret,
) -> mogh_error::Result<(TrustedIssuerId, WorkloadSync)> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let sql = match &secret {
    UpdateSecret::Keep => {
      "UPDATE trusted_issuers SET config = $2 \
      WHERE issuer_id = $1 RETURNING id"
    }
    UpdateSecret::Set(..) => {
      "UPDATE trusted_issuers SET config = $2, \
        encryption_key = $3, credential_key = $4, \
        credential_key_nonce = $5, credential_data = $6, \
        credential_data_nonce = $7 \
      WHERE issuer_id = $1 RETURNING id"
    }
    UpdateSecret::Clear => {
      "UPDATE trusted_issuers SET config = $2, \
        encryption_key = NULL, credential_key = NULL, \
        credential_key_nonce = NULL, credential_data = NULL, \
        credential_data_nonce = NULL \
      WHERE issuer_id = $1 RETURNING id"
    }
  };
  let mut query =
    sqlx::query(sql).bind(&issuer.id).bind(issuer_json(issuer)?);
  if let UpdateSecret::Set(encryption_key, credential) = secret {
    query = query
      .bind(id_uuid(&encryption_key)?)
      .bind(credential.key)
      .bind(credential.key_nonce)
      .bind(credential.data)
      .bind(credential.data_nonce);
  }
  let id = query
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

/// The stored reviewer credential envelope, if set. Test fixtures
/// only: a move reads it with its key
/// ([get_trusted_issuer_credential_with_key]).
#[cfg(test)]
pub async fn get_trusted_issuer_credential(
  id: &TrustedIssuerId,
) -> mogh_error::Result<Option<EncryptedData>> {
  Ok(get_trusted_issuer_credential_with_key(id).await?.1)
}

/// The key the stored credential rests under with the envelope,
/// read together (see
/// [keyed_credential](crate::db::row::keyed_credential)).
pub async fn get_trusted_issuer_credential_with_key(
  id: &TrustedIssuerId,
) -> mogh_error::Result<(
  Option<EncryptionKeyId>,
  Option<EncryptedData>,
)> {
  super::credential::credential_with_key(
    ProviderTable::TrustedIssuer,
    id_uuid(id)?,
  )
  .await
}

/// Store the (encrypted) reviewer credential under the key, guarded
/// on the envelope it replaces (the key rotation's
/// compare-and-swap): it lands only while the row still holds the
/// wrapped DEK `expected_credential_key`. Returns whether it landed.
pub async fn update_trusted_issuer_credential_if(
  id: &TrustedIssuerId,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  super::credential::store_credential_if(
    ProviderTable::TrustedIssuer,
    id_uuid(id)?,
    encryption_key,
    credential,
    expected_credential_key,
  )
  .await
}

/// Trusted issuers whose reviewer credential is encrypted with the
/// key.
pub async fn list_trusted_issuers_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<StoredTrustedIssuer>> {
  sqlx::query(
    "SELECT * FROM trusted_issuers \
    WHERE encryption_key = $1 ORDER BY created_at, id",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query trusted issuers by encryption key")?
  .iter()
  .map(stored_trusted_issuer)
  .collect()
}

/// Trusted issuers whose reviewer credential rests under another
/// key than `key`: the issuers' part of moving every app secret
/// onto the app key.
pub async fn list_trusted_issuers_with_secret_off_key(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<StoredTrustedIssuer>> {
  sqlx::query(
    "SELECT * FROM trusted_issuers \
    WHERE encryption_key IS NOT NULL AND encryption_key <> $1 \
    ORDER BY created_at, id",
  )
  .bind(id_uuid(key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query trusted issuers under another key")?
  .iter()
  .map(stored_trusted_issuer)
  .collect()
}
