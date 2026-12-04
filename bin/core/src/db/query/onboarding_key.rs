use cicada_client::{
  api::write::UpdateOnboardingKey,
  entities::{
    Iso8601Timestamp,
    onboarding_key::{
      OnboardingKeyId, OnboardingKeyRecord, OnboardingKeySortBy,
    },
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};
use sqlx::Row as _;

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  pool,
  row::onboarding_key_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for OnboardingKeySortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      OnboardingKeySortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      OnboardingKeySortBy::ExpiresAt => SortKeys {
        keys: &["expires_at"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      OnboardingKeySortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      OnboardingKeySortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// The onboarding keys whose groups all fall within
/// `managed_groups` (None: every key).
pub async fn list_all_onboarding_keys(
  terms: &[String],
  groups: &[String],
  page: Page,
  sort: Sort<OnboardingKeySortBy>,
  managed_groups: Option<std::collections::HashSet<String>>,
) -> mogh_error::Result<Vec<OnboardingKeyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 5, terms);
  let managed_groups = managed_groups
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM onboarding_keys
       WHERE ($3::text[] IS NULL
         OR within_groups(groups, $3))
         AND (cardinality($4::text[]) = 0 OR groups && $4){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(managed_groups)
    .bind(groups),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for OnboardingKeys")?
  .iter()
  .map(onboarding_key_record)
  .collect()
}

pub async fn get_onboarding_key(
  onboarding_key_id: &str,
) -> mogh_error::Result<OnboardingKeyRecord> {
  sqlx::query("SELECT * FROM onboarding_keys WHERE id = $1")
    .bind(parse_id::<OnboardingKeyId>(onboarding_key_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for onboarding_key")?
    .as_ref()
    .map(onboarding_key_record)
    .context("No onboarding_key found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn find_onboarding_key_with_public_key(
  public_key: String,
) -> mogh_error::Result<Option<OnboardingKeyRecord>> {
  sqlx::query("SELECT * FROM onboarding_keys WHERE public_key = $1")
    .bind(public_key)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for onboarding key")?
    .as_ref()
    .map(onboarding_key_record)
    .transpose()
}

/// The (issuer id, rule id) of every onboarding key bound to a
/// trusted issuer rule, whatever the key's state: a disabled or
/// expired key still claims its rule, so a token matching it is
/// refused as that key's rather than taken by a later rule another
/// key is bound to (deny by order, as an admin disabling the key
/// expects).
pub async fn list_bound_rules()
-> mogh_error::Result<Vec<(String, String)>> {
  Ok(
    sqlx::query_as::<_, (String, String)>(
      "SELECT issuer_id, rule_id FROM onboarding_keys
       WHERE issuer_id IS NOT NULL",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query the onboarding keys bound to rules")?,
  )
}

/// An onboarding key bound to a trusted issuer rule
/// ([list_bound_keys]).
pub struct BoundKey {
  pub issuer_id: String,
  pub rule_id: String,
  pub id: OnboardingKeyId,
  pub name: String,
  /// The key's groups: who sees it.
  pub groups: Vec<String>,
}

/// Every onboarding key bound to a trusted issuer rule: which rules
/// are taken, and by which key, for the rules listing.
pub async fn list_bound_keys() -> mogh_error::Result<Vec<BoundKey>> {
  sqlx::query(
    "SELECT issuer_id, rule_id, id, name, groups FROM onboarding_keys
     WHERE issuer_id IS NOT NULL",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query the onboarding keys bound to rules")?
  .iter()
  .map(|row| {
    Ok(BoundKey {
      issuer_id: row.try_get("issuer_id")?,
      rule_id: row.try_get("rule_id")?,
      id: super::super::row::get_id::<OnboardingKeyId>(row, "id")?,
      name: row.try_get("name")?,
      groups: row.try_get("groups")?,
    })
  })
  .collect::<mogh_error::Result<Vec<_>>>()
}

/// The onboarding key bound to the rule, whatever its state.
pub async fn find_onboarding_key_for_rule(
  issuer_id: &str,
  rule_id: &str,
) -> mogh_error::Result<Option<OnboardingKeyRecord>> {
  sqlx::query(
    "SELECT * FROM onboarding_keys WHERE issuer_id = $1 AND rule_id = $2",
  )
  .bind(issuer_id)
  .bind(rule_id)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for onboarding key")?
  .as_ref()
  .map(onboarding_key_record)
  .transpose()
}

pub struct CreateOnboardingKeyQuery {
  pub name: String,
  /// The key pair's public key, or None for a key bound to a
  /// trusted issuer rule (`issuer_id` and `rule_id` then): the
  /// `onboarding_keys_credential` CHECK keeps it one or the other.
  pub public_key: Option<String>,
  /// The fingerprint of the ML-DSA-65 key of `public_key` (which
  /// is then enrolled), None for a key bound to a rule.
  pub post_quantum: Option<String>,
  pub issuer_id: Option<String>,
  pub rule_id: Option<String>,
  pub enabled: bool,
  pub expires_at: Option<Iso8601Timestamp>,
  pub groups: Option<Vec<String>>,
  pub cidr_whitelist: Vec<String>,
  /// Validated, see [super::device::validate_key_max_age].
  pub device_key_max_age_secs: i64,
  /// Validated, see [super::device::validate_delete_after_disconnect].
  pub device_delete_after_disconnect_secs: i64,
}

pub async fn create_onboarding_key(
  query: CreateOnboardingKeyQuery,
) -> mogh_error::Result<OnboardingKeyRecord> {
  let mut insert = InsertBuilder::new("onboarding_keys");
  set_fields!(insert, query: {
    name,
    public_key,
    post_quantum,
    issuer_id,
    rule_id,
    enabled,
    expires_at => query.expires_at,
    groups => query.groups.unwrap_or_default(),
    cidr_whitelist,
    device_key_max_age_secs,
    device_delete_after_disconnect_secs,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create OnboardingKey on database")
    .map(|row| onboarding_key_record(&row))?
}

/// The onboarding key's groups, its row locked for the write in
/// `tx` (see [update_onboarding_key_checked]). 404 for an unknown
/// key.
async fn lock_onboarding_key_groups(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  id: uuid::Uuid,
) -> mogh_error::Result<Vec<String>> {
  sqlx::query_scalar(
    "SELECT groups FROM onboarding_keys WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to lock onboarding key")?
  .context("No onboarding key found with given ID")
  .status_code(StatusCode::NOT_FOUND)
}

/// A `public_key` given is validated and stored in its canonical
/// form, like a device's
/// ([normalize_public_key](super::device::normalize_public_key),
/// 400), with the fingerprint it is given with: the key the
/// onboarding key has keeps its own
/// ([kept_post_quantum](super::device::kept_post_quantum), 409 for
/// another one), another key takes the one given (or none; 400
/// where Core only takes enrolled keys,
/// [require_fingerprint](crate::auth::post_quantum::require_fingerprint)).
/// `check` runs first on the key's groups as the write locked its row, see
/// [super::device::update_device_checked].
pub async fn update_onboarding_key_checked(
  body: UpdateOnboardingKey,
  check: impl FnOnce(&[String]) -> mogh_error::Result<()>,
) -> mogh_error::Result<OnboardingKeyRecord> {
  let device_key_max_age_secs = body
    .device_key_max_age_secs
    .map(super::device::validate_key_max_age)
    .transpose()?;
  let device_delete_after_disconnect_secs = body
    .device_delete_after_disconnect_secs
    .map(super::device::validate_delete_after_disconnect)
    .transpose()?;
  let given = body
    .public_key
    .as_deref()
    .map(|public_key| {
      super::device::normalize_public_key(
        super::device::PublicKeyKind::OnboardingKey,
        public_key,
      )
    })
    .transpose()?;
  let mut update = UpdateBuilder::new("onboarding_keys");
  set_opt_fields!(update, body: {
    name,
    issuer_id,
    rule_id,
    enabled,
    groups,
    cidr_whitelist,
    device_key_max_age_secs => device_key_max_age_secs,
    device_delete_after_disconnect_secs =>
      device_delete_after_disconnect_secs,
  });
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  check(&lock_onboarding_key_groups(&mut tx, id).await?)?;
  if let Some(given) = given {
    // The key as the lock holds it: an enrollment by a request
    // ([pin_onboarding_key_post_quantum]) landed before, or waits.
    let (current, stored) =
      sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT public_key, post_quantum FROM onboarding_keys
         WHERE id = $1",
      )
      .bind(id)
      .fetch_one(&mut *tx)
      .await
      .context("Failed to read onboarding key")?;
    let post_quantum =
      if current.as_deref() == Some(given.public_key.as_str()) {
        super::device::kept_post_quantum(
          stored.as_deref(),
          given.post_quantum.as_deref(),
        )?
      } else {
        given.post_quantum
      };
    crate::auth::post_quantum::require_fingerprint(
      post_quantum.as_deref(),
    )?;
    update.set("public_key", given.public_key);
    update.set("post_quantum", post_quantum);
  }
  let key = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update onboarding key")?
    .as_ref()
    .map(onboarding_key_record)
    .context("Failed to find onboarding key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(key)
}

/// Enrolls the onboarding key with `public_key` with the ML-DSA-65
/// key of `fingerprint`, the one its first request signed with both
/// keys proved (see the auth middleware): only where it has none,
/// in one statement, so of two first requests arriving together one
/// wins and a stored fingerprint is never replaced. Returns the
/// fingerprint the key has after it (`fingerprint`, or the one it
/// was enrolled with first), `None` when no onboarding key has the
/// public key.
pub async fn pin_onboarding_key_post_quantum(
  public_key: &str,
  fingerprint: &str,
) -> mogh_error::Result<Option<String>> {
  sqlx::query_scalar(
    "UPDATE onboarding_keys
     SET post_quantum = COALESCE(post_quantum, $1)
     WHERE public_key = $2
     RETURNING post_quantum",
  )
  .bind(fingerprint)
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to enroll onboarding key")
  .map_err(Into::into)
}

/// [update_onboarding_key_checked] without a check.
#[cfg(test)]
pub async fn update_onboarding_key(
  body: UpdateOnboardingKey,
) -> mogh_error::Result<OnboardingKeyRecord> {
  update_onboarding_key_checked(body, |_| Ok(())).await
}

/// Deletes the onboarding key once `check` passed on its groups as
/// the delete locked its row.
pub async fn delete_onboarding_key_checked(
  id: String,
  check: impl FnOnce(&[String]) -> mogh_error::Result<()>,
) -> mogh_error::Result<OnboardingKeyRecord> {
  let id = parse_id::<OnboardingKeyId>(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  check(&lock_onboarding_key_groups(&mut tx, id).await?)?;
  let key = sqlx::query(
    "DELETE FROM onboarding_keys WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to delete onboarding key")?
  .as_ref()
  .map(onboarding_key_record)
  .context("No OnboardingKey matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(key)
}

/// [delete_onboarding_key_checked] without a check.
#[cfg(test)]
pub async fn delete_onboarding_key(
  id: String,
) -> mogh_error::Result<OnboardingKeyRecord> {
  delete_onboarding_key_checked(id, |_| Ok(())).await
}

/// Deletes the onboarding keys of `ids` whose groups all fall
/// within `managed_groups` (None: every key): the others are left
/// out (the batch rule).
pub async fn batch_delete_onboarding_keys(
  ids: Vec<OnboardingKeyId>,
  managed_groups: Option<std::collections::HashSet<String>>,
) -> mogh_error::Result<Vec<OnboardingKeyRecord>> {
  let ids = ids_uuid(&ids)?;
  let managed_groups = managed_groups
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  sqlx::query(
    "DELETE FROM onboarding_keys
     WHERE id = ANY($1) AND ($2::text[] IS NULL
         OR within_groups(groups, $2))
     RETURNING *",
  )
  .bind(ids)
  .bind(managed_groups)
  .fetch_all(pool())
  .await
  .context("Failed to delete onboarding keys")?
  .iter()
  .map(onboarding_key_record)
  .collect()
}
