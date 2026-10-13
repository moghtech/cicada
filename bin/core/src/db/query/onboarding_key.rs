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

pub async fn list_all_onboarding_keys(
  terms: &[String],
  page: Page,
  sort: Sort<OnboardingKeySortBy>,
) -> mogh_error::Result<Vec<OnboardingKeyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM onboarding_keys WHERE TRUE{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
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

/// Every onboarding key bound to a trusted issuer rule, as
/// `(issuer_id, rule_id, key id, key name)`: which rules are taken,
/// and by which key, for the rules listing.
pub async fn list_bound_keys()
-> mogh_error::Result<Vec<(String, String, OnboardingKeyId, String)>>
{
  sqlx::query(
    "SELECT issuer_id, rule_id, id, name FROM onboarding_keys
     WHERE issuer_id IS NOT NULL",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query the onboarding keys bound to rules")?
  .iter()
  .map(|row| {
    Ok((
      row.try_get("issuer_id")?,
      row.try_get("rule_id")?,
      super::super::row::get_id::<OnboardingKeyId>(row, "id")?,
      row.try_get("name")?,
    ))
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

/// A `public_key` given is validated and stored in its canonical
/// form, like a device's
/// ([normalize_public_key](super::device::normalize_public_key),
/// 400).
pub async fn update_onboarding_key(
  body: UpdateOnboardingKey,
) -> mogh_error::Result<OnboardingKeyRecord> {
  let device_key_max_age_secs = body
    .device_key_max_age_secs
    .map(super::device::validate_key_max_age)
    .transpose()?;
  let device_delete_after_disconnect_secs = body
    .device_delete_after_disconnect_secs
    .map(super::device::validate_delete_after_disconnect)
    .transpose()?;
  let public_key = body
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
    public_key => public_key,
    issuer_id,
    rule_id,
    enabled,
    groups,
    cidr_whitelist,
    device_key_max_age_secs => device_key_max_age_secs,
    device_delete_after_disconnect_secs =>
      device_delete_after_disconnect_secs,
  });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update onboarding key")?
    .as_ref()
    .map(onboarding_key_record)
    .context("Failed to find onboarding key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_onboarding_key(
  id: String,
) -> mogh_error::Result<OnboardingKeyRecord> {
  sqlx::query("DELETE FROM onboarding_keys WHERE id = $1 RETURNING *")
    .bind(parse_id::<OnboardingKeyId>(&id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to delete onboarding key")?
    .as_ref()
    .map(onboarding_key_record)
    .context("No OnboardingKey matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_onboarding_keys(
  ids: Vec<OnboardingKeyId>,
) -> mogh_error::Result<Vec<OnboardingKeyRecord>> {
  let ids = ids_uuid(&ids)?;
  sqlx::query(
    "DELETE FROM onboarding_keys WHERE id = ANY($1) RETURNING *",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to delete onboarding keys")?
  .iter()
  .map(onboarding_key_record)
  .collect()
}
