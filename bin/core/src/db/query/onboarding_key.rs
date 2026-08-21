use cicada_client::{
  api::write::UpdateOnboardingKey,
  entities::{
    Iso8601Timestamp,
    onboarding_key::{OnboardingKeyId, OnboardingKeyRecord},
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool,
  row::onboarding_key_record,
  sql::{InsertBuilder, UpdateBuilder, set_fields, set_opt_fields},
};

pub async fn list_all_onboarding_keys()
-> mogh_error::Result<Vec<OnboardingKeyRecord>> {
  sqlx::query(
    "SELECT * FROM onboarding_keys ORDER BY LOWER(name), name",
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
    .bind(onboarding_key_id)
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

pub struct CreateOnboardingKeyQuery {
  pub name: String,
  pub public_key: String,
  pub enabled: bool,
  pub expires: Option<Iso8601Timestamp>,
  pub groups: Option<Vec<String>>,
}

pub async fn create_onboarding_key(
  query: CreateOnboardingKeyQuery,
) -> mogh_error::Result<OnboardingKeyRecord> {
  let mut insert = InsertBuilder::new("onboarding_keys");
  set_fields!(insert, query: {
    name,
    public_key,
    enabled,
    expires => query.expires.map(chrono::DateTime::<chrono::Utc>::from),
    groups => query.groups.unwrap_or_default(),
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create OnboardingKey on database")
    .map(|row| onboarding_key_record(&row))?
}

pub async fn update_onboarding_key(
  body: UpdateOnboardingKey,
) -> mogh_error::Result<OnboardingKeyRecord> {
  let mut update = UpdateBuilder::new("onboarding_keys");
  set_opt_fields!(update, body: { name, public_key, enabled, groups });
  update
    .fetch_updated(body.id.0, pool())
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
    .bind(id)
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
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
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
