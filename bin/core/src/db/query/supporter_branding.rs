//! The branding of an organization's supporter key
//! (`mogh_supporter`): one row of json. Nothing in it is secret,
//! every user's browser reads it.

use mogh_error::anyhow::Context as _;
use mogh_supporter::SupporterBranding;
use sqlx::Row as _;

use crate::db::pool;

/// The stored branding as it was written. `None` while none was
/// set.
pub async fn get_supporter_branding()
-> mogh_error::Result<Option<serde_json::Value>> {
  let Some(row) = sqlx::query(
    "SELECT branding FROM supporter_branding WHERE id = 1",
  )
  .fetch_optional(pool())
  .await
  .context("Failed to query the supporter branding")?
  else {
    return Ok(None);
  };
  let branding = row
    .try_get::<serde_json::Value, _>("branding")
    .context("Failed to read the supporter branding")?;
  Ok(Some(branding))
}

/// Stores the branding, replacing a stored one.
pub async fn store_supporter_branding(
  branding: &SupporterBranding,
) -> mogh_error::Result<()> {
  let now = chrono::Utc::now();
  sqlx::query(
    "INSERT INTO supporter_branding (id, branding, created_at, \
    updated_at) VALUES (1, $1, $2, $2) \
    ON CONFLICT (id) DO UPDATE SET branding = EXCLUDED.branding",
  )
  .bind(sqlx::types::Json(branding))
  .bind(now)
  .execute(pool())
  .await
  .context("Failed to store the supporter branding")?;
  Ok(())
}
