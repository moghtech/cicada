use cicada_client::{
  api::write::{CreateDevice, UpdateDevice},
  entities::device::{DeviceId, DeviceRecord, DeviceSortBy},
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  pool,
  row::device_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for DeviceSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      DeviceSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      DeviceSortBy::Enabled => SortKeys {
        keys: &["enabled"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: true,
      },
      DeviceSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      DeviceSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_devices(
  terms: &[String],
  page: Page,
  sort: Sort<DeviceSortBy>,
) -> mogh_error::Result<Vec<DeviceRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM devices WHERE TRUE{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for Devices")?
  .iter()
  .map(device_record)
  .collect()
}

pub async fn get_device(
  device_id: &str,
) -> mogh_error::Result<DeviceRecord> {
  sqlx::query("SELECT * FROM devices WHERE id = $1")
    .bind(parse_id::<DeviceId>(device_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for device")?
    .as_ref()
    .map(device_record)
    .context("No device found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// The device row by id, or None when it no longer exists — for
/// callers (the ws session recheck) that must distinguish a
/// removed device from a transient query failure.
pub async fn find_device(
  id: &DeviceId,
) -> mogh_error::Result<Option<DeviceRecord>> {
  sqlx::query("SELECT * FROM devices WHERE id = $1")
    .bind(parse_id::<DeviceId>(&id.0)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for device")?
    .as_ref()
    .map(device_record)
    .transpose()
}

pub async fn find_device_with_public_key(
  public_key: String,
) -> mogh_error::Result<Option<DeviceRecord>> {
  sqlx::query("SELECT * FROM devices WHERE public_key = $1")
    .bind(public_key)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for device")?
    .as_ref()
    .map(device_record)
    .transpose()
}

/// Persist a connected device's last_seen (see
/// `crate::ws::registry`). Monotonic: never moves the column
/// backwards (a stale flush racing a fresher one).
pub async fn set_device_last_seen(
  id: &DeviceId,
  last_seen: chrono::DateTime<chrono::Utc>,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE devices
     SET last_seen_at = GREATEST(COALESCE(last_seen_at, 'epoch'), $2)
     WHERE id = $1",
  )
  .bind(parse_id::<DeviceId>(&id.0)?)
  .bind(last_seen)
  .execute(pool())
  .await
  .context("Failed to persist device last_seen")?;
  Ok(())
}

pub async fn create_device(
  body: CreateDevice,
) -> mogh_error::Result<DeviceRecord> {
  let mut insert = InsertBuilder::new("devices");
  set_fields!(insert, body: { name, public_key, enabled, groups });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Device on database")
    .map(|row| device_record(&row))?
}

pub async fn update_device(
  body: UpdateDevice,
) -> mogh_error::Result<DeviceRecord> {
  let mut update = UpdateBuilder::new("devices");
  set_opt_fields!(update, body: { name, public_key, enabled, groups });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update device")?
    .as_ref()
    .map(device_record)
    .context("Failed to find device with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_device(
  id: String,
) -> mogh_error::Result<DeviceRecord> {
  sqlx::query("DELETE FROM devices WHERE id = $1 RETURNING *")
    .bind(parse_id::<DeviceId>(&id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to delete device")?
    .as_ref()
    .map(device_record)
    .context("No Device matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_devices(
  ids: Vec<DeviceId>,
) -> mogh_error::Result<Vec<DeviceRecord>> {
  let ids = ids_uuid(&ids)?;
  sqlx::query("DELETE FROM devices WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete devices")?
    .iter()
    .map(device_record)
    .collect()
}
