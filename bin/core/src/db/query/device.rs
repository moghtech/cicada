use cicada_client::{
  api::write::{CreateDevice, UpdateDevice},
  entities::device::{DeviceId, DeviceRecord},
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{pool, row::device_record, sql::UpdateBuilder};

pub async fn list_all_devices()
-> mogh_error::Result<Vec<DeviceRecord>> {
  sqlx::query("SELECT * FROM devices ORDER BY LOWER(name), name")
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
    .bind(device_id)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for device")?
    .as_ref()
    .map(device_record)
    .context("No device found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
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

pub async fn create_device(
  body: CreateDevice,
) -> mogh_error::Result<DeviceRecord> {
  sqlx::query(
    "INSERT INTO devices
      (id, name, public_key, enabled, groups, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $6)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(body.name)
  .bind(body.public_key)
  .bind(body.enabled)
  .bind(body.groups)
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create Device on database")
  .map(|row| device_record(&row))?
}

pub async fn update_device(
  body: UpdateDevice,
) -> mogh_error::Result<DeviceRecord> {
  let mut update = UpdateBuilder::new("devices");
  update
    .set_opt("name", body.name)
    .set_opt("public_key", body.public_key)
    .set_opt("enabled", body.enabled)
    .set_opt("groups", body.groups);
  update
    .fetch_updated(body.id.0, pool())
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
    .bind(id)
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
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
  sqlx::query("DELETE FROM devices WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete devices")?
    .iter()
    .map(device_record)
    .collect()
}
