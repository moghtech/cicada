use cicada_client::{
  api::write::{CreateFilesystem, UpdateFilesystem},
  entities::filesystem::{FilesystemId, FilesystemRecord},
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{pool, row::filesystem_record, sql::UpdateBuilder};

pub async fn list_all_filesystems()
-> mogh_error::Result<Vec<FilesystemRecord>> {
  sqlx::query("SELECT * FROM filesystems ORDER BY LOWER(name), name")
    .fetch_all(pool())
    .await
    .context("Failed to query database for filesystems")?
    .iter()
    .map(filesystem_record)
    .collect()
}

pub async fn get_filesystem(
  id_or_name: String,
) -> mogh_error::Result<FilesystemRecord> {
  sqlx::query("SELECT * FROM filesystems WHERE id = $1 OR name = $1")
    .bind(id_or_name)
    .fetch_optional(pool())
    .await
    .context("Failed to query database")?
    .as_ref()
    .map(filesystem_record)
    .context("Failed to find filesystem with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn create_filesystem(
  body: CreateFilesystem,
) -> mogh_error::Result<FilesystemRecord> {
  sqlx::query(
    "INSERT INTO filesystems
      (id, name, checkpointing, interpolation, encryption_key, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $6)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(body.name)
  .bind(body.checkpointing.unwrap_or_default().as_ref())
  .bind(body.interpolation.unwrap_or_default().as_ref())
  .bind(body.encryption_key.map(|k| k.0))
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create Filesystem on database")
  .map(|row| filesystem_record(&row))?
}

pub async fn update_filesystem(
  body: UpdateFilesystem,
) -> mogh_error::Result<FilesystemRecord> {
  let mut update = UpdateBuilder::new("filesystems");
  update
    .set_opt("name", body.name)
    .set_opt(
      "checkpointing",
      body.checkpointing.map(|v| v.as_ref().to_string()),
    )
    .set_opt(
      "interpolation",
      body.interpolation.map(|v| v.as_ref().to_string()),
    )
    .set_opt("encryption_key", body.encryption_key.map(|k| k.0));
  update
    .fetch_updated(body.id.0, pool())
    .await
    .context("Failed to update filesystem")?
    .as_ref()
    .map(filesystem_record)
    .context("Failed to find filesystem with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_filesystem(
  id: FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  sqlx::query("DELETE FROM filesystems WHERE id = $1 RETURNING *")
    .bind(id.0)
    .fetch_optional(pool())
    .await
    .context("Failed to delete filesystem")?
    .as_ref()
    .map(filesystem_record)
    .context("No Filesystem matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_filesystems(
  ids: Vec<FilesystemId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
  sqlx::query(
    "DELETE FROM filesystems WHERE id = ANY($1) RETURNING *",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to delete filesystems")?
  .iter()
  .map(filesystem_record)
  .collect()
}
