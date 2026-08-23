use cicada_client::{
  api::write::{CreateFilesystem, UpdateFilesystem},
  entities::filesystem::{FilesystemId, FilesystemRecord},
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::sql::{id_uuid, ids_uuid, maybe_id};
use crate::db::{
  pool,
  row::filesystem_record,
  sql::{InsertBuilder, UpdateBuilder, set_fields, set_opt_fields},
};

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
  sqlx::query("SELECT * FROM filesystems WHERE id = $1 OR name = $2")
    .bind(maybe_id::<FilesystemId>(&id_or_name))
    .bind(&id_or_name)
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
  let mut insert = InsertBuilder::new("filesystems");
  set_fields!(insert, body: {
    name,
    checkpointing =>
      body.checkpointing.unwrap_or_default().as_ref().to_string(),
    interpolation =>
      body.interpolation.unwrap_or_default().as_ref().to_string(),
    encryption_key => body.encryption_key.as_ref().map(id_uuid).transpose()?,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Filesystem on database")
    .map(|row| filesystem_record(&row))?
}

pub async fn update_filesystem(
  body: UpdateFilesystem,
) -> mogh_error::Result<FilesystemRecord> {
  let mut update = UpdateBuilder::new("filesystems");
  set_opt_fields!(update, body: {
    name,
    checkpointing => body.checkpointing.map(|v| v.as_ref().to_string()),
    interpolation => body.interpolation.map(|v| v.as_ref().to_string()),
    encryption_key => body.encryption_key.as_ref().map(id_uuid).transpose()?,
  });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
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
    .bind(id_uuid(&id)?)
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
  let ids = ids_uuid(&ids)?;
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
