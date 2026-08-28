use cicada_client::{
  api::write::{CreateFilesystem, UpdateFilesystem},
  entities::filesystem::{
    ArchivedFilesystemListItem, FilesystemId, FilesystemRecord,
  },
};
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::sql::{
  id_uuid, ids_uuid, maybe_id, restored_name_candidates,
  restored_names_exhausted,
};
use crate::db::{
  pool,
  row::{archived_filesystem_list_item, filesystem_record},
  sql::{
    InsertBuilder, Page, UpdateBuilder, bind_terms, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};

pub async fn list_all_filesystems(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("f.name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT f.*, fp.provider_id FROM filesystems f
       LEFT JOIN filesystem_provider_filesystems fp
         ON fp.filesystem = f.id
       WHERE f.archived IS NULL{terms_sql}
       ORDER BY LOWER(f.name), f.name
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for filesystems")?
  .iter()
  .map(filesystem_record)
  .collect()
}

/// Archived filesystems, optionally only the given ids (permission
/// narrowing for non admin clients). Each comes with counts of all
/// the nodes on it (archived or not; all of them come back on
/// restore and are deleted on a permanent delete).
pub async fn list_archived_filesystems(
  ids: Option<Vec<FilesystemId>>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<ArchivedFilesystemListItem>> {
  let ids = ids.as_deref().map(ids_uuid).transpose()?;
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("f.name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT f.*, fp.provider_id,
       COALESCE(c.folders, 0) AS folders,
       COALESCE(c.files, 0) AS files
     FROM filesystems f
     LEFT JOIN filesystem_provider_filesystems fp
       ON fp.filesystem = f.id
     LEFT JOIN (
       SELECT filesystem,
         COUNT(*) FILTER (WHERE kind = 'Folder') AS folders,
         COUNT(*) FILTER (WHERE kind = 'File') AS files
       FROM nodes
       GROUP BY filesystem
     ) c ON c.filesystem = f.id
     WHERE f.archived IS NOT NULL
       AND ($1::uuid[] IS NULL OR f.id = ANY($1))
       {terms_sql}
     ORDER BY f.archived DESC, LOWER(f.name), f.name
     LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(ids)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for archived filesystems")?
  .iter()
  .map(archived_filesystem_list_item)
  .collect()
}

/// Active filesystem count, optionally narrowed to the given ids
/// (permission narrowing for non admin clients).
pub async fn count_filesystems(
  ids: Option<Vec<uuid::Uuid>>,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM filesystems
       WHERE archived IS NULL
         AND ($1::uuid[] IS NULL OR id = ANY($1))",
    )
    .bind(ids)
    .fetch_one(pool())
    .await
    .context("Failed to count filesystems")?,
  )
}

pub async fn get_filesystem(
  id_or_name: String,
) -> mogh_error::Result<FilesystemRecord> {
  sqlx::query(
    "SELECT f.*, fp.provider_id FROM filesystems f
     LEFT JOIN filesystem_provider_filesystems fp
       ON fp.filesystem = f.id
     WHERE (f.id = $1 OR f.name = $2) AND f.archived IS NULL",
  )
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

/// Archive-before-delete: an already archived filesystem is deleted
/// for real (cascading its nodes), an active one is archived.
pub async fn delete_filesystem(
  id: FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  let id = id_uuid(&id)?;
  let purged = sqlx::query(
    "DELETE FROM filesystems
     WHERE id = $1 AND archived IS NOT NULL RETURNING *",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to delete filesystem")?;
  if let Some(row) = &purged {
    return filesystem_record(row);
  }
  sqlx::query(
    "UPDATE filesystems SET archived = now()
     WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to archive filesystem")?
  .as_ref()
  .map(filesystem_record)
  .context("No Filesystem matching given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// See [delete_filesystem]: already archived ids are deleted for
/// real, active ids are archived.
pub async fn batch_delete_filesystems(
  ids: Vec<FilesystemId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let mut deleted = sqlx::query(
    "DELETE FROM filesystems
     WHERE id = ANY($1) AND archived IS NOT NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to delete filesystems")?
  .iter()
  .map(filesystem_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let archived = sqlx::query(
    "UPDATE filesystems SET archived = now()
     WHERE id = ANY($1) AND archived IS NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to archive filesystems")?
  .iter()
  .map(filesystem_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  tx.commit()
    .await
    .context("Failed to commit filesystem delete transaction")?;
  deleted.extend(archived);
  Ok(deleted)
}

/// Restore an archived filesystem, renaming it with a ` (restored)`
/// suffix if an active filesystem took its name in the meantime.
pub async fn restore_filesystem(
  id: FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  let id = id_uuid(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  let filesystem =
    sqlx::query("SELECT * FROM filesystems WHERE id = $1 FOR UPDATE")
      .bind(id)
      .fetch_optional(&mut *tx)
      .await
      .context("Failed to query database for filesystem")?
      .as_ref()
      .map(filesystem_record)
      .context("No Filesystem matching given ID")
      .status_code(StatusCode::NOT_FOUND)??;
  if filesystem.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Filesystem is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let mut free = None;
  for name in restored_name_candidates(&filesystem.name) {
    let taken: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM filesystems
       WHERE name = $1 AND archived IS NULL)",
    )
    .bind(&name)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to check filesystem name availability")?;
    if !taken {
      free = Some(name);
      break;
    }
  }
  let name =
    free.ok_or_else(|| restored_names_exhausted(&filesystem.name))?;

  let restored = sqlx::query(
    "UPDATE filesystems SET archived = NULL, name = $2
     WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .bind(&name)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to restore filesystem")
  .map(|row| filesystem_record(&row))??;

  tx.commit()
    .await
    .context("Failed to commit filesystem restore transaction")?;

  Ok(restored)
}
