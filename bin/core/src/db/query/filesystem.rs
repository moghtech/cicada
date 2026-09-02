use cicada_client::{
  api::write::{CreateFilesystem, UpdateFilesystem},
  entities::{
    filesystem::{
      ArchivedFilesystemListItem, FilesystemId, FilesystemRecord,
      FilesystemSortBy,
    },
    filesystem_provider::FilesystemProviderId,
  },
};
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::query::filesystem_source::{
  Source, clear_source, set_source,
};
use crate::db::sql::{
  id_uuid, ids_uuid, maybe_id, restored_name_candidates,
  restored_names_exhausted,
};
use crate::db::{
  pool,
  row::{archived_filesystem_list_item, filesystem_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

/// Selects the source provider's endpoint alongside `*` (as
/// `provider_endpoint`), so records carry the derived `link`
/// (see row::filesystem_record). `table` names / aliases the
/// filesystems table in the surrounding query. Works in RETURNING
/// clauses too; queries that skip it yield `link: null`.
pub(crate) fn provider_endpoint_col(table: &str) -> String {
  format!(
    "(SELECT endpoint FROM filesystem_providers p \
    WHERE p.id = {table}.provider) AS provider_endpoint"
  )
}

/// Selects the count of nodes (archived included) still holding
/// data under a key other than the filesystem's alongside `*` (as
/// `unrotated_nodes`), so records carry the derived rotation
/// health (see row::filesystem_record). `table` names / aliases
/// the filesystems table in the surrounding query. Queries that
/// skip it yield `unrotated_nodes: 0`.
pub(crate) fn unrotated_nodes_col(table: &str) -> String {
  format!(
    "(SELECT COUNT(*) FROM nodes n \
    WHERE n.filesystem = {table}.id AND n.data_data IS NOT NULL \
    AND n.encryption_key IS DISTINCT FROM {table}.encryption_key) \
    AS unrotated_nodes"
  )
}

impl SortWhitelist for FilesystemSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      FilesystemSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      FilesystemSortBy::Repo => SortKeys {
        keys: &["repo"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      FilesystemSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      FilesystemSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_filesystems(
  terms: &[String],
  page: Page,
  sort: Sort<FilesystemSortBy>,
  provider: Option<&FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 4, terms);
  let endpoint = provider_endpoint_col("filesystems");
  let unrotated = unrotated_nodes_col("filesystems");
  let order = sort.order();
  bind_terms(
    query_dyn(format!(
      "SELECT *, {endpoint}, {unrotated} FROM filesystems
       WHERE archived IS NULL
         AND ($3::uuid IS NULL OR provider = $3){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(provider.map(id_uuid).transpose()?),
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
  let endpoint = provider_endpoint_col("f");
  let unrotated = unrotated_nodes_col("f");
  bind_terms(
    query_dyn(format!(
      "SELECT f.*, {endpoint}, {unrotated},
       COALESCE(c.folders, 0) AS folders,
       COALESCE(c.files, 0) AS files
     FROM filesystems f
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
  query_dyn(format!(
    "SELECT *, {}, {} FROM filesystems
     WHERE (id = $1 OR name = $2) AND archived IS NULL",
    provider_endpoint_col("filesystems"),
    unrotated_nodes_col("filesystems"),
  ))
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

/// Create the filesystem, its (already normalized and verified)
/// source fields included.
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
    provider => body.provider.as_ref().map(id_uuid).transpose()?,
    repo,
    git_ref,
    subpath => body.subpath.clone().unwrap_or_default(),
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Filesystem on database")
    .map(|row| filesystem_record(&row))?
}

/// The record by id, archived or not: the read-back of the write
/// paths, which must not 404 a write that landed on an archived
/// filesystem (unlike [get_filesystem], which serves reads of
/// active filesystems only).
pub async fn fetch_any(
  id: &FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  query_dyn(format!(
    "SELECT *, {}, {} FROM filesystems WHERE id = $1",
    provider_endpoint_col("filesystems"),
    unrotated_nodes_col("filesystems"),
  ))
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for filesystem")?
  .as_ref()
  .map(filesystem_record)
  .context("Failed to find filesystem with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Adopt `key` as the filesystem's key only if it has none yet (a
/// filesystem created before any encryption key existed): the
/// first file write pins the filesystem-wide key, so every later
/// file lands on the same one.
pub async fn pin_encryption_key(
  id: &FilesystemId,
  key: &cicada_client::entities::encryption_key::EncryptionKeyId,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE filesystems SET encryption_key = $2
     WHERE id = $1 AND encryption_key IS NULL",
  )
  .bind(id_uuid(id)?)
  .bind(id_uuid(key)?)
  .execute(pool())
  .await
  .context("Failed to pin filesystem encryption key")?;
  Ok(())
}

/// How an update changes the filesystem's source, resolved by the
/// write handler (which merges the request's partial source
/// fields with the current source and verifies the result).
pub enum SourceChange {
  /// Leave the source columns untouched.
  Keep,
  /// Write the merged source.
  Set(Source),
  /// Release the source (back to a hand-managed filesystem).
  Clear,
}

pub async fn update_filesystem(
  body: &UpdateFilesystem,
  source: SourceChange,
) -> mogh_error::Result<FilesystemRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // With no scalar field set this still bumps updated_at, and
  // doubles as the existence check.
  let mut update = UpdateBuilder::new("filesystems");
  set_opt_fields!(update, body: {
    name => body.name.clone(),
    checkpointing => body.checkpointing.map(|v| v.as_ref().to_string()),
    interpolation => body.interpolation.map(|v| v.as_ref().to_string()),
    encryption_key => body.encryption_key.as_ref().map(id_uuid).transpose()?,
  });
  update
    .fetch_updated(id_uuid(&body.id)?, &mut *tx)
    .await
    .context("Failed to update filesystem")?
    .context("Failed to find filesystem with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  match &source {
    SourceChange::Keep => {}
    SourceChange::Set(source) => set_source(&mut tx, source).await?,
    SourceChange::Clear => clear_source(&mut tx, &body.id).await?,
  }
  tx.commit()
    .await
    .context("Failed to commit filesystem update")?;
  fetch_any(&body.id).await
}

/// Archive-before-delete: an already archived filesystem is deleted
/// for real (cascading its nodes), an active one is archived.
pub async fn delete_filesystem(
  id: FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  let id = id_uuid(&id)?;
  let purged = query_dyn(format!(
    "DELETE FROM filesystems
     WHERE id = $1 AND archived IS NOT NULL RETURNING *, {}",
    provider_endpoint_col("filesystems"),
  ))
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to delete filesystem")?;
  if let Some(row) = &purged {
    return filesystem_record(row);
  }
  query_dyn(format!(
    "UPDATE filesystems SET archived = now()
     WHERE id = $1 RETURNING *, {}",
    provider_endpoint_col("filesystems"),
  ))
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
  let mut deleted = query_dyn(format!(
    "DELETE FROM filesystems
     WHERE id = ANY($1) AND archived IS NOT NULL RETURNING *, {}",
    provider_endpoint_col("filesystems"),
  ))
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to delete filesystems")?
  .iter()
  .map(filesystem_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let archived = query_dyn(format!(
    "UPDATE filesystems SET archived = now()
     WHERE id = ANY($1) AND archived IS NULL RETURNING *, {}",
    provider_endpoint_col("filesystems"),
  ))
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

  let restored = query_dyn(format!(
    "UPDATE filesystems SET archived = NULL, name = $2
     WHERE id = $1 RETURNING *, {}",
    provider_endpoint_col("filesystems"),
  ))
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
