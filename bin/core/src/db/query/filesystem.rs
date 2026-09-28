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
use sqlx::{Postgres, Transaction};

use crate::db::query::filesystem_source::{
  Source, clear_source, set_source,
};
use crate::db::sql::{
  archive_or_purge, free_restored_name, id_uuid, ids_uuid, maybe_id,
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
/// clauses too.
fn provider_endpoint_col(table: &str) -> String {
  format!(
    "(SELECT endpoint FROM filesystem_providers p \
    WHERE p.id = {table}.provider) AS provider_endpoint"
  )
}

/// Selects the source provider's kind alongside `*` (as
/// `provider_kind`): the derived `link` is a clone URL for a git
/// provider, and the remote filesystem's page for a Cicada one.
fn provider_kind_col(table: &str) -> String {
  format!(
    "(SELECT kind FROM filesystem_providers p \
    WHERE p.id = {table}.provider) AS provider_kind"
  )
}

/// Selects the count of nodes (archived included) still holding
/// data under a key other than the filesystem's alongside `*` (as
/// `unrotated_nodes`), so records carry the derived rotation
/// health (see row::filesystem_record). `table` names / aliases
/// the filesystems table in the surrounding query. Served by the
/// partial `nodes_fs_key` index, whose predicate names the key (a
/// node holds data exactly when it names one: `nodes_data_keyed`).
fn unrotated_nodes_col(table: &str) -> String {
  format!(
    "(SELECT COUNT(*) FROM nodes n \
    WHERE n.filesystem = {table}.id AND n.encryption_key IS NOT NULL \
    AND n.encryption_key IS DISTINCT FROM {table}.encryption_key) \
    AS unrotated_nodes"
  )
}

/// `{table}.*` plus the derived [provider_endpoint_col],
/// [provider_kind_col] and [unrotated_nodes_col]: the column list
/// of every select and `RETURNING` mapped by
/// row::filesystem_record, which requires them all, so a write's
/// read-back has the same shape as a Get. `table` names / aliases
/// the filesystems table in the query.
pub(crate) fn record_cols(table: &str) -> String {
  format!(
    "{table}.*, {}, {}, {}",
    provider_endpoint_col(table),
    provider_kind_col(table),
    unrotated_nodes_col(table),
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
  let cols = record_cols("filesystems");
  let order = sort.order();
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM filesystems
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

/// [list_all_filesystems] narrowed to the given ids: the listing
/// for a non admin client, whose policies grant `ids`.
pub async fn list_filesystems_by_ids(
  ids: Vec<uuid::Uuid>,
  terms: &[String],
  page: Page,
  sort: Sort<FilesystemSortBy>,
  provider: Option<&FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 5, terms);
  let cols = record_cols("filesystems");
  let order = sort.order();
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM filesystems
       WHERE id = ANY($1) AND archived IS NULL
         AND ($4::uuid IS NULL OR provider = $4){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(ids)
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
  let cols = record_cols("f");
  // Correlated counts (via nodes_fs_parent) rather than an
  // uncorrelated GROUP BY over every node: the archive page only
  // counts the filesystems it lists.
  bind_terms(
    query_dyn(format!(
      "SELECT {cols},
       (SELECT COUNT(*) FROM nodes n
        WHERE n.filesystem = f.id AND n.kind = 'Folder') AS folders,
       (SELECT COUNT(*) FROM nodes n
        WHERE n.filesystem = f.id AND n.kind = 'File') AS files
     FROM filesystems f
     WHERE f.archived IS NOT NULL
       AND ($1::uuid[] IS NULL OR f.id = ANY($1))
       {terms_sql}
     ORDER BY f.archived DESC, LOWER(f.name), f.name, f.id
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

/// The active filesystem with the id or name. Names are free text,
/// so one can spell another filesystem's id: the id match wins, so
/// a reference always resolves to the same filesystem (like
/// environment references).
pub async fn get_filesystem(
  id_or_name: String,
) -> mogh_error::Result<FilesystemRecord> {
  query_dyn(format!(
    "SELECT {} FROM filesystems
     WHERE (id = $1 OR name = $2) AND archived IS NULL
     ORDER BY (id = $1) IS TRUE DESC
     LIMIT 1",
    record_cols("filesystems"),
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
    source_environments =>
      body.source_environments.clone().unwrap_or_default(),
  });
  insert.returning(record_cols("filesystems"));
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
    "SELECT {} FROM filesystems WHERE id = $1",
    record_cols("filesystems"),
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
/// first file write (by the api, or a git sync) pins the
/// filesystem-wide key, so every later file lands on the same one.
///
/// Returns the filesystem's key after the pin: `key`, or the one a
/// concurrent pin (or an update) set first, which the caller then
/// encrypts under instead. Read in its own statement after the
/// update, so under READ COMMITTED it sees a concurrent pin the
/// update waited for.
pub async fn pin_encryption_key(
  id: &FilesystemId,
  key: &cicada_client::entities::encryption_key::EncryptionKeyId,
) -> mogh_error::Result<
  cicada_client::entities::encryption_key::EncryptionKeyId,
> {
  use cicada_client::entities::typeid::ResourceId as _;
  let id = id_uuid(id)?;
  sqlx::query(
    "UPDATE filesystems SET encryption_key = $2
     WHERE id = $1 AND encryption_key IS NULL",
  )
  .bind(id)
  .bind(id_uuid(key)?)
  .execute(pool())
  .await
  .context("Failed to pin filesystem encryption key")?;
  let pinned: Option<uuid::Uuid> = sqlx::query_scalar(
    "SELECT encryption_key FROM filesystems WHERE id = $1",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to query filesystem encryption key")?
  .context("Failed to find filesystem with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?;
  Ok(match pinned {
    Some(pinned) => {
      cicada_client::entities::encryption_key::EncryptionKeyId::from_u128(
        pinned.as_u128(),
      )
    }
    // Cleared again in between: write under the requested key.
    None => key.clone(),
  })
}

/// How an update changes the filesystem's source, resolved by the
/// write handler (which merges the request's partial source
/// fields with the current source and verifies the result).
pub enum SourceChange {
  /// Leave the source columns untouched.
  Keep,
  /// Write the merged source.
  Set(Source),
  /// Write the merged source, resetting the synced nodes'
  /// interpolation modes to `Inherit`: a move from a Cicada
  /// provider (which set them) to a git one (which leaves them).
  SetResetModes(Source),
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
    SourceChange::Set(source) => {
      set_source(&mut tx, source, false).await?
    }
    SourceChange::SetResetModes(source) => {
      set_source(&mut tx, source, true).await?
    }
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
  batch_delete_filesystems(vec![id])
    .await?
    .pop()
    .context("No Filesystem matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// See [delete_filesystem]: already archived ids are deleted for
/// real, active ids are archived, in one transaction.
pub async fn batch_delete_filesystems(
  ids: Vec<FilesystemId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let affected = archive_or_purge(
    &mut tx,
    "filesystems",
    &ids,
    "",
    &record_cols("filesystems"),
    filesystem_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit filesystem delete transaction")?;
  Ok(affected)
}

/// Restore an archived filesystem, renaming it with a ` (restored)`
/// suffix if an active filesystem took its name in the meantime.
pub async fn restore_filesystem(
  id: FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin filesystem restore transaction")?;
  let restored = restore_filesystem_on(&mut tx, id).await?;
  tx.commit()
    .await
    .context("Failed to commit filesystem restore transaction")?;
  Ok(restored)
}

/// [restore_filesystem] on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived and to be
/// on an active encryption key (409 otherwise, see
/// [ensure_key_active](super::encryption_key::ensure_key_active)),
/// renamed if an active row took its name, and un-archived —
/// nothing commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_filesystem_on(
  tx: &mut Transaction<'_, Postgres>,
  id: FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  let id = id_uuid(&id)?;
  let filesystem = query_dyn(format!(
    "SELECT {} FROM filesystems WHERE id = $1 FOR UPDATE",
    record_cols("filesystems"),
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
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
  // Its key may have been archived after it (409 until restored).
  super::encryption_key::ensure_key_active(
    tx,
    filesystem.encryption_key.as_ref(),
  )
  .await?;

  let name = free_restored_name(
    tx,
    "filesystems",
    "",
    |query| query,
    &filesystem.name,
  )
  .await?;

  let restored = query_dyn(format!(
    "UPDATE filesystems SET archived = NULL, name = $2
     WHERE id = $1 RETURNING {}",
    record_cols("filesystems"),
  ))
  .bind(id)
  .bind(&name)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore filesystem")
  .map(|row| filesystem_record(&row))??;

  Ok(restored)
}
