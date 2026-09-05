use cicada_client::{
  api::write::{CreateEnvironment, UpdateEnvironment},
  entities::{
    encryption_key::EncryptionKeyId,
    environment::{
      ArchivedEnvironmentListItem, EnvironmentId, EnvironmentRecord,
      EnvironmentSortBy,
    },
  },
};
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};

use crate::db::sql::{
  archive_or_purge, free_restored_name, id_uuid, ids_uuid, maybe_id,
};
use crate::db::{
  pool,
  row::{archived_environment_list_item, environment_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

/// Selects the count of secrets (archived included) still holding
/// data under a key other than the environment's alongside `*` (as
/// `unrotated_secrets`), so records carry the derived rotation
/// health (see row::environment_record). `table` names / aliases
/// the environments table in the surrounding query. Served by the
/// partial `secrets_env_key` index.
fn unrotated_secrets_col(table: &str) -> String {
  format!(
    "(SELECT COUNT(*) FROM secrets s \
    WHERE s.environment = {table}.id AND s.data_data IS NOT NULL \
    AND s.encryption_key IS DISTINCT FROM {table}.encryption_key) \
    AS unrotated_secrets"
  )
}

/// `{table}.*` plus the derived [unrotated_secrets_col]: the
/// column list of every select and `RETURNING` mapped by
/// row::environment_record, which requires it, so a write's
/// read-back has the same shape as a Get. `table` names / aliases
/// the environments table in the query.
pub(crate) fn record_cols(table: &str) -> String {
  format!("{table}.*, {}", unrotated_secrets_col(table))
}

impl SortWhitelist for EnvironmentSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      EnvironmentSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      EnvironmentSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      EnvironmentSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_environments(
  terms: &[String],
  page: Page,
  sort: Sort<EnvironmentSortBy>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  let cols = record_cols("environments");
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM environments
       WHERE archived IS NULL{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for environments")?
  .iter()
  .map(environment_record)
  .collect()
}

/// The active environments among the given ids: the listing of a
/// client whose policies grant specific environments (see
/// [crate::permission::granted_environments]).
pub async fn list_environments_by_ids(
  ids: Vec<uuid::Uuid>,
  terms: &[String],
  page: Page,
  sort: Sort<EnvironmentSortBy>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 4, terms);
  let cols = record_cols("environments");
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM environments
       WHERE id = ANY($1) AND archived IS NULL{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(ids)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for environments")?
  .iter()
  .map(environment_record)
  .collect()
}

/// Archived environments, optionally only the given ids
/// (permission narrowing for non admin clients). Each comes with
/// the count of all the secrets in it (archived or not; all of
/// them come back on restore and are deleted on a permanent
/// delete).
pub async fn list_archived_environments(
  ids: Option<Vec<uuid::Uuid>>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<ArchivedEnvironmentListItem>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("e.name", 4, terms);
  let cols = record_cols("e");
  bind_terms(
    query_dyn(format!(
      "SELECT {cols},
       (SELECT COUNT(*) FROM secrets s
        WHERE s.environment = e.id) AS secrets
     FROM environments e
     WHERE e.archived IS NOT NULL
       AND ($1::uuid[] IS NULL OR e.id = ANY($1))
       {terms_sql}
     ORDER BY e.archived DESC, LOWER(e.name), e.name, e.id
     LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(ids)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for archived environments")?
  .iter()
  .map(archived_environment_list_item)
  .collect()
}

/// Active environment count.
/// Active environments, optionally only the given ids (the
/// permission narrowing of non admin clients).
pub async fn count_environments(
  ids: Option<Vec<uuid::Uuid>>,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM environments
       WHERE archived IS NULL
         AND ($1::uuid[] IS NULL OR id = ANY($1))",
    )
    .bind(ids)
    .fetch_one(pool())
    .await
    .context("Failed to count environments")?,
  )
}

/// An active environment by id or name.
pub async fn get_environment(
  id_or_name: &str,
) -> mogh_error::Result<EnvironmentRecord> {
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE (id = $1 OR name = $2) AND archived IS NULL",
    record_cols("environments"),
  ))
  .bind(maybe_id::<EnvironmentId>(id_or_name))
  .bind(id_or_name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .context("Failed to find environment with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
}

/// The record by id, archived or not: the read-back of the write
/// paths, which must not 404 a write that landed on an archived
/// environment (unlike [get_environment], which serves reads of
/// active environments only).
pub async fn fetch_any(
  id: &EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  query_dyn(format!(
    "SELECT {} FROM environments WHERE id = $1",
    record_cols("environments"),
  ))
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .context("Failed to find environment with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
}

/// The environments with the given names, active only — the
/// resolution step for the name-addressed edges (interpolation
/// requests, the Vault API). Names with no active environment are
/// simply absent from the result.
pub async fn resolve_environment_names(
  names: &[String],
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  if names.is_empty() {
    return Ok(Vec::new());
  }
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE name = ANY($1) AND archived IS NULL",
    record_cols("environments"),
  ))
  .bind(names.to_vec())
  .fetch_all(pool())
  .await
  .context("Failed to resolve environment names")?
  .iter()
  .map(environment_record)
  .collect()
}

/// The active environment with the given name, if any — the Vault
/// API's path segment resolution.
pub async fn find_environment_by_name(
  name: &str,
) -> mogh_error::Result<Option<EnvironmentRecord>> {
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE name = $1 AND archived IS NULL",
    record_cols("environments"),
  ))
  .bind(name.to_string())
  .fetch_optional(pool())
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .transpose()
}

/// Active environment names, for the Vault mount root LIST.
pub async fn list_environment_names()
-> mogh_error::Result<Vec<(EnvironmentId, String)>> {
  Ok(
    sqlx::query_as::<_, (uuid::Uuid, String)>(
      "SELECT id, name FROM environments
       WHERE archived IS NULL
       ORDER BY name",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query database for environment names")?
    .into_iter()
    .map(|(id, name)| {
      use cicada_client::entities::typeid::ResourceId as _;
      (EnvironmentId::from_u128(id.as_u128()), name)
    })
    .collect(),
  )
}

pub async fn create_environment(
  body: CreateEnvironment,
) -> mogh_error::Result<EnvironmentRecord> {
  let mut insert = InsertBuilder::new("environments");
  set_fields!(insert, body: {
    name,
    description,
    encryption_key =>
      body.encryption_key.as_ref().map(id_uuid).transpose()?,
  });
  insert.returning(record_cols("environments"));
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Environment on database")
    .map(|row| environment_record(&row))?
}

pub async fn update_environment(
  body: &UpdateEnvironment,
) -> mogh_error::Result<EnvironmentRecord> {
  // With no scalar field set this still bumps updated_at, and
  // doubles as the existence check.
  let mut update = UpdateBuilder::new("environments");
  set_opt_fields!(update, body: {
    name => body.name.clone(),
    description => body.description.clone(),
    encryption_key =>
      body.encryption_key.as_ref().map(id_uuid).transpose()?,
  });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update environment")?
    .context("Failed to find environment with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  fetch_any(&body.id).await
}

/// Adopt `key` as the environment's key only if it has none yet
/// (an environment created before any encryption key existed): the
/// first secret write pins the environment-wide key, so every
/// later secret lands on the same one.
pub async fn pin_encryption_key(
  id: &EnvironmentId,
  key: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE environments SET encryption_key = $2
     WHERE id = $1 AND encryption_key IS NULL",
  )
  .bind(id_uuid(id)?)
  .bind(id_uuid(key)?)
  .execute(pool())
  .await
  .context("Failed to pin environment encryption key")?;
  Ok(())
}

/// Archive-before-delete: an already archived environment is
/// deleted for real (cascading its secrets and mappings), an
/// active one is archived.
pub async fn delete_environment(
  id: EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  batch_delete_environments(vec![id])
    .await?
    .pop()
    .context("No Environment matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// See [delete_environment]: already archived ids are deleted for
/// real, active ids are archived, in one transaction.
pub async fn batch_delete_environments(
  ids: Vec<EnvironmentId>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let affected = archive_or_purge(
    &mut tx,
    "environments",
    &ids,
    "",
    &record_cols("environments"),
    environment_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit environment delete transaction")?;
  Ok(affected)
}

/// Restore an archived environment, renaming it with a
/// ` (restored)` suffix if an active environment took its name in
/// the meantime.
pub async fn restore_environment(
  id: EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin environment restore transaction")?;
  let restored = restore_environment_on(&mut tx, id).await?;
  tx.commit()
    .await
    .context("Failed to commit environment restore transaction")?;
  Ok(restored)
}

/// [restore_environment] on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived, renamed
/// if an active row took its name, and un-archived — nothing
/// commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_environment_on(
  tx: &mut Transaction<'_, Postgres>,
  id: EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  let id = id_uuid(&id)?;
  let environment = query_dyn(format!(
    "SELECT {} FROM environments WHERE id = $1 FOR UPDATE",
    record_cols("environments"),
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .context("No Environment matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  if environment.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Environment is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let name = free_restored_name(
    tx,
    "environments",
    "",
    |query| query,
    &environment.name,
  )
  .await?;

  let restored = query_dyn(format!(
    "UPDATE environments SET archived = NULL, name = $2
     WHERE id = $1 RETURNING {}",
    record_cols("environments"),
  ))
  .bind(id)
  .bind(&name)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore environment")
  .map(|row| environment_record(&row))??;

  Ok(restored)
}

/// Environments using the key as their environment-wide encryption
/// key, for the key usage listing.
pub async fn list_environments_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE encryption_key = $1 ORDER BY name ASC",
    record_cols("environments"),
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query environments by encryption key")?
  .iter()
  .map(environment_record)
  .collect()
}
