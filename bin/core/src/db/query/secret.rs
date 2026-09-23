use cicada_client::{
  api::{read::FindSecret, write::UpdateSecret},
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    environment::EnvironmentId,
    secret::{SecretId, SecretListItem, SecretRecord, SecretSortBy},
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::sql::{
  archive_or_purge, free_restored_name, id_uuid, ids_uuid, maybe_id,
  parse_id,
};
use crate::db::{
  pool,
  row::{SECRET_LIST_COLS, secret_list_item, secret_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, encrypted_data_update, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};

/// Selects the secret's environment path alongside `*` (as
/// `environment_name`), so records carry it without a second
/// query. `table` names / aliases the secrets table in the
/// surrounding query. Works in RETURNING clauses too. Required by
/// row::secret_list_item / secret_record: every select of the
/// table carries it (see [record_cols]), so a write's read-back
/// has the same shape as a Get.
pub(crate) fn environment_name_col(table: &str) -> String {
  format!(
    "(SELECT path FROM environments e \
    WHERE e.id = {table}.environment) AS environment_name"
  )
}

/// `*` plus the derived [environment_name_col]: the column list of
/// every unaliased `FROM secrets` select and `RETURNING` mapped by
/// row::secret_record.
pub(crate) fn record_cols() -> String {
  format!("*, {}", environment_name_col("secrets"))
}

impl SortWhitelist for SecretSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      SecretSortBy::Name => SortKeys {
        keys: &["LOWER(secrets.name)", "secrets.name"],
        tiebreak: &["secrets.environment"],
        natural_desc: false,
      },
      SecretSortBy::Environment => SortKeys {
        keys: &["LOWER(e.path)", "e.path"],
        tiebreak: &["LOWER(secrets.name)", "secrets.name"],
        natural_desc: false,
      },
      SecretSortBy::CreatedAt => SortKeys {
        keys: &["secrets.created_at", "secrets.id"],
        tiebreak: &[],
        natural_desc: true,
      },
      SecretSortBy::UpdatedAt => SortKeys {
        keys: &["secrets.updated_at", "secrets.id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// Secrets in the given environments, or all (in active
/// environments) when empty. Environments come in via JOIN (not
/// the [environment_name_col] subquery) so the environment-name
/// sort orders on the joined column instead of running the
/// subplan once per candidate row.
pub async fn list_secrets(
  environments: &[EnvironmentId],
  terms: &[String],
  page: Page,
  sort: Sort<SecretSortBy>,
) -> mogh_error::Result<Vec<SecretListItem>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("secrets.name", 4, terms);
  // The environment filter is only in the SQL when there is one,
  // so the unfiltered listing keeps a plan free of the array
  // guard (a `cardinality($1) = 0 OR ...` disjunction defeats the
  // environment index on the growing table).
  let environments_sql = if environments.is_empty() {
    ""
  } else {
    " AND secrets.environment = ANY($1)"
  };
  bind_terms(
    query_dyn(format!(
      "SELECT {SECRET_LIST_COLS}, e.path AS environment_name
       FROM secrets
       JOIN environments e ON e.id = secrets.environment
       WHERE secrets.archived IS NULL
         AND e.archived IS NULL
         {environments_sql}
         {terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(ids_uuid(environments)?)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// A secret's list item (no data envelope) by id.
pub async fn get_secret_list_item(
  secret_id: &str,
) -> mogh_error::Result<SecretListItem> {
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS}, {} FROM secrets WHERE id = $1",
    environment_name_col("secrets"),
  ))
  .bind(parse_id::<SecretId>(secret_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_list_item)
  .context("No secret found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Active secret count (in active environments).
/// Active secrets in active environments, optionally only in the
/// given environments (the permission narrowing of non admin
/// clients).
pub async fn count_secrets(
  environments: Option<Vec<uuid::Uuid>>,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM secrets
       WHERE archived IS NULL
         AND ($1::uuid[] IS NULL OR environment = ANY($1))
         AND EXISTS(SELECT 1 FROM environments e
           WHERE e.id = environment AND e.archived IS NULL)",
    )
    .bind(environments)
    .fetch_one(pool())
    .await
    .context("Failed to count secrets")?,
  )
}

/// Secrets with any of the given names, in any of the given
/// environments. Layering by environment order is done by the
/// caller.
pub async fn list_secrets_matching(
  names: &[String],
  environments: &[EnvironmentId],
) -> mogh_error::Result<Vec<SecretRecord>> {
  if names.is_empty() || environments.is_empty() {
    return Ok(Vec::new());
  }
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE name = ANY($1) AND environment = ANY($2)
       AND archived IS NULL
     ORDER BY LOWER(name), name, environment",
    record_cols(),
  ))
  .bind(names.to_vec())
  .bind(ids_uuid(environments)?)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_record)
  .collect()
}

pub async fn get_secret(
  secret_id: &str,
) -> mogh_error::Result<SecretRecord> {
  query_dyn(format!(
    "SELECT {} FROM secrets WHERE id = $1",
    record_cols(),
  ))
  .bind(parse_id::<SecretId>(secret_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .context("No secret found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Find an active secret by name and environment (the environment
/// referenced by id or path, active only). Local to the
/// environment: an inherited secret is not found here.
pub async fn find_secret(
  body: &FindSecret,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query(
    "SELECT s.*, e.path AS environment_name FROM secrets s
     JOIN environments e ON e.id = s.environment
     WHERE s.name = $1 AND (e.id = $2 OR e.path = $3)
       AND s.archived IS NULL AND e.archived IS NULL",
  )
  .bind(&body.name)
  .bind(maybe_id::<EnvironmentId>(&body.environment))
  .bind(crate::db::query::environment::normalize_path(
    &body.environment,
  ))
  .fetch_optional(pool())
  .await
  .context("Failed to query database")?
  .as_ref()
  .map(secret_record)
  .context("Failed to find Secret with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
}

pub struct CreateSecretQuery {
  pub name: String,
  pub environment: EnvironmentId,
  pub description: String,
}

pub async fn create_secret(
  body: CreateSecretQuery,
) -> mogh_error::Result<SecretRecord> {
  let mut insert = InsertBuilder::new("secrets");
  set_fields!(insert, body: {
    name,
    environment => id_uuid(&body.environment)?,
    description,
  });
  insert.returning(record_cols());
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Secret on database")
    .map(|row| secret_record(&row))?
}

pub async fn update_secret(
  body: UpdateSecret,
) -> mogh_error::Result<SecretRecord> {
  let mut update = UpdateBuilder::new("secrets");
  set_opt_fields!(update, body: {
    name => body.name.clone(),
    environment =>
      body.environment.as_ref().map(id_uuid).transpose()?,
    description => body.description.clone(),
  });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update secret")?
    .context("Failed to find secret with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  get_secret(&body.id.0).await
}

pub async fn update_secret_data(
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<SecretRecord> {
  update_secret_data_on(pool(), id, encryption_key, data).await
}

/// [update_secret_data] and the checkpoint insert in one
/// transaction: a failure between the two can't leave a value
/// change missing from the checkpoint version chain.
pub async fn update_secret_data_checkpointed(
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  checkpoint: super::checkpoint::CreateCheckpointQuery,
) -> mogh_error::Result<SecretRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let secret =
    update_secret_data_on(&mut *tx, id, encryption_key, data).await?;
  super::checkpoint::create_checkpoint_on(&mut *tx, checkpoint)
    .await?;
  tx.commit()
    .await
    .context("Failed to commit secret data update")?;
  Ok(secret)
}

/// [update_secret_data] on the given executor, so callers can pair
/// the update with the checkpoint insert in one transaction.
pub async fn update_secret_data_on<'e>(
  executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<SecretRecord> {
  let mut update =
    encrypted_data_update("secrets", id_uuid(&encryption_key)?, data);
  update.returning(record_cols());
  update
    .fetch_updated(id_uuid(&id)?, executor)
    .await
    .context("Failed to update Secret on database")?
    .as_ref()
    .map(secret_record)
    .context("Failed to update Secret on database: No update result")
    .status_code(StatusCode::NOT_FOUND)?
}

/// [update_secret_data] guarded on the envelope it replaces: the
/// write lands only while the row still holds the wrapped DEK
/// `expected_data_key` the caller read (the key rotations read,
/// re-encrypt and write back outside any transaction). Returns
/// whether it landed; false means the row was written (or
/// removed) in between and the caller's envelope is stale.
pub async fn update_secret_data_if(
  id: &SecretId,
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    encrypted_data_update("secrets", id_uuid(encryption_key)?, data)
      .fetch_updated_if(
        id_uuid(id)?,
        "data_key",
        expected_data_key.to_string(),
        pool(),
      )
      .await
      .context("Failed to update Secret on database")?
      .is_some(),
  )
}

/// Every secret of the environment (archived included) still
/// holding data under a key other than `key`: the remainder of an
/// environment-wide key rotation. Archived secrets are included so
/// nothing keeps pinning the old key (and restores come back on
/// the environment's key).
pub async fn list_unrotated_secrets(
  environment: &EnvironmentId,
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = $1 AND data_data IS NOT NULL
       AND encryption_key IS DISTINCT FROM $2",
    record_cols(),
  ))
  .bind(id_uuid(environment)?)
  .bind(id_uuid(key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query secrets pending key rotation")?
  .iter()
  .map(secret_record)
  .collect()
}

/// Archive-before-delete: an already archived secret is deleted
/// for real, an active one is archived.
pub async fn delete_secret(
  id: String,
) -> mogh_error::Result<SecretRecord> {
  batch_delete_secrets(vec![SecretId(id)])
    .await?
    .pop()
    .context("No Secret matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

pub async fn list_secrets_by_ids(
  ids: &[SecretId],
) -> mogh_error::Result<Vec<SecretListItem>> {
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS}, {} FROM secrets WHERE id = ANY($1)",
    environment_name_col("secrets"),
  ))
  .bind(ids_uuid(ids)?)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// See [delete_secret]: already archived ids are deleted for real,
/// active ids are archived, in one transaction.
pub async fn batch_delete_secrets(
  ids: Vec<SecretId>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let affected = archive_or_purge(
    &mut tx,
    "secrets",
    &ids,
    "",
    &record_cols(),
    secret_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit secret delete transaction")?;
  Ok(affected)
}

/// Archived secrets, optionally only the given environments
/// (permission narrowing for non admin clients).
pub async fn list_archived_secrets(
  environments: Option<Vec<Uuid>>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<SecretListItem>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 4, terms);
  let environment_name = environment_name_col("secrets");
  bind_terms(
    query_dyn(format!(
      "SELECT {SECRET_LIST_COLS}, {environment_name} FROM secrets
       WHERE archived IS NOT NULL
         AND ($1::uuid[] IS NULL OR environment = ANY($1))
         {terms_sql}
       ORDER BY archived DESC, LOWER(name), name, environment, id
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(environments)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for archived secrets")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// Restore an archived secret, renaming it with a ` (restored)`
/// suffix if an active secret took its name in the environment in
/// the meantime.
pub async fn restore_secret(
  id: SecretId,
) -> mogh_error::Result<SecretRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin secret restore transaction")?;
  let restored = restore_secret_on(&mut tx, id).await?;
  tx.commit()
    .await
    .context("Failed to commit secret restore transaction")?;
  Ok(restored)
}

/// [restore_secret] on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived, renamed
/// if an active row took its name, and un-archived — nothing
/// commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_secret_on(
  tx: &mut Transaction<'_, Postgres>,
  id: SecretId,
) -> mogh_error::Result<SecretRecord> {
  let id = id_uuid(&id)?;
  let secret = query_dyn(format!(
    "SELECT {} FROM secrets WHERE id = $1 FOR UPDATE",
    record_cols(),
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .context("No Secret matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  if secret.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Secret is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let environment = id_uuid(&secret.environment)?;
  let name = free_restored_name(
    tx,
    "secrets",
    " AND environment = $2",
    |query| query.bind(environment),
    &secret.name,
  )
  .await?;
  // A child environment may have taken the name (as a folder)
  // while the secret sat archived: the same rule as on create, as
  // a conflict.
  ensure_no_child_environment_collision(
    &secret.environment,
    &[&name],
  )
  .await
  .map_err(|e| e.error.status_code(StatusCode::CONFLICT))?;

  let restored = query_dyn(format!(
    "UPDATE secrets SET archived = NULL, name = $2
     WHERE id = $1 RETURNING {}",
    record_cols(),
  ))
  .bind(id)
  .bind(&name)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore secret")
  .map(|row| secret_record(&row))??;

  Ok(restored)
}

// The by-(environment, name) lookups below serve the Vault
// compatible API (`api/vault`), which resolves the path's
// environment prefix to the environment row first and
// distinguishes active from archived secrets. The `_in_chain`
// variants serve its reads through the environment's ancestor
// chain (root first): the nearest environment holding the name
// wins, like interpolation.

/// A secret named `<name>` or `<name>/...` would be shadowed over
/// the Vault compatible API (which resolves the longest
/// environment path first, so `<environment>/<name>...` would
/// address the child) by a child environment named `<name>`, so
/// the two may not coexist: refuses (400) any of `names` whose
/// first `/` segment (the whole name, without one) is an active
/// child of the environment. The same rule from the environment's
/// side lives in query::environment.
pub async fn ensure_no_child_environment_collision(
  environment: &EnvironmentId,
  names: &[&str],
) -> mogh_error::Result<()> {
  let folders = names
    .iter()
    .filter_map(|name| name.split('/').next())
    .filter(|folder| !folder.is_empty())
    .map(str::to_string)
    .collect::<Vec<_>>();
  if folders.is_empty() {
    return Ok(());
  }
  let taken: Vec<String> = sqlx::query_scalar(
    "SELECT name FROM environments
     WHERE parent = $1 AND archived IS NULL AND name = ANY($2)",
  )
  .bind(id_uuid(environment)?)
  .bind(folders)
  .fetch_all(pool())
  .await
  .context(
    "Failed to check secret names against child environments",
  )?;
  if let Some(folder) = taken.first() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Secret names '{folder}' and '{folder}/...' collide with the \
        child environment '{folder}', which would shadow them over \
        the Vault compatible api. Rename the environment or the \
        secret."
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The active secret named `name` nearest the end of the ancestor
/// `chain` (root first), if any: the value a read of the last
/// environment serves.
pub async fn find_active_secret_in_chain(
  chain: &[EnvironmentId],
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = ANY($1) AND name = $2 AND archived IS NULL
     ORDER BY array_position($1, environment) DESC
     LIMIT 1",
    record_cols(),
  ))
  .bind(ids_uuid(chain)?)
  .bind(name.to_string())
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// [find_secret_any] through the ancestor chain: an active secret
/// anywhere in the chain (the nearest) beats an archived one, and
/// among archived ones the nearest, most recently archived wins.
pub async fn find_secret_any_in_chain(
  chain: &[EnvironmentId],
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = ANY($1) AND name = $2
     ORDER BY archived IS NOT NULL,
       array_position($1, environment) DESC, archived DESC
     LIMIT 1",
    record_cols(),
  ))
  .bind(ids_uuid(chain)?)
  .bind(name.to_string())
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// The effective active secrets of the last environment in the
/// ancestor `chain` (root first): per name, the nearest
/// environment's. With data envelopes, for the Vault Map mode
/// environment read.
pub async fn list_effective_secrets(
  chain: &[EnvironmentId],
) -> mogh_error::Result<Vec<SecretRecord>> {
  query_dyn(format!(
    "SELECT * FROM (
       SELECT DISTINCT ON (name) {} FROM secrets
       WHERE environment = ANY($1) AND archived IS NULL
       ORDER BY name, array_position($1, environment) DESC
     ) effective
     ORDER BY LOWER(name), name",
    record_cols(),
  ))
  .bind(ids_uuid(chain)?)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_record)
  .collect()
}

/// The active secret at (environment, name), if any.
pub async fn find_active_secret(
  environment: &EnvironmentId,
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = $1 AND name = $2 AND archived IS NULL",
    record_cols(),
  ))
  .bind(id_uuid(environment)?)
  .bind(name.to_string())
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// The secret at (environment, name): the active row when one
/// exists, otherwise the most recently archived one (Vault soft
/// deleted paths still serve their old versions).
pub async fn find_secret_any(
  environment: &EnvironmentId,
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = $1 AND name = $2
     ORDER BY archived IS NOT NULL, archived DESC
     LIMIT 1",
    record_cols(),
  ))
  .bind(id_uuid(environment)?)
  .bind(name.to_string())
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// The most recently archived secret at (environment, name), for
/// Vault undelete. Ignores any active row holding the name.
pub async fn find_archived_secret(
  environment: &EnvironmentId,
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = $1 AND name = $2 AND archived IS NOT NULL
     ORDER BY archived DESC
     LIMIT 1",
    record_cols(),
  ))
  .bind(id_uuid(environment)?)
  .bind(name.to_string())
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// All active secrets in the environment, with data envelopes (the
/// Vault Map mode environment read decrypts every one).
pub async fn list_environment_secrets(
  environment: &EnvironmentId,
) -> mogh_error::Result<Vec<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = $1 AND archived IS NULL
     ORDER BY LOWER(name), name",
    record_cols(),
  ))
  .bind(id_uuid(environment)?)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_record)
  .collect()
}

/// Active secret names in the environment, for Vault LIST.
pub async fn list_secret_names(
  environment: &EnvironmentId,
) -> mogh_error::Result<Vec<String>> {
  sqlx::query_scalar(
    "SELECT name FROM secrets
     WHERE environment = $1 AND archived IS NULL
     ORDER BY name",
  )
  .bind(id_uuid(environment)?)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secret names")
  .map_err(Into::into)
}
