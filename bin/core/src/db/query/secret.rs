use std::collections::HashMap;

use cicada_client::{
  api::write::UpdateSecret,
  entities::{
    EncryptedData, Iso8601Timestamp,
    encryption_key::EncryptionKeyId,
    environment::EnvironmentId,
    secret::{SecretId, SecretListItem, SecretSortBy},
    typeid::ResourceId as _,
  },
};
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::container::Container;
use crate::db::sql::{
  Purge, archive_or_purge, free_restored_name, id_uuid, ids_uuid,
  parse_id,
};
use crate::db::{
  payload::payload_bytes,
  pool,
  records::SecretRecord,
  row::{
    SECRET_LIST_COLS, get_id, get_ts, listed_secret_item,
    secret_list_item, secret_record,
  },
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
  format!(
    "*, {}, {}",
    environment_name_col("secrets"),
    crate::db::row::key_name_col("secrets"),
  )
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

/// A name one of an environment's secret mappings serves, for
/// [list_secrets_with_mapped].
pub struct MappedName {
  pub environment: Uuid,
  pub name: String,
  pub mapping: Uuid,
}

/// [list_secrets] with the names the environments' secret mappings
/// serve (`mapped`, see `ListSecrets`) as rows of the same listing:
/// one query over the stored secrets and the mapped names, so the
/// terms, the sort (Postgres' own collation for the names, the
/// mapping's timestamps for a mapped row) and the page treat both
/// alike. A stored active secret of the environment outranks a
/// mapped name it shares (left out here, as in the env file
/// export). `mapped` holds each name once per environment (the
/// caller keeps the lowest mapping position's). Without mapped
/// names it is [list_secrets] itself.
pub async fn list_secrets_with_mapped(
  environments: &[EnvironmentId],
  mapped: &[MappedName],
  terms: &[String],
  page: Page,
  sort: Sort<SecretSortBy>,
) -> mogh_error::Result<Vec<SecretListItem>> {
  if mapped.is_empty() {
    return list_secrets(environments, terms, page, sort).await;
  }
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("secrets.name", 7, terms);
  let environments_sql = if environments.is_empty() {
    ""
  } else {
    " AND secrets.environment = ANY($1)"
  };
  let (mapped_environments, (names, mappings)): (
    Vec<Uuid>,
    (Vec<&str>, Vec<Uuid>),
  ) = mapped
    .iter()
    .map(|name| {
      (name.environment, (name.name.as_str(), name.mapping))
    })
    .unzip();
  bind_terms(
    query_dyn(format!(
      "WITH mapped AS (
         SELECT * FROM unnest($4::uuid[], $5::text[], $6::uuid[])
           AS m(environment, name, mapping)
       ),
       listed AS (
         SELECT {SECRET_LIST_COLS},
           NULL::uuid AS mapping, NULL::text AS mapping_name
         FROM secrets
         WHERE secrets.archived IS NULL
           {environments_sql}
         UNION ALL
         SELECT NULL::uuid, m.name, m.environment, '',
           NULL::integer, NULL::uuid, NULL::timestamptz,
           sm.created_at, sm.updated_at, NULL::text,
           m.mapping, sm.name
         FROM mapped m
         JOIN secret_mappings sm ON sm.id = m.mapping
         WHERE NOT EXISTS (
           SELECT 1 FROM secrets s
           WHERE s.environment = m.environment AND s.name = m.name
             AND s.archived IS NULL
         )
       )
       SELECT secrets.*, e.path AS environment_name
       FROM listed secrets
       JOIN environments e ON e.id = secrets.environment
       WHERE e.archived IS NULL
         {terms_sql}
       ORDER BY {order}, LOWER(secrets.name), secrets.name,
         secrets.environment
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(ids_uuid(environments)?)
    .bind(limit)
    .bind(offset)
    .bind(mapped_environments)
    .bind(names.into_iter().map(String::from).collect::<Vec<_>>())
    .bind(mappings),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(listed_secret_item)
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

/// Find an active secret by name in an active environment, the
/// environment already resolved (the FindSecret resolver resolves
/// its reference once, and checks permission on that same row).
/// Local to the environment: an inherited secret is not found
/// here.
pub async fn find_secret(
  name: &str,
  environment: &EnvironmentId,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query(
    "SELECT s.*, e.path AS environment_name,
       (SELECT k.name FROM encryption_keys k
        WHERE k.id = s.encryption_key) AS encryption_key_name
     FROM secrets s
     JOIN environments e ON e.id = s.environment
     WHERE s.name = $1 AND s.environment = $2
       AND s.archived IS NULL AND e.archived IS NULL",
  )
  .bind(name)
  .bind(id_uuid(environment)?)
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
  /// The secret's own checkpoint retention, None inherits (checked
  /// by the handler, see
  /// `api::write::checkpoint::checked_retention`).
  pub checkpoint_retention: Option<u32>,
}

/// A new secret's value, inserted along with its row by
/// [create_secret].
pub struct CreateSecretData {
  /// The new secret's id, generated up front
  /// ([new_id](crate::db::sql::new_id)): the data is encrypted with
  /// it as associated data before the row exists.
  pub id: SecretId,
  /// The key the data envelope is wrapped under (the environment's).
  pub encryption_key: EncryptionKeyId,
  /// The encrypted value.
  pub data: EncryptedData,
  /// The checkpoint recording the value, encrypted on its own
  /// ([encrypt_checkpoint](crate::encryption::encrypt_checkpoint)).
  pub checkpoint: super::checkpoint::CreateCheckpointQuery,
}

/// Locks the environment `FOR SHARE` on the transaction, for a
/// secret write checking its names against the environment's
/// children (see [ensure_no_child_environment_collision]): a
/// concurrent child create, rename or restore under it holds it
/// `FOR NO KEY UPDATE` (see query::environment), so one of the two
/// writes waits for the other to commit and its check sees the
/// other's result. With `active`, the environment must be active
/// (404 otherwise), which the lock also holds against a concurrent
/// archive.
async fn lock_environment(
  tx: &mut Transaction<'_, Postgres>,
  environment: &EnvironmentId,
  active: bool,
) -> mogh_error::Result<()> {
  sqlx::query_scalar::<_, Uuid>(
    "SELECT id FROM environments
     WHERE id = $1 AND (NOT $2 OR archived IS NULL) FOR SHARE",
  )
  .bind(id_uuid(environment)?)
  .bind(active)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for environment")?
  .context("Failed to find environment with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?;
  Ok(())
}

/// A secret row as [lock_secrets_in] locked it.
struct LockedSecret {
  id: Uuid,
  name: String,
  encryption_key: Option<Uuid>,
  archived: bool,
}

/// Locks the secrets a write acts on (`FOR NO KEY UPDATE`, in id
/// order) on the transaction, each paired with the environment the
/// caller authorized the write on, from its own read of the secret
/// before this transaction: a secret moved to another environment
/// since is a conflict (409, retry), never a write in an
/// environment the caller was not checked on (the node writes
/// re-check their filesystem the same way). Ids no row has are
/// left out.
async fn lock_secrets_in(
  tx: &mut Transaction<'_, Postgres>,
  secrets: &[(SecretId, EnvironmentId)],
) -> mogh_error::Result<Vec<LockedSecret>> {
  let authorized = secrets
    .iter()
    .map(|(id, environment)| {
      Ok((id_uuid(id)?, id_uuid(environment)?))
    })
    .collect::<mogh_error::Result<HashMap<Uuid, Uuid>>>()?;
  let rows: Vec<(Uuid, String, Uuid, Option<Uuid>, bool)> =
    sqlx::query_as(
      "SELECT id, name, environment, encryption_key,
         archived IS NOT NULL
       FROM secrets
       WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(authorized.keys().copied().collect::<Vec<_>>())
    .fetch_all(&mut **tx)
    .await
    .context("Failed to query database for secrets")?;
  rows
    .into_iter()
    .map(|(id, name, environment, encryption_key, archived)| {
      if authorized.get(&id) != Some(&environment) {
        return Err(
          mogh_error::Error::from(anyhow!(
            "Secret '{name}' moved to another environment \
            concurrently, try again"
          ))
          .status_code(StatusCode::CONFLICT),
        );
      }
      Ok(LockedSecret {
        id,
        name,
        encryption_key,
        archived,
      })
    })
    .collect()
}

/// Writes change active secrets only (400 otherwise), checked up
/// front from the caller's read of the secret, so a refused write
/// does no work first (encrypting, pinning the environment's key).
/// The write checks again on the secret row it locks
/// ([ensure_active_on]). See [Container::ensure_child_writable].
pub async fn ensure_writable(
  name: &str,
  archived: bool,
  environment: &EnvironmentId,
) -> mogh_error::Result<()> {
  Container::Environment
    .ensure_child_writable(name, archived, id_uuid(environment)?)
    .await
}

/// [ensure_writable] in the write's transaction, `archived` read on
/// the secret row it holds locked, see
/// [Container::ensure_child_active_on].
async fn ensure_active_on(
  tx: &mut Transaction<'_, Postgres>,
  name: &str,
  archived: bool,
  environment: Uuid,
) -> mogh_error::Result<()> {
  Container::Environment
    .ensure_child_active_on(tx, name, archived, environment)
    .await
}

/// Creates the secret in an active environment, with its value:
/// the row (holding the data envelope) and the checkpoint recording
/// the value are inserted in one transaction, so no reader ever
/// sees the secret without its value (a strict read, eg. the env
/// file export or the Vault API, would refuse it with a 409). Its
/// name is checked against the environment's child environments
/// (400, see [ensure_no_child_environment_collision]) on the same
/// transaction, under the environment's share lock, so a
/// concurrent child environment create cannot take the name
/// meanwhile.
///
/// The value is encrypted under the environment's key, read before
/// this transaction: under the same lock, a key that is no longer
/// the environment's is a conflict (409, retry). Created anyway, the
/// secret would land on the key a rotation just moved the
/// environment off (and the rotation's report would miss it).
pub async fn create_secret(
  body: CreateSecretQuery,
  data: CreateSecretData,
) -> mogh_error::Result<SecretRecord> {
  insert_secret(body, Some(data)).await
}

/// A secret row without a value, which no api creates any more
/// ([create_secret] inserts the value with the row): the fixture
/// for tests about everything but the value.
#[cfg(test)]
pub async fn create_secret_without_data(
  body: CreateSecretQuery,
) -> mogh_error::Result<SecretRecord> {
  insert_secret(body, None).await
}

/// [create_secret], the value optional (for the tests'
/// `create_secret_without_data`).
async fn insert_secret(
  body: CreateSecretQuery,
  mut data: Option<CreateSecretData>,
) -> mogh_error::Result<SecretRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin secret create transaction")?;
  lock_environment(&mut tx, &body.environment, true).await?;
  ensure_no_child_environment_collision(
    &mut *tx,
    &body.environment,
    &[&body.name],
    StatusCode::BAD_REQUEST,
  )
  .await?;
  if let Some(data) = &data {
    // Read under the share lock just taken: no re-key of the
    // environment commits before this transaction does.
    let current: Option<Uuid> = sqlx::query_scalar(
      "SELECT encryption_key FROM environments WHERE id = $1",
    )
    .bind(id_uuid(&body.environment)?)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to query database for environment")?;
    if current != Some(id_uuid(&data.encryption_key)?) {
      return Err(
        mogh_error::Error::from(anyhow!(
          "The environment changed encryption key concurrently, \
          try again"
        ))
        .status_code(StatusCode::CONFLICT),
      );
    }
  }
  let mut insert = match &data {
    Some(data) => {
      InsertBuilder::with_id("secrets", id_uuid(&data.id)?)
    }
    None => InsertBuilder::new("secrets"),
  };
  set_fields!(insert, body: {
    name,
    environment => id_uuid(&body.environment)?,
    description,
    checkpoint_retention => body
      .checkpoint_retention
      .map(|value| i32::try_from(value).unwrap_or(i32::MAX)),
  });
  if let Some(data) = &mut data {
    // The value as the row stores it; the text form is not needed
    // past this point (the record is read back).
    let text = std::mem::take(&mut data.data.data);
    let bytes = payload_bytes(&text, &data.data.data_nonce)?;
    drop(text);
    insert
      .set("encryption_key", id_uuid(&data.encryption_key)?)
      .set("data_key", data.data.key.clone())
      .set("data_key_nonce", data.data.key_nonce.clone())
      .set("data_data", bytes)
      .set("data_data_nonce", data.data.data_nonce.clone());
  }
  insert.returning(record_cols());
  let created = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create Secret on database")
    .map(|row| secret_record(&row))??;
  if let Some(data) = data {
    super::checkpoint::create_checkpoint_on(&mut tx, data.checkpoint)
      .await?;
  }
  tx.commit()
    .await
    .context("Failed to commit secret create transaction")?;
  Ok(created)
}

/// Updates the secret's name, environment and / or description. A
/// new name or environment is checked against the child
/// environments where the secret lands (400, see
/// [ensure_no_child_environment_collision]) on the update's
/// transaction, under that environment's share lock, like
/// [create_secret]; a secret moving to another environment needs
/// it active (404 otherwise), which the lock holds against a
/// concurrent archive. `authorized` is the environment the caller
/// authorized the update on: a secret moved off it concurrently is
/// a conflict (409, see [lock_secrets_in]).
pub async fn update_secret(
  body: UpdateSecret,
  authorized: &EnvironmentId,
) -> mogh_error::Result<SecretRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin secret update transaction")?;
  let (environment, name, archived) =
    sqlx::query_as::<_, (Uuid, String, bool)>(
      "SELECT environment, name, archived IS NOT NULL FROM secrets
       WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query database for secret")?
    .context("Failed to find secret with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  if environment != id_uuid(authorized)? {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Secret '{name}' moved to another environment concurrently, \
        try again"
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  ensure_active_on(&mut tx, &name, archived, environment).await?;
  if body.name.is_some() || body.environment.is_some() {
    let moving = body
      .environment
      .as_ref()
      .is_some_and(|to| id_uuid(to).ok() != Some(environment));
    let environment = body.environment.clone().unwrap_or_else(|| {
      EnvironmentId::from_u128(environment.as_u128())
    });
    let name = body.name.as_deref().unwrap_or(&name);
    lock_environment(&mut tx, &environment, moving).await?;
    ensure_no_child_environment_collision(
      &mut *tx,
      &environment,
      &[name],
      StatusCode::BAD_REQUEST,
    )
    .await?;
  }
  let mut update = UpdateBuilder::new("secrets");
  set_opt_fields!(update, body: {
    name => body.name.clone(),
    environment =>
      body.environment.as_ref().map(id_uuid).transpose()?,
    description => body.description.clone(),
  });
  update.set_retention(
    body.checkpoint_retention,
    body.clear_checkpoint_retention,
  );
  update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update secret")?
    .context("Failed to find secret with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  tx.commit()
    .await
    .context("Failed to commit secret update transaction")?;
  get_secret(&body.id.0).await
}

/// Writes a secret's value outside any transaction and without a
/// checkpoint, which no api does any more (writes go through
/// [update_secret_data_checkpointed], rotations through the
/// compare-and-swap
/// [rewrap_data_key_if](super::data_key::rewrap_data_key_if) /
/// [update_secret_envelope]): the fixture for tests that plant a
/// value directly.
#[cfg(test)]
pub async fn update_secret_data(
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<SecretRecord> {
  update_secret_data_on(pool(), id, encryption_key, data).await
}

/// [update_secret_data_on] and the checkpoint insert in one
/// transaction: a failure between the two can't leave a value
/// change missing from the checkpoint version chain.
///
/// `environment` is the one the caller authorized the write on,
/// and `encryption_key` the key it encrypted `data` under, both
/// decided from its read of the secret before this transaction
/// (the data is encrypted outside it). The secret is locked first
/// and the decision checked against it as it is now: still in
/// `environment` (see [lock_secrets_in]), and `encryption_key`
/// still the key a write to it takes (its own, or the
/// environment's for a secret without data). A changed key is a
/// conflict too (409, retry): written anyway, the secret would go
/// back to the key a move or an environment re-key just rotated it
/// off.
///
/// With `expected_version`, the write is a check-and-set (the Vault
/// KV api's `cas`): it lands only while the secret's newest version
/// (the highest of its checkpoint chain, destroyed versions
/// included) is that one, else a 400 in Vault's words. Checked on
/// the locked row: every writer adding a version locks the secret
/// first (the version trigger takes it FOR UPDATE), so the version
/// read here stays the newest until this commits, whoever writes
/// (a native write, another Core instance).
pub async fn update_secret_data_checkpointed(
  id: SecretId,
  environment: &EnvironmentId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  checkpoint: super::checkpoint::CreateCheckpointQuery,
  expected_version: Option<i32>,
) -> mogh_error::Result<SecretRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let locked =
    lock_secrets_in(&mut tx, &[(id.clone(), environment.clone())])
      .await?
      .pop()
      .context("No secret found with given ID")
      .status_code(StatusCode::NOT_FOUND)?;
  ensure_active_on(
    &mut tx,
    &locked.name,
    locked.archived,
    id_uuid(environment)?,
  )
  .await?;
  let current = match locked.encryption_key {
    Some(key) => Some(key),
    None => sqlx::query_scalar(
      "SELECT encryption_key FROM environments WHERE id = $1",
    )
    .bind(id_uuid(environment)?)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query database for environment")?
    .flatten(),
  };
  if current != Some(id_uuid(&encryption_key)?) {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Secret '{}' changed encryption key concurrently, try again",
        locked.name
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  if let Some(expected) = expected_version {
    let version: i32 = sqlx::query_scalar(
      "SELECT COALESCE(MAX(version), 0) FROM checkpoints
       WHERE secret_id = $1",
    )
    .bind(locked.id)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to query database for the secret's version")?;
    if version != expected {
      return Err(
        mogh_error::Error::from(anyhow!(
          "check-and-set parameter did not match the current version"
        ))
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  let secret =
    update_secret_data_on(&mut *tx, id, encryption_key, data).await?;
  super::checkpoint::create_checkpoint_on(&mut tx, checkpoint)
    .await?;
  tx.commit()
    .await
    .context("Failed to commit secret data update")?;
  Ok(secret)
}

/// Writes a secret's value on the given executor, so callers can
/// pair the update with the checkpoint insert in one transaction.
pub async fn update_secret_data_on<'e>(
  executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<SecretRecord> {
  let mut update = encrypted_data_update(
    "secrets",
    id_uuid(&encryption_key)?,
    data,
  )?;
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

/// Writes a re-wrapped data envelope (RotateSecretEnvelopeKey),
/// compare-and-swap on the envelope it replaces like the key
/// rotations' [rewrap_data_key_if](super::data_key::rewrap_data_key_if):
/// lands only while the row still holds
/// the wrapped DEK `expected_data_key` the caller read and
/// re-wrapped outside any transaction. A secret written (or moved
/// onto another key) in between is a conflict (409, retry):
/// written anyway, the rotation would revert the newer value to
/// the re-wrapped old one.
///
/// The secret is locked first, for the refusal of an archived
/// secret (or one in an archived environment, see
/// [ensure_active_on]).
pub async fn update_secret_envelope(
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<SecretRecord> {
  let id = id_uuid(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let (name, environment, archived): (String, Uuid, bool) =
    sqlx::query_as(
      "SELECT name, environment, archived IS NOT NULL FROM secrets
       WHERE id = $1
       FOR NO KEY UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query database for secret")?
    .context("No secret found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  ensure_active_on(&mut tx, &name, archived, environment).await?;
  let mut update = encrypted_data_update(
    "secrets",
    id_uuid(&encryption_key)?,
    data,
  )?;
  update.returning(record_cols());
  let row = update
    .fetch_updated_if(
      id,
      "data_key",
      expected_data_key.to_string(),
      &mut *tx,
    )
    .await
    .context("Failed to update Secret on database")?;
  let secret = match row {
    Some(row) => secret_record(&row)?,
    None => {
      return Err(
        mogh_error::Error::from(anyhow!(
          "Secret value changed concurrently, retry"
        ))
        .status_code(StatusCode::CONFLICT),
      );
    }
  };
  tx.commit()
    .await
    .context("Failed to commit secret envelope update")?;
  Ok(secret)
}

/// Every secret of the environment (archived included) still
/// holding data under a key other than `key`: the remainder of an
/// environment-wide key rotation. Archived secrets are included so
/// nothing keeps pinning the old key (and restores come back on
/// the environment's key).
///
/// Test fixtures only: the rotation walks the same set a page at a
/// time, reading the key half of the envelopes alone
/// ([super::data_key]).
#[cfg(test)]
pub async fn list_unrotated_secrets(
  environment: &EnvironmentId,
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<SecretRecord>> {
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = $1 AND encryption_key IS NOT NULL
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
/// for real as `purge` allows (see [Purge]: the delete of a client
/// holding `secret:purge` there purges, anyone else's is refused),
/// an active one is archived. `environment` is the one the caller
/// authorized the delete on (see [lock_secrets_in]).
pub async fn delete_secret_in_with(
  id: SecretId,
  environment: &EnvironmentId,
  purge: Purge,
) -> mogh_error::Result<SecretRecord> {
  batch_delete_secrets_in_with(vec![(id, environment.clone(), purge)])
    .await?
    .pop()
    .context("No Secret matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// [delete_secret_in_with] as an admin's delete (purging an
/// archived secret): the fixture for tests.
#[cfg(test)]
pub async fn delete_secret_in(
  id: SecretId,
  environment: &EnvironmentId,
) -> mogh_error::Result<SecretRecord> {
  delete_secret_in_with(id, environment, Purge::ALLOWED).await
}

/// Archives the secret, never purging it: the removal of an import
/// reconciling the environment against a file (`delete_unlisted`),
/// which planned it from a listing of the active secrets. A secret
/// another request archived (or purged) since is left as it is
/// (None), where an admin's delete would purge it. `environment`
/// as for [delete_secret_in_with].
pub async fn archive_secret_in(
  id: SecretId,
  environment: &EnvironmentId,
) -> mogh_error::Result<Option<SecretRecord>> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin secret archive transaction")?;
  let Some(locked) =
    lock_secrets_in(&mut tx, &[(id, environment.clone())])
      .await?
      .pop()
  else {
    return Ok(None);
  };
  let archived = query_dyn(format!(
    "UPDATE secrets SET archived = now()
     WHERE id = $1 AND archived IS NULL RETURNING {}",
    record_cols(),
  ))
  .bind(locked.id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to archive secret")?
  .as_ref()
  .map(secret_record)
  .transpose()?;
  tx.commit()
    .await
    .context("Failed to commit secret archive transaction")?;
  Ok(archived)
}

/// [delete_secret_in] in the secret's current environment: the
/// fixture for tests (the api deletes in the environment it
/// authorized).
#[cfg(test)]
pub async fn delete_secret(
  id: String,
) -> mogh_error::Result<SecretRecord> {
  let environment = get_secret(&id).await?.environment;
  delete_secret_in(SecretId(id), &environment).await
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

/// See [delete_secret_in_with]: already archived secrets are
/// deleted for real as each one's `purge` allows (where the client
/// may not purge, a batch leaves them out), active ones are
/// archived, in one transaction. Each comes with the environment the
/// caller authorized its delete on, re-checked under its lock: a
/// secret moved off it fails the batch (409, retry).
pub async fn batch_delete_secrets_in_with(
  secrets: Vec<(SecretId, EnvironmentId, Purge)>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  let purges = secrets
    .iter()
    .map(|(id, _, purge)| Ok((id_uuid(id)?, *purge)))
    .collect::<mogh_error::Result<HashMap<Uuid, Purge>>>()?;
  let secrets = secrets
    .into_iter()
    .map(|(id, environment, _)| (id, environment))
    .collect::<Vec<_>>();
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let mut ids = Vec::with_capacity(secrets.len());
  for secret in lock_secrets_in(&mut tx, &secrets).await? {
    let purge =
      purges.get(&secret.id).copied().unwrap_or(Purge::SKIPPED);
    if purge.acts_on(
      secret.archived,
      &format!("Secret '{}'", secret.name),
    )? {
      ids.push(secret.id);
    } else {
      // A batch leaves it out (the client may not act on it in this
      // state): its record says why.
      crate::audit::refused_uuid_in_batch(secret.id);
    }
  }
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

/// [batch_delete_secrets_in_with] as an admin's batch (purging the
/// archived secrets): the fixture for tests.
#[cfg(test)]
pub async fn batch_delete_secrets_in(
  secrets: Vec<(SecretId, EnvironmentId)>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  batch_delete_secrets_in_with(
    secrets
      .into_iter()
      .map(|(id, environment)| (id, environment, Purge::ALLOWED))
      .collect(),
  )
  .await
}

/// [batch_delete_secrets_in] in the secrets' current environments:
/// the fixture for tests.
#[cfg(test)]
pub async fn batch_delete_secrets(
  ids: Vec<SecretId>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  let secrets = list_secrets_by_ids(&ids)
    .await?
    .into_iter()
    .map(|secret| (secret.id, secret.environment))
    .collect();
  batch_delete_secrets_in(secrets).await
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
/// the meantime. `environment` is the one the caller authorized the
/// restore on (see [restore_secret_on]).
pub async fn restore_secret_in(
  id: SecretId,
  environment: &EnvironmentId,
) -> mogh_error::Result<SecretRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin secret restore transaction")?;
  let restored =
    restore_secret_on(&mut tx, id, environment.clone()).await?;
  tx.commit()
    .await
    .context("Failed to commit secret restore transaction")?;
  Ok(restored)
}

/// [restore_secret_in] in the secret's current environment: the
/// fixture for tests.
#[cfg(test)]
pub async fn restore_secret(
  id: SecretId,
) -> mogh_error::Result<SecretRecord> {
  let environment = get_secret(&id.0).await?.environment;
  restore_secret_in(id, &environment).await
}

/// [restore_secret_in] on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be still in
/// `environment`, the one the caller authorized the restore on (409
/// otherwise, see [lock_secrets_in]), to be archived and to
/// reference only active encryption keys, its checkpoints
/// included (409 otherwise, see
/// [ensure_restored_keys_active](super::encryption_key::ensure_restored_keys_active)),
/// renamed if an active row took its name, and un-archived —
/// nothing commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_secret_on(
  tx: &mut Transaction<'_, Postgres>,
  id: SecretId,
  environment: EnvironmentId,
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
  if id_uuid(&secret.environment)? != id_uuid(&environment)? {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Secret '{}' moved to another environment concurrently, \
        try again",
        secret.name
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  if secret.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Secret is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  // The keys of its data and checkpoints may have been archived
  // after it (409 until restored).
  super::encryption_key::ensure_restored_keys_active(
    tx,
    "secrets",
    &[id],
    Some("secret_id"),
  )
  .await?;

  let environment = id_uuid(&secret.environment)?;
  let name = free_restored_name(
    tx,
    "secrets",
    " AND environment = $2",
    |query| query.bind(environment),
    &secret.name,
    Some(crate::names::MAX_SECRET_NAME_BYTES),
  )
  .await?;
  // A child environment may have taken the name (as a folder)
  // while the secret sat archived: the same rule as on create, as
  // a conflict.
  lock_environment(tx, &secret.environment, false).await?;
  ensure_no_child_environment_collision(
    &mut **tx,
    &secret.environment,
    &[&name],
    StatusCode::CONFLICT,
  )
  .await?;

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
/// the two may not coexist: refuses (with `status`: 400 on a write,
/// 409 on a restore) any of `names` whose first `/` segment (the
/// whole name, without one) is an active child of the environment.
/// Race free on a transaction holding the environment's share lock
/// (see [lock_environment]); on the pool it is an early check only.
/// The same rule from the environment's side lives in
/// query::environment.
pub async fn ensure_no_child_environment_collision<'e, E>(
  executor: E,
  environment: &EnvironmentId,
  names: &[&str],
  status: StatusCode,
) -> mogh_error::Result<()>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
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
  .fetch_all(executor)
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
      .status_code(status),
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

/// [find_secret_any] through the ancestor chain: the nearest
/// active secret anywhere in the chain, else the most recently
/// archived one of the chain's last environment (the addressed
/// one) itself. Only active secrets are inherited: an ancestor's
/// archived (soft deleted) secret is reachable only through the
/// environment holding it, so a client granted a child alone never
/// sees a parent's deleted versions or metadata.
pub async fn find_secret_any_in_chain(
  chain: &[EnvironmentId],
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  let Some(addressed) = chain.last() else {
    return Ok(None);
  };
  query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = ANY($1) AND name = $2
       AND (archived IS NULL OR environment = $3)
     ORDER BY archived IS NOT NULL,
       array_position($1, environment) DESC, archived DESC
     LIMIT 1",
    record_cols(),
  ))
  .bind(ids_uuid(chain)?)
  .bind(name.to_string())
  .bind(id_uuid(addressed)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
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

/// [list_environment_secrets] for several environments in one
/// query: the active secrets grouped by environment id, each group
/// in the same (LOWER(name), name) order.
///
/// With `names`, the result has only the secrets with these names.
/// If `names` is empty, the result has each secret.
pub async fn list_environments_secrets(
  environments: &[EnvironmentId],
  names: &[String],
) -> mogh_error::Result<HashMap<String, Vec<SecretRecord>>> {
  if environments.is_empty() {
    return Ok(HashMap::new());
  }
  // The name filter is only in the SQL when there is one, as the
  // environment filter of [list_secrets].
  let names_sql = if names.is_empty() {
    ""
  } else {
    " AND name = ANY($2)"
  };
  let mut query = query_dyn(format!(
    "SELECT {} FROM secrets
     WHERE environment = ANY($1) AND archived IS NULL{names_sql}
     ORDER BY LOWER(name), name",
    record_cols(),
  ))
  .bind(ids_uuid(environments)?);
  if !names.is_empty() {
    query = query.bind(names.to_vec());
  }
  let rows = query
    .fetch_all(pool())
    .await
    .context("Failed to query database for secrets")?;
  let mut grouped = HashMap::<String, Vec<SecretRecord>>::new();
  for row in &rows {
    let secret = secret_record(row)?;
    grouped
      .entry(secret.environment.0.clone())
      .or_default()
      .push(secret);
  }
  Ok(grouped)
}

/// What the environments fingerprint covers of one local secret
/// ([fingerprint_secrets]).
pub struct SecretStamp {
  pub environment: EnvironmentId,
  pub id: SecretId,
  pub updated_at: Iso8601Timestamp,
}

/// The active secrets of the active `environments` as the
/// environments fingerprint covers them (`GetEnvironmentsFingerprint`):
/// their environment, id and `updated_at`, in the order of the
/// default secret listing ([list_secrets]). With `names`, only the
/// secrets with these names, in the same order: a fingerprint with
/// names that select every secret is the fingerprint without names.
/// Only these three columns are read. The fingerprint is the read
/// every mount polls, and it must not move a secret's encrypted
/// envelope out of the database. Empty for no environments: the
/// query without an environment filter would select every secret.
pub async fn fingerprint_secrets(
  environments: &[EnvironmentId],
  names: &[String],
) -> mogh_error::Result<Vec<SecretStamp>> {
  if environments.is_empty() {
    return Ok(Vec::new());
  }
  // The name filter is only in the SQL when there is one, as the
  // environment filter of [list_secrets].
  let names_sql = if names.is_empty() {
    ""
  } else {
    " AND secrets.name = ANY($2)"
  };
  // The order of the default listing, which the fingerprint
  // without names was computed from before: its value stays as it
  // was.
  let order = Sort::<SecretSortBy>::default().order();
  let mut query = query_dyn(format!(
    "SELECT secrets.environment, secrets.id, secrets.updated_at
     FROM secrets
     JOIN environments e ON e.id = secrets.environment
     WHERE secrets.archived IS NULL
       AND e.archived IS NULL
       AND secrets.environment = ANY($1){names_sql}
     ORDER BY {order}"
  ))
  .bind(ids_uuid(environments)?);
  if !names.is_empty() {
    query = query.bind(names.to_vec());
  }
  query
    .fetch_all(pool())
    .await
    .context("Failed to query database for secrets")?
    .iter()
    .map(|row| {
      Ok(SecretStamp {
        environment: get_id::<EnvironmentId>(row, "environment")?,
        id: get_id::<SecretId>(row, "id")?,
        updated_at: get_ts(row, "updated_at")?,
      })
    })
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

/// The distinct environments owning the secrets.
pub async fn environments_of(
  ids: &[Uuid],
) -> mogh_error::Result<Vec<Uuid>> {
  sqlx::query_scalar(
    "SELECT DISTINCT environment FROM secrets WHERE id = ANY($1)",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to resolve the environments of secrets")
  .map_err(Into::into)
}
