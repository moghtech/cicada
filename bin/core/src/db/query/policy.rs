use std::collections::HashSet;

use cicada_client::{
  api::write::{CreatePolicy, UpdatePolicy},
  entities::{
    encryption_key::EncryptionKeyId,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    policy::{PolicyId, PolicyRecord, PolicySortBy},
  },
};
use mogh_error::{
  AddStatusCode as _, StatusCode, anyhow::Context as _,
};
use sqlx::{Postgres, Row as _, Transaction};

use crate::db::sql::{id_uuid, ids_uuid, maybe_id};
use crate::db::{
  pool,
  query::group::ImpliedGrants,
  row::policy_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};
use cicada_client::entities::typeid::ResourceId as _;
use uuid::Uuid;

/// The policy's filesystem grants (`policy_filesystems`, joined
/// for the current names so the record shows without another
/// lookup) aggregated into one json column of `[id, name]` pairs,
/// ordered by name so the UI pills render stably. Both join tables
/// cascade on the target's delete, so the inner join never drops a
/// granted id.
fn filesystems_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(pf.filesystem_id, \
    f.name) ORDER BY f.name, pf.filesystem_id), '[]'::json) \
    FROM policy_filesystems pf \
    JOIN filesystems f ON f.id = pf.filesystem_id \
    WHERE pf.policy_id = {table}.id) AS policy_filesystems"
  )
}

/// [filesystems_col] for the environment grants, named by path.
fn environments_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(pe.environment_id, \
    e.path) ORDER BY e.path, pe.environment_id), '[]'::json) \
    FROM policy_environments pe \
    JOIN environments e ON e.id = pe.environment_id \
    WHERE pe.policy_id = {table}.id) AS policy_environments"
  )
}

/// [filesystems_col] for the encryption key grants, named by key
/// name.
fn encryption_keys_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(pk.encryption_key_id, \
    k.name) ORDER BY k.name, pk.encryption_key_id), '[]'::json) \
    FROM policy_encryption_keys pk \
    JOIN encryption_keys k ON k.id = pk.encryption_key_id \
    WHERE pk.policy_id = {table}.id) AS policy_encryption_keys"
  )
}

/// `{table}.*` plus the derived grant columns: the column list of
/// every policy select — reads and write read-backs alike, so a
/// write's response has the same shape as a Get, and the
/// per-request permission resolution
/// ([list_grants_for_groups]) costs one round trip.
pub(crate) fn record_cols(table: &str) -> String {
  format!(
    "{table}.*, {}, {}, {}",
    filesystems_col(table),
    environments_col(table),
    encryption_keys_col(table)
  )
}

/// Replace a policy's rows in the filesystem join table.
async fn replace_filesystems(
  tx: &mut Transaction<'_, Postgres>,
  policy_id: Uuid,
  filesystem_ids: &[FilesystemId],
) -> mogh_error::Result<()> {
  let filesystem_ids = ids_uuid(filesystem_ids)?;
  sqlx::query("DELETE FROM policy_filesystems WHERE policy_id = $1")
    .bind(policy_id)
    .execute(&mut **tx)
    .await
    .context("Failed to clear policy_filesystems")?;
  if filesystem_ids.is_empty() {
    return Ok(());
  }
  sqlx::query(
    "INSERT INTO policy_filesystems (policy_id, filesystem_id)
     SELECT DISTINCT $1::uuid, unnest($2::uuid[])",
  )
  .bind(policy_id)
  .bind(filesystem_ids)
  .execute(&mut **tx)
  .await
  .context("Failed to insert policy_filesystems")?;
  Ok(())
}

/// Replace a policy's rows in the environment join table.
async fn replace_environments(
  tx: &mut Transaction<'_, Postgres>,
  policy_id: Uuid,
  environment_ids: &[EnvironmentId],
) -> mogh_error::Result<()> {
  let environment_ids = ids_uuid(environment_ids)?;
  sqlx::query("DELETE FROM policy_environments WHERE policy_id = $1")
    .bind(policy_id)
    .execute(&mut **tx)
    .await
    .context("Failed to clear policy_environments")?;
  if environment_ids.is_empty() {
    return Ok(());
  }
  sqlx::query(
    "INSERT INTO policy_environments (policy_id, environment_id)
     SELECT DISTINCT $1::uuid, unnest($2::uuid[])",
  )
  .bind(policy_id)
  .bind(environment_ids)
  .execute(&mut **tx)
  .await
  .context("Failed to insert policy_environments")?;
  Ok(())
}

/// Replace a policy's rows in the encryption key join table.
async fn replace_encryption_keys(
  tx: &mut Transaction<'_, Postgres>,
  policy_id: Uuid,
  encryption_key_ids: &[EncryptionKeyId],
) -> mogh_error::Result<()> {
  let encryption_key_ids = ids_uuid(encryption_key_ids)?;
  sqlx::query(
    "DELETE FROM policy_encryption_keys WHERE policy_id = $1",
  )
  .bind(policy_id)
  .execute(&mut **tx)
  .await
  .context("Failed to clear policy_encryption_keys")?;
  if encryption_key_ids.is_empty() {
    return Ok(());
  }
  sqlx::query(
    "INSERT INTO policy_encryption_keys (policy_id, encryption_key_id)
     SELECT DISTINCT $1::uuid, unnest($2::uuid[])",
  )
  .bind(policy_id)
  .bind(encryption_key_ids)
  .execute(&mut **tx)
  .await
  .context("Failed to insert policy_encryption_keys")?;
  Ok(())
}

impl SortWhitelist for PolicySortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      PolicySortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      PolicySortBy::Enabled => SortKeys {
        keys: &["enabled"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: true,
      },
      PolicySortBy::FilesystemWrite => SortKeys {
        keys: &["filesystem_write"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: true,
      },
      PolicySortBy::SecretWrite => SortKeys {
        keys: &["secret_write"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: true,
      },
      PolicySortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      PolicySortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_policies(
  terms: &[String],
  page: Page,
  sort: Sort<PolicySortBy>,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM policies WHERE TRUE{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2",
      cols = record_cols("policies"),
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for Policies")?
  .iter()
  .map(policy_record)
  .collect()
}

/// A client's grants (see [crate::permission]) in one statement:
/// the enabled policies naming one of `groups`, and with `implied`
/// the active environments / filesystems / encryption keys named
/// like one of them ([ImpliedGrants]).
pub async fn list_grants_for_groups(
  groups: &[String],
  implied: bool,
) -> mogh_error::Result<(Vec<PolicyRecord>, ImpliedGrants)> {
  if groups.is_empty() {
    return Ok((Vec::new(), ImpliedGrants::default()));
  }
  let implied_groups: &[String] = if implied { groups } else { &[] };
  // A row per policy, each carrying the implied ids (uncorrelated,
  // so looked up once); with no policy, the left join's lone row
  // carries them with null policy columns. The implied lookups run
  // on the unique indexes of the active paths and names.
  let rows = query_dyn(format!(
    "SELECT
       ARRAY(SELECT id FROM environments
             WHERE path = ANY($2) AND archived IS NULL)
         AS implied_environments,
       ARRAY(SELECT id FROM filesystems
             WHERE name = ANY($2) AND archived IS NULL)
         AS implied_filesystems,
       ARRAY(SELECT id FROM encryption_keys
             WHERE name = ANY($2) AND archived IS NULL)
         AS implied_encryption_keys,
       p.*
     FROM (SELECT 1) AS one
     LEFT JOIN LATERAL (
       SELECT {cols} FROM policies
       WHERE enabled = TRUE AND groups && $1
     ) p ON TRUE",
    cols = record_cols("policies"),
  ))
  .bind(groups)
  .bind(implied_groups)
  .fetch_all(pool())
  .await
  .context("Failed to query the grants of groups")?;
  let mut implied = ImpliedGrants::default();
  let mut policies = Vec::with_capacity(rows.len());
  for (i, row) in rows.iter().enumerate() {
    if i == 0 {
      implied = ImpliedGrants {
        environments: row
          .try_get::<Vec<Uuid>, _>("implied_environments")?
          .into_iter()
          .map(|id| EnvironmentId::from_u128(id.as_u128()))
          .collect(),
        filesystems: row
          .try_get::<Vec<Uuid>, _>("implied_filesystems")?
          .into_iter()
          .map(|id| FilesystemId::from_u128(id.as_u128()))
          .collect(),
        encryption_keys: row
          .try_get::<Vec<Uuid>, _>("implied_encryption_keys")?
          .into_iter()
          .map(|id| EncryptionKeyId::from_u128(id.as_u128()))
          .collect(),
      };
    }
    if row.try_get::<Option<Uuid>, _>("id")?.is_some() {
      policies.push(policy_record(row)?);
    }
  }
  Ok((policies, implied))
}

/// The policy with the id or name; the id match wins over a name
/// spelling another policy's id.
pub async fn get_policy(
  id_or_name: String,
) -> mogh_error::Result<PolicyRecord> {
  query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = $1 OR name = $2
       ORDER BY (id = $1) IS TRUE DESC
       LIMIT 1",
    cols = record_cols("policies"),
  ))
  .bind(maybe_id::<PolicyId>(&id_or_name))
  .bind(&id_or_name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database")?
  .context("Failed to find Policy with given parameters.")
  .status_code(StatusCode::NOT_FOUND)
  .and_then(|row| policy_record(&row))
}

/// The groups of each of the policies among `ids` (unknown ids are
/// simply absent).
pub async fn groups_of(
  ids: &[Uuid],
) -> mogh_error::Result<Vec<Vec<String>>> {
  sqlx::query_scalar("SELECT groups FROM policies WHERE id = ANY($1)")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to query the groups of policies")
    .map_err(Into::into)
}

pub async fn create_policy(
  body: CreatePolicy,
) -> mogh_error::Result<PolicyRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let mut insert = InsertBuilder::new("policies");
  set_fields!(insert, body: {
    name,
    enabled,
    groups => body.groups.unwrap_or_default(),
    all_filesystems,
    filesystem_write,
    all_environments,
    secret_write,
    all_encryption_keys,
  });
  let id: Uuid = sqlx::Row::try_get(
    &insert
      .fetch_created(&mut *tx)
      .await
      .context("Failed to create Policy on database")?,
    "id",
  )
  .context("Failed to read created policy id")?;

  let filesystems = body.filesystems.unwrap_or_default();
  replace_filesystems(&mut tx, id, &filesystems).await?;
  let environments = body.environments.unwrap_or_default();
  replace_environments(&mut tx, id, &environments).await?;
  let encryption_keys = body.encryption_keys.unwrap_or_default();
  replace_encryption_keys(&mut tx, id, &encryption_keys).await?;

  // Read back with the derived grant columns rather than echoing
  // the request lists, so the record carries the resolved names
  // like every other read.
  let record = fetch_record(&mut tx, id).await?;

  tx.commit()
    .await
    .context("Failed to commit policy creation")?;

  Ok(record)
}

/// The record of `id` with the derived grant columns, read within
/// the write's transaction so the read-back sees its junction
/// writes.
async fn fetch_record(
  tx: &mut Transaction<'_, Postgres>,
  id: Uuid,
) -> mogh_error::Result<PolicyRecord> {
  query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = $1",
    cols = record_cols("policies"),
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to read back policy")?
  .context("Policy read-back returned no record")
  .map_err(Into::into)
  .and_then(|row| policy_record(&row))
}

pub async fn update_policy(
  body: UpdatePolicy,
) -> mogh_error::Result<PolicyRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  let mut update = UpdateBuilder::new("policies");
  set_opt_fields!(update, body: {
    name,
    enabled,
    groups,
    all_filesystems,
    filesystem_write,
    all_environments,
    secret_write,
    all_encryption_keys,
  });
  update
    .fetch_updated(id_uuid(&body.id)?, &mut *tx)
    .await
    .context("Failed to update policy")?
    .context("Failed to find policy with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;

  // A `None` filesystem / environment / encryption key list leaves
  // the join table untouched, matching the partial update
  // semantics of the other fields.
  if let Some(filesystems) = body.filesystems {
    replace_filesystems(&mut tx, id_uuid(&body.id)?, &filesystems)
      .await?;
  }
  if let Some(environments) = body.environments {
    replace_environments(&mut tx, id_uuid(&body.id)?, &environments)
      .await?;
  }
  if let Some(encryption_keys) = body.encryption_keys {
    replace_encryption_keys(
      &mut tx,
      id_uuid(&body.id)?,
      &encryption_keys,
    )
    .await?;
  }

  let record = fetch_record(&mut tx, id_uuid(&body.id)?).await?;

  tx.commit()
    .await
    .context("Failed to commit policy update")?;

  Ok(record)
}

pub async fn delete_policy(
  id: PolicyId,
) -> mogh_error::Result<PolicyRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  // Capture the filesystem list before the join rows cascade away.
  let id = id_uuid(&id)?;
  let record = query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = $1",
    cols = record_cols("policies"),
  ))
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query database for policy")?
  .context("No Policy matching given ID")
  .status_code(StatusCode::NOT_FOUND)
  .and_then(|row| policy_record(&row))?;
  sqlx::query("DELETE FROM policies WHERE id = $1")
    .bind(id)
    .execute(&mut *tx)
    .await
    .context("Failed to delete policy")?;
  tx.commit()
    .await
    .context("Failed to commit policy deletion")?;
  Ok(record)
}

pub async fn batch_delete_policies(
  ids: Vec<PolicyId>,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let records = query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = ANY($1)",
    cols = record_cols("policies"),
  ))
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to query database for policies")?
  .iter()
  .map(policy_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  // Only the rows the DELETE actually removed are reported (a row
  // read above can be gone by now, its join rows with it).
  let deleted = sqlx::query_scalar::<_, Uuid>(
    "DELETE FROM policies WHERE id = ANY($1) RETURNING id",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to delete policies")?
  .into_iter()
  .map(|id| PolicyId::from_u128(id.as_u128()).0)
  .collect::<HashSet<_>>();
  tx.commit()
    .await
    .context("Failed to commit policy deletion")?;
  Ok(
    records
      .into_iter()
      .filter(|record| deleted.contains(&record.id.0))
      .collect(),
  )
}
