use std::collections::{HashMap, HashSet};

use cicada_client::{
  api::write::{CreatePolicy, UpdatePolicy},
  entities::{
    environment::EnvironmentId,
    filesystem::FilesystemId,
    policy::{PolicyId, PolicyRecord, PolicySortBy},
  },
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::Context as _,
};
use sqlx::{PgConnection, Postgres, Transaction, postgres::PgRow};

use crate::db::sql::{id_uuid, ids_uuid, maybe_id};
use crate::{
  auth::middleware::Client,
  db::{
    pool,
    row::policy_record,
    sql::{
      InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
      UpdateBuilder, bind_terms, query_dyn, set_fields,
      set_opt_fields, terms_clause,
    },
  },
};
use cicada_client::entities::typeid::ResourceId as _;
use uuid::Uuid;

/// The filesystem / environment id vecs on [PolicyRecord] live in
/// join tables. Fetches them (with the current names, so the
/// record can be shown without another lookup) for the given
/// policy rows and assembles the records.
pub(crate) async fn hydrate_policies(
  conn: &mut PgConnection,
  rows: Vec<PgRow>,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  use sqlx::Row as _;
  if rows.is_empty() {
    return Ok(Vec::new());
  }
  let ids = rows
    .iter()
    .map(|r| r.try_get::<Uuid, _>("id"))
    .collect::<Result<Vec<_>, _>>()
    .context("Failed to read policy ids")?;

  // Both join tables cascade on the target's delete, so an inner
  // join never drops a granted id. Ordered by name so the pills
  // render stably.
  let mut filesystems: HashMap<
    Uuid,
    (Vec<FilesystemId>, Vec<String>),
  > = HashMap::new();
  for (policy_id, filesystem_id, name) in
    sqlx::query_as::<_, (Uuid, Uuid, String)>(
      "SELECT pf.policy_id, pf.filesystem_id, f.name
       FROM policy_filesystems pf
       JOIN filesystems f ON f.id = pf.filesystem_id
       WHERE pf.policy_id = ANY($1)
       ORDER BY f.name",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .context("Failed to query policy filesystems")?
  {
    let (ids, names) = filesystems.entry(policy_id).or_default();
    ids.push(FilesystemId::from_u128(filesystem_id.as_u128()));
    names.push(name);
  }

  let mut environments: HashMap<
    Uuid,
    (Vec<EnvironmentId>, Vec<String>),
  > = HashMap::new();
  for (policy_id, environment_id, name) in
    sqlx::query_as::<_, (Uuid, Uuid, String)>(
      "SELECT pe.policy_id, pe.environment_id, e.path
       FROM policy_environments pe
       JOIN environments e ON e.id = pe.environment_id
       WHERE pe.policy_id = ANY($1)
       ORDER BY e.path",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .context("Failed to query policy environments")?
  {
    let (ids, names) = environments.entry(policy_id).or_default();
    ids.push(EnvironmentId::from_u128(environment_id.as_u128()));
    names.push(name);
  }

  rows
    .iter()
    .zip(ids)
    .map(|(row, id)| {
      policy_record(
        row,
        filesystems.remove(&id).unwrap_or_default(),
        environments.remove(&id).unwrap_or_default(),
      )
    })
    .collect()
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
  let mut conn = pool()
    .acquire()
    .await
    .context("Failed to acquire database connection")?;
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  let rows = bind_terms(
    query_dyn(format!(
      "SELECT * FROM policies WHERE TRUE{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(&mut *conn)
  .await
  .context("Failed to query for Policies")?;
  hydrate_policies(&mut conn, rows).await
}

pub async fn list_policies_for_client(
  client: &Client,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  let groups = match client {
    Client::User(user) => &user.groups,
    Client::Device(device) => &device.groups,
    Client::OnboardingKey(_) => {
      return Err(
        mogh_error::anyhow::anyhow!(
          "OnboardingKey clients do not have policies"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
    Client::RecoveryKey(..) => {
      return Err(
        mogh_error::anyhow::anyhow!(
          "RecoveryKey clients do not have policies"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
  };
  let mut conn = pool()
    .acquire()
    .await
    .context("Failed to acquire database connection")?;
  let rows = sqlx::query(
    "SELECT * FROM policies
     WHERE enabled = TRUE AND groups && $1",
  )
  .bind(groups.clone())
  .fetch_all(&mut *conn)
  .await
  .context("Failed to query policies")?;
  hydrate_policies(&mut conn, rows).await
}

/// The policy with the id or name; the id match wins over a name
/// spelling another policy's id.
pub async fn get_policy(
  id_or_name: String,
) -> mogh_error::Result<PolicyRecord> {
  let mut conn = pool()
    .acquire()
    .await
    .context("Failed to acquire database connection")?;
  let row = sqlx::query(
    "SELECT * FROM policies WHERE id = $1 OR name = $2
       ORDER BY (id = $1) IS TRUE DESC
       LIMIT 1",
  )
  .bind(maybe_id::<PolicyId>(&id_or_name))
  .bind(&id_or_name)
  .fetch_optional(&mut *conn)
  .await
  .context("Failed to query database")?
  .context("Failed to find Policy with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?;
  hydrate_policies(&mut conn, vec![row])
    .await?
    .pop()
    .context("Policy hydration returned no record")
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
  });
  let row = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create Policy on database")?;
  let id: Uuid = sqlx::Row::try_get(&row, "id")
    .context("Failed to read created policy id")?;

  let filesystems = body.filesystems.unwrap_or_default();
  replace_filesystems(&mut tx, id, &filesystems).await?;
  let environments = body.environments.unwrap_or_default();
  replace_environments(&mut tx, id, &environments).await?;

  // Hydrate rather than echo the request lists, so the record
  // carries the resolved names like every other read.
  let record = hydrate_policies(&mut tx, vec![row])
    .await?
    .pop()
    .context("Policy hydration returned no record")?;

  tx.commit()
    .await
    .context("Failed to commit policy creation")?;

  Ok(record)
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
  });
  let row = update
    .fetch_updated(id_uuid(&body.id)?, &mut *tx)
    .await
    .context("Failed to update policy")?
    .context("Failed to find policy with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;

  // A `None` filesystem / environment list leaves the join table
  // untouched, matching the partial update semantics of the other
  // fields.
  if let Some(filesystems) = body.filesystems {
    replace_filesystems(&mut tx, id_uuid(&body.id)?, &filesystems)
      .await?;
  }
  if let Some(environments) = body.environments {
    replace_environments(&mut tx, id_uuid(&body.id)?, &environments)
      .await?;
  }

  let record = hydrate_policies(&mut tx, vec![row])
    .await?
    .pop()
    .context("Policy hydration returned no record")?;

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
  let row = sqlx::query("SELECT * FROM policies WHERE id = $1")
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query database for policy")?
    .context("No Policy matching given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  let record = hydrate_policies(&mut tx, vec![row])
    .await?
    .pop()
    .context("Policy hydration returned no record")?;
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
  let rows = sqlx::query("SELECT * FROM policies WHERE id = ANY($1)")
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await
    .context("Failed to query database for policies")?;
  let records = hydrate_policies(&mut tx, rows).await?;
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
