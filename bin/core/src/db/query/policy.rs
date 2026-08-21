use std::collections::HashMap;

use cicada_client::{
  api::write::{CreatePolicy, UpdatePolicy},
  entities::{
    filesystem::FilesystemId,
    policy::{PolicyId, PolicyRecord},
  },
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::Context as _,
};
use sqlx::{PgConnection, Postgres, Transaction, postgres::PgRow};

use crate::{
  auth::middleware::Client,
  db::{
    pool,
    row::policy_record,
    sql::{
      InsertBuilder, UpdateBuilder, set_fields, set_opt_fields,
    },
  },
};

/// The filesystem id vec on [PolicyRecord] lives in a join table.
/// Fetches it for the given policy rows and assembles the records.
async fn hydrate_policies(
  conn: &mut PgConnection,
  rows: Vec<PgRow>,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  use sqlx::Row as _;
  if rows.is_empty() {
    return Ok(Vec::new());
  }
  let ids = rows
    .iter()
    .map(|r| r.try_get::<String, _>("id"))
    .collect::<Result<Vec<_>, _>>()
    .context("Failed to read policy ids")?;

  let mut filesystems: HashMap<String, Vec<FilesystemId>> =
    HashMap::new();
  for (policy_id, filesystem_id) in
    sqlx::query_as::<_, (String, String)>(
      "SELECT policy_id, filesystem_id FROM policy_filesystems
       WHERE policy_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .context("Failed to query policy filesystems")?
  {
    filesystems
      .entry(policy_id)
      .or_default()
      .push(FilesystemId(filesystem_id));
  }

  rows
    .iter()
    .zip(ids)
    .map(|(row, id)| {
      policy_record(row, filesystems.remove(&id).unwrap_or_default())
    })
    .collect()
}

/// Replace a policy's rows in the filesystem join table.
async fn replace_filesystems(
  tx: &mut Transaction<'_, Postgres>,
  policy_id: &str,
  filesystem_ids: Vec<String>,
) -> mogh_error::Result<()> {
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
     SELECT $1, unnest($2::text[])",
  )
  .bind(policy_id)
  .bind(filesystem_ids)
  .execute(&mut **tx)
  .await
  .context("Failed to insert policy_filesystems")?;
  Ok(())
}

pub async fn list_all_policies()
-> mogh_error::Result<Vec<PolicyRecord>> {
  let mut conn = pool()
    .acquire()
    .await
    .context("Failed to acquire database connection")?;
  let rows =
    sqlx::query("SELECT * FROM policies ORDER BY LOWER(name), name")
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

pub async fn get_policy(
  id_or_name: String,
) -> mogh_error::Result<PolicyRecord> {
  let mut conn = pool()
    .acquire()
    .await
    .context("Failed to acquire database connection")?;
  let row =
    sqlx::query("SELECT * FROM policies WHERE id = $1 OR name = $1")
      .bind(id_or_name)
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
    filesystem_write,
  });
  let row = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create Policy on database")?;
  let id: String = sqlx::Row::try_get(&row, "id")
    .context("Failed to read created policy id")?;

  let filesystems = body.filesystems.unwrap_or_default();
  replace_filesystems(
    &mut tx,
    &id,
    filesystems.iter().map(|f| f.0.clone()).collect(),
  )
  .await?;

  tx.commit()
    .await
    .context("Failed to commit policy creation")?;

  policy_record(&row, filesystems)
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
    filesystem_write,
  });
  let row = update
    .fetch_updated(body.id.0.clone(), &mut *tx)
    .await
    .context("Failed to update policy")?
    .context("Failed to find policy with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;

  // A `None` filesystem list leaves the join table untouched,
  // matching the partial update semantics of the other fields.
  if let Some(filesystems) = body.filesystems {
    replace_filesystems(
      &mut tx,
      &body.id.0,
      filesystems.into_iter().map(|f| f.0).collect(),
    )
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
  let row = sqlx::query("SELECT * FROM policies WHERE id = $1")
    .bind(&id.0)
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
    .bind(&id.0)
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
  let ids = ids.into_iter().map(|id| id.0).collect::<Vec<_>>();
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
  sqlx::query("DELETE FROM policies WHERE id = ANY($1)")
    .bind(&ids)
    .execute(&mut *tx)
    .await
    .context("Failed to delete policies")?;
  tx.commit()
    .await
    .context("Failed to commit policy deletion")?;
  Ok(records)
}
