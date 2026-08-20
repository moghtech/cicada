use std::collections::HashMap;

use cicada_client::{
  api::write::{CreatePolicy, UpdatePolicy},
  entities::{
    device::DeviceId,
    filesystem::FilesystemId,
    policy::{PolicyId, PolicyRecord},
    user::UserId,
  },
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::Context as _,
};
use sqlx::{PgConnection, Postgres, Transaction, postgres::PgRow};

use crate::{
  auth::middleware::Client,
  db::{pool, row::policy_record, sql::UpdateBuilder},
};

/// The member id vecs on [PolicyRecord] live in join tables.
/// Fetches them for the given policy rows and assembles the records.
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

  let mut users: HashMap<String, Vec<UserId>> = HashMap::new();
  for (policy_id, user_id) in sqlx::query_as::<_, (String, String)>(
    "SELECT policy_id, user_id FROM policy_users
       WHERE policy_id = ANY($1)",
  )
  .bind(&ids)
  .fetch_all(&mut *conn)
  .await
  .context("Failed to query policy users")?
  {
    users.entry(policy_id).or_default().push(UserId(user_id));
  }

  let mut devices: HashMap<String, Vec<DeviceId>> = HashMap::new();
  for (policy_id, device_id) in sqlx::query_as::<_, (String, String)>(
    "SELECT policy_id, device_id FROM policy_devices
       WHERE policy_id = ANY($1)",
  )
  .bind(&ids)
  .fetch_all(&mut *conn)
  .await
  .context("Failed to query policy devices")?
  {
    devices
      .entry(policy_id)
      .or_default()
      .push(DeviceId(device_id));
  }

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
      policy_record(
        row,
        users.remove(&id).unwrap_or_default(),
        devices.remove(&id).unwrap_or_default(),
        filesystems.remove(&id).unwrap_or_default(),
      )
    })
    .collect()
}

/// Replace a policy's rows in one member join table.
async fn replace_members(
  tx: &mut Transaction<'_, Postgres>,
  table: &str,
  id_column: &str,
  policy_id: &str,
  member_ids: Vec<String>,
) -> mogh_error::Result<()> {
  sqlx::query(&format!("DELETE FROM {table} WHERE policy_id = $1"))
    .bind(policy_id)
    .execute(&mut **tx)
    .await
    .with_context(|| format!("Failed to clear {table}"))?;
  if member_ids.is_empty() {
    return Ok(());
  }
  sqlx::query(&format!(
    "INSERT INTO {table} (policy_id, {id_column})
     SELECT $1, unnest($2::text[])"
  ))
  .bind(policy_id)
  .bind(member_ids)
  .execute(&mut **tx)
  .await
  .with_context(|| format!("Failed to insert {table}"))?;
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
  let (join_table, id_column, id, groups) = match client {
    Client::User(user) => {
      ("policy_users", "user_id", user.id.0.clone(), &user.groups)
    }
    Client::Device(device) => (
      "policy_devices",
      "device_id",
      device.id.0.clone(),
      &device.groups,
    ),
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
  let rows = sqlx::query(&format!(
    "SELECT * FROM policies p
     WHERE p.enabled = TRUE AND (
       EXISTS (
         SELECT 1 FROM {join_table} j
         WHERE j.policy_id = p.id AND j.{id_column} = $1
       )
       OR p.groups && $2
     )"
  ))
  .bind(id)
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
  let id = ulid::Ulid::new().to_string();
  let row = sqlx::query(
    "INSERT INTO policies
      (id, name, enabled, groups, filesystem_write, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $6)
     RETURNING *",
  )
  .bind(&id)
  .bind(body.name)
  .bind(body.enabled)
  .bind(body.groups.unwrap_or_default())
  .bind(body.filesystem_write)
  .bind(chrono::Utc::now())
  .fetch_one(&mut *tx)
  .await
  .context("Failed to create Policy on database")?;

  let users = body.users.unwrap_or_default();
  let devices = body.devices.unwrap_or_default();
  let filesystems = body.filesystems.unwrap_or_default();
  replace_members(
    &mut tx,
    "policy_users",
    "user_id",
    &id,
    users.iter().map(|u| u.0.clone()).collect(),
  )
  .await?;
  replace_members(
    &mut tx,
    "policy_devices",
    "device_id",
    &id,
    devices.iter().map(|d| d.0.clone()).collect(),
  )
  .await?;
  replace_members(
    &mut tx,
    "policy_filesystems",
    "filesystem_id",
    &id,
    filesystems.iter().map(|f| f.0.clone()).collect(),
  )
  .await?;

  tx.commit()
    .await
    .context("Failed to commit policy creation")?;

  policy_record(&row, users, devices, filesystems)
}

pub async fn update_policy(
  body: UpdatePolicy,
) -> mogh_error::Result<PolicyRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  let mut update = UpdateBuilder::new("policies");
  update
    .set_opt("name", body.name)
    .set_opt("enabled", body.enabled)
    .set_opt("groups", body.groups)
    .set_opt("filesystem_write", body.filesystem_write);
  let row = update
    .fetch_updated(body.id.0.clone(), &mut *tx)
    .await
    .context("Failed to update policy")?
    .context("Failed to find policy with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;

  // `None` member lists leave the join tables untouched,
  // matching the partial update semantics of the other fields.
  if let Some(users) = body.users {
    replace_members(
      &mut tx,
      "policy_users",
      "user_id",
      &body.id.0,
      users.into_iter().map(|u| u.0).collect(),
    )
    .await?;
  }
  if let Some(devices) = body.devices {
    replace_members(
      &mut tx,
      "policy_devices",
      "device_id",
      &body.id.0,
      devices.into_iter().map(|d| d.0).collect(),
    )
    .await?;
  }
  if let Some(filesystems) = body.filesystems {
    replace_members(
      &mut tx,
      "policy_filesystems",
      "filesystem_id",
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
  // Capture the member lists before the join rows cascade away.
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
