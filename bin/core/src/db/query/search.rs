use std::collections::HashMap;

use cicada_client::{
  api::read::SearchResponse,
  entities::{
    device::DeviceId,
    encryption_key::{
      EncryptionKeyEntity, EncryptionKeyKind, EncryptionKeyRecord,
    },
    filesystem::FilesystemId,
    user::UserId,
  },
};
use fuzzy_matcher::{FuzzyMatcher, skim::SkimMatcherV2};
use mogh_error::anyhow::Context as _;
use sqlx::{Row as _, postgres::PgRow};

use crate::db::{
  pool,
  row::{
    NODE_LIST_COLS, SECRET_LIST_COLS, encryption_key_record,
    filesystem_record, node_list_item, policy_record,
    secret_list_item,
  },
  sql::query_dyn,
};

pub async fn search(
  keyword: String,
) -> mogh_error::Result<SearchResponse> {
  let matcher = SkimMatcherV2::default();

  let encryption_keys =
    top_matches("encryption_keys", "*", &matcher, &keyword)
      .await?
      .iter()
      .map(encryption_key_record)
      .collect::<mogh_error::Result<Vec<_>>>()?
      .into_iter()
      .map(encryption_key_entity)
      .collect();

  let secrets =
    top_matches("secrets", SECRET_LIST_COLS, &matcher, &keyword)
      .await?
      .iter()
      .map(secret_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?;

  let filesystems =
    top_matches("filesystems", "*", &matcher, &keyword)
      .await?
      .iter()
      .map(filesystem_record)
      .collect::<mogh_error::Result<Vec<_>>>()?;

  let nodes =
    top_matches("nodes", NODE_LIST_COLS, &matcher, &keyword)
      .await?
      .iter()
      .map(node_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?;

  let policies = matched_policies(&matcher, &keyword).await?;

  Ok(SearchResponse {
    encryption_keys,
    secrets,
    filesystems,
    nodes,
    policies,
  })
}

/// Convert an [EncryptionKeyRecord] to the non-sensitive
/// [EncryptionKeyEntity], with `initialized` status.
fn encryption_key_entity(
  key: EncryptionKeyRecord,
) -> EncryptionKeyEntity {
  let initialized = if matches!(key.kind, EncryptionKeyKind::Memory) {
    crate::encryption::encryption_keys().contains(&key.id.0)
  } else {
    true
  };
  EncryptionKeyEntity {
    id: key.id,
    name: key.name,
    kind: key.kind,
    initialized: Some(initialized),
    created_at: key.created_at,
    updated_at: key.updated_at,
  }
}

/// Fetch all rows from a table and return the top 5 fuzzy matches
/// on `name` against the keyword. `columns` excludes data envelopes
/// from tables that carry them.
async fn top_matches(
  table: &str,
  columns: &str,
  matcher: &SkimMatcherV2,
  keyword: &str,
) -> mogh_error::Result<Vec<PgRow>> {
  let rows = query_dyn(format!("SELECT {columns} FROM {table}"))
    .fetch_all(pool())
    .await
    .with_context(|| format!("Failed to query {table} for search"))?;
  let mut scored = rows
    .into_iter()
    .filter_map(|row| {
      let name = row.try_get::<String, _>("name").ok()?;
      let score = matcher.fuzzy_match(&name, keyword)?;
      (score > 0).then_some((score, row))
    })
    .collect::<Vec<_>>();
  scored.sort_by(|a, b| b.0.cmp(&a.0));
  Ok(scored.into_iter().take(5).map(|(_, row)| row).collect())
}

/// Top 5 policy matches, with member id vecs hydrated
/// from the policy join tables.
async fn matched_policies(
  matcher: &SkimMatcherV2,
  keyword: &str,
) -> mogh_error::Result<
  Vec<cicada_client::entities::policy::PolicyRecord>,
> {
  let rows = top_matches("policies", "*", matcher, keyword).await?;
  let ids = rows
    .iter()
    .map(|row| row.try_get::<String, _>("id"))
    .collect::<sqlx::Result<Vec<_>>>()
    .context("Failed to read policy ids from search rows")?;

  let mut users: HashMap<String, Vec<UserId>> = HashMap::new();
  for (policy_id, user_id) in
    sqlx::query_as::<_, (String, String)>(
      "SELECT policy_id, user_id FROM policy_users WHERE policy_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(pool())
    .await
    .context("Failed to query policy users for search")?
  {
    users.entry(policy_id).or_default().push(UserId(user_id));
  }

  let mut devices: HashMap<String, Vec<DeviceId>> = HashMap::new();
  for (policy_id, device_id) in
    sqlx::query_as::<_, (String, String)>(
      "SELECT policy_id, device_id FROM policy_devices WHERE policy_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(pool())
    .await
    .context("Failed to query policy devices for search")?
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
      "SELECT policy_id, filesystem_id FROM policy_filesystems WHERE policy_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(pool())
    .await
    .context("Failed to query policy filesystems for search")?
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
