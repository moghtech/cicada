use std::collections::HashMap;

use cicada_client::{
  api::read::SearchResponse,
  entities::{
    encryption_key::{
      EncryptionKeyEntity, EncryptionKeyKind, EncryptionKeyRecord,
    },
    filesystem::FilesystemId,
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
use cicada_client::entities::typeid::ResourceId as _;
use uuid::Uuid;

pub async fn search(
  keyword: String,
) -> mogh_error::Result<SearchResponse> {
  let matcher = SkimMatcherV2::default();

  let encryption_keys =
    top_active_matches("encryption_keys", "*", &matcher, &keyword)
      .await?
      .iter()
      .map(encryption_key_record)
      .collect::<mogh_error::Result<Vec<_>>>()?
      .into_iter()
      .map(encryption_key_entity)
      .collect();

  let secrets = top_active_matches(
    "secrets",
    SECRET_LIST_COLS,
    &matcher,
    &keyword,
  )
  .await?
  .iter()
  .map(secret_list_item)
  .collect::<mogh_error::Result<Vec<_>>>()?;

  let filesystems =
    top_active_matches("filesystems", "*", &matcher, &keyword)
      .await?
      .iter()
      .map(filesystem_record)
      .collect::<mogh_error::Result<Vec<_>>>()?;

  let nodes =
    top_active_matches("nodes", NODE_LIST_COLS, &matcher, &keyword)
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
  let initialized = match key.kind {
    // OvhKms keys load themselves on first use, so uninitialized
    // means not-yet-loaded rather than unusable.
    EncryptionKeyKind::Memory | EncryptionKeyKind::OvhKms => {
      crate::encryption::encryption_keys().contains(&key.id.0)
    }
    EncryptionKeyKind::Disk | EncryptionKeyKind::Database => true,
  };
  EncryptionKeyEntity {
    id: key.id,
    name: key.name,
    kind: key.kind,
    path: key.path,
    endpoint: key.endpoint,
    kms_id: key.kms_id,
    key_id: key.key_id,
    token_path: key.token_path,
    certificate_path: key.certificate_path,
    certificate_key_path: key.certificate_key_path,
    archived: key.archived,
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
  top_matches_filtered(table, columns, "", matcher, keyword).await
}

/// [top_matches] for tables with an `archived` column: archived
/// rows never appear in search results.
async fn top_active_matches(
  table: &str,
  columns: &str,
  matcher: &SkimMatcherV2,
  keyword: &str,
) -> mogh_error::Result<Vec<PgRow>> {
  top_matches_filtered(
    table,
    columns,
    "WHERE archived IS NULL",
    matcher,
    keyword,
  )
  .await
}

async fn top_matches_filtered(
  table: &str,
  columns: &str,
  filter: &str,
  matcher: &SkimMatcherV2,
  keyword: &str,
) -> mogh_error::Result<Vec<PgRow>> {
  let rows =
    query_dyn(format!("SELECT {columns} FROM {table} {filter}"))
      .fetch_all(pool())
      .await
      .with_context(|| {
        format!("Failed to query {table} for search")
      })?;
  let mut scored = rows
    .into_iter()
    .filter_map(|row| {
      let name = row.try_get::<String, _>("name").ok()?;
      let score = matcher.fuzzy_match(&name, keyword)?;
      (score > 0).then_some((score, row))
    })
    .collect::<Vec<_>>();
  scored.sort_by_key(|a| std::cmp::Reverse(a.0));
  Ok(scored.into_iter().take(5).map(|(_, row)| row).collect())
}

/// Top 5 policy matches, with filesystem id vecs hydrated
/// from the policy join table.
async fn matched_policies(
  matcher: &SkimMatcherV2,
  keyword: &str,
) -> mogh_error::Result<
  Vec<cicada_client::entities::policy::PolicyRecord>,
> {
  let rows = top_matches("policies", "*", matcher, keyword).await?;
  let ids = rows
    .iter()
    .map(|row| row.try_get::<Uuid, _>("id"))
    .collect::<sqlx::Result<Vec<_>>>()
    .context("Failed to read policy ids from search rows")?;

  let mut filesystems: HashMap<Uuid, Vec<FilesystemId>> =
    HashMap::new();
  for (policy_id, filesystem_id) in
    sqlx::query_as::<_, (Uuid, Uuid)>(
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
      .push(FilesystemId::from_u128(filesystem_id.as_u128()));
  }

  rows
    .iter()
    .zip(ids)
    .map(|(row, id)| {
      policy_record(row, filesystems.remove(&id).unwrap_or_default())
    })
    .collect()
}
