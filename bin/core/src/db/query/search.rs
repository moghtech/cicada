use cicada_client::{
  api::read::SearchResponse,
  entities::{
    encryption_key::{EncryptionKeyEntity, EncryptionKeyRecord},
    filesystem::FilesystemId,
  },
};
use mogh_error::anyhow::Context as _;
use sqlx::postgres::PgRow;

use crate::db::{
  pool,
  row::{
    NODE_LIST_COLS, SECRET_LIST_COLS, encryption_key_record,
    environment_record, filesystem_record, node_list_item,
    secret_list_item, secret_provider_record,
  },
  sql::{ids_uuid, like_pattern, query_dyn},
};

/// Top name matches for the keyword per category, matched and
/// ranked in SQL via pg_trgm (the `*_trgm` indexes): a name matches
/// when it contains the keyword as a (case insensitive) substring or is
/// trigram-similar to it (typo tolerance); substring matches rank
/// first, then by similarity. Archived rows never appear.
///
/// `filesystems` narrows filesystem / node results for non admin
/// clients (None: no narrowing); applied in SQL, before the per
/// category limit, so permitted matches are never crowded out by
/// unpermitted ones. Policies are searched only for admins
/// (`include_policies`).
pub async fn search(
  keyword: String,
  filesystems: Option<Vec<FilesystemId>>,
  include_policies: bool,
) -> mogh_error::Result<SearchResponse> {
  let keyword = keyword.trim().to_string();
  if keyword.is_empty() {
    return Ok(SearchResponse {
      encryption_keys: Vec::new(),
      environments: Vec::new(),
      secrets: Vec::new(),
      secret_providers: Vec::new(),
      filesystem_providers: Vec::new(),
      secret_mappings: Vec::new(),
      filesystems: Vec::new(),
      nodes: Vec::new(),
      policies: Vec::new(),
    });
  }
  let pattern = like_pattern(&keyword);
  let filesystem_ids =
    filesystems.as_deref().map(ids_uuid).transpose()?;

  let (
    encryption_keys,
    environments,
    secret_providers,
    filesystem_providers,
    secret_mappings,
    secrets,
    filesystem_rows,
    nodes,
    policies,
  ) = tokio::try_join!(
    query_dyn(format!(
      "SELECT * FROM encryption_keys
         WHERE archived IS NULL
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT * FROM environments
         WHERE archived IS NULL
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT * FROM secret_providers
         WHERE archived IS NULL
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT * FROM filesystem_providers
         WHERE archived IS NULL
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT *, {} FROM secret_mappings
         WHERE (name ILIKE $1 OR name % $2)
         {RANKING}",
      crate::db::query::secret_mapping::environment_name_col(
        "secret_mappings",
      )
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT {SECRET_LIST_COLS}, {} FROM secrets
         WHERE archived IS NULL
           AND (name ILIKE $1 OR name % $2)
         {RANKING}",
      crate::db::query::secret::environment_name_col("secrets")
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT *, {} FROM filesystems
         WHERE archived IS NULL
           AND ($3::uuid[] IS NULL OR id = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}",
      crate::db::query::filesystem::provider_endpoint_col(
        "filesystems",
      )
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(filesystem_ids.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT {NODE_LIST_COLS} FROM nodes
         WHERE archived IS NULL
           AND ($3::uuid[] IS NULL OR filesystem = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(filesystem_ids.clone())
    .fetch_all(pool()),
    async {
      if include_policies {
        query_dyn(format!(
          "SELECT * FROM policies
             WHERE name ILIKE $1 OR name % $2
             {RANKING}"
        ))
        .bind(pattern.clone())
        .bind(keyword.clone())
        .fetch_all(pool())
        .await
      } else {
        Ok(Vec::new())
      }
    },
  )
  .context("Failed to query database for search")?;

  Ok(SearchResponse {
    encryption_keys: encryption_keys
      .iter()
      .map(encryption_key_record)
      .collect::<mogh_error::Result<Vec<_>>>()?
      .into_iter()
      .map(encryption_key_entity)
      .collect(),
    environments: environments
      .iter()
      .map(environment_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    secrets: secrets
      .iter()
      .map(secret_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    filesystem_providers: filesystem_providers
      .iter()
      .map(crate::db::row::filesystem_provider_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    secret_mappings: secret_mappings
      .iter()
      .map(crate::db::row::secret_mapping_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    secret_providers: secret_providers
      .iter()
      .map(secret_provider_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    filesystems: filesystem_rows
      .iter()
      .map(filesystem_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    nodes: nodes
      .iter()
      .map(node_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    policies: hydrate_policies(policies).await?,
  })
}

/// The shared ranking / limit tail: substring matches first, then
/// most trigram-similar, name as a deterministic tiebreak.
const RANKING: &str = "ORDER BY name ILIKE $1 DESC,
   similarity(name, $2) DESC, name
 LIMIT 5";

/// Convert an [EncryptionKeyRecord] to the non-sensitive
/// [EncryptionKeyEntity], with `initialized` status.
fn encryption_key_entity(
  key: EncryptionKeyRecord,
) -> EncryptionKeyEntity {
  // Remote KMS kinds load themselves on first use, so
  // uninitialized means not-yet-loaded rather than unusable.
  let initialized = if key.kind.tracks_initialization() {
    crate::encryption::encryption_keys().contains(&key.id.0)
  } else {
    true
  };
  EncryptionKeyEntity {
    id: key.id,
    name: key.name,
    kind: key.kind,
    path: key.path,
    endpoint: key.endpoint,
    auth_endpoint: key.auth_endpoint,
    kms_id: key.kms_id,
    key_id: key.key_id,
    token_path: key.token_path,
    certificate_path: key.certificate_path,
    certificate_key_path: key.certificate_key_path,
    credential_set: key.credential_set,
    credential_encryption_key: key.credential_encryption_key,
    default: key.default,
    archived: key.archived,
    initialized: Some(initialized),
    created_at: key.created_at,
    updated_at: key.updated_at,
  }
}

/// Assemble [PolicyRecord]s from matched rows, with filesystem /
/// environment id vecs hydrated from the policy join tables.
async fn hydrate_policies(
  rows: Vec<PgRow>,
) -> mogh_error::Result<
  Vec<cicada_client::entities::policy::PolicyRecord>,
> {
  let mut conn = pool()
    .acquire()
    .await
    .context("Failed to acquire database connection")?;
  crate::db::query::policy::hydrate_policies(&mut conn, rows).await
}
