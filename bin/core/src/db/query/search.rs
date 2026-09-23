use cicada_client::{
  api::read::SearchResponse,
  entities::{environment::EnvironmentId, filesystem::FilesystemId},
};
use mogh_error::anyhow::Context as _;

use crate::db::{
  pool,
  query::{device::PUBLIC_KEYS_COL, policy::hydrate_policies},
  row::{
    NODE_LIST_COLS, SECRET_LIST_COLS, device_record,
    encryption_key_record, environment_record, filesystem_record,
    key_provider_record, node_list_item, onboarding_key_record,
    secret_list_item, secret_provider_record, user_list_item,
  },
  sql::{ids_uuid, like_pattern, query_dyn},
};

/// Top name matches for the keyword per category, matched and
/// ranked in SQL via pg_trgm (the `*_trgm` indexes): a name matches
/// when it contains the keyword as a (case insensitive) substring or is
/// trigram-similar to it (typo tolerance); substring matches rank
/// first, then by similarity. Archived rows never appear, nor do
/// the secrets of an archived environment or the nodes of an
/// archived filesystem, which the listings and counts hide the
/// same way (the parent's archive entry is what restores them).
///
/// `filesystems` narrows filesystem / node results and
/// `environments` the environment / secret / secret mapping
/// results for non admin clients (None: no narrowing); applied in
/// SQL, before the per category limit, so permitted matches are
/// never crowded out by unpermitted ones. The admin-only
/// categories (policies, devices, onboarding keys, users) are
/// searched only when `include_admin`.
pub async fn search(
  keyword: String,
  filesystems: Option<Vec<FilesystemId>>,
  environments: Option<Vec<EnvironmentId>>,
  include_admin: bool,
) -> mogh_error::Result<SearchResponse> {
  let keyword = keyword.trim().to_string();
  if keyword.is_empty() {
    return Ok(SearchResponse {
      encryption_keys: Vec::new(),
      key_providers: Vec::new(),
      environments: Vec::new(),
      secrets: Vec::new(),
      secret_providers: Vec::new(),
      filesystem_providers: Vec::new(),
      secret_mappings: Vec::new(),
      filesystems: Vec::new(),
      nodes: Vec::new(),
      policies: Vec::new(),
      devices: Vec::new(),
      onboarding_keys: Vec::new(),
      users: Vec::new(),
    });
  }
  let pattern = like_pattern(&keyword);
  let filesystem_ids =
    filesystems.as_deref().map(ids_uuid).transpose()?;
  let environment_ids =
    environments.as_deref().map(ids_uuid).transpose()?;

  // Batches of at most five: one search must not hold every pool
  // connection at once (the pool is small) while requests behind
  // it queue for one.
  let (
    encryption_keys,
    key_providers,
    environments,
    secret_providers,
    filesystem_providers,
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
      "SELECT * FROM key_providers
         WHERE archived IS NULL
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT {} FROM environments
         WHERE archived IS NULL
           AND ($3::uuid[] IS NULL OR id = ANY($3))
           AND (path ILIKE $1 OR path % $2)
         {PATH_RANKING}",
      crate::db::query::environment::record_cols("environments")
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(environment_ids.clone())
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
  )
  .context("Failed to query database for search")?;

  let (secret_mappings, secrets, filesystem_rows, nodes) =
    tokio::try_join!(
      query_dyn(format!(
        "SELECT *, {} FROM secret_mappings
         WHERE ($3::uuid[] IS NULL OR environment_id = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}",
        crate::db::query::secret_mapping::environment_name_col(
          "secret_mappings",
        )
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .bind(environment_ids.clone())
      .fetch_all(pool()),
      query_dyn(format!(
        "SELECT {SECRET_LIST_COLS}, {} FROM secrets
         WHERE archived IS NULL
           AND EXISTS (
             SELECT 1 FROM environments e
             WHERE e.id = secrets.environment
               AND e.archived IS NULL)
           AND ($3::uuid[] IS NULL OR environment = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}",
        crate::db::query::secret::environment_name_col("secrets")
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .bind(environment_ids.clone())
      .fetch_all(pool()),
      query_dyn(format!(
        "SELECT {} FROM filesystems
         WHERE archived IS NULL
           AND ($3::uuid[] IS NULL OR id = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}",
        crate::db::query::filesystem::record_cols("filesystems")
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .bind(filesystem_ids.clone())
      .fetch_all(pool()),
      query_dyn(format!(
        "SELECT {NODE_LIST_COLS} FROM nodes
         WHERE archived IS NULL
           AND EXISTS (
             SELECT 1 FROM filesystems f
             WHERE f.id = nodes.filesystem
               AND f.archived IS NULL)
           AND ($3::uuid[] IS NULL OR filesystem = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .bind(filesystem_ids.clone())
      .fetch_all(pool()),
    )
    .context("Failed to query database for search")?;

  // The admin-only categories. Policies carry no `archived`
  // (deleted outright), nor do devices, onboarding keys or users.
  let (policies, devices, onboarding_keys, users) = if include_admin {
    tokio::try_join!(
      query_dyn(format!(
        "SELECT * FROM policies
         WHERE name ILIKE $1 OR name % $2
         {RANKING}"
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .fetch_all(pool()),
      query_dyn(format!(
        "SELECT d.*, {PUBLIC_KEYS_COL} FROM devices d
         WHERE name ILIKE $1 OR name % $2
         {RANKING}"
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .fetch_all(pool()),
      query_dyn(format!(
        "SELECT * FROM onboarding_keys
         WHERE name ILIKE $1 OR name % $2
         {RANKING}"
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .fetch_all(pool()),
      query_dyn(format!(
        "SELECT * FROM users
         WHERE username ILIKE $1 OR username % $2
         {USERNAME_RANKING}"
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .fetch_all(pool()),
    )
    .context("Failed to query database for search")?
  } else {
    Default::default()
  };

  Ok(SearchResponse {
    encryption_keys: encryption_keys
      .iter()
      .map(encryption_key_record)
      .collect::<mogh_error::Result<Vec<_>>>()?
      .into_iter()
      .map(crate::encryption::convert_encryption_key)
      .collect(),
    key_providers: key_providers
      .iter()
      .map(key_provider_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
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
    policies: {
      let mut conn = pool()
        .acquire()
        .await
        .context("Failed to acquire database connection")?;
      hydrate_policies(&mut conn, policies).await?
    },
    devices: devices
      .iter()
      .map(device_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    onboarding_keys: onboarding_keys
      .iter()
      .map(onboarding_key_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    users: users
      .iter()
      .map(user_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?,
  })
}

/// The shared ranking / limit tail: substring matches first, then
/// most trigram-similar, name as a deterministic tiebreak.
const RANKING: &str = "ORDER BY name ILIKE $1 DESC,
   similarity(name, $2) DESC, name
 LIMIT 5";

/// [RANKING] over environments, which match (and so rank) on the
/// full path: the exact path first, then paths containing the
/// keyword (shorter, so nearer the root, above deeper ones), path
/// as the tiebreak (unique among active environments).
const PATH_RANKING: &str = "ORDER BY path ILIKE $1 DESC,
   similarity(path, $2) DESC, path
 LIMIT 5";

/// [RANKING] over the users table, whose name column is `username`.
const USERNAME_RANKING: &str = "ORDER BY username ILIKE $1 DESC,
   similarity(username, $2) DESC, username
 LIMIT 5";
