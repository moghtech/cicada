use cicada_client::{
  api::read::SearchResponse,
  entities::{
    encryption_key::EncryptionKeyId, environment::EnvironmentId,
    filesystem::FilesystemId, provider::ProviderId,
  },
};
use mogh_error::anyhow::Context as _;
use uuid::Uuid;

use crate::db::{
  pool,
  query::device::PUBLIC_KEYS_COL,
  row::{
    ENCRYPTION_KEY_RECORD_COLS, NODE_LIST_COLS, PROVIDER_RECORD_COLS,
    SECRET_LIST_COLS, device_record, encryption_key_record,
    environment_record, filesystem_record, node_list_item,
    onboarding_key_record, provider_record, secret_list_item,
    user_list_item,
  },
  sql::{ids_uuid, like_pattern, query_dyn},
};

/// The fewest alphanumeric characters in a row a search term needs.
/// pg_trgm indexes match on the trigrams of a term's words, its runs
/// of alphanumeric characters (punctuation separates them), so a
/// term without a run this long yields no trigram the indexes could
/// look up (`%ab%`, `---`, `a-b`): the GIN scan then visits every
/// entry, and the search would scan every node and secret on each
/// keystroke.
pub const MIN_SEARCH_TERM_CHARS: usize = 3;

/// The keyword a search matches: its whitespace separated terms
/// holding a run of at least [MIN_SEARCH_TERM_CHARS] alphanumeric
/// characters, joined by single spaces (the others are ignored).
/// None when no term has one: the search matches nothing.
fn searchable_keyword(keyword: &str) -> Option<String> {
  let terms = keyword
    .split_whitespace()
    .filter(|term| {
      term
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| word.chars().count() >= MIN_SEARCH_TERM_CHARS)
    })
    .collect::<Vec<_>>();
  (!terms.is_empty()).then(|| terms.join(" "))
}

/// What a search shows of each category: the ids the client lists
/// (None for every row), and for the identity categories the
/// [Principals] it sees (None for none of them). Applied in SQL,
/// before the per category limit, so permitted matches are never
/// crowded out by unpermitted ones.
#[derive(Debug, Default)]
pub struct SearchScope {
  /// The filesystems of the filesystem results: those the client
  /// lists (`filesystem:list`), like ListFilesystems.
  pub filesystems: Option<Vec<FilesystemId>>,
  /// The filesystems of the node results, held whole, and the nodes
  /// a path entry covers elsewhere.
  pub node_filesystems: Option<Vec<FilesystemId>>,
  pub nodes: Vec<Uuid>,
  /// The environments of the environment results.
  pub environments: Option<Vec<EnvironmentId>>,
  /// The environments of the secret results.
  pub secret_environments: Option<Vec<EnvironmentId>>,
  /// The environments of the secret mapping results.
  pub mapping_environments: Option<Vec<EnvironmentId>>,
  pub encryption_keys: Option<Vec<EncryptionKeyId>>,
  pub providers: Option<Vec<ProviderId>>,
  /// The policies searched: those whose groups all fall within the
  /// groups `policy:read` reaches (None without it).
  pub policies: Option<Principals>,
  pub devices: Option<Principals>,
  pub onboarding_keys: Option<Principals>,
  pub users: Option<Principals>,
}

/// The principals of an identity category a client sees: those
/// whose groups all fall within `groups` (None for any groups), and
/// for users the admins only when `admins`.
#[derive(Debug, Clone, Default)]
pub struct Principals {
  pub groups: Option<Vec<String>>,
  pub admins: bool,
}

/// Top name matches for the keyword per category, matched and
/// ranked in SQL via pg_trgm (the `*_trgm` indexes): a name matches
/// when it contains the keyword as a (case insensitive) substring or is
/// trigram-similar to it (typo tolerance); substring matches rank
/// first, then by similarity. Terms without a run of
/// [MIN_SEARCH_TERM_CHARS] alphanumeric characters are ignored, and
/// a keyword without such a term matches nothing (see
/// [searchable_keyword]). Archived
/// rows never appear, nor do the secrets and secret mappings of an
/// archived environment or the nodes of an archived filesystem
/// (the parent's archive entry is what restores them).
///
/// `scope` narrows every category to what the client sees (see
/// [SearchScope]).
pub async fn search_in(
  keyword: String,
  scope: SearchScope,
) -> mogh_error::Result<SearchResponse> {
  let Some(keyword) = searchable_keyword(&keyword) else {
    return Ok(SearchResponse {
      encryption_keys: Vec::new(),
      providers: Vec::new(),
      environments: Vec::new(),
      secrets: Vec::new(),
      secret_mappings: Vec::new(),
      filesystems: Vec::new(),
      nodes: Vec::new(),
      policies: Vec::new(),
      devices: Vec::new(),
      onboarding_keys: Vec::new(),
      users: Vec::new(),
    });
  };
  let pattern = like_pattern(&keyword);
  let filesystem_ids =
    scope.filesystems.as_deref().map(ids_uuid).transpose()?;
  let node_filesystem_ids = scope
    .node_filesystems
    .as_deref()
    .map(ids_uuid)
    .transpose()?;
  let environment_ids =
    scope.environments.as_deref().map(ids_uuid).transpose()?;
  let secret_environment_ids = scope
    .secret_environments
    .as_deref()
    .map(ids_uuid)
    .transpose()?;
  let mapping_environment_ids = scope
    .mapping_environments
    .as_deref()
    .map(ids_uuid)
    .transpose()?;
  let encryption_key_ids =
    scope.encryption_keys.as_deref().map(ids_uuid).transpose()?;
  let provider_ids =
    scope.providers.as_deref().map(ids_uuid).transpose()?;

  // Batches of at most five: one search must not hold every pool
  // connection at once (the pool is small) while requests behind
  // it queue for one.
  let (encryption_keys, providers, environments) = tokio::try_join!(
    query_dyn(format!(
      "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys
         WHERE archived IS NULL
           AND ($3::uuid[] IS NULL OR id = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(encryption_key_ids)
    .fetch_all(pool()),
    query_dyn(format!(
      "SELECT {PROVIDER_RECORD_COLS} FROM providers
         WHERE archived IS NULL
           AND ($3::uuid[] IS NULL OR id = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(provider_ids)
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
  )
  .context("Failed to query database for search")?;

  let (secret_mappings, secrets, filesystem_rows, nodes) =
    tokio::try_join!(
      query_dyn(format!(
        "SELECT *, {} FROM secret_mappings
         WHERE EXISTS (
             SELECT 1 FROM environments e
             WHERE e.id = secret_mappings.environment_id
               AND e.archived IS NULL)
           AND ($3::uuid[] IS NULL OR environment_id = ANY($3))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}",
        crate::db::query::secret_mapping::derived_cols(
          "secret_mappings",
        )
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .bind(mapping_environment_ids)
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
      .bind(secret_environment_ids)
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
           AND ($3::uuid[] IS NULL OR filesystem = ANY($3)
             OR id = ANY($4))
           AND (name ILIKE $1 OR name % $2)
         {RANKING}"
      ))
      .bind(pattern.clone())
      .bind(keyword.clone())
      .bind(node_filesystem_ids)
      .bind(scope.nodes.clone())
      .fetch_all(pool()),
    )
    .context("Failed to query database for search")?;

  // The governance and identity categories, each searched only
  // when the client sees any of it. Policies carry no `archived`
  // (deleted outright), nor do devices, onboarding keys or users.
  let policies = async {
    let Some(seen) = &scope.policies else {
      return Ok(Vec::new());
    };
    query_dyn(format!(
      "SELECT {cols} FROM policies
       WHERE ($3::text[] IS NULL
         OR within_groups(groups, $3))
         AND (name ILIKE $1 OR name % $2)
       {RANKING}",
      cols = super::policy::record_cols("policies"),
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(seen.groups.clone())
    .fetch_all(pool())
    .await
  };
  let devices = async {
    let Some(seen) = &scope.devices else {
      return Ok(Vec::new());
    };
    query_dyn(format!(
      "SELECT d.*, {PUBLIC_KEYS_COL} FROM devices d
       WHERE ($3::text[] IS NULL
         OR within_groups(groups, $3))
         AND (name ILIKE $1 OR name % $2)
       {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(seen.groups.clone())
    .fetch_all(pool())
    .await
  };
  let onboarding_keys = async {
    let Some(seen) = &scope.onboarding_keys else {
      return Ok(Vec::new());
    };
    query_dyn(format!(
      "SELECT * FROM onboarding_keys
       WHERE ($3::text[] IS NULL
         OR within_groups(groups, $3))
         AND (name ILIKE $1 OR name % $2)
       {RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(seen.groups.clone())
    .fetch_all(pool())
    .await
  };
  let users = async {
    let Some(seen) = &scope.users else {
      return Ok(Vec::new());
    };
    query_dyn(format!(
      "SELECT * FROM users
       WHERE ($3::text[] IS NULL
         OR within_groups(groups, $3))
         AND ($4 OR NOT admin)
         AND (username ILIKE $1 OR username % $2)
       {USERNAME_RANKING}"
    ))
    .bind(pattern.clone())
    .bind(keyword.clone())
    .bind(seen.groups.clone())
    .bind(seen.admins)
    .fetch_all(pool())
    .await
  };
  let (policies, devices, onboarding_keys, users) =
    tokio::try_join!(policies, devices, onboarding_keys, users)
      .context("Failed to query database for search")?;

  Ok(SearchResponse {
    encryption_keys: crate::encryption::encryption_key_entities(
      encryption_keys
        .iter()
        .map(encryption_key_record)
        .collect::<mogh_error::Result<Vec<_>>>()?,
    )
    .await?,
    providers: providers
      .iter()
      .map(provider_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    environments: environments
      .iter()
      .map(environment_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    secrets: secrets
      .iter()
      .map(secret_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    secret_mappings: secret_mappings
      .iter()
      .map(crate::db::row::secret_mapping_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    filesystems: filesystem_rows
      .iter()
      .map(filesystem_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    nodes: nodes
      .iter()
      .map(node_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?,
    policies: policies
      .iter()
      .map(crate::db::row::policy_record)
      .collect::<mogh_error::Result<Vec<_>>>()?,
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

/// [search_in] as the tests' fixture: `filesystems` /
/// `environments` narrow their categories, and the governance and
/// identity categories show every row with `include_admin`, none
/// without.
#[cfg(test)]
pub async fn search(
  keyword: String,
  filesystems: Option<Vec<FilesystemId>>,
  environments: Option<Vec<EnvironmentId>>,
  include_admin: bool,
) -> mogh_error::Result<SearchResponse> {
  let every = || {
    include_admin.then_some(Principals {
      groups: None,
      admins: true,
    })
  };
  search_in(
    keyword,
    SearchScope {
      node_filesystems: filesystems.clone(),
      nodes: Vec::new(),
      filesystems,
      secret_environments: environments.clone(),
      mapping_environments: environments.clone(),
      environments,
      encryption_keys: None,
      providers: None,
      policies: every(),
      devices: every(),
      onboarding_keys: every(),
      users: every(),
    },
  )
  .await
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

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn short_terms_are_ignored() {
    for keyword in [
      "", "   ", "a", "ab", " ab ", "a b", "ab cd ef", "äö",
      // No run of three alphanumeric characters: no trigram.
      "---", "...", "___", "a-b", "ab.cd", "a_b_c", "--- ab",
    ] {
      assert_eq!(searchable_keyword(keyword), None, "{keyword:?}");
    }
    for (keyword, searched) in [
      ("abc", "abc"),
      ("  alpha  ", "alpha"),
      ("my app", "app"),
      ("app  config", "app config"),
      ("a\tb app\nx", "app"),
      // Characters, not bytes.
      ("äöü", "äöü"),
      ("app/prod", "app/prod"),
      // One run is enough; the term is matched whole.
      ("a-b-cde", "a-b-cde"),
      ("--- app ...", "app"),
      ("db_password", "db_password"),
      ("v1.2.3 x86", "x86"),
    ] {
      assert_eq!(
        searchable_keyword(keyword).as_deref(),
        Some(searched),
        "{keyword:?}"
      );
    }
  }
}
