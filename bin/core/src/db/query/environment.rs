use cicada_client::{
  api::write::{CreateEnvironment, UpdateEnvironment},
  entities::{
    encryption_key::EncryptionKeyId,
    environment::{
      ArchivedEnvironmentListItem, EnvironmentId, EnvironmentRecord,
      EnvironmentSortBy,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::container::Container;
use crate::db::sql::{
  Purge, archive_or_purge, free_restored_name, id_uuid, ids_uuid,
  maybe_id,
};
use crate::db::{
  pool,
  row::{archived_environment_list_item, environment_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_opt_fields,
    terms_clause,
  },
};

/// `{table}.*` plus the derived `unrotated_secrets`
/// ([Container::unrotated_col]): the column list of every select
/// and `RETURNING` mapped by
/// row::environment_record, which requires it, so a write's
/// read-back has the same shape as a Get. `table` names / aliases
/// the environments table in the query.
pub(crate) fn record_cols(table: &str) -> String {
  format!(
    "{table}.*, {}, {}",
    Container::Environment.unrotated_col(table),
    crate::db::row::key_name_col(table),
  )
}

/// The path as its segments (case folded), the sort key of the
/// path order: compared segment by segment, a parent sorts right
/// above its subtree, and a sibling whose name merely continues
/// the parent's (`tree-other` after `tree`) never lands inside it,
/// whatever the collation makes of `-` or `.` against `/`.
const PATH_SEGMENTS: &str = "string_to_array(LOWER(path), '/')";

impl SortWhitelist for EnvironmentSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      // By path, so a parent sorts right above its children.
      EnvironmentSortBy::Name => SortKeys {
        keys: &[PATH_SEGMENTS, "path"],
        tiebreak: &[],
        natural_desc: false,
      },
      EnvironmentSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      EnvironmentSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// Every active environment, optionally only the children of
/// `parent`.
pub async fn list_all_environments(
  parent: Option<Uuid>,
  terms: &[String],
  page: Page,
  sort: Sort<EnvironmentSortBy>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("path", 4, terms);
  let cols = record_cols("environments");
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM environments
       WHERE archived IS NULL
         AND ($1::uuid IS NULL OR parent = $1){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(parent)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for environments")?
  .iter()
  .map(environment_record)
  .collect()
}

/// The active environments among the given ids: the listing of a
/// client granted specific environments (see
/// [Access::granted](crate::permission::Access::granted)).
/// Optionally only the children of `parent`.
pub async fn list_environments_by_ids(
  ids: Vec<Uuid>,
  parent: Option<Uuid>,
  terms: &[String],
  page: Page,
  sort: Sort<EnvironmentSortBy>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("path", 5, terms);
  let cols = record_cols("environments");
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM environments
       WHERE id = ANY($1) AND archived IS NULL
         AND ($2::uuid IS NULL OR parent = $2){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($3, 0) OFFSET $4"
    ))
    .bind(ids)
    .bind(parent)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for environments")?
  .iter()
  .map(environment_record)
  .collect()
}

/// Archived environments, optionally only the given ids
/// (permission narrowing for non admin clients), most recently
/// archived first, then in path order (see [PATH_SEGMENTS]). Each
/// comes with the count of all the secrets in it (archived or not;
/// all of them come back on restore and are deleted on a permanent
/// delete).
pub async fn list_archived_environments(
  ids: Option<Vec<Uuid>>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<ArchivedEnvironmentListItem>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("e.path", 4, terms);
  let cols = record_cols("e");
  bind_terms(
    query_dyn(format!(
      "SELECT {cols},
       (SELECT COUNT(*) FROM secrets s
        WHERE s.environment = e.id) AS secrets
     FROM environments e
     WHERE e.archived IS NOT NULL
       AND ($1::uuid[] IS NULL OR e.id = ANY($1))
       {terms_sql}
     ORDER BY e.archived DESC, string_to_array(LOWER(e.path), '/'),
       e.path, e.id
     LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(ids)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for archived environments")?
  .iter()
  .map(archived_environment_list_item)
  .collect()
}

/// Active environment count.
/// Active environments, optionally only the given ids (the
/// permission narrowing of non admin clients).
pub async fn count_environments(
  ids: Option<Vec<Uuid>>,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM environments
       WHERE archived IS NULL
         AND ($1::uuid[] IS NULL OR id = ANY($1))",
    )
    .bind(ids)
    .fetch_one(pool())
    .await
    .context("Failed to count environments")?,
  )
}

/// A path as addressed by clients, without surrounding `/`.
pub(crate) fn normalize_path(path: &str) -> &str {
  path.trim().trim_matches('/')
}

/// The environment a client reference addresses, by id (see
/// [maybe_id]) or by the path (see [normalize_path]) of an active
/// environment, `None` when nothing matches. Nothing stops a name,
/// and so a path, from spelling another environment's id, so the
/// id wins: a reference resolves to one environment, the same one
/// wherever it is resolved (see also [resolve_environment_refs]).
///
/// The id arm matches an active environment only, or one in any
/// state with `any_state_by_id`.
async fn fetch_by_reference<'e, E>(
  executor: E,
  reference: &str,
  any_state_by_id: bool,
) -> mogh_error::Result<Option<EnvironmentRecord>>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE (id = $1 AND ($3 OR archived IS NULL))
        OR (path = $2 AND archived IS NULL)
     ORDER BY (id = $1) IS TRUE DESC
     LIMIT 1",
    record_cols("environments"),
  ))
  .bind(maybe_id::<EnvironmentId>(reference))
  .bind(normalize_path(reference))
  .bind(any_state_by_id)
  .fetch_optional(executor)
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .transpose()
}

/// An active environment by id or path (see [fetch_by_reference]).
pub async fn get_environment(
  id_or_path: &str,
) -> mogh_error::Result<EnvironmentRecord> {
  fetch_by_reference(pool(), id_or_path, false)
    .await?
    .context("Failed to find environment with given parameters.")
    .status_code(StatusCode::NOT_FOUND)
}

/// The record by id, archived or not: the read-back of the write
/// paths, which must not 404 a write that landed on an archived
/// environment (unlike [get_environment], which serves reads of
/// active environments only).
pub async fn fetch_any(
  id: &EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  query_dyn(format!(
    "SELECT {} FROM environments WHERE id = $1",
    record_cols("environments"),
  ))
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .context("Failed to find environment with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Whether the environment with the id is archived (false for an
/// active or unknown one): whether the reads serving archived rows
/// to admins only count a secret or mapping in it as archived (see
/// [crate::permission::hide_archived]).
pub async fn is_archived(
  id: &EnvironmentId,
) -> mogh_error::Result<bool> {
  Container::Environment
    .is_archived(pool(), id_uuid(id)?)
    .await
}

/// [get_environment] over many references at once, in one query:
/// each reference (id or path) resolved to its active environment,
/// in request order, `None` where nothing matches. The resolution
/// step of the requests naming several environments
/// (interpolation, the audit trail of interpolated reads); an id
/// wins over a path spelling it, as in [fetch_by_reference].
pub async fn resolve_environment_refs(
  references: &[String],
) -> mogh_error::Result<Vec<Option<EnvironmentRecord>>> {
  if references.is_empty() {
    return Ok(Vec::new());
  }
  let ids = references
    .iter()
    .filter_map(|reference| maybe_id::<EnvironmentId>(reference))
    .collect::<Vec<_>>();
  let paths = references
    .iter()
    .map(|reference| normalize_path(reference).to_string())
    .collect::<Vec<_>>();
  let environments = query_dyn(format!(
    "SELECT {} FROM environments
     WHERE (id = ANY($1) OR path = ANY($2)) AND archived IS NULL",
    record_cols("environments"),
  ))
  .bind(ids)
  .bind(paths)
  .fetch_all(pool())
  .await
  .context("Failed to resolve environment references")?
  .iter()
  .map(environment_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let mut by_id = std::collections::HashMap::new();
  let mut by_path = std::collections::HashMap::new();
  for environment in &environments {
    by_id.insert(id_uuid(&environment.id)?, environment);
    by_path.insert(environment.path.as_str(), environment);
  }
  Ok(
    references
      .iter()
      .map(|reference| {
        maybe_id::<EnvironmentId>(reference)
          .and_then(|id| by_id.get(&id))
          .or_else(|| by_path.get(normalize_path(reference)))
          .map(|environment| (*environment).clone())
      })
      .collect(),
  )
}

/// The candidate environment paths of a Vault KV path, longest
/// first: `a/b/c` -> `["a/b/c", "a/b", "a"]`. They stop before the
/// first empty segment (`a//b` -> `["a"]`): environment names are
/// never empty, so no environment path goes on past one, while the
/// secret name after the environment may still hold empty segments
/// (a native name like `a//b`). The candidates grow with the square
/// of the segments they span, and an empty segment costs a request
/// a single byte.
fn path_prefix_candidates(segments: &[&str]) -> Vec<String> {
  let spanned = segments
    .iter()
    .take_while(|segment| !segment.is_empty())
    .count();
  (1..=spanned)
    .rev()
    .map(|end| segments[..end].join("/"))
    .collect()
}

/// The active environments at the prefixes of the given
/// `/`-split path, longest first, each with the number of segments
/// it consumes (the rest is the secret name): the Vault API's path
/// resolution. Empty when no prefix is an active environment.
pub async fn find_path_prefixes(
  segments: &[&str],
) -> mogh_error::Result<Vec<(EnvironmentRecord, usize)>> {
  if segments.is_empty() {
    return Ok(Vec::new());
  }
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE path = ANY($1) AND archived IS NULL
     ORDER BY length(path) DESC",
    record_cols("environments"),
  ))
  .bind(path_prefix_candidates(segments))
  .fetch_all(pool())
  .await
  .context("Failed to query database for environment")?
  .iter()
  .map(|row| {
    let environment = environment_record(row)?;
    // Names never contain `/`, so the segment count is the path's.
    let consumed = environment.path.matches('/').count() + 1;
    Ok((environment, consumed))
  })
  .collect()
}

/// The paths of the given environments, active ones only (the
/// permission layer's granted ids as paths, for the Vault LISTs).
pub async fn paths_of(
  ids: &[EnvironmentId],
) -> mogh_error::Result<Vec<String>> {
  if ids.is_empty() {
    return Ok(Vec::new());
  }
  sqlx::query_scalar::<_, String>(
    "SELECT path FROM environments
     WHERE id = ANY($1) AND archived IS NULL",
  )
  .bind(ids_uuid(ids)?)
  .fetch_all(pool())
  .await
  .context("Failed to query database for environment paths")
  .map_err(Into::into)
}

fn id_names(
  rows: Vec<(Uuid, String)>,
) -> Vec<(EnvironmentId, String)> {
  rows
    .into_iter()
    .map(|(id, name)| (EnvironmentId::from_u128(id.as_u128()), name))
    .collect()
}

/// The active root environments (id, name), for the Vault mount
/// root LIST.
pub async fn list_root_environments()
-> mogh_error::Result<Vec<(EnvironmentId, String)>> {
  Ok(id_names(
    sqlx::query_as::<_, (Uuid, String)>(
      "SELECT id, name FROM environments
       WHERE parent IS NULL AND archived IS NULL
       ORDER BY name",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query database for root environments")?,
  ))
}

/// The active children (id, name) of an environment, for the
/// Vault folder LISTs.
pub async fn list_child_environments(
  parent: &EnvironmentId,
) -> mogh_error::Result<Vec<(EnvironmentId, String)>> {
  Ok(id_names(
    sqlx::query_as::<_, (Uuid, String)>(
      "SELECT id, name FROM environments
       WHERE parent = $1 AND archived IS NULL
       ORDER BY name",
    )
    .bind(id_uuid(parent)?)
    .fetch_all(pool())
    .await
    .context("Failed to query database for child environments")?,
  ))
}

// ==== TREE ====

// The recursive walks of the tree below guard against a parent
// cycle. None is ever committed (a reparent under the environment's
// own subtree is refused, and concurrent crossing reparents
// deadlock rather than both committing), but a corrupt row must
// not recurse forever: `UNION` stops the id-only walks at the
// first repeated row, and the chains, which carry a depth, stop
// on the `CYCLE` clause (their `is_cycle` row, a repeat, is
// filtered out).

/// The recursive ancestor chains of the given ids: each row is
/// (requested id, environment, depth) with depth 0 the requested
/// environment and its ancestors counting up, `WHERE NOT
/// c.is_cycle` left to the selects.
const ANCESTOR_CHAINS: &str = "WITH RECURSIVE chain AS (
    SELECT e.id AS requested, e.id, e.parent, 0 AS depth
    FROM environments e WHERE e.id = ANY($1)
    UNION ALL
    SELECT c.requested, p.id, p.parent, c.depth + 1
    FROM environments p JOIN chain c ON p.id = c.parent
  ) CYCLE id SET is_cycle USING visited";

/// The subtree rooted at `$1` (the root included; any state, any
/// depth), selected by parent chain, never by path prefix: an
/// archived root can share its path with an active one.
const SUBTREE: &str = "WITH RECURSIVE subtree AS (
    SELECT id FROM environments WHERE id = $1
    UNION
    SELECT e.id FROM environments e JOIN subtree s ON e.parent = s.id
  )";

/// Keeps the first occurrence of each id, in order: the
/// expansion rule of [expand_with_ancestors] applied to chain rows
/// ordered by (request position, depth descending).
fn dedupe_chain<T>(rows: Vec<T>, id: impl Fn(&T) -> &str) -> Vec<T> {
  let mut seen = std::collections::HashSet::new();
  rows
    .into_iter()
    .filter(|row| seen.insert(id(row).to_string()))
    .collect()
}

/// The requested environments expanded to their ancestor chains:
/// walking the request in order, each environment's ancestors
/// (root first) not already present are appended, then the
/// environment itself if not already present. `app/prod` ->
/// `[app, app/prod]`; `app/prod, app/dev` -> `[app, app/prod,
/// app/dev]`; an ancestor listed explicitly after a descendant is
/// a no-op. Ids with no environment are absent. Feeds the
/// existing layering (later wins), so a child overrides its
/// parent.
pub async fn expand_with_ancestors(
  requested: &[EnvironmentId],
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  if requested.is_empty() {
    return Ok(Vec::new());
  }
  let ids = ids_uuid(requested)?;
  let rows = query_dyn(format!(
    "{ANCESTOR_CHAINS}
     SELECT {} FROM chain c JOIN environments e ON e.id = c.id
     WHERE NOT c.is_cycle
     ORDER BY array_position($1, c.requested), c.depth DESC",
    record_cols("e"),
  ))
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to expand environments to their ancestors")?
  .iter()
  .map(environment_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  Ok(dedupe_chain(rows, |environment| &environment.id.0))
}

/// [expand_with_ancestors] on ids alone.
pub async fn expand_ids_with_ancestors(
  requested: &[EnvironmentId],
) -> mogh_error::Result<Vec<EnvironmentId>> {
  if requested.is_empty() {
    return Ok(Vec::new());
  }
  let ids = ids_uuid(requested)?;
  let rows =
    sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(format!(
      "{ANCESTOR_CHAINS}
       SELECT c.id FROM chain c WHERE NOT c.is_cycle
       ORDER BY array_position($1, c.requested), c.depth DESC"
    )))
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to expand environments to their ancestors")?
    .into_iter()
    .map(|id| EnvironmentId::from_u128(id.as_u128()))
    .collect::<Vec<_>>();
  Ok(dedupe_chain(rows, |id| &id.0))
}

/// The ids of every environment below the given one (any state,
/// any depth), not including it.
pub async fn descendant_ids<'e, E>(
  executor: E,
  id: Uuid,
) -> mogh_error::Result<Vec<Uuid>>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(format!(
    "{SUBTREE} SELECT id FROM subtree WHERE id <> $1"
  )))
  .bind(id)
  .fetch_all(executor)
  .await
  .context("Failed to query database for descendant environments")
  .map_err(Into::into)
}

/// The environments below each of `anchors`, at any depth, archived
/// ones included, as `(anchor, environment)` pairs: what the subtree
/// entries of policy scopes (`<id>/*`) cover now. One walk down the
/// tree (`environments_parent`), on the permission path of each
/// request whose policies have a subtree entry. On a tree the pairs
/// are distinct, and `UNION` stops the walk on a parent cycle at
/// the first repeated pair (the rule above).
pub async fn descendants_of(
  anchors: &[Uuid],
) -> mogh_error::Result<Vec<(Uuid, Uuid)>> {
  if anchors.is_empty() {
    return Ok(Vec::new());
  }
  sqlx::query_as::<_, (Uuid, Uuid)>(
    "WITH RECURSIVE below AS (
       SELECT parent AS anchor, id FROM environments
       WHERE parent = ANY($1)
       UNION
       SELECT below.anchor, e.id FROM environments e
       JOIN below ON e.parent = below.id
     )
     SELECT anchor, id FROM below",
  )
  .bind(anchors)
  .fetch_all(pool())
  .await
  .context("Failed to query the environments below subtrees")
  .map_err(Into::into)
}

/// The lock a write placing a child under an environment (create,
/// rename, reparent, restore) takes on it: a concurrent archive
/// (`FOR UPDATE`) waits for the write instead of leaving an active
/// child under an archived parent, and so does a concurrent secret
/// write in it (which holds the environment `FOR SHARE` while it
/// checks its names against the children, see
/// query::secret::ensure_no_child_environment_collision), so the
/// two collision checks cannot both pass. Unlike `FOR UPDATE`, it
/// leaves the key share lock of a secret insert's foreign key
/// check alone.
const PARENT_LOCK: &str = "FOR NO KEY UPDATE";

/// The destination of a reparent (or the parent of a new
/// environment) must be an active environment, locked with
/// [PARENT_LOCK]. Missing is a bad request (like any dangling
/// reference), archived a conflict. A path only ever names an
/// active environment (an archived one can share its path with an
/// active one); an id names any.
///
/// Its ancestors are locked `FOR KEY SHARE` first, and the parent
/// then read under its own lock: a concurrent rename or reparent
/// of any of them (which holds the moved environment `FOR UPDATE`
/// while it rewrites its subtree's paths) either finishes first,
/// so the path read here is the rewritten one, or waits for this
/// write, so its rewrite sees the child this write places. Never
/// a child keeping a stale path.
async fn lock_active_parent(
  tx: &mut Transaction<'_, Postgres>,
  parent: &EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  let not_found = || {
    mogh_error::Error::from(anyhow!(
      "Parent environment '{}' not found",
      parent.0
    ))
    .status_code(StatusCode::BAD_REQUEST)
  };
  let resolved = fetch_by_reference(&mut **tx, &parent.0, true)
    .await?
    .ok_or_else(not_found)?;
  let resolved = id_uuid(&resolved.id)?;
  sqlx::query(sqlx::AssertSqlSafe(format!(
    "{ANCESTOR_CHAINS}
     SELECT 1 FROM environments e
     WHERE e.id IN (
       SELECT c.id FROM chain c WHERE c.depth > 0 AND NOT c.is_cycle
     )
     FOR KEY SHARE"
  )))
  .bind(vec![resolved])
  .execute(&mut **tx)
  .await
  .context("Failed to lock parent environment ancestors")?;
  let parent = query_dyn(format!(
    "SELECT {} FROM environments WHERE id = $1 {PARENT_LOCK}",
    record_cols("environments"),
  ))
  .bind(resolved)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for parent environment")?
  .as_ref()
  .map(environment_record)
  .transpose()?
  .ok_or_else(not_found)?;
  if parent.archived.is_some() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Parent environment '{}' is archived",
        parent.path
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  Ok(parent)
}

/// Reparenting an environment under itself or one of its own
/// descendants would detach the subtree as an unreachable cycle.
async fn ensure_no_reparent_cycle(
  tx: &mut Transaction<'_, Postgres>,
  id: Uuid,
  new_parent: Uuid,
) -> mogh_error::Result<()> {
  let cycle: bool = sqlx::query_scalar(
    "WITH RECURSIVE ancestors AS (
       SELECT id, parent FROM environments WHERE id = $1
       UNION
       SELECT e.id, e.parent FROM environments e
       JOIN ancestors a ON e.id = a.parent
     )
     SELECT EXISTS(SELECT 1 FROM ancestors WHERE id = $2)",
  )
  .bind(new_parent)
  .bind(id)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to check parent environment ancestry")?;
  if cycle {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Cannot move an environment under itself or its own subtree"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Rewrites the paths of an environment and its whole [SUBTREE]
/// (archived descendants included, so a later restore is
/// consistent) after its own path moved from `old_path` to
/// `new_path`: every path in the subtree swaps that prefix.
///
/// The prefix condition is rechecked on the latest version of a
/// row the update had to wait for, so a descendant a concurrent
/// reparent moved out of the subtree meanwhile (no longer under
/// `old_path`) keeps the path its move gave it.
async fn rewrite_subtree_paths(
  tx: &mut Transaction<'_, Postgres>,
  root: Uuid,
  old_path: &str,
  new_path: &str,
) -> mogh_error::Result<()> {
  query_dyn(format!(
    "{SUBTREE}
     UPDATE environments e
     SET path = $3 || substr(e.path, length($2) + 1)
     FROM subtree s WHERE e.id = s.id
       AND (e.id = $1 OR starts_with(e.path, $2 || '/'))"
  ))
  .bind(root)
  .bind(old_path)
  .bind(new_path)
  .execute(&mut **tx)
  .await
  .context("Failed to rewrite environment paths")?;
  Ok(())
}

/// Whether the environment has child environments, active ones
/// only or in any state, outside the `excluding` ids.
async fn has_children(
  tx: &mut Transaction<'_, Postgres>,
  id: Uuid,
  active_only: bool,
  excluding: &[Uuid],
) -> mogh_error::Result<bool> {
  sqlx::query_scalar::<_, bool>(
    "SELECT EXISTS(
       SELECT 1 FROM environments
       WHERE parent = $1
         AND (NOT $2 OR archived IS NULL)
         AND NOT (id = ANY($3)))",
  )
  .bind(id)
  .bind(active_only)
  .bind(excluding)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to query database for child environments")
  .map_err(Into::into)
}

/// A child environment named `leaf` would shadow the parent's
/// active secrets named `leaf` or `leaf/...` over the Vault
/// compatible API (which resolves the longest environment path
/// first, so `parent/leaf` and `parent/leaf/...` would address the
/// child), so the two may not coexist: refused with `status` (400
/// on a write, 409 on a restore). The parent must be locked with
/// [PARENT_LOCK] on `tx`, so a concurrent secret write cannot slip
/// such a name in meanwhile. See also query::secret::
/// ensure_no_child_environment_collision, the same rule from the
/// secret's side.
async fn ensure_no_secret_folder_collision(
  tx: &mut Transaction<'_, Postgres>,
  parent_id: Uuid,
  parent_path: &str,
  leaf: &str,
  status: StatusCode,
) -> mogh_error::Result<()> {
  let collides: bool = sqlx::query_scalar(
    "SELECT EXISTS(
       SELECT 1 FROM secrets
       WHERE environment = $1 AND archived IS NULL
         AND split_part(name, '/', 1) = $2)",
  )
  .bind(parent_id)
  .bind(leaf)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to check secret names against environment name")?;
  if collides {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Environment '{parent_path}' has active secrets named \
        '{leaf}' or '{leaf}/...', which a child environment '{leaf}' \
        would shadow over the Vault compatible api. Rename those \
        secrets first."
      ))
      .status_code(status),
    );
  }
  Ok(())
}

/// `<parent path>/<name>`, or the name alone for a root.
fn join_path(parent_path: Option<&str>, name: &str) -> String {
  match parent_path {
    Some(parent_path) => format!("{parent_path}/{name}"),
    None => name.to_string(),
  }
}

/// The path of the environment's current parent, read by id on the
/// transaction, locked with [PARENT_LOCK] when `lock` (a rename,
/// whose new name is checked against the parent's secrets).
async fn parent_path(
  tx: &mut Transaction<'_, Postgres>,
  parent: Uuid,
  lock: bool,
) -> mogh_error::Result<String> {
  let lock = if lock { PARENT_LOCK } else { "" };
  sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
    "SELECT path FROM environments WHERE id = $1 {lock}"
  )))
  .bind(parent)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to query database for parent environment")
  .map_err(Into::into)
}

// ==== WRITES ====

/// [create_environment_checked] without a check: the fixture for
/// tests.
#[cfg(test)]
pub async fn create_environment(
  body: CreateEnvironment,
) -> mogh_error::Result<EnvironmentRecord> {
  create_environment_checked(body, |_| Ok(())).await
}

/// Creates the environment. `check` vets the parent it goes under
/// on the locked row (the client's read of it, see
/// `UpdateEnvironment`), before anything is written.
pub async fn create_environment_checked(
  body: CreateEnvironment,
  check: impl FnOnce(&EnvironmentRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<EnvironmentRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin environment create transaction")?;
  let parent = match &body.parent {
    Some(parent) => {
      let parent = lock_active_parent(&mut tx, parent).await?;
      check(&parent)?;
      let parent_uuid = id_uuid(&parent.id)?;
      ensure_no_secret_folder_collision(
        &mut tx,
        parent_uuid,
        &parent.path,
        &body.name,
        StatusCode::BAD_REQUEST,
      )
      .await?;
      Some((parent_uuid, parent.path))
    }
    None => None,
  };
  let path = join_path(
    parent.as_ref().map(|(_, path)| path.as_str()),
    &body.name,
  );
  let mut insert = InsertBuilder::new("environments");
  insert
    .set("name", body.name)
    .set("parent", parent.as_ref().map(|(id, _)| *id))
    .set("path", path)
    .set("description", body.description)
    .set(
      "checkpoint_retention",
      body
        .checkpoint_retention
        .map(|value| i32::try_from(value).unwrap_or(i32::MAX)),
    )
    .set(
      "encryption_key",
      body.encryption_key.as_ref().map(id_uuid).transpose()?,
    );
  insert.returning(record_cols("environments"));
  let created = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create Environment on database")
    .map(|row| environment_record(&row))??;
  tx.commit()
    .await
    .context("Failed to commit environment create transaction")?;
  Ok(created)
}

/// [update_environment_checked] without a check: the fixture for
/// tests.
#[cfg(test)]
pub async fn update_environment(
  body: &UpdateEnvironment,
) -> mogh_error::Result<EnvironmentRecord> {
  update_environment_checked(body, |_| Ok(())).await
}

/// What an update moves, for its caller's check on the locked rows:
/// the parent it moves the environment under, the environments
/// whose path it changes (the environment and its subtree, empty
/// when the path stays), and whether it changes the name and the
/// parent (to the root included).
pub struct Placement<'a> {
  pub parent: Option<&'a EnvironmentRecord>,
  pub moved: &'a [EnvironmentId],
  pub renamed: bool,
  pub reparented: bool,
}

/// Updates the environment. `check` vets the [Placement] on the
/// locked rows, before anything is written: a parent or a subtree
/// read before the lock may have changed since.
pub async fn update_environment_checked(
  body: &UpdateEnvironment,
  check: impl FnOnce(Placement) -> mogh_error::Result<()>,
) -> mogh_error::Result<EnvironmentRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin environment update transaction")?;
  // Parent before child: the parent a move or a rename checks the
  // name against is locked ([PARENT_LOCK]) before this row, the
  // order a concurrent rename or reparent of that parent takes the
  // two in (its own row, then this one in its path rewrite), so
  // the writes queue on the parent instead of deadlocking. A move
  // locks its destination; a rename in place its current parent,
  // read unlocked here and checked unchanged under the row lock.
  let new_parent = match &body.parent {
    Some(parent) if !parent.0.is_empty() => {
      Some(lock_active_parent(&mut tx, parent).await?)
    }
    _ => None,
  };
  let rename_parent = match (&body.parent, &body.name) {
    (None, Some(_)) => {
      let parent = sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT parent FROM environments WHERE id = $1",
      )
      .bind(id)
      .fetch_optional(&mut *tx)
      .await
      .context("Failed to query database for environment")?
      .flatten();
      match parent {
        Some(parent) => {
          Some((parent, parent_path(&mut tx, parent, true).await?))
        }
        None => None,
      }
    }
    _ => None,
  };
  // Locked for the path rewrite below; any state, like fetch_any:
  // an archived environment stays editable.
  let current = query_dyn(format!(
    "SELECT {} FROM environments WHERE id = $1 FOR UPDATE",
    record_cols("environments"),
  ))
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .context("Failed to find environment with given parameters.")
  .status_code(StatusCode::NOT_FOUND)??;

  let name =
    body.name.clone().unwrap_or_else(|| current.name.clone());
  let current_parent =
    current.parent.as_ref().map(id_uuid).transpose()?;
  let mut moved_under = None;
  // The parent after the update (id and path): moved under
  // another one, cleared to the root (empty string), or
  // untouched.
  let (parent_changed, parent) = match (new_parent, &body.parent) {
    (Some(parent), _) => {
      let parent_uuid = id_uuid(&parent.id)?;
      let changed = current_parent != Some(parent_uuid);
      if changed {
        ensure_no_reparent_cycle(&mut tx, id, parent_uuid).await?;
      }
      let path = parent.path.clone();
      if changed {
        moved_under = Some(parent);
      }
      (changed, Some((parent_uuid, path)))
    }
    (None, Some(_)) => (current_parent.is_some(), None),
    (None, None) => {
      if body.name.is_some()
        && current_parent
          != rename_parent.as_ref().map(|(parent, _)| *parent)
      {
        return Err(
          mogh_error::Error::from(anyhow!(
            "Environment '{}' moved concurrently, try again",
            current.path
          ))
          .status_code(StatusCode::CONFLICT),
        );
      }
      match (rename_parent, current_parent) {
        (Some(parent), _) => (false, Some(parent)),
        (None, Some(parent)) => (
          false,
          Some((parent, parent_path(&mut tx, parent, false).await?)),
        ),
        (None, None) => (false, None),
      }
    }
  };
  let path =
    join_path(parent.as_ref().map(|(_, path)| path.as_str()), &name);
  // Locked with the environment: a child goes in under its parent's
  // lock (see [lock_active_parent]).
  let moved = if path != current.path {
    let mut moved = vec![current.id.clone()];
    moved.extend(
      descendant_ids(&mut *tx, id)
        .await?
        .into_iter()
        .map(|id| EnvironmentId::from_u128(id.as_u128())),
    );
    moved
  } else {
    Vec::new()
  };
  check(Placement {
    parent: moved_under.as_ref(),
    moved: &moved,
    renamed: name != current.name,
    reparented: parent_changed,
  })?;
  if path != current.path
    && let Some((parent_id, parent_path)) = &parent
  {
    ensure_no_secret_folder_collision(
      &mut tx,
      *parent_id,
      parent_path,
      &name,
      StatusCode::BAD_REQUEST,
    )
    .await?;
  }

  let mut update = UpdateBuilder::new("environments");
  set_opt_fields!(update, body: {
    name => body.name.clone(),
    description => body.description.clone(),
    encryption_key =>
      body.encryption_key.as_ref().map(id_uuid).transpose()?,
  });
  update.set_retention(
    body.checkpoint_retention,
    body.clear_checkpoint_retention,
  );
  if parent_changed {
    update.set("parent", parent.map(|(id, _)| id));
  }
  update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update environment")?
    .context("Failed to find environment with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  if path != current.path {
    rewrite_subtree_paths(&mut tx, id, &current.path, &path).await?;
  }
  tx.commit()
    .await
    .context("Failed to commit environment update transaction")?;
  fetch_any(&body.id).await
}

/// Adopt `key` as the environment's key only if it has none yet
/// (an environment created before any encryption key existed): the
/// first secret write pins the environment-wide key, so every
/// later secret lands on the same one. Returns the environment's
/// key after the pin, which a concurrent pin may have set first
/// (see [Container::pin_key]).
pub async fn pin_encryption_key(
  id: &EnvironmentId,
  key: &EncryptionKeyId,
) -> mogh_error::Result<EncryptionKeyId> {
  Container::Environment.pin_key(id_uuid(id)?, key).await
}

/// Archive-before-delete: an already archived environment is
/// deleted for real (cascading its secrets and mappings), an
/// active one is archived. `purge` decides what happens to an
/// archived one (see [Purge]).
pub async fn delete_environment_with(
  id: EnvironmentId,
  purge: Purge,
) -> mogh_error::Result<EnvironmentRecord> {
  batch_delete_environments_with(vec![(id, purge)])
    .await?
    .pop()
    .context("No Environment matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// [delete_environment_with] purging an archived environment: the
/// fixture for tests.
#[cfg(test)]
pub async fn delete_environment(
  id: EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  delete_environment_with(id, Purge::ALLOWED).await
}

/// [batch_delete_environments_with] purging the archived
/// environments: the fixture for tests.
#[cfg(test)]
pub async fn batch_delete_environments(
  ids: Vec<EnvironmentId>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  batch_delete_environments_with(
    ids.into_iter().map(|id| (id, Purge::ALLOWED)).collect(),
  )
  .await
}

/// See [delete_environment_with]: already archived ids are deleted
/// for real (as their [Purge] allows), active ids are archived, in
/// one transaction. An active environment with active children
/// outside the batch is not archived, and an archived one with any
/// child outside the batch is not purged (409): the tree is taken
/// down leaf first, or all at once.
pub async fn batch_delete_environments_with(
  environments: Vec<(EnvironmentId, Purge)>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let purges = environments
    .iter()
    .map(|(id, purge)| Ok((id_uuid(id)?, *purge)))
    .collect::<mogh_error::Result<
      std::collections::HashMap<Uuid, Purge>,
    >>()?;
  let requested = purges.keys().copied().collect::<Vec<_>>();
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let targets: Vec<(Uuid, String, bool)> = sqlx::query_as(
    "SELECT id, path, archived IS NOT NULL FROM environments
     WHERE id = ANY($1) FOR UPDATE",
  )
  .bind(&requested)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to query database for environments")?;
  // What the delete acts on, decided under the lock.
  let mut ids = Vec::with_capacity(targets.len());
  let mut acting = Vec::with_capacity(targets.len());
  for (id, path, archived) in targets {
    let purge = purges.get(&id).copied().unwrap_or(Purge::SKIPPED);
    if purge.acts_on(archived, &format!("Environment '{path}'"))? {
      ids.push(id);
      acting.push((id, path, archived));
    } else {
      // A batch leaves it out (the client may not act on it in this
      // state): its record says why.
      crate::audit::refused_uuid_in_batch(id);
    }
  }
  for (id, path, archived) in acting {
    if has_children(&mut tx, id, !archived, &ids).await? {
      let (what, then) = if archived {
        ("still has child environments", "delete")
      } else {
        ("has active child environments", "archive")
      };
      return Err(
        mogh_error::Error::from(anyhow!(
          "Environment '{path}' {what}: {then} them first (or in \
          the same batch)"
        ))
        .status_code(StatusCode::CONFLICT),
      );
    }
  }
  let affected = archive_or_purge(
    &mut tx,
    "environments",
    &ids,
    "",
    &record_cols("environments"),
    environment_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit environment delete transaction")?;
  Ok(affected)
}

/// The ids of a batch restore reordered parents first: by depth in
/// the tree, request order kept among equal depths. A child only
/// restores under an active parent (see [restore_environment_on]),
/// so a batch holding both must bring the parent back first,
/// whichever order the request lists them in. Ids with no
/// environment sort first, failing the batch as they would
/// anyway.
pub async fn parents_first(
  ids: Vec<EnvironmentId>,
) -> mogh_error::Result<Vec<EnvironmentId>> {
  let depths: std::collections::HashMap<Uuid, i32> =
    sqlx::query_as::<_, (Uuid, i32)>(sqlx::AssertSqlSafe(format!(
      "{ANCESTOR_CHAINS}
       SELECT requested, MAX(depth) FROM chain WHERE NOT is_cycle
       GROUP BY requested"
    )))
    .bind(ids_uuid(&ids)?)
    .fetch_all(pool())
    .await
    .context("Failed to query database for environment depths")?
    .into_iter()
    .collect();
  let mut ordered = ids
    .into_iter()
    .map(|id| {
      let depth = id_uuid(&id)
        .ok()
        .and_then(|uuid| depths.get(&uuid).copied())
        .unwrap_or_default();
      (depth, id)
    })
    .collect::<Vec<_>>();
  // Stable: equal depths keep their request order.
  ordered.sort_by_key(|(depth, _)| *depth);
  Ok(ordered.into_iter().map(|(_, id)| id).collect())
}

/// Restore an archived environment, renaming it with a
/// ` (restored)` suffix if an active sibling took its name in
/// the meantime.
pub async fn restore_environment(
  id: EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin environment restore transaction")?;
  let restored = restore_environment_on(&mut tx, id).await?;
  tx.commit()
    .await
    .context("Failed to commit environment restore transaction")?;
  Ok(restored)
}

/// [restore_environment] on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived (its
/// parent, if any, and its encryption key to be active, see
/// [ensure_key_active](super::encryption_key::ensure_key_active)),
/// renamed if an active sibling took its name, and un-archived,
/// its subtree's paths following — nothing commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_environment_on(
  tx: &mut Transaction<'_, Postgres>,
  id: EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  let id = id_uuid(&id)?;
  let environment = query_dyn(format!(
    "SELECT {} FROM environments WHERE id = $1 FOR UPDATE",
    record_cols("environments"),
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .context("No Environment matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  if environment.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Environment is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  // Its key may have been archived after it (409 until restored).
  super::encryption_key::ensure_key_active(
    tx,
    environment.encryption_key.as_ref(),
  )
  .await?;
  // An active environment has only active ancestors: the parent
  // comes back first.
  let parent = match &environment.parent {
    Some(parent) => {
      Some(lock_active_parent(tx, parent).await.map_err(|e| {
        e.error
          .context("Restore the parent environment first")
          .status_code(StatusCode::CONFLICT)
      })?)
    }
    None => None,
  };
  let parent_uuid = parent
    .as_ref()
    .map(|parent| id_uuid(&parent.id))
    .transpose()?;

  let name = free_restored_name(
    tx,
    "environments",
    " AND parent IS NOT DISTINCT FROM $2",
    |query| query.bind(parent_uuid),
    &environment.name,
    Some(crate::names::MAX_NAME_BYTES),
  )
  .await?;
  if let Some((parent, parent_uuid)) =
    parent.as_ref().zip(parent_uuid)
  {
    ensure_no_secret_folder_collision(
      tx,
      parent_uuid,
      &parent.path,
      &name,
      StatusCode::CONFLICT,
    )
    .await?;
  }
  let path = join_path(
    parent.as_ref().map(|parent| parent.path.as_str()),
    &name,
  );

  // Paths first, while the row is still archived (the active-path
  // unique index ignores it), then the row comes back active.
  if path != environment.path {
    rewrite_subtree_paths(tx, id, &environment.path, &path).await?;
  }
  query_dyn(
    "UPDATE environments SET archived = NULL, name = $2 WHERE id = $1"
      .to_string(),
  )
  .bind(id)
  .bind(&name)
  .execute(&mut **tx)
  .await
  .context("Failed to restore environment")?;

  query_dyn(format!(
    "SELECT {} FROM environments WHERE id = $1",
    record_cols("environments"),
  ))
  .bind(id)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to read back restored environment")
  .map(|row| environment_record(&row))?
}

/// Environments using the key as their environment-wide encryption
/// key, for the key usage listing.
pub async fn list_environments_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE encryption_key = $1 ORDER BY path ASC",
    record_cols("environments"),
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query environments by encryption key")?
  .iter()
  .map(environment_record)
  .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn path_prefixes_longest_first() {
    assert_eq!(
      path_prefix_candidates(&["a", "b", "c"]),
      ["a/b/c", "a/b", "a"]
    );
    assert_eq!(path_prefix_candidates(&["a"]), ["a"]);
    assert!(path_prefix_candidates(&[]).is_empty());
    // No environment path goes on past an empty segment (names are
    // never empty): the candidates stop before the first one, so a
    // run of empty segments (`a////…//b`) costs nothing.
    assert_eq!(path_prefix_candidates(&["a", "", "b"]), ["a"]);
    assert_eq!(
      path_prefix_candidates(&["a", "b", "", "", "c"]),
      ["a/b", "a"]
    );
    assert!(path_prefix_candidates(&["", "a"]).is_empty());
    let many = vec![""; 60_000];
    assert!(path_prefix_candidates(&many).is_empty());
  }

  #[test]
  fn chain_rows_dedupe_to_the_expansion_rule() {
    // Rows as the chain query orders them: per requested id, its
    // ancestors root first, then itself.
    let rows = |ids: &[&str]| {
      ids.iter().map(|id| id.to_string()).collect::<Vec<_>>()
    };
    // app/prod -> [app, app/prod]
    assert_eq!(
      dedupe_chain(rows(&["app", "app/prod"]), |s| s),
      ["app", "app/prod"]
    );
    // app/prod, app/dev -> [app, app/prod, app/dev]
    assert_eq!(
      dedupe_chain(
        rows(&["app", "app/prod", "app", "app/dev"]),
        |s| s
      ),
      ["app", "app/prod", "app/dev"]
    );
    // An ancestor listed after its descendant is a no-op.
    assert_eq!(
      dedupe_chain(rows(&["app", "app/prod", "app"]), |s| s),
      ["app", "app/prod"]
    );
    // An ancestor listed first stays first.
    assert_eq!(
      dedupe_chain(rows(&["app", "app", "app/prod"]), |s| s),
      ["app", "app/prod"]
    );
  }

  #[test]
  fn normalize_strips_surrounding_slashes() {
    assert_eq!(normalize_path(" /app/prod/ "), "app/prod");
    assert_eq!(normalize_path("app"), "app");
  }
}
