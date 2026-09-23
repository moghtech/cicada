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

use crate::db::sql::{
  archive_or_purge, free_restored_name, id_uuid, ids_uuid, maybe_id,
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

/// Selects the count of secrets (archived included) still holding
/// data under a key other than the environment's alongside `*` (as
/// `unrotated_secrets`), so records carry the derived rotation
/// health (see row::environment_record). `table` names / aliases
/// the environments table in the surrounding query. Served by the
/// partial `secrets_env_key` index.
fn unrotated_secrets_col(table: &str) -> String {
  format!(
    "(SELECT COUNT(*) FROM secrets s \
    WHERE s.environment = {table}.id AND s.data_data IS NOT NULL \
    AND s.encryption_key IS DISTINCT FROM {table}.encryption_key) \
    AS unrotated_secrets"
  )
}

/// `{table}.*` plus the derived [unrotated_secrets_col]: the
/// column list of every select and `RETURNING` mapped by
/// row::environment_record, which requires it, so a write's
/// read-back has the same shape as a Get. `table` names / aliases
/// the environments table in the query.
pub(crate) fn record_cols(table: &str) -> String {
  format!("{table}.*, {}", unrotated_secrets_col(table))
}

impl SortWhitelist for EnvironmentSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      // By path, so a parent sorts right above its children.
      EnvironmentSortBy::Name => SortKeys {
        keys: &["LOWER(path)", "path"],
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
/// client whose policies grant specific environments (see
/// [crate::permission::granted_environments]). Optionally only the
/// children of `parent`.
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
/// (permission narrowing for non admin clients). Each comes with
/// the count of all the secrets in it (archived or not; all of
/// them come back on restore and are deleted on a permanent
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
     ORDER BY e.archived DESC, LOWER(e.path), e.path, e.id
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

/// An active environment by id or path.
pub async fn get_environment(
  id_or_path: &str,
) -> mogh_error::Result<EnvironmentRecord> {
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE (id = $1 OR path = $2) AND archived IS NULL",
    record_cols("environments"),
  ))
  .bind(maybe_id::<EnvironmentId>(id_or_path))
  .bind(normalize_path(id_or_path))
  .fetch_optional(pool())
  .await
  .context("Failed to query database for environment")?
  .as_ref()
  .map(environment_record)
  .context("Failed to find environment with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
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

/// The environments with the given paths, active only — the
/// resolution step for the path-addressed edges (interpolation
/// requests, mounts). Paths with no active environment are simply
/// absent from the result.
pub async fn resolve_environment_paths(
  paths: &[String],
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  if paths.is_empty() {
    return Ok(Vec::new());
  }
  let paths = paths
    .iter()
    .map(|path| normalize_path(path).to_string())
    .collect::<Vec<_>>();
  query_dyn(format!(
    "SELECT {} FROM environments
     WHERE path = ANY($1) AND archived IS NULL",
    record_cols("environments"),
  ))
  .bind(paths)
  .fetch_all(pool())
  .await
  .context("Failed to resolve environment paths")?
  .iter()
  .map(environment_record)
  .collect()
}

/// The candidate environment paths of a Vault KV path, longest
/// first: `a/b/c` -> `["a/b/c", "a/b", "a"]`.
pub fn path_prefix_candidates(segments: &[&str]) -> Vec<String> {
  (1..=segments.len())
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

/// The recursive ancestor chains of the given ids: each row is
/// (requested id, environment) with the requested environment's
/// ancestors first (root down), in request order.
const ANCESTOR_CHAINS: &str = "WITH RECURSIVE chain AS (
    SELECT e.id AS requested, e.id, e.parent, 0 AS depth
    FROM environments e WHERE e.id = ANY($1)
    UNION ALL
    SELECT c.requested, p.id, p.parent, c.depth + 1
    FROM environments p JOIN chain c ON p.id = c.parent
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
       SELECT c.id FROM chain c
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
  sqlx::query_scalar::<_, Uuid>(
    "WITH RECURSIVE subtree AS (
       SELECT id FROM environments WHERE parent = $1
       UNION ALL
       SELECT e.id FROM environments e JOIN subtree s ON e.parent = s.id
     )
     SELECT id FROM subtree",
  )
  .bind(id)
  .fetch_all(executor)
  .await
  .context("Failed to query database for descendant environments")
  .map_err(Into::into)
}

/// The destination of a reparent (or the parent of a new
/// environment) must be an active environment, locked FOR SHARE
/// so a concurrent archive waits for the write instead of leaving
/// an active child under an archived parent. Missing is a bad
/// request (like any dangling reference), archived a conflict. A
/// path only ever names an active environment (an archived one can
/// share its path with an active one); an id names any.
async fn lock_active_parent(
  tx: &mut Transaction<'_, Postgres>,
  parent: &EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  let parent = query_dyn(format!(
    "SELECT {} FROM environments
     WHERE id = $1 OR (path = $2 AND archived IS NULL) FOR SHARE",
    record_cols("environments"),
  ))
  .bind(maybe_id::<EnvironmentId>(&parent.0))
  .bind(normalize_path(&parent.0))
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for parent environment")?
  .as_ref()
  .map(environment_record)
  .with_context(|| {
    format!("Parent environment '{}' not found", parent.0)
  })
  .status_code(StatusCode::BAD_REQUEST)??;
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
       UNION ALL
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

/// Rewrites the paths of an environment and its whole subtree
/// (archived descendants included, so a later restore is
/// consistent) after its own path moved from `old_path` to
/// `new_path`: every path in the subtree swaps that prefix. The
/// subtree is selected by parent chain, never by path prefix: an
/// archived root can share its path with an active one.
async fn rewrite_subtree_paths(
  tx: &mut Transaction<'_, Postgres>,
  root: Uuid,
  old_path: &str,
  new_path: &str,
) -> mogh_error::Result<()> {
  sqlx::query(
    "WITH RECURSIVE subtree AS (
       SELECT id FROM environments WHERE id = $1
       UNION ALL
       SELECT e.id FROM environments e JOIN subtree s ON e.parent = s.id
     )
     UPDATE environments e
     SET path = $3 || substr(e.path, length($2) + 1)
     FROM subtree s WHERE e.id = s.id",
  )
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
/// child), so the two may not coexist. See also query::secret::
/// ensure_no_child_environment_collision, the same rule from the
/// secret's side.
async fn ensure_no_secret_folder_collision(
  tx: &mut Transaction<'_, Postgres>,
  parent_id: Uuid,
  parent_path: &str,
  leaf: &str,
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
      .status_code(StatusCode::BAD_REQUEST),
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

/// The parent's path, read off the record's own (which ends in
/// `/<name>`), `None` for a root.
fn parent_path_of(environment: &EnvironmentRecord) -> Option<String> {
  environment.parent.as_ref()?;
  environment
    .path
    .strip_suffix(&environment.name)
    .and_then(|prefix| prefix.strip_suffix('/'))
    .map(str::to_string)
}

// ==== WRITES ====

pub async fn create_environment(
  body: CreateEnvironment,
) -> mogh_error::Result<EnvironmentRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin environment create transaction")?;
  let parent = match &body.parent {
    Some(parent) => {
      let parent = lock_active_parent(&mut tx, parent).await?;
      let parent_uuid = id_uuid(&parent.id)?;
      ensure_no_secret_folder_collision(
        &mut tx,
        parent_uuid,
        &parent.path,
        &body.name,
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

pub async fn update_environment(
  body: &UpdateEnvironment,
) -> mogh_error::Result<EnvironmentRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin environment update transaction")?;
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

  // The parent after the update, and its path: untouched, cleared
  // to the root (empty string), or moved under another one.
  let (parent_changed, parent_id, parent_path) = match &body.parent {
    Some(parent) if parent.0.is_empty() => {
      (current.parent.is_some(), None, None)
    }
    Some(parent) => {
      let parent = lock_active_parent(&mut tx, parent).await?;
      let parent_uuid = id_uuid(&parent.id)?;
      let changed = current.parent.as_ref() != Some(&parent.id);
      if changed {
        ensure_no_reparent_cycle(&mut tx, id, parent_uuid).await?;
      }
      (changed, Some(parent_uuid), Some(parent.path))
    }
    None => (
      false,
      current.parent.as_ref().map(id_uuid).transpose()?,
      parent_path_of(&current),
    ),
  };
  let name =
    body.name.clone().unwrap_or_else(|| current.name.clone());
  let path = join_path(parent_path.as_deref(), &name);
  if path != current.path
    && let Some((parent_id, parent_path)) =
      parent_id.zip(parent_path.as_deref())
  {
    ensure_no_secret_folder_collision(
      &mut tx,
      parent_id,
      parent_path,
      &name,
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
  if parent_changed {
    update.set("parent", parent_id);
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
/// later secret lands on the same one.
pub async fn pin_encryption_key(
  id: &EnvironmentId,
  key: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE environments SET encryption_key = $2
     WHERE id = $1 AND encryption_key IS NULL",
  )
  .bind(id_uuid(id)?)
  .bind(id_uuid(key)?)
  .execute(pool())
  .await
  .context("Failed to pin environment encryption key")?;
  Ok(())
}

/// Archive-before-delete: an already archived environment is
/// deleted for real (cascading its secrets and mappings), an
/// active one is archived.
pub async fn delete_environment(
  id: EnvironmentId,
) -> mogh_error::Result<EnvironmentRecord> {
  batch_delete_environments(vec![id])
    .await?
    .pop()
    .context("No Environment matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// See [delete_environment]: already archived ids are deleted for
/// real, active ids are archived, in one transaction. An active
/// environment with active children outside the batch is not
/// archived, and an archived one with any child outside the batch
/// is not purged (409): the tree is taken down leaf first, or all
/// at once.
pub async fn batch_delete_environments(
  ids: Vec<EnvironmentId>,
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let targets: Vec<(Uuid, String, bool)> = sqlx::query_as(
    "SELECT id, path, archived IS NOT NULL FROM environments
     WHERE id = ANY($1) FOR UPDATE",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to query database for environments")?;
  for (id, path, archived) in targets {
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
/// row is locked (`FOR UPDATE`), checked to be archived (and its
/// parent, if any, to be active), renamed if an active sibling
/// took its name, and un-archived, its subtree's paths following
/// — nothing commits here. The batch restore runs every id on one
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
    )
    .await
    .map_err(|e| e.error.status_code(StatusCode::CONFLICT))?;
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
