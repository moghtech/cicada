use std::collections::{HashMap, HashSet};

use cicada_client::{
  api::write::{CreatePolicy, UpdatePolicy},
  entities::{
    capability::{Capability, ScopeKind},
    encryption_key::EncryptionKeyId,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    policy::{
      PolicyId, PolicyRecord, PolicySortBy, SCOPE_ALL, SUBTREE_SUFFIX,
    },
    provider::ProviderId,
    typeid::ResourceId,
  },
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Row as _, Transaction, postgres::PgRow};

use crate::db::sql::{id_uuid, ids_uuid, maybe_id};
use crate::db::{
  pool,
  query::group::ImpliedGrants,
  row::{policy_record, policy_record_and_roles},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};
use uuid::Uuid;

/// The policy's filesystem grants (`policy_filesystems`, joined
/// for the current names so the record shows without another
/// lookup) aggregated into one json column of
/// `[id, name, path, descendants]` rows, ordered by name then path
/// so the UI pills render stably: a filesystem's own row (an empty
/// path) before its path entries. Both join tables cascade on the
/// target's delete, so the inner join never drops a granted id.
fn filesystems_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(pf.filesystem_id, \
    f.name, pf.path, pf.descendants) ORDER BY f.name, \
    pf.filesystem_id, pf.path, pf.descendants), '[]'::json) \
    FROM policy_filesystems pf \
    JOIN filesystems f ON f.id = pf.filesystem_id \
    WHERE pf.policy_id = {table}.id) AS policy_filesystems"
  )
}

/// [filesystems_col] for the environment grants, named by path:
/// `[id, path, descendants]`, a subtree entry (`<id>/*`) after its
/// anchor's own.
fn environments_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(pe.environment_id, \
    e.path, pe.descendants) ORDER BY e.path, pe.environment_id, \
    pe.descendants), '[]'::json) \
    FROM policy_environments pe \
    JOIN environments e ON e.id = pe.environment_id \
    WHERE pe.policy_id = {table}.id) AS policy_environments"
  )
}

/// [filesystems_col] for the encryption key grants, named by key
/// name.
fn encryption_keys_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(pk.encryption_key_id, \
    k.name) ORDER BY k.name, pk.encryption_key_id), '[]'::json) \
    FROM policy_encryption_keys pk \
    JOIN encryption_keys k ON k.id = pk.encryption_key_id \
    WHERE pk.policy_id = {table}.id) AS policy_encryption_keys"
  )
}

/// [filesystems_col] for the provider grants, named by provider
/// name.
fn providers_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(pp.provider_id, \
    pr.name) ORDER BY pr.name, pp.provider_id), '[]'::json) \
    FROM policy_providers pp, providers pr \
    WHERE pr.id = pp.provider_id \
      AND pp.policy_id = {table}.id) AS policy_providers"
  )
}

/// The roles a policy grants, in their write's order: `[id, name,
/// builtin, capabilities]` arrays, the capabilities as the role
/// row holds them now (a role edit reaches every policy granting
/// it).
fn roles_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE(json_agg(json_build_array(r.id, r.name, \
    r.builtin, r.capabilities) ORDER BY pr.position), '[]'::json) \
    FROM policy_roles pr, roles r \
    WHERE r.id = pr.role_id \
      AND pr.policy_id = {table}.id) AS policy_roles"
  )
}

/// `{table}.*` plus the derived grant columns: the column list of
/// every policy select — reads and write read-backs alike, so a
/// write's response has the same shape as a Get, and the
/// per-request permission resolution
/// ([list_grants_for_groups]) costs one round trip.
pub(crate) fn record_cols(table: &str) -> String {
  format!(
    "{table}.*, {}, {}, {}, {}, {}",
    filesystems_col(table),
    environments_col(table),
    encryption_keys_col(table),
    providers_col(table),
    roles_col(table)
  )
}

/// One row of a scope's join table: the target by id, and the reach
/// of the entry beyond it. An environment subtree entry (`<id>/*`)
/// sets `descendants`; a filesystem path entry (`<id>/<path>`,
/// `<id>/<path>/*`) sets `path`, and `descendants` for the folder's
/// contents.
struct ScopeRow {
  id: Uuid,
  path: String,
  descendants: bool,
}

/// A policy scope as a write gives it: `["*"]` alone for every
/// resource of its kind, else its rows.
struct ScopeInput {
  all: bool,
  rows: Vec<ScopeRow>,
}

impl ScopeInput {
  /// Parses a scope list of ids: `"*"` alone, or ids of `kind` (a
  /// malformed id or `"*"` among ids is a 400). Repeated entries
  /// are stored once by the join table writes.
  fn parse<Id: ResourceId>(
    kind: &str,
    list: &[String],
  ) -> mogh_error::Result<ScopeInput> {
    ScopeInput::parse_with(kind, list, |entry| {
      let id = maybe_id::<Id>(entry)
        .with_context(|| format!("'{entry}' is no {kind} id"))?;
      Ok(ScopeRow {
        id,
        path: String::new(),
        descendants: false,
      })
    })
  }

  /// [ScopeInput::parse] for `environments`, which also takes
  /// subtree entries: an environment id with [SUBTREE_SUFFIX].
  fn environments(list: &[String]) -> mogh_error::Result<ScopeInput> {
    ScopeInput::parse_with("environment", list, |entry| {
      let (anchor, descendants) =
        match entry.strip_suffix(SUBTREE_SUFFIX) {
          Some(anchor) => (anchor, true),
          None => (entry, false),
        };
      let id =
        maybe_id::<EnvironmentId>(anchor).with_context(|| {
          format!(
            "'{entry}' is no environment id, nor a subtree entry \
          ('<id>{SUBTREE_SUFFIX}')"
          )
        })?;
      Ok(ScopeRow {
        id,
        path: String::new(),
        descendants,
      })
    })
  }

  /// [ScopeInput::parse] for `filesystems`, which also takes path
  /// entries: a filesystem id, a `/` and a path inside it, with
  /// [SUBTREE_SUFFIX] for everything below the folder at the path.
  /// The path's components are node names
  /// ([validate_name](crate::names::validate_name)) as written (400
  /// for one padded with whitespace); the path need not exist.
  /// `<id>/*` is the whole filesystem: write the id.
  fn filesystems(list: &[String]) -> mogh_error::Result<ScopeInput> {
    ScopeInput::parse_with("filesystem", list, |entry| {
      let Some((head, rest)) = entry.split_once('/') else {
        let id =
          maybe_id::<FilesystemId>(entry).with_context(|| {
            format!(
              "'{entry}' is no filesystem id, nor a path entry \
            ('<id>/<path>', '<id>/<path>{SUBTREE_SUFFIX}')"
            )
          })?;
        return Ok(ScopeRow {
          id,
          path: String::new(),
          descendants: false,
        });
      };
      let id = maybe_id::<FilesystemId>(head).with_context(|| {
        format!("'{entry}': '{head}' is no filesystem id")
      })?;
      let (path, descendants) =
        match rest.strip_suffix(SUBTREE_SUFFIX) {
          Some(path) => (path, true),
          None if rest == "*" => ("", true),
          None => (rest, false),
        };
      if path.is_empty() {
        return Err(if descendants {
          anyhow!("'{entry}' is the whole filesystem: write '{head}'")
        } else {
          anyhow!(
            "'{entry}' names no path: a path entry is '<id>/<path>' \
            or '<id>/<path>{SUBTREE_SUFFIX}'"
          )
        });
      }
      for component in path.split('/') {
        let validated = crate::names::validate_node_name(component)
          .map_err(|e| e.error)?;
        if validated != component {
          return Err(anyhow!(
            "'{entry}': the component {component:?} has surrounding \
            whitespace"
          ));
        }
      }
      Ok(ScopeRow {
        id,
        path: path.to_string(),
        descendants,
      })
    })
  }

  fn parse_with(
    kind: &str,
    list: &[String],
    row: impl Fn(&str) -> mogh_error::anyhow::Result<ScopeRow>,
  ) -> mogh_error::Result<ScopeInput> {
    if list.iter().any(|entry| entry == SCOPE_ALL) {
      if list.len() > 1 {
        return Err(
          anyhow!(
            "'{SCOPE_ALL}' grants every {kind} and stands alone: \
            drop the other entries"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      return Ok(ScopeInput {
        all: true,
        rows: Vec::new(),
      });
    }
    let rows = list
      .iter()
      .map(|entry| row(entry))
      .collect::<mogh_error::anyhow::Result<Vec<_>>>()
      .status_code(StatusCode::BAD_REQUEST)?;
    Ok(ScopeInput { all: false, rows })
  }
}

/// A scope's join table: the table, its column naming the target,
/// the target table, the target's kind in messages, and the columns
/// holding an entry's reach beyond the target where the scope takes
/// such entries: the subtree flag (environments, filesystems) and
/// the path (filesystems).
struct ScopeTable {
  join: &'static str,
  column: &'static str,
  target: &'static str,
  kind: &'static str,
  descendants: Option<&'static str>,
  path: Option<&'static str>,
}

const ENVIRONMENTS: ScopeTable = ScopeTable {
  join: "policy_environments",
  column: "environment_id",
  target: "environments",
  kind: "environment",
  descendants: Some("descendants"),
  path: None,
};
const FILESYSTEMS: ScopeTable = ScopeTable {
  join: "policy_filesystems",
  column: "filesystem_id",
  target: "filesystems",
  kind: "filesystem",
  descendants: Some("descendants"),
  path: Some("path"),
};
const ENCRYPTION_KEYS: ScopeTable = ScopeTable {
  join: "policy_encryption_keys",
  column: "encryption_key_id",
  target: "encryption_keys",
  kind: "encryption key",
  descendants: None,
  path: None,
};
const PROVIDERS: ScopeTable = ScopeTable {
  join: "policy_providers",
  column: "provider_id",
  target: "providers",
  kind: "provider",
  descendants: None,
  path: None,
};

/// Replaces a policy's rows in the join table of one scope, after
/// checking every id names a row of the target table (archived ones
/// included: a grant outlives the archive). An unknown id is a 400.
/// A path need not exist.
async fn replace_scope(
  tx: &mut Transaction<'_, Postgres>,
  policy_id: Uuid,
  scope: &ScopeInput,
  table: ScopeTable,
) -> mogh_error::Result<()> {
  let ScopeTable {
    join,
    column,
    target,
    kind,
    descendants,
    path,
  } = table;
  query_dyn(format!("DELETE FROM {join} WHERE policy_id = $1"))
    .bind(policy_id)
    .execute(&mut **tx)
    .await
    .with_context(|| format!("Failed to clear {join}"))?;
  if scope.rows.is_empty() {
    return Ok(());
  }
  let ids = scope.rows.iter().map(|row| row.id).collect::<Vec<_>>();
  let known = sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(
    format!("SELECT id FROM {target} WHERE id = ANY($1)"),
  ))
  .bind(&ids)
  .fetch_all(&mut **tx)
  .await
  .with_context(|| format!("Failed to look up the {kind} ids"))?
  .into_iter()
  .collect::<HashSet<_>>();
  if let Some(unknown) = ids.iter().find(|id| !known.contains(id)) {
    return Err(
      anyhow!("No {kind} has the id {unknown}")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let paths = scope
    .rows
    .iter()
    .map(|row| row.path.clone())
    .collect::<Vec<_>>();
  let below = scope
    .rows
    .iter()
    .map(|row| row.descendants)
    .collect::<Vec<_>>();
  let insert = match (descendants, path) {
    (Some(descendants), Some(path)) => query_dyn(format!(
      "INSERT INTO {join} (policy_id, {column}, {path}, {descendants})
       SELECT DISTINCT $1::uuid, t.id, t.path, t.descendants
       FROM unnest($2::uuid[], $3::text[], $4::bool[])
         AS t(id, path, descendants)"
    ))
    .bind(policy_id)
    .bind(&ids)
    .bind(&paths)
    .bind(&below),
    (Some(descendants), None) => query_dyn(format!(
      "INSERT INTO {join} (policy_id, {column}, {descendants})
       SELECT DISTINCT $1::uuid, t.id, t.descendants
       FROM unnest($2::uuid[], $3::bool[]) AS t(id, descendants)"
    ))
    .bind(policy_id)
    .bind(&ids)
    .bind(&below),
    _ => query_dyn(format!(
      "INSERT INTO {join} (policy_id, {column})
       SELECT DISTINCT $1::uuid, unnest($2::uuid[])"
    ))
    .bind(policy_id)
    .bind(&ids),
  };
  insert
    .execute(&mut **tx)
    .await
    .with_context(|| format!("Failed to insert {join}"))?;
  Ok(())
}

/// A 400 unless every capability the policy lists explicitly has a
/// scope of its kind: one without would reach nothing, which is
/// never what was meant. A role's capability without a scope is
/// simply inert (the record's `effective_capabilities` leave it
/// out). Checked on the row as written, so an update emptying a
/// scope the stored capabilities need is refused too.
fn ensure_scoped(record: &PolicyRecord) -> mogh_error::Result<()> {
  let unscoped = record
    .capabilities
    .iter()
    .filter(|capability| {
      !record.effective_capabilities.contains(capability)
    })
    .map(|capability| {
      let scope = match capability.scope_kind() {
        ScopeKind::Environment => "environments",
        ScopeKind::Filesystem => "filesystems",
        ScopeKind::Container => "environments or filesystems",
        ScopeKind::EncryptionKey => "encryption_keys",
        ScopeKind::Provider => "providers",
        ScopeKind::ManagedGroup => "managed_groups",
        ScopeKind::Global => "no scope",
      };
      format!("'{capability}' needs {scope}")
    })
    .collect::<Vec<_>>();
  if unscoped.is_empty() {
    return Ok(());
  }
  Err(
    anyhow!(
      "Capabilities without their scope: {}",
      unscoped.join(", ")
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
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

/// `groups` keeps the policies naming one of them (a policy for
/// everyone names `*`), see `ListPolicies`. `scope` keeps the
/// policies the client reaches: those whose groups all fall within
/// the managed groups (`Some(Some(groups))`), every policy for
/// `None` (an admin) or `Some(None)` (held on every group).
pub async fn list_all_policies(
  terms: &[String],
  groups: &[String],
  page: Page,
  sort: Sort<PolicySortBy>,
  scope: Option<Option<std::collections::HashSet<String>>>,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 5, terms);
  let managed_groups = scope
    .flatten()
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  bind_terms(
    query_dyn(format!(
      "SELECT {cols} FROM policies
       WHERE ($4::text[] IS NULL
         OR within_groups(groups, $4))
         AND (cardinality($3::text[]) = 0 OR groups && $3){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2",
      cols = record_cols("policies"),
    ))
    .bind(limit)
    .bind(offset)
    .bind(groups)
    .bind(managed_groups),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for Policies")?
  .iter()
  .map(policy_record)
  .collect()
}

/// A client's grants (see [crate::permission]) in one statement:
/// the enabled policies naming one of `groups` or everyone
/// (`groups = ["*"]`, users and devices alike), and with `implied`
/// the active environments / filesystems named like one of the
/// groups ([ImpliedGrants]).
pub async fn list_grants_for_groups(
  groups: &[String],
  implied: bool,
) -> mogh_error::Result<(Vec<PolicyRecord>, ImpliedGrants)> {
  grants_with(groups, implied, true, false, policy_record).await
}

/// [list_grants_for_groups] for a group assignment's subset rule:
/// the policies for everyone are left out, since they apply
/// whatever the groups, and the implied access counts archived
/// environments and filesystems too. A restore brings an archived
/// one back to the group's members of the day, so an assignment
/// made while it sat in the archive must not slip past what it
/// will grant.
pub async fn list_assignment_grants_for_groups(
  groups: &[String],
  implied: bool,
) -> mogh_error::Result<(Vec<PolicyRecord>, ImpliedGrants)> {
  grants_with(groups, implied, false, true, policy_record).await
}

/// [list_grants_for_groups], each policy with its roles'
/// capabilities (see [policy_record_and_roles]): where the grants
/// come from, for the inspection reads (`GetEffectiveAccess`).
pub async fn list_grant_sources_for_groups(
  groups: &[String],
  implied: bool,
) -> mogh_error::Result<(
  Vec<(PolicyRecord, Vec<Vec<Capability>>)>,
  ImpliedGrants,
)> {
  grants_with(groups, implied, true, false, policy_record_and_roles)
    .await
}

/// The statement of [list_grants_for_groups], each policy row read
/// by `parse`, with the policies for everyone only with `everyone`.
async fn grants_with<T>(
  groups: &[String],
  implied: bool,
  everyone: bool,
  with_archived: bool,
  parse: fn(&PgRow) -> mogh_error::Result<T>,
) -> mogh_error::Result<(Vec<T>, ImpliedGrants)> {
  if groups.is_empty() && !everyone {
    return Ok((Vec::new(), ImpliedGrants::default()));
  }
  let implied_groups: &[String] = if implied { groups } else { &[] };
  // A row per policy, each carrying the implied ids (uncorrelated,
  // so looked up once); with no policy, the left join's lone row
  // carries them with null policy columns. The implied lookups run
  // on the unique indexes of the active paths and names.
  let rows = query_dyn(format!(
    "SELECT
       ARRAY(SELECT id FROM environments
             WHERE path = ANY($2) AND ($4 OR archived IS NULL))
         AS implied_environments,
       ARRAY(SELECT id FROM filesystems
             WHERE name = ANY($2) AND ($4 OR archived IS NULL))
         AS implied_filesystems,
       p.*
     FROM (SELECT 1) AS one
     LEFT JOIN LATERAL (
       SELECT {cols} FROM policies
       WHERE enabled = TRUE
         AND CASE WHEN groups @> ARRAY['*'] THEN $3
           ELSE groups && $1 END
     ) p ON TRUE",
    cols = record_cols("policies"),
  ))
  .bind(groups)
  .bind(implied_groups)
  .bind(everyone)
  .bind(with_archived)
  .fetch_all(pool())
  .await
  .context("Failed to query the grants of groups")?;
  let mut implied = ImpliedGrants::default();
  let mut policies = Vec::with_capacity(rows.len());
  for (i, row) in rows.iter().enumerate() {
    if i == 0 {
      implied = ImpliedGrants {
        environments: row
          .try_get::<Vec<Uuid>, _>("implied_environments")?
          .into_iter()
          .map(|id| EnvironmentId::from_u128(id.as_u128()))
          .collect(),
        filesystems: row
          .try_get::<Vec<Uuid>, _>("implied_filesystems")?
          .into_iter()
          .map(|id| FilesystemId::from_u128(id.as_u128()))
          .collect(),
      };
    }
    if row.try_get::<Option<Uuid>, _>("id")?.is_some() {
      policies.push(parse(row)?);
    }
  }
  Ok((policies, implied))
}

/// The names of the resources grants apply to, by id: an
/// environment's path, the name of a filesystem, encryption key or
/// provider, archived ones included. `ids` mixes their ids (their
/// prefixes tell them apart). An id of no such resource is left out.
pub async fn grant_target_names(
  ids: &[String],
) -> mogh_error::Result<HashMap<String, String>> {
  let (mut environments, mut filesystems, mut keys, mut providers) =
    (Vec::new(), Vec::new(), Vec::new(), Vec::new());
  for id in ids {
    if let Some(id) = maybe_id::<EnvironmentId>(id) {
      environments.push(id);
    } else if let Some(id) = maybe_id::<FilesystemId>(id) {
      filesystems.push(id);
    } else if let Some(id) = maybe_id::<EncryptionKeyId>(id) {
      keys.push(id);
    } else if let Some(id) = maybe_id::<ProviderId>(id) {
      providers.push(id);
    }
  }
  if environments.is_empty()
    && filesystems.is_empty()
    && keys.is_empty()
    && providers.is_empty()
  {
    return Ok(HashMap::new());
  }
  let rows = sqlx::query(
    "SELECT 'environment' AS kind, id, path AS name
       FROM environments WHERE id = ANY($1)
     UNION ALL SELECT 'filesystem', id, name
       FROM filesystems WHERE id = ANY($2)
     UNION ALL SELECT 'encryption_key', id, name
       FROM encryption_keys WHERE id = ANY($3)
     UNION ALL SELECT 'provider', id, name
       FROM providers WHERE id = ANY($4)",
  )
  .bind(environments)
  .bind(filesystems)
  .bind(keys)
  .bind(providers)
  .fetch_all(pool())
  .await
  .context("Failed to query the names of granted resources")?;
  let mut names = HashMap::with_capacity(rows.len());
  for row in rows {
    let id = row.try_get::<Uuid, _>("id")?.as_u128();
    let id = match row.try_get::<&str, _>("kind")? {
      "environment" => EnvironmentId::from_u128(id).0,
      "filesystem" => FilesystemId::from_u128(id).0,
      "encryption_key" => EncryptionKeyId::from_u128(id).0,
      _ => ProviderId::from_u128(id).0,
    };
    names.insert(id, row.try_get("name")?);
  }
  Ok(names)
}

/// Whether any policy exists: a new install has none (see
/// [crate::base_policy]).
pub async fn any_policy() -> mogh_error::Result<bool> {
  sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM policies)")
    .fetch_one(pool())
    .await
    .context("Failed to check for policies")
    .map_err(Into::into)
}

/// The policy with the id or name; the id match wins over a name
/// spelling another policy's id.
pub async fn get_policy(
  id_or_name: String,
) -> mogh_error::Result<PolicyRecord> {
  query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = $1 OR name = $2
       ORDER BY (id = $1) IS TRUE DESC
       LIMIT 1",
    cols = record_cols("policies"),
  ))
  .bind(maybe_id::<PolicyId>(&id_or_name))
  .bind(&id_or_name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database")?
  .context("Failed to find Policy with given parameters.")
  .status_code(StatusCode::NOT_FOUND)
  .and_then(|row| policy_record(&row))
}

/// The groups of each of the policies among `ids`, by id (unknown
/// ids are simply absent).
pub async fn groups_of(
  ids: &[Uuid],
) -> mogh_error::Result<Vec<(PolicyId, Vec<String>)>> {
  Ok(
    sqlx::query_as::<_, (Uuid, Vec<String>)>(
      "SELECT id, groups FROM policies WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to query the groups of policies")?
    .into_iter()
    .map(|(id, groups)| (PolicyId::from_u128(id.as_u128()), groups))
    .collect(),
  )
}

/// The groups of the enabled policies holding a subtree entry
/// (`<id>/*`) at one of `environments` or above it: the policies a
/// write placing environments below those (a create, a move, a
/// restore) gives or takes access from.
pub async fn subtree_policy_groups(
  environments: &[Uuid],
) -> mogh_error::Result<HashSet<String>> {
  if environments.is_empty() {
    return Ok(HashSet::new());
  }
  let groups = sqlx::query_scalar::<_, String>(
    "WITH RECURSIVE up AS (
       SELECT id, parent FROM environments WHERE id = ANY($1)
       UNION
       SELECT e.id, e.parent FROM environments e
       JOIN up ON e.id = up.parent
     )
     SELECT DISTINCT unnest(p.groups) FROM policies p
     JOIN policy_environments pe ON pe.policy_id = p.id
     WHERE pe.descendants AND p.enabled
       AND pe.environment_id IN (SELECT id FROM up)",
  )
  .bind(environments)
  .fetch_all(pool())
  .await
  .context("Failed to query the policies of subtrees")?;
  Ok(groups.into_iter().collect())
}

/// Creates a policy. The write handler has normalized the groups,
/// roles and capabilities; the scopes are parsed and checked here
/// (an unknown id is a 400), and the explicit capabilities' scopes
/// on the row as written ([ensure_scoped]).
pub async fn create_policy(
  body: CreatePolicy,
) -> mogh_error::Result<PolicyRecord> {
  create_policy_checked(body, |_| Ok(())).await
}

/// [create_policy] once `check` passed on the record as written,
/// inside the write's transaction: the subset rule looks at the
/// policy's grants with its scopes resolved, and a refusal leaves
/// nothing behind.
pub async fn create_policy_checked(
  body: CreatePolicy,
  check: impl FnOnce(&PolicyRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<PolicyRecord> {
  let environments = ScopeInput::environments(
    body.environments.as_deref().unwrap_or_default(),
  )?;
  let filesystems = ScopeInput::filesystems(
    body.filesystems.as_deref().unwrap_or_default(),
  )?;
  let encryption_keys = ScopeInput::parse::<EncryptionKeyId>(
    "encryption key",
    body.encryption_keys.as_deref().unwrap_or_default(),
  )?;
  let providers = ScopeInput::parse::<ProviderId>(
    "provider",
    body.providers.as_deref().unwrap_or_default(),
  )?;
  let roles = body.roles.clone();
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let mut insert = InsertBuilder::new("policies");
  set_fields!(insert, body: {
    name,
    enabled,
    groups => body.groups.unwrap_or_default(),
    capabilities => capability_names(
      body.capabilities.as_deref().unwrap_or_default(),
    ),
    all_filesystems => filesystems.all,
    all_environments => environments.all,
    all_encryption_keys => encryption_keys.all,
    all_providers => providers.all,
    managed_groups => body.managed_groups.unwrap_or_default(),
  });
  let id: Uuid = sqlx::Row::try_get(
    &insert
      .fetch_created(&mut *tx)
      .await
      .context("Failed to create Policy on database")?,
    "id",
  )
  .context("Failed to read created policy id")?;

  replace_scope(&mut tx, id, &filesystems, FILESYSTEMS).await?;
  replace_scope(&mut tx, id, &environments, ENVIRONMENTS).await?;
  replace_scope(&mut tx, id, &encryption_keys, ENCRYPTION_KEYS)
    .await?;
  replace_scope(&mut tx, id, &providers, PROVIDERS).await?;
  super::role::replace_policy_roles(
    &mut tx,
    id,
    roles.as_deref().unwrap_or_default(),
  )
  .await?;

  // Read back with the derived grant columns rather than echoing
  // the request lists, so the record carries the resolved names
  // like every other read.
  let record = fetch_record(&mut tx, id).await?;
  ensure_scoped(&record)?;
  check(&record)?;

  tx.commit()
    .await
    .context("Failed to commit policy creation")?;

  Ok(record)
}

/// The stored form of capabilities: their `area:verb` names.
fn capability_names(capabilities: &[Capability]) -> Vec<String> {
  capabilities
    .iter()
    .map(|capability| capability.name().to_string())
    .collect()
}

/// The record of `id` with the derived grant columns, read within
/// the write's transaction so the read-back sees its junction
/// writes.
async fn fetch_record(
  tx: &mut Transaction<'_, Postgres>,
  id: Uuid,
) -> mogh_error::Result<PolicyRecord> {
  query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = $1",
    cols = record_cols("policies"),
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to read back policy")?
  .context("Policy read-back returned no record")
  .map_err(Into::into)
  .and_then(|row| policy_record(&row))
}

/// Updates a policy, every list given replacing the stored one.
/// The explicit capabilities' scopes are checked on the row as
/// written ([ensure_scoped]).
#[cfg(test)]
pub async fn update_policy(
  body: UpdatePolicy,
) -> mogh_error::Result<PolicyRecord> {
  update_policy_checked(body, |_, _| Ok(())).await
}

/// [update_policy] once `check` passed on the record before (locked
/// for the update) and as written, inside the write's transaction:
/// the subset rule looks at what the update adds, which a read
/// before the write would get wrong against a concurrent update.
pub async fn update_policy_checked(
  body: UpdatePolicy,
  check: impl FnOnce(
    &PolicyRecord,
    &PolicyRecord,
  ) -> mogh_error::Result<()>,
) -> mogh_error::Result<PolicyRecord> {
  let environments = body
    .environments
    .as_deref()
    .map(ScopeInput::environments)
    .transpose()?;
  let filesystems = body
    .filesystems
    .as_deref()
    .map(ScopeInput::filesystems)
    .transpose()?;
  let encryption_keys = body
    .encryption_keys
    .as_deref()
    .map(|list| {
      ScopeInput::parse::<EncryptionKeyId>("encryption key", list)
    })
    .transpose()?;
  let providers = body
    .providers
    .as_deref()
    .map(|list| ScopeInput::parse::<ProviderId>("provider", list))
    .transpose()?;
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  // The roles the update grants before the policy: the order a role
  // edit locks them in (see [super::role::lock_roles]).
  if let Some(roles) = &body.roles {
    super::role::lock_roles(&mut tx, roles).await?;
  }
  let before = query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = $1 FOR UPDATE",
    cols = record_cols("policies"),
  ))
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to lock policy")?
  .context("Failed to find policy with given parameters.")
  .status_code(StatusCode::NOT_FOUND)
  .and_then(|row| policy_record(&row))?;

  let mut update = UpdateBuilder::new("policies");
  set_opt_fields!(update, body: {
    name,
    enabled,
    groups,
    capabilities => body.capabilities.as_deref().map(capability_names),
    all_filesystems => filesystems.as_ref().map(|scope| scope.all),
    all_environments => environments.as_ref().map(|scope| scope.all),
    all_encryption_keys =>
      encryption_keys.as_ref().map(|scope| scope.all),
    all_providers => providers.as_ref().map(|scope| scope.all),
    managed_groups,
  });
  update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update policy")?
    .context("Failed to find policy with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;

  // A `None` scope leaves the join table untouched, matching the
  // partial update semantics of the other fields.
  if let Some(filesystems) = &filesystems {
    replace_scope(&mut tx, id, filesystems, FILESYSTEMS).await?;
  }
  if let Some(environments) = &environments {
    replace_scope(&mut tx, id, environments, ENVIRONMENTS).await?;
  }
  if let Some(encryption_keys) = &encryption_keys {
    replace_scope(&mut tx, id, encryption_keys, ENCRYPTION_KEYS)
      .await?;
  }
  if let Some(providers) = &providers {
    replace_scope(&mut tx, id, providers, PROVIDERS).await?;
  }
  if let Some(roles) = &body.roles {
    super::role::replace_policy_roles(&mut tx, id, roles).await?;
  }

  let record = fetch_record(&mut tx, id).await?;
  ensure_scoped(&record)?;
  check(&before, &record)?;

  tx.commit()
    .await
    .context("Failed to commit policy update")?;

  Ok(record)
}

/// [delete_policy_checked] without a check: the fixture for tests.
#[cfg(test)]
pub async fn delete_policy(
  id: PolicyId,
) -> mogh_error::Result<PolicyRecord> {
  delete_policy_checked(id, |_| Ok(())).await
}

/// Deletes the policy once `check` passes on its row, locked until
/// the delete commits: a concurrent update can't move it into the
/// caller's reach (or out of it) in between.
pub async fn delete_policy_checked(
  id: PolicyId,
  check: impl FnOnce(&PolicyRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<PolicyRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  // Capture the filesystem list before the join rows cascade away.
  let id = id_uuid(&id)?;
  let record = query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = $1 FOR UPDATE",
    cols = record_cols("policies"),
  ))
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query database for policy")?
  .context("No Policy matching given ID")
  .status_code(StatusCode::NOT_FOUND)
  .and_then(|row| policy_record(&row))?;
  check(&record)?;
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

/// Deletes the policies of `ids` that `keep` accepts, decided on
/// their rows, locked until the delete commits (in id order, so
/// two batches over the same policies queue up instead of
/// deadlocking). The others are left out.
pub async fn batch_delete_policies_with(
  ids: Vec<PolicyId>,
  keep: impl Fn(&PolicyRecord) -> bool,
) -> mogh_error::Result<Vec<PolicyRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let records = query_dyn(format!(
    "SELECT {cols} FROM policies WHERE id = ANY($1) \
    ORDER BY id FOR UPDATE",
    cols = record_cols("policies"),
  ))
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to query database for policies")?
  .iter()
  .map(policy_record)
  .collect::<mogh_error::Result<Vec<_>>>()?
  .into_iter()
  .filter(|record| keep(record))
  .collect::<Vec<_>>();
  let kept = records
    .iter()
    .map(|record| id_uuid(&record.id))
    .collect::<mogh_error::Result<Vec<_>>>()?;
  // Only the rows the DELETE actually removed are reported.
  let deleted = sqlx::query_scalar::<_, Uuid>(
    "DELETE FROM policies WHERE id = ANY($1) RETURNING id",
  )
  .bind(&kept)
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
