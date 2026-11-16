//! Secret mappings: the instance-level resolution rules on secret
//! providers — which remote location (mode + path) serves an
//! environment. An environment can hold several mappings: names a
//! local secret does not resolve fall through them in position
//! order (created_at breaks ties), first match wins.

use std::collections::HashMap;

use cicada_client::{
  api::write::UpdateSecretMapping,
  entities::{
    environment::EnvironmentId,
    provider::{ProviderId, ProviderRecord},
    secret_mapping::{
      SecretMappingId, SecretMappingMode, SecretMappingRecord,
      SecretMappingSortBy,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use uuid::Uuid;

use crate::db::{
  pool,
  row::{provider_record, secret_mapping_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, i64_field, id_uuid, ids_uuid,
    parse_id, query_dyn, set_fields, set_opt_fields, terms_clause,
  },
};

/// Selects the mapping's environment path alongside `*` (as
/// `environment_name`), so records carry it without a second
/// query. `table` names / aliases the secret_mappings table in the
/// surrounding query.
pub(crate) fn environment_name_col(table: &str) -> String {
  format!(
    "(SELECT path FROM environments e \
    WHERE e.id = {table}.environment_id) AS environment_name"
  )
}

/// The derived columns of a secret mapping row, next to `*`:
/// [environment_name_col] and the provider's name (see
/// [crate::db::row::provider_name_col]). Every select and
/// `RETURNING` mapped by row::secret_mapping_record carries them.
pub(crate) fn derived_cols(table: &str) -> String {
  format!(
    "{}, {}",
    environment_name_col(table),
    crate::db::row::provider_name_col(table, "provider_id"),
  )
}

impl SortWhitelist for SecretMappingSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      SecretMappingSortBy::Position => SortKeys {
        keys: &[
          "environment_id",
          "position",
          "created_at",
          "LOWER(name)",
          "name",
        ],
        tiebreak: &[],
        natural_desc: false,
      },
      SecretMappingSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &["id"],
        natural_desc: false,
      },
      SecretMappingSortBy::Mode => SortKeys {
        keys: &["mode"],
        tiebreak: &["LOWER(name)", "name", "id"],
        natural_desc: false,
      },
      SecretMappingSortBy::Path => SortKeys {
        keys: &["path"],
        tiebreak: &["LOWER(name)", "name", "id"],
        natural_desc: false,
      },
      SecretMappingSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// `granted` scopes the listing to those environments (a
/// non-admin's policy grants) — applied in SQL, before paging and
/// terms, so a permission filter can neither underfill pages nor
/// leak the existence of ungranted rows through paging gaps.
/// None: no scoping (admin, or a policy granting every environment).
/// `hide_archived_environments` leaves out the mappings of archived
/// environments, the same way (a non-admin's listing: archived rows
/// are admin-only, see [crate::permission::hide_archived]).
pub async fn list_all_secret_mappings(
  terms: &[String],
  page: Page,
  sort: Sort<SecretMappingSortBy>,
  provider: Option<&ProviderId>,
  environment: Option<&EnvironmentId>,
  granted: Option<Vec<Uuid>>,
  hide_archived_environments: bool,
) -> mogh_error::Result<Vec<SecretMappingRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 7, terms);
  let environment_name = derived_cols("secret_mappings");
  bind_terms(
    query_dyn(format!(
      "SELECT *, {environment_name} FROM secret_mappings \
      WHERE ($3::uuid IS NULL OR provider_id = $3) \
        AND ($4::uuid IS NULL OR environment_id = $4) \
        AND ($5::uuid[] IS NULL OR environment_id = ANY($5)) \
        AND (NOT $6 OR EXISTS (SELECT 1 FROM environments e \
          WHERE e.id = secret_mappings.environment_id \
            AND e.archived IS NULL))\
        {terms_sql} \
      ORDER BY {order} \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(provider.map(id_uuid).transpose()?)
    .bind(environment.map(id_uuid).transpose()?)
    .bind(granted)
    .bind(hide_archived_environments),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for SecretMappings")?
  .iter()
  .map(secret_mapping_record)
  .collect()
}

/// Secret mapping count, scoped to `environments` when given (a
/// non-admin's policy grants — a global count would be an oracle
/// against the scoped listing), and to active environments with
/// `hide_archived_environments`, as the listing is.
pub async fn count_secret_mappings(
  environments: Option<Vec<Uuid>>,
  hide_archived_environments: bool,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM secret_mappings
       WHERE ($1::uuid[] IS NULL OR environment_id = ANY($1))
         AND (NOT $2 OR EXISTS (SELECT 1 FROM environments e
           WHERE e.id = secret_mappings.environment_id
             AND e.archived IS NULL))",
    )
    .bind(environments)
    .bind(hide_archived_environments)
    .fetch_one(pool())
    .await
    .context("Failed to count secret mappings")?,
  )
}

pub async fn get_secret_mapping(
  secret_mapping_id: &str,
) -> mogh_error::Result<SecretMappingRecord> {
  query_dyn(format!(
    "SELECT *, {} FROM secret_mappings WHERE id = $1",
    derived_cols("secret_mappings"),
  ))
  .bind(parse_id::<SecretMappingId>(secret_mapping_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret mapping")?
  .as_ref()
  .map(secret_mapping_record)
  .context("No secret mapping found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// The mappings serving any of the environments (with their
/// providers), keyed by environment id and ordered by the fallback
/// chain (position, then creation) — the resolution units of
/// interpolation. Mappings whose provider is archived are skipped:
/// they stay configured but do not resolve.
pub async fn mappings_for_environments(
  environments: &[EnvironmentId],
) -> mogh_error::Result<
  HashMap<String, Vec<(SecretMappingRecord, ProviderRecord)>>,
> {
  if environments.is_empty() {
    return Ok(HashMap::new());
  }
  let mappings = query_dyn(format!(
    "SELECT m.*, {} FROM secret_mappings m \
     JOIN providers p ON p.id = m.provider_id \
     WHERE m.environment_id = ANY($1) AND p.archived IS NULL \
     ORDER BY m.environment_id, m.position ASC, m.created_at ASC",
    derived_cols("m"),
  ))
  .bind(ids_uuid(environments)?)
  .fetch_all(pool())
  .await
  .context("Failed to query secret mappings for environments")?
  .iter()
  .map(secret_mapping_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  // Resolve each mapping's provider once (several mappings can
  // share one).
  let provider_ids: Vec<Uuid> = mappings
    .iter()
    .map(|mapping| id_uuid(&mapping.provider))
    .collect::<mogh_error::Result<Vec<_>>>()?;
  let providers: HashMap<String, ProviderRecord> =
    query_dyn(format!(
      "SELECT {} FROM providers WHERE id = ANY($1)",
      crate::db::row::PROVIDER_RECORD_COLS
    ))
    .bind(&provider_ids)
    .fetch_all(pool())
    .await
    .context("Failed to query secret mapping providers")?
    .iter()
    .map(|row| {
      let provider = provider_record(row)?;
      Ok((provider.id.0.clone(), provider))
    })
    .collect::<mogh_error::Result<_>>()?;
  let mut chains: HashMap<
    String,
    Vec<(SecretMappingRecord, ProviderRecord)>,
  > = HashMap::new();
  for mapping in mappings {
    let provider = providers
      .get(&mapping.provider.0)
      .cloned()
      .context("Secret mapping's provider missing")?;
    chains
      .entry(mapping.environment.0.clone())
      .or_default()
      .push((mapping, provider));
  }
  Ok(chains)
}

/// The active environments among `environments` (every active
/// environment for an empty list) that a mapping on an active
/// provider serves: the ones [mappings_for_environments] gives a
/// chain, which the secret listing reads the names of.
pub async fn mapped_environments(
  environments: &[EnvironmentId],
) -> mogh_error::Result<Vec<EnvironmentId>> {
  // The filter only when there is one (see query::secret's
  // list_secrets).
  let environments_sql = if environments.is_empty() {
    ""
  } else {
    " AND m.environment_id = ANY($1)"
  };
  Ok(
    sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(format!(
      "SELECT DISTINCT m.environment_id FROM secret_mappings m
       JOIN providers p ON p.id = m.provider_id
       JOIN environments e ON e.id = m.environment_id
       WHERE p.archived IS NULL AND e.archived IS NULL
         {environments_sql}"
    )))
    .bind(ids_uuid(environments)?)
    .fetch_all(pool())
    .await
    .context(
      "Failed to query the environments secret mappings serve",
    )?
    .into_iter()
    .map(|id| EnvironmentId::from_u128(id.as_u128()))
    .collect(),
  )
}

/// The mapping ids on the provider, for cache invalidation on
/// provider-level writes.
pub async fn mapping_ids_for_provider(
  provider: &ProviderId,
) -> mogh_error::Result<Vec<SecretMappingId>> {
  Ok(
    sqlx::query_scalar::<_, Uuid>(
      "SELECT id FROM secret_mappings WHERE provider_id = $1",
    )
    .bind(id_uuid(provider)?)
    .fetch_all(pool())
    .await
    .context("Failed to query the provider's secret mappings")?
    .into_iter()
    .map(|id| SecretMappingId::from_u128(id.as_u128()))
    .collect(),
  )
}

pub struct CreateSecretMappingQuery {
  pub id: Uuid,
  pub name: String,
  pub environment: Uuid,
  pub provider: Uuid,
  pub position: i64,
  pub mode: SecretMappingMode,
  pub path: String,
  pub field: Option<String>,
}

pub async fn create_secret_mapping(
  body: CreateSecretMappingQuery,
) -> mogh_error::Result<SecretMappingRecord> {
  let mut insert = InsertBuilder::with_id("secret_mappings", body.id);
  set_fields!(insert, body: {
    name,
    environment_id => body.environment,
    provider_id => body.provider,
    position,
    mode => body.mode.as_ref().to_string(),
    path,
    field,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create SecretMapping on database")?;
  get_secret_mapping(&SecretMappingId::from_u128(body.id.as_u128()).0)
    .await
}

/// Update the mapping as the caller authorized it, `expected` being
/// its read of the mapping: only while the mapping is still in that
/// environment (every check of the update was made there), and with
/// `config`, still on that provider, mode, path and field (what the
/// attach rule and the remote verification decided on). Read under
/// the row's lock in the update's transaction: a concurrent move or
/// remote config change is waited for, then refused (409, retry),
/// like the deletes ([batch_delete_secret_mappings_in]). An
/// unconditional update wrote the change into an environment the
/// client was never checked on, or next to a provider its path was
/// never verified with. `environment` moves the mapping into another
/// environment, `provider` onto another provider.
pub async fn update_secret_mapping_checked(
  body: &UpdateSecretMapping,
  expected: &SecretMappingRecord,
  config: bool,
) -> mogh_error::Result<SecretMappingRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin secret mapping update transaction")?;
  let current = query_dyn(format!(
    "SELECT *, {} FROM secret_mappings WHERE id = $1 FOR UPDATE",
    derived_cols("secret_mappings"),
  ))
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to lock secret mapping")?
  .as_ref()
  .map(secret_mapping_record)
  .context("No secret mapping found with given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  if current.environment.0 != expected.environment.0 {
    return Err(
      anyhow!(
        "Secret mapping '{}' moved to another environment \
        concurrently, retry",
        expected.name
      )
      .status_code(StatusCode::CONFLICT),
    );
  }
  if config
    && (current.provider.0 != expected.provider.0
      || current.mode != expected.mode
      || current.path != expected.path
      || current.field != expected.field)
  {
    return Err(
      anyhow!(
        "Secret mapping '{}' changed concurrently, retry",
        expected.name
      )
      .status_code(StatusCode::CONFLICT),
    );
  }
  apply_update(body)?
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update secret mapping")?
    .context("No secret mapping found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  tx.commit()
    .await
    .context("Failed to commit secret mapping update")?;
  get_secret_mapping(&body.id.0).await
}

/// [update_secret_mapping_checked] without the checks: the fixture
/// for tests.
#[cfg(test)]
pub async fn update_secret_mapping(
  body: &UpdateSecretMapping,
) -> mogh_error::Result<SecretMappingRecord> {
  apply_update(body)?
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update secret mapping")?
    .context("No secret mapping found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  get_secret_mapping(&body.id.0).await
}

/// The update of the fields `body` sets. With none set it still
/// bumps updated_at, and doubles as the existence check.
fn apply_update(
  body: &UpdateSecretMapping,
) -> mogh_error::Result<UpdateBuilder> {
  let mut update = UpdateBuilder::new("secret_mappings");
  set_opt_fields!(update, body: {
    name => body.name.clone(),
    environment_id =>
      body.environment.as_ref().map(id_uuid).transpose()?,
    provider_id =>
      body.provider.as_ref().map(id_uuid).transpose()?,
    position => body
      .position
      .map(|position| i64_field(position, "position"))
      .transpose()?,
    mode => body.mode.map(|mode| mode.as_ref().to_string()),
    path => body.path.clone(),
  });
  if let Some(field) = &body.field {
    // An empty string clears the field (back to the default).
    update.set(
      "field",
      Some(field.clone()).filter(|field| !field.is_empty()),
    );
  }
  Ok(update)
}

/// Delete the mapping (its environment falls back to the remaining
/// chain). Mappings are configuration: no archive stop.
#[cfg(test)]
pub async fn delete_secret_mapping(
  id: String,
) -> mogh_error::Result<SecretMappingRecord> {
  let mapping = get_secret_mapping(&id).await?;
  sqlx::query("DELETE FROM secret_mappings WHERE id = $1")
    .bind(id_uuid(&mapping.id)?)
    .execute(pool())
    .await
    .context("Failed to delete secret mapping")?;
  Ok(mapping)
}

/// [batch_delete_secret_mappings_in] in every environment: the
/// fixture for tests.
#[cfg(test)]
pub async fn batch_delete_secret_mappings(
  ids: Vec<SecretMappingId>,
) -> mogh_error::Result<Vec<SecretMappingRecord>> {
  batch_delete_secret_mappings_in(ids, None).await
}

/// Batch delete of the mappings in `environments`
/// alone (None for any environment: the client deleting them
/// everywhere): one statement, so the returned records are exactly
/// the rows it deleted, and a mapping moved out of `environments`
/// since the client's check is left alone.
pub async fn batch_delete_secret_mappings_in(
  ids: Vec<SecretMappingId>,
  environments: Option<&[EnvironmentId]>,
) -> mogh_error::Result<Vec<SecretMappingRecord>> {
  query_dyn(format!(
    "DELETE FROM secret_mappings WHERE id = ANY($1)
     AND ($2::uuid[] IS NULL OR environment_id = ANY($2))
     RETURNING *, {}",
    derived_cols("secret_mappings"),
  ))
  .bind(ids_uuid(&ids)?)
  .bind(environments.map(ids_uuid).transpose()?)
  .fetch_all(pool())
  .await
  .context("Failed to delete secret mappings")?
  .iter()
  .map(secret_mapping_record)
  .collect()
}
