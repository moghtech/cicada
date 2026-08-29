//! Secret mappings: the instance-level resolution rules on secret
//! providers — which remote location (mode + path) serves which
//! secret environments. The claims junction
//! (secret_mapping_environments, PK on environment) is the sole
//! source of truth for a mapping's environments; records
//! aggregate it via [environments_col].

use std::collections::HashMap;

use cicada_client::{
  api::write::UpdateSecretMapping,
  entities::{
    secret_mapping::{
      SecretMappingId, SecretMappingMode, SecretMappingRecord,
    },
    secret_provider::{SecretProviderId, SecretProviderRecord},
    typeid::ResourceId as _,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{PgTransaction, Row as _};
use uuid::Uuid;

use crate::db::{
  pool,
  row::{secret_mapping_record, secret_provider_record},
  sql::{
    InsertBuilder, Page, UpdateBuilder, bind_terms, id_uuid,
    ids_uuid, parse_id, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

/// Selects the mapping's claimed environments alongside `*` (as
/// `environments`, name ordered), so records carry them without a
/// second query. `table` names / aliases the secret_mappings
/// table in the surrounding query.
pub(crate) fn environments_col(table: &str) -> String {
  format!(
    "(SELECT COALESCE( \
      array_agg(e.environment ORDER BY e.environment), '{{}}') \
    FROM secret_mapping_environments e \
    WHERE e.mapping_id = {table}.id) AS environments"
  )
}

pub async fn list_all_secret_mappings(
  terms: &[String],
  page: Page,
  provider: Option<&SecretProviderId>,
) -> mogh_error::Result<Vec<SecretMappingRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 4, terms);
  let environments = environments_col("secret_mappings");
  bind_terms(
    query_dyn(format!(
      "SELECT *, {environments} FROM secret_mappings \
      WHERE ($3::uuid IS NULL OR provider_id = $3){terms_sql} \
      ORDER BY LOWER(name), name \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(provider.map(id_uuid).transpose()?),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for SecretMappings")?
  .iter()
  .map(secret_mapping_record)
  .collect()
}

/// Secret mapping count.
pub async fn count_secret_mappings() -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM secret_mappings",
    )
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
    environments_col("secret_mappings"),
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

/// The mappings claiming any of the environments (with their
/// providers), keyed by the claimed environment — the resolution
/// units of interpolation. Mappings whose provider is archived
/// are skipped: they keep their claims but do not resolve.
pub async fn mappings_for_environments(
  environments: &[String],
) -> mogh_error::Result<
  HashMap<String, (SecretMappingRecord, SecretProviderRecord)>,
> {
  if environments.is_empty() {
    return Ok(HashMap::new());
  }
  let rows = query_dyn(format!(
    "SELECT e.environment AS claimed_environment, m.*, {} \
     FROM secret_mapping_environments e \
     JOIN secret_mappings m ON m.id = e.mapping_id \
     JOIN secret_providers p ON p.id = m.provider_id \
     WHERE e.environment = ANY($1) AND p.archived IS NULL",
    environments_col("m"),
  ))
  .bind(environments)
  .fetch_all(pool())
  .await
  .context("Failed to query secret mappings for environments")?;
  let mut claims: HashMap<String, SecretMappingRecord> = rows
    .iter()
    .map(|row| {
      let environment = row
        .try_get::<String, _>("claimed_environment")
        .context("Failed to read claimed environment")?;
      Ok((environment, secret_mapping_record(row)?))
    })
    .collect::<mogh_error::Result<_>>()?;
  // Resolve each mapping's provider once (several mappings can
  // share one, and one mapping can claim several environments).
  let provider_ids: Vec<Uuid> = claims
    .values()
    .map(|mapping| id_uuid(&mapping.provider))
    .collect::<mogh_error::Result<Vec<_>>>()?;
  let providers: HashMap<String, SecretProviderRecord> =
    sqlx::query("SELECT * FROM secret_providers WHERE id = ANY($1)")
      .bind(&provider_ids)
      .fetch_all(pool())
      .await
      .context("Failed to query secret mapping providers")?
      .iter()
      .map(|row| {
        let provider = secret_provider_record(row)?;
        Ok((provider.id.0.clone(), provider))
      })
      .collect::<mogh_error::Result<_>>()?;
  claims
    .drain()
    .map(|(environment, mapping)| {
      let provider = providers
        .get(&mapping.provider.0)
        .cloned()
        .context("Secret mapping's provider missing")?;
      Ok((environment, (mapping, provider)))
    })
    .collect()
}

/// The environment claims, as (environment, mapping id, provider
/// id) triples, for annotating environment listings.
pub async fn list_environment_claims() -> mogh_error::Result<
  Vec<(String, SecretMappingId, SecretProviderId)>,
> {
  Ok(
    sqlx::query_as::<_, (String, Uuid, Uuid)>(
      "SELECT e.environment, e.mapping_id, m.provider_id \
       FROM secret_mapping_environments e \
       JOIN secret_mappings m ON m.id = e.mapping_id",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query secret mapping environment claims")?
    .into_iter()
    .map(|(environment, mapping, provider)| {
      (
        environment,
        SecretMappingId::from_u128(mapping.as_u128()),
        SecretProviderId::from_u128(provider.as_u128()),
      )
    })
    .collect(),
  )
}

/// The mapping ids on the provider, for cache invalidation on
/// provider-level writes.
pub async fn mapping_ids_for_provider(
  provider: &SecretProviderId,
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

/// Claims the environments for the mapping, turning the unique
/// violation from a doubly-claimed environment into a friendly
/// error naming the environment and the mapping holding it.
async fn claim_environments(
  tx: &mut PgTransaction<'_>,
  mapping_id: Uuid,
  environments: &[String],
) -> mogh_error::Result<()> {
  for environment in environments {
    let inserted = sqlx::query(
      "INSERT INTO secret_mapping_environments \
      (environment, mapping_id) VALUES ($1, $2) \
      ON CONFLICT DO NOTHING",
    )
    .bind(environment)
    .bind(mapping_id)
    .execute(&mut **tx)
    .await
    .context("Failed to claim secret mapping environment")?
    .rows_affected();
    if inserted == 0 {
      let holder: Option<String> = sqlx::query_scalar(
        "SELECT m.name FROM secret_mapping_environments e \
        JOIN secret_mappings m ON m.id = e.mapping_id \
        WHERE e.environment = $1",
      )
      .bind(environment)
      .fetch_optional(&mut **tx)
      .await
      .context("Failed to query environment claim holder")?;
      return Err(
        anyhow!(
          "Environment '{environment}' is already claimed by secret mapping '{}'. \
          An environment can only be served by one mapping.",
          holder.as_deref().unwrap_or("unknown")
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

pub struct CreateSecretMappingQuery {
  pub id: Uuid,
  pub name: String,
  pub provider: Uuid,
  pub mode: SecretMappingMode,
  pub path: String,
  pub field: Option<String>,
  pub environments: Vec<String>,
}

pub async fn create_secret_mapping(
  body: CreateSecretMappingQuery,
) -> mogh_error::Result<SecretMappingRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let mut insert = InsertBuilder::with_id("secret_mappings", body.id);
  set_fields!(insert, body: {
    name,
    provider_id => body.provider,
    mode => body.mode.as_ref().to_string(),
    path,
    field,
  });
  insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create SecretMapping on database")?;
  claim_environments(&mut tx, body.id, &body.environments).await?;
  tx.commit()
    .await
    .context("Failed to commit secret mapping create")?;
  get_secret_mapping(
    &SecretMappingId::from_u128(body.id.as_u128()).0,
  )
  .await
}

/// Update the mapping; `environments` (already normalized by the
/// handler) replaces the claims when set. `provider` moves the
/// mapping onto another provider.
pub async fn update_secret_mapping(
  body: &UpdateSecretMapping,
) -> mogh_error::Result<SecretMappingRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // With no scalar field set this still bumps updated_at, and
  // doubles as the existence check.
  let mut update = UpdateBuilder::new("secret_mappings");
  set_opt_fields!(update, body: {
    name => body.name.clone(),
    provider_id =>
      body.provider.as_ref().map(id_uuid).transpose()?,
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
  update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update secret mapping")?
    .context("No secret mapping found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  // Re-claim when the environments change, releasing the old
  // claims first so unchanged entries don't conflict with
  // themselves.
  if let Some(environments) = &body.environments {
    sqlx::query(
      "DELETE FROM secret_mapping_environments \
      WHERE mapping_id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .context("Failed to release secret mapping environments")?;
    claim_environments(&mut tx, id, environments).await?;
  }
  tx.commit()
    .await
    .context("Failed to commit secret mapping update")?;
  get_secret_mapping(&body.id.0).await
}

/// Delete the mapping, freeing its environments (the claims
/// cascade). Mappings are configuration: no archive stop.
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

/// Batch [delete_secret_mapping].
pub async fn batch_delete_secret_mappings(
  ids: Vec<SecretMappingId>,
) -> mogh_error::Result<Vec<SecretMappingRecord>> {
  let uuids = ids_uuid(&ids)?;
  // Read the records (with their environments) before the delete
  // cascades the claims away.
  let mappings = query_dyn(format!(
    "SELECT *, {} FROM secret_mappings WHERE id = ANY($1)",
    environments_col("secret_mappings"),
  ))
  .bind(&uuids)
  .fetch_all(pool())
  .await
  .context("Failed to query secret mappings")?
  .iter()
  .map(secret_mapping_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  sqlx::query("DELETE FROM secret_mappings WHERE id = ANY($1)")
    .bind(&uuids)
    .execute(pool())
    .await
    .context("Failed to delete secret mappings")?;
  Ok(mappings)
}
