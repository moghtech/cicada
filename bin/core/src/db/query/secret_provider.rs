use std::collections::HashMap;

use cicada_client::{
  api::write::UpdateSecretProvider,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    secret_provider::{
      SecretProviderId, SecretProviderKind, SecretProviderMode,
      SecretProviderRecord,
    },
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::PgTransaction;
use uuid::Uuid;

use crate::db::sql::{id_uuid, ids_uuid, parse_id, restored_name};
use crate::db::{
  pool,
  row::secret_provider_record,
  sql::{
    InsertBuilder, Page, UpdateBuilder, bind_terms, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};

pub async fn list_all_secret_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<SecretProviderRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM secret_providers \
      WHERE archived IS NULL{terms_sql} \
      ORDER BY created_at ASC \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for SecretProviders")?
  .iter()
  .map(secret_provider_record)
  .collect()
}

pub async fn list_archived_secret_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<SecretProviderRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM secret_providers \
      WHERE archived IS NOT NULL{terms_sql} \
      ORDER BY archived DESC \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for archived SecretProviders")?
  .iter()
  .map(secret_provider_record)
  .collect()
}

/// Active secret provider count.
pub async fn count_secret_providers() -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM secret_providers WHERE archived IS NULL",
    )
    .fetch_one(pool())
    .await
    .context("Failed to count secret providers")?,
  )
}

pub async fn get_secret_provider(
  secret_provider_id: &str,
) -> mogh_error::Result<SecretProviderRecord> {
  sqlx::query("SELECT * FROM secret_providers WHERE id = $1")
    .bind(parse_id::<SecretProviderId>(secret_provider_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for secret provider")?
    .as_ref()
    .map(secret_provider_record)
    .context("No secret provider found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// The active providers claiming any of the environments, keyed by
/// the claimed environment (one provider may serve several).
pub async fn providers_for_environments(
  environments: &[String],
) -> mogh_error::Result<HashMap<String, SecretProviderRecord>> {
  if environments.is_empty() {
    return Ok(HashMap::new());
  }
  let rows = sqlx::query(
    "SELECT e.environment AS claimed_environment, p.* \
     FROM secret_provider_environments e \
     JOIN secret_providers p ON p.id = e.provider_id \
     WHERE e.environment = ANY($1) AND p.archived IS NULL",
  )
  .bind(environments)
  .fetch_all(pool())
  .await
  .context("Failed to query secret providers for environments")?;
  rows
    .iter()
    .map(|row| {
      use sqlx::Row as _;
      let environment =
        row.try_get::<String, _>("claimed_environment").context(
          "Failed to read claimed environment from provider row",
        )?;
      Ok((environment, secret_provider_record(row)?))
    })
    .collect()
}

/// The active environment claims, as environment -> provider id
/// pairs, for annotating environment listings.
pub async fn list_environment_claims()
-> mogh_error::Result<Vec<(String, SecretProviderId)>> {
  use cicada_client::entities::typeid::ResourceId as _;
  Ok(
    sqlx::query_as::<_, (String, Uuid)>(
      "SELECT environment, provider_id \
       FROM secret_provider_environments",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query secret provider environment claims")?
    .into_iter()
    .map(|(environment, id)| {
      (environment, SecretProviderId::from_u128(id.as_u128()))
    })
    .collect(),
  )
}

/// Claims the environments for the provider, turning the unique
/// violation from a doubly-claimed environment into a friendly
/// error naming the environment and the provider holding it.
async fn claim_environments(
  tx: &mut PgTransaction<'_>,
  provider_id: Uuid,
  environments: &[String],
) -> mogh_error::Result<()> {
  for environment in environments {
    let inserted = sqlx::query(
      "INSERT INTO secret_provider_environments \
      (environment, provider_id) VALUES ($1, $2) \
      ON CONFLICT DO NOTHING",
    )
    .bind(environment)
    .bind(provider_id)
    .execute(&mut **tx)
    .await
    .context("Failed to claim secret provider environment")?
    .rows_affected();
    if inserted == 0 {
      let holder: Option<String> = sqlx::query_scalar(
        "SELECT p.name FROM secret_provider_environments e \
        JOIN secret_providers p ON p.id = e.provider_id \
        WHERE e.environment = $1",
      )
      .bind(environment)
      .fetch_optional(&mut **tx)
      .await
      .context("Failed to query environment claim holder")?;
      return Err(
        anyhow!(
          "Environment '{environment}' is already claimed by secret provider '{}'. \
          An environment can only be served by one provider.",
          holder.as_deref().unwrap_or("unknown")
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

pub struct CreateSecretProviderQuery {
  /// Caller generated, so the inline credential can be encrypted
  /// (with the id as associated data) before the insert.
  pub id: Uuid,
  pub name: String,
  pub kind: SecretProviderKind,
  pub mode: SecretProviderMode,
  pub environments: Vec<String>,
  pub endpoint: String,
  pub auth_endpoint: Option<String>,
  pub credential_id: Option<String>,
  pub token_path: Option<String>,
  pub encryption_key: Option<Uuid>,
  pub credential: Option<EncryptedData>,
  pub path: String,
  pub field: Option<String>,
  pub cache_ttl_secs: i64,
}

pub async fn create_secret_provider(
  body: CreateSecretProviderQuery,
) -> mogh_error::Result<SecretProviderRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let environments = body.environments.clone();
  let mut insert =
    InsertBuilder::with_id("secret_providers", body.id);
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    mode => body.mode.as_ref().to_string(),
    environments,
    endpoint,
    auth_endpoint,
    credential_id,
    token_path,
    encryption_key,
    path,
    field,
    cache_ttl_secs,
  });
  if let Some(credential) = body.credential {
    insert
      .set("credential_key", credential.key)
      .set("credential_key_nonce", credential.key_nonce)
      .set("credential_data", credential.data)
      .set("credential_data_nonce", credential.data_nonce);
  }
  let provider = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create SecretProvider on database")
    .map(|row| secret_provider_record(&row))??;
  claim_environments(&mut tx, id_uuid(&provider.id)?, &environments)
    .await?;
  tx.commit()
    .await
    .context("Failed to commit secret provider create")?;
  Ok(provider)
}

/// How an update changes the provider's credential source.
pub enum UpdateCredential {
  /// Leave the credential columns untouched.
  Keep,
  /// Store the encrypted inline credential under the key,
  /// clearing `token_path`.
  Inline(EncryptionKeyId, EncryptedData),
  /// Switch to the `token_path` carried by the update body,
  /// clearing any stored inline credential.
  File,
}

pub async fn update_secret_provider(
  body: UpdateSecretProvider,
  credential: UpdateCredential,
) -> mogh_error::Result<SecretProviderRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // Re-claim when the environments change, releasing the old
  // claims first so unchanged entries don't conflict with
  // themselves. Archived providers hold no claims to replace.
  if let Some(environments) = &body.environments {
    let archived: Option<bool> = sqlx::query_scalar(
      "SELECT archived IS NOT NULL FROM secret_providers \
      WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query secret provider for update")?;
    let archived = archived
      .context("No secret provider found with given ID")
      .status_code(StatusCode::NOT_FOUND)?;
    if !archived {
      sqlx::query(
        "DELETE FROM secret_provider_environments \
        WHERE provider_id = $1",
      )
      .bind(id)
      .execute(&mut *tx)
      .await
      .context("Failed to release secret provider environments")?;
      claim_environments(&mut tx, id, environments).await?;
    }
  }
  let mut update = UpdateBuilder::new("secret_providers");
  set_opt_fields!(update, body: {
    name,
    mode => body.mode.map(|mode| mode.as_ref().to_string()),
    environments,
    endpoint,
    auth_endpoint,
    credential_id,
    token_path,
    path,
    field,
    cache_ttl_secs => body.cache_ttl_secs.map(|ttl| ttl as i64),
  });
  let mut provider = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update secret provider")?
    .as_ref()
    .map(secret_provider_record)
    .context("Failed to find secret provider with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  match credential {
    UpdateCredential::Keep => {}
    UpdateCredential::Inline(encryption_key, credential) => {
      provider = set_credential_columns(
        &mut *tx,
        id,
        &encryption_key,
        credential,
      )
      .await?;
    }
    UpdateCredential::File => {
      provider = sqlx::query(
        "UPDATE secret_providers SET encryption_key = NULL, \
        credential_key = NULL, credential_key_nonce = NULL, \
        credential_data = NULL, credential_data_nonce = NULL \
        WHERE id = $1 RETURNING *",
      )
      .bind(id)
      .fetch_one(&mut *tx)
      .await
      .context("Failed to clear secret provider credential")
      .map(|row| secret_provider_record(&row))??;
    }
  }
  tx.commit()
    .await
    .context("Failed to commit secret provider update")?;
  Ok(provider)
}

/// The stored inline credential envelope, if set.
pub async fn get_secret_provider_credential(
  id: &SecretProviderId,
) -> mogh_error::Result<Option<EncryptedData>> {
  use sqlx::Row as _;
  let row = sqlx::query(
    "SELECT credential_key, credential_key_nonce, \
    credential_data, credential_data_nonce \
    FROM secret_providers WHERE id = $1",
  )
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query secret provider credential")?
  .context("No secret provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  let Some(key) =
    row.try_get::<Option<String>, _>("credential_key")?
  else {
    return Ok(None);
  };
  Ok(Some(EncryptedData {
    key,
    key_nonce: row.try_get("credential_key_nonce")?,
    data: row.try_get("credential_data")?,
    data_nonce: row.try_get("credential_data_nonce")?,
  }))
}

/// Store the (encrypted) inline credential under the key, taking
/// the provider off `token_path`. Used when updates / rotations
/// replace the stored credential.
pub async fn update_secret_provider_credential(
  id: &SecretProviderId,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
) -> mogh_error::Result<SecretProviderRecord> {
  set_credential_columns(
    pool(),
    id_uuid(id)?,
    encryption_key,
    credential,
  )
  .await
}

async fn set_credential_columns<'e, E>(
  executor: E,
  id: Uuid,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
) -> mogh_error::Result<SecretProviderRecord>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  sqlx::query(
    "UPDATE secret_providers SET encryption_key = $2, \
    credential_key = $3, credential_key_nonce = $4, \
    credential_data = $5, credential_data_nonce = $6, \
    token_path = NULL \
    WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .bind(id_uuid(encryption_key)?)
  .bind(credential.key)
  .bind(credential.key_nonce)
  .bind(credential.data)
  .bind(credential.data_nonce)
  .fetch_optional(executor)
  .await
  .context("Failed to store secret provider credential")?
  .as_ref()
  .map(secret_provider_record)
  .context("No secret provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Archive-before-delete: an already archived secret provider is
/// deleted for real, an active one is archived, releasing its
/// environment claims.
pub async fn delete_secret_provider(
  id: String,
) -> mogh_error::Result<SecretProviderRecord> {
  let id = parse_id::<SecretProviderId>(&id)?;
  // The junction rows cascade on the real delete.
  let purged = sqlx::query(
    "DELETE FROM secret_providers \
    WHERE id = $1 AND archived IS NOT NULL RETURNING *",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to delete secret provider")?;
  if let Some(row) = &purged {
    return secret_provider_record(row);
  }
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let archived = sqlx::query(
    "UPDATE secret_providers SET archived = now() \
    WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to archive secret provider")?
  .as_ref()
  .map(secret_provider_record)
  .context("No SecretProvider matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  release_environments(&mut tx, id).await?;
  tx.commit()
    .await
    .context("Failed to commit secret provider archive")?;
  Ok(archived)
}

async fn release_environments(
  tx: &mut PgTransaction<'_>,
  provider_id: Uuid,
) -> mogh_error::Result<()> {
  sqlx::query(
    "DELETE FROM secret_provider_environments WHERE provider_id = $1",
  )
  .bind(provider_id)
  .execute(&mut **tx)
  .await
  .context("Failed to release secret provider environments")?;
  Ok(())
}

/// Batch [delete_secret_provider]: archived ids are deleted for
/// real, active ids are archived (releasing their environment
/// claims), in one transaction.
pub async fn batch_delete_secret_providers(
  ids: Vec<SecretProviderId>,
) -> mogh_error::Result<Vec<SecretProviderRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let mut deleted = sqlx::query(
    "DELETE FROM secret_providers \
    WHERE id = ANY($1) AND archived IS NOT NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to delete secret providers")?
  .iter()
  .map(secret_provider_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let archived = sqlx::query(
    "UPDATE secret_providers SET archived = now() \
    WHERE id = ANY($1) AND archived IS NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to archive secret providers")?
  .iter()
  .map(secret_provider_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  sqlx::query(
    "DELETE FROM secret_provider_environments \
    WHERE provider_id = ANY($1)",
  )
  .bind(&ids)
  .execute(&mut *tx)
  .await
  .context("Failed to release secret provider environments")?;
  deleted.extend(archived);
  tx.commit()
    .await
    .context("Failed to commit secret provider deletes")?;
  Ok(deleted)
}

/// Restore an archived secret provider, re-claiming its
/// environments (failing if another provider claimed any of them
/// in the meantime) and renaming with a ` (restored)` suffix if
/// an active provider took the name.
pub async fn restore_secret_provider(
  id: SecretProviderId,
) -> mogh_error::Result<SecretProviderRecord> {
  let id = id_uuid(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;

  let provider = sqlx::query(
    "SELECT * FROM secret_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query secret provider")?
  .as_ref()
  .map(secret_provider_record)
  .context("No SecretProvider matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  if provider.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Secret provider is not archived"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let mut name = provider.name.clone();
  for attempt in 1..=100 {
    let taken: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM secret_providers \
      WHERE name = $1 AND archived IS NULL)",
    )
    .bind(&name)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to check restored secret provider name")?;
    if !taken {
      break;
    }
    name = restored_name(&provider.name, attempt);
  }

  claim_environments(&mut tx, id, &provider.environments).await?;

  let restored = sqlx::query(
    "UPDATE secret_providers SET archived = NULL, name = $2 \
    WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .bind(&name)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to restore secret provider")
  .map(|row| secret_provider_record(&row))??;

  tx.commit()
    .await
    .context("Failed to commit secret provider restore")?;
  Ok(restored)
}
