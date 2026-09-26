use cicada_client::{
  api::write::UpdateSecretProvider,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    secret_provider::{
      SecretProviderId, SecretProviderKind, SecretProviderRecord,
      SecretProviderSortBy,
    },
  },
};
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::sql::{
  archive_or_purge, free_restored_name, i64_field, id_uuid, ids_uuid,
  parse_id,
};
use crate::db::{
  pool,
  row::secret_provider_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for SecretProviderSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      SecretProviderSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: false,
      },
      SecretProviderSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      SecretProviderSortBy::Kind => SortKeys {
        keys: &["kind"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      SecretProviderSortBy::Endpoint => SortKeys {
        keys: &["endpoint"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      SecretProviderSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_secret_providers(
  terms: &[String],
  page: Page,
  sort: Sort<SecretProviderSortBy>,
) -> mogh_error::Result<Vec<SecretProviderRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM secret_providers \
      WHERE archived IS NULL{terms_sql} \
      ORDER BY {order} \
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
      ORDER BY archived DESC, id \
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

pub struct CreateSecretProviderQuery {
  /// Caller generated, so the inline credential can be encrypted
  /// (with the id as associated data) before the insert.
  pub id: Uuid,
  pub name: String,
  pub kind: SecretProviderKind,
  pub endpoint: String,
  pub auth_endpoint: Option<String>,
  pub credential_id: Option<String>,
  pub token_path: Option<String>,
  pub encryption_key: Option<Uuid>,
  pub credential: Option<EncryptedData>,
  pub cache_ttl_secs: i64,
}

pub async fn create_secret_provider(
  body: CreateSecretProviderQuery,
) -> mogh_error::Result<SecretProviderRecord> {
  let mut insert =
    InsertBuilder::with_id("secret_providers", body.id);
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    endpoint,
    auth_endpoint,
    credential_id,
    token_path,
    encryption_key,
    cache_ttl_secs,
  });
  if let Some(credential) = body.credential {
    crate::db::sql::set_credential_envelope(&mut insert, credential);
  }
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create SecretProvider on database")
    .map(|row| secret_provider_record(&row))?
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

/// Apply the update in one transaction. `guard` runs first, on the
/// provider row locked (`FOR UPDATE`) for the transaction: checks
/// comparing the request with the stored values (the endpoint
/// re-entry rule) decide on what the update then changes, not on an
/// earlier read a concurrent update may have outdated.
pub async fn update_secret_provider(
  body: UpdateSecretProvider,
  credential: UpdateCredential,
  clear_credential_id: bool,
  guard: impl FnOnce(&SecretProviderRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<SecretProviderRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let locked = sqlx::query(
    "SELECT * FROM secret_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to lock secret provider")?
  .as_ref()
  .map(secret_provider_record)
  .context("No secret provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  guard(&locked)?;
  let mut update = UpdateBuilder::new("secret_providers");
  set_opt_fields!(update, body: {
    name,
    endpoint,
    auth_endpoint,
    credential_id,
    token_path,
    cache_ttl_secs => body
      .cache_ttl_secs
      .map(|ttl| i64_field(ttl, "cache_ttl_secs"))
      .transpose()?,
  });
  if clear_credential_id {
    update.set("credential_id", Option::<String>::None);
  }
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
  Ok(get_secret_provider_credential_with_key(id).await?.1)
}

/// The key the stored credential rests under with the envelope,
/// read together (see
/// [keyed_credential](crate::db::row::keyed_credential)).
pub async fn get_secret_provider_credential_with_key(
  id: &SecretProviderId,
) -> mogh_error::Result<(
  Option<EncryptionKeyId>,
  Option<EncryptedData>,
)> {
  let row = sqlx::query(
    "SELECT encryption_key, credential_key, credential_key_nonce, \
    credential_data, credential_data_nonce \
    FROM secret_providers WHERE id = $1",
  )
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query secret provider credential")?
  .context("No secret provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  Ok(crate::db::row::keyed_credential(&row)?)
}

/// Store the (encrypted) inline credential under the key, guarded
/// on the envelope it replaces (the key rotation's
/// compare-and-swap, see `query::secret::update_secret_data_if`):
/// it lands only while the row still holds the wrapped credential
/// DEK `expected_credential_key`. Returns whether it landed.
///
/// Every credential move is guarded this way. A plain overwrite
/// would silently revert a credential update that committed since
/// the envelope was read.
pub async fn update_secret_provider_credential_if(
  id: &SecretProviderId,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE secret_providers SET encryption_key = $2, \
      credential_key = $3, credential_key_nonce = $4, \
      credential_data = $5, credential_data_nonce = $6 \
      WHERE id = $1 AND credential_key = $7",
    )
    .bind(id_uuid(id)?)
    .bind(id_uuid(encryption_key)?)
    .bind(credential.key)
    .bind(credential.key_nonce)
    .bind(credential.data)
    .bind(credential.data_nonce)
    .bind(expected_credential_key)
    .execute(pool())
    .await
    .context("Failed to rotate secret provider credential")?
    .rows_affected()
      > 0,
  )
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
/// deleted for real (its mappings cascade, freeing their
/// environments), an active one is archived — its mappings stop
/// resolving but keep their claims.
pub async fn delete_secret_provider(
  id: String,
) -> mogh_error::Result<SecretProviderRecord> {
  batch_delete_secret_providers(vec![SecretProviderId(id)])
    .await?
    .pop()
    .context("No SecretProvider matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// Batch [delete_secret_provider]: archived ids are deleted for
/// real (their mappings, and their claims, cascade), active ids
/// are archived, in one transaction.
pub async fn batch_delete_secret_providers(
  ids: Vec<SecretProviderId>,
) -> mogh_error::Result<Vec<SecretProviderRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let affected = archive_or_purge(
    &mut tx,
    "secret_providers",
    &ids,
    "",
    "*",
    secret_provider_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit secret provider deletes")?;
  Ok(affected)
}

/// Restore an archived secret provider — its mappings resolve
/// again (they kept their claims through the archive) — renaming
/// with a ` (restored)` suffix if an active provider took the
/// name.
pub async fn restore_secret_provider(
  id: SecretProviderId,
) -> mogh_error::Result<SecretProviderRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin secret provider restore transaction")?;
  let restored = restore_secret_provider_on(&mut tx, id).await?;
  tx.commit().await.context(
    "Failed to commit secret provider restore transaction",
  )?;
  Ok(restored)
}

/// [restore_secret_provider] on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived and its
/// credential's encryption key to be active (409 otherwise, see
/// [ensure_key_active](super::encryption_key::ensure_key_active)),
/// renamed if an active row took its name, and un-archived —
/// nothing commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_secret_provider_on(
  tx: &mut Transaction<'_, Postgres>,
  id: SecretProviderId,
) -> mogh_error::Result<SecretProviderRecord> {
  let id = id_uuid(&id)?;
  let provider = sqlx::query(
    "SELECT * FROM secret_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut **tx)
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
  // The key its credential is encrypted under may have been
  // archived after it (409 until restored).
  super::encryption_key::ensure_key_active(
    tx,
    provider.encryption_key.as_ref(),
  )
  .await?;

  let name = free_restored_name(
    tx,
    "secret_providers",
    "",
    |query| query,
    &provider.name,
  )
  .await?;

  let restored = sqlx::query(
    "UPDATE secret_providers SET archived = NULL, name = $2 \
    WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .bind(&name)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore secret provider")
  .map(|row| secret_provider_record(&row))??;
  Ok(restored)
}
