use cicada_client::entities::{
  EncryptedData,
  encryption_key::EncryptionKeyId,
  filesystem_provider::{
    FilesystemProviderId, FilesystemProviderKind,
    FilesystemProviderRecord, FilesystemProviderSortBy,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::{
  pool,
  row::filesystem_provider_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, archive_or_purge, bind_terms, free_restored_name,
    id_uuid, ids_uuid, parse_id, query_dyn, set_credential_envelope,
    set_fields, set_opt_fields, terms_clause,
  },
};

/// The longest `poll_interval_secs` (100 years), keeping the
/// poller's `now() - poll_interval_secs * interval '1 second'` in
/// the timestamp range (the
/// `filesystem_providers_poll_interval_range` CHECK).
pub const MAX_POLL_INTERVAL_SECS: u64 = 100 * 365 * 24 * 60 * 60;

/// Validates a `poll_interval_secs`: 0 (manual Refresh only) up to
/// [MAX_POLL_INTERVAL_SECS], 400 otherwise.
pub fn validate_poll_interval(secs: u64) -> mogh_error::Result<i64> {
  if secs > MAX_POLL_INTERVAL_SECS {
    return Err(
      anyhow!(
        "Invalid poll interval {secs}s: 0 (manual Refresh only) up \
        to {MAX_POLL_INTERVAL_SECS}s (100 years)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(secs as i64)
}

impl SortWhitelist for FilesystemProviderSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      FilesystemProviderSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: false,
      },
      FilesystemProviderSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      FilesystemProviderSortBy::Kind => SortKeys {
        keys: &["kind"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      FilesystemProviderSortBy::Endpoint => SortKeys {
        keys: &["endpoint"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      FilesystemProviderSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_filesystem_providers(
  terms: &[String],
  page: Page,
  sort: Sort<FilesystemProviderSortBy>,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM filesystem_providers \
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
  .context("Failed to query for FilesystemProviders")?
  .iter()
  .map(filesystem_provider_record)
  .collect()
}

pub async fn list_archived_filesystem_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM filesystem_providers \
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
  .context("Failed to query for archived FilesystemProviders")?
  .iter()
  .map(filesystem_provider_record)
  .collect()
}

/// Active filesystem provider count.
pub async fn count_filesystem_providers() -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM filesystem_providers \
      WHERE archived IS NULL",
    )
    .fetch_one(pool())
    .await
    .context("Failed to count filesystem providers")?,
  )
}

pub async fn get_filesystem_provider(
  filesystem_provider_id: &str,
) -> mogh_error::Result<FilesystemProviderRecord> {
  sqlx::query("SELECT * FROM filesystem_providers WHERE id = $1")
    .bind(parse_id::<FilesystemProviderId>(filesystem_provider_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for filesystem provider")?
    .as_ref()
    .map(filesystem_provider_record)
    .context("No filesystem provider found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// The active providers due for an automatic sync: a nonzero poll
/// interval that has elapsed since the last sync (or no sync
/// yet).
pub async fn list_filesystem_providers_to_sync()
-> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  sqlx::query(
    "SELECT * FROM filesystem_providers \
    WHERE archived IS NULL AND poll_interval_secs > 0 \
      AND (last_sync IS NULL \
        OR last_sync < now() - poll_interval_secs * interval '1 second')",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query filesystem providers to sync")?
  .iter()
  .map(filesystem_provider_record)
  .collect()
}

pub struct CreateFilesystemProviderQuery {
  /// Caller generated, so the inline credential can be encrypted
  /// (with the id as associated data) before the insert.
  pub id: Uuid,
  pub name: String,
  pub kind: FilesystemProviderKind,
  pub endpoint: String,
  /// Cicada: the remote api key (NULL = signing key auth).
  pub credential_id: Option<String>,
  pub poll_interval_secs: i64,
  pub token_path: Option<String>,
  pub encryption_key: Option<Uuid>,
  pub credential: Option<EncryptedData>,
}

pub async fn create_filesystem_provider(
  body: CreateFilesystemProviderQuery,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let mut insert =
    InsertBuilder::with_id("filesystem_providers", body.id);
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    endpoint,
    credential_id,
    poll_interval_secs,
    token_path,
    encryption_key,
  });
  if let Some(credential) = body.credential {
    set_credential_envelope(&mut insert, credential);
  }
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create FilesystemProvider on database")
    .map(|row| filesystem_provider_record(&row))?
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
  /// Drop the credential entirely (public repositories).
  Clear,
}

pub struct UpdateFilesystemProviderQuery {
  pub id: FilesystemProviderId,
  pub name: Option<String>,
  pub endpoint: Option<String>,
  /// Cicada: set the remote api key.
  pub credential_id: Option<String>,
  /// Cicada: clear the remote api key (switching to signing key
  /// auth).
  pub clear_credential_id: bool,
  pub poll_interval_secs: Option<i64>,
  pub token_path: Option<String>,
}

/// Apply the update in one transaction. `guard` runs first, on the
/// provider row locked (`FOR UPDATE`) for the transaction: checks
/// comparing the request with the stored values (the endpoint
/// re-entry rule) decide on what the update then changes, not on an
/// earlier read a concurrent update may have outdated.
pub async fn update_filesystem_provider(
  body: UpdateFilesystemProviderQuery,
  credential: UpdateCredential,
  guard: impl FnOnce(&FilesystemProviderRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let locked = sqlx::query(
    "SELECT * FROM filesystem_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to lock filesystem provider")?
  .as_ref()
  .map(filesystem_provider_record)
  .context("No filesystem provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  guard(&locked)?;
  let mut update = UpdateBuilder::new("filesystem_providers");
  set_opt_fields!(update, body: {
    name,
    endpoint,
    credential_id,
    poll_interval_secs,
    token_path,
  });
  if body.clear_credential_id {
    update.set("credential_id", Option::<String>::None);
  }
  update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update filesystem provider")?
    .context("No filesystem provider found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  match credential {
    UpdateCredential::Keep => {}
    UpdateCredential::Inline(encryption_key, credential) => {
      set_provider_credential(
        &mut *tx,
        id,
        &encryption_key,
        credential,
      )
      .await?;
    }
    UpdateCredential::File | UpdateCredential::Clear => {
      let clear_token_path =
        matches!(credential, UpdateCredential::Clear);
      let sql = if clear_token_path {
        "UPDATE filesystem_providers SET encryption_key = NULL, \
        credential_key = NULL, credential_key_nonce = NULL, \
        credential_data = NULL, credential_data_nonce = NULL, \
        token_path = NULL WHERE id = $1"
      } else {
        "UPDATE filesystem_providers SET encryption_key = NULL, \
        credential_key = NULL, credential_key_nonce = NULL, \
        credential_data = NULL, credential_data_nonce = NULL \
        WHERE id = $1"
      };
      sqlx::query(sql)
        .bind(id)
        .execute(&mut *tx)
        .await
        .context("Failed to clear filesystem provider credential")?;
    }
  }
  tx.commit()
    .await
    .context("Failed to commit filesystem provider update")?;
  get_filesystem_provider(&body.id.0).await
}

/// The stored inline credential envelope, if set.
pub async fn get_filesystem_provider_credential(
  id: &FilesystemProviderId,
) -> mogh_error::Result<Option<EncryptedData>> {
  Ok(get_filesystem_provider_credential_with_key(id).await?.1)
}

/// The key the stored credential rests under with the envelope,
/// read together (see
/// [keyed_credential](crate::db::row::keyed_credential)).
pub async fn get_filesystem_provider_credential_with_key(
  id: &FilesystemProviderId,
) -> mogh_error::Result<(
  Option<EncryptionKeyId>,
  Option<EncryptedData>,
)> {
  let row = sqlx::query(
    "SELECT encryption_key, credential_key, credential_key_nonce, \
    credential_data, credential_data_nonce \
    FROM filesystem_providers WHERE id = $1",
  )
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query filesystem provider credential")?
  .context("No filesystem provider found with given ID")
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
pub async fn update_filesystem_provider_credential_if(
  id: &FilesystemProviderId,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE filesystem_providers SET encryption_key = $2, \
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
    .context("Failed to rotate filesystem provider credential")?
    .rows_affected()
      > 0,
  )
}

async fn set_provider_credential<'e, E>(
  executor: E,
  id: Uuid,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
) -> mogh_error::Result<()>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  let updated = sqlx::query(
    "UPDATE filesystem_providers SET encryption_key = $2, \
    credential_key = $3, credential_key_nonce = $4, \
    credential_data = $5, credential_data_nonce = $6, \
    token_path = NULL \
    WHERE id = $1",
  )
  .bind(id)
  .bind(id_uuid(encryption_key)?)
  .bind(credential.key)
  .bind(credential.key_nonce)
  .bind(credential.data)
  .bind(credential.data_nonce)
  .execute(executor)
  .await
  .context("Failed to store filesystem provider credential")?
  .rows_affected();
  if updated == 0 {
    return Err(
      mogh_error::Error::from(anyhow!(
        "No filesystem provider found with given ID"
      ))
      .status_code(StatusCode::NOT_FOUND),
    );
  }
  Ok(())
}

/// Stamp the provider's last sync time, which schedules the next
/// automatic sync. Bumped on success AND failure (so a failing
/// remote retries at the poll interval, not every tick);
/// per-filesystem outcomes land on the sources.
pub async fn mark_synced(
  id: &FilesystemProviderId,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE filesystem_providers SET last_sync = now() \
    WHERE id = $1",
  )
  .bind(id_uuid(id)?)
  .execute(pool())
  .await
  .context("Failed to update filesystem provider sync time")?;
  Ok(())
}

/// Filesystem providers whose inline credential is encrypted with
/// the key.
pub async fn list_filesystem_providers_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  sqlx::query(
    "SELECT * FROM filesystem_providers \
    WHERE encryption_key = $1 ORDER BY name ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query filesystem providers by encryption key")?
  .iter()
  .map(filesystem_provider_record)
  .collect()
}

/// Archive-before-delete: an already archived filesystem provider
/// is deleted for real (releasing the filesystem sources pointing
/// at it and clearing their synced markers, so the filesystems
/// become ordinary writable filesystems), an active one is
/// archived — which stops syncing but KEEPS the sources, since
/// they carry the per-filesystem config.
pub async fn delete_filesystem_provider(
  id: String,
) -> mogh_error::Result<FilesystemProviderRecord> {
  batch_delete_filesystem_providers(vec![FilesystemProviderId(id)])
    .await?
    .pop()
    .context("No FilesystemProvider matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// Batch [delete_filesystem_provider]: archived ids are deleted
/// for real (releasing the sources pointing at them), active ids
/// are archived (keeping theirs), in one transaction.
pub async fn batch_delete_filesystem_providers(
  ids: Vec<FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let uuids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  crate::db::query::filesystem_source::release_provider_sources(
    &mut tx, &uuids,
  )
  .await?;
  let affected = archive_or_purge(
    &mut tx,
    "filesystem_providers",
    &uuids,
    "",
    "*",
    filesystem_provider_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit filesystem provider deletes")?;
  Ok(affected)
}

/// Restore an archived filesystem provider, resuming its syncs
/// (the filesystem sources were kept through the archive),
/// renaming with a ` (restored)` suffix if an active provider
/// took the name.
pub async fn restore_filesystem_provider(
  id: FilesystemProviderId,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let mut tx = pool().begin().await.context(
    "Failed to begin filesystem provider restore transaction",
  )?;
  let restored = restore_filesystem_provider_on(&mut tx, id).await?;
  tx.commit().await.context(
    "Failed to commit filesystem provider restore transaction",
  )?;
  Ok(restored)
}

/// [restore_filesystem_provider] on a caller-owned transaction:
/// the row is locked (`FOR UPDATE`), checked to be archived and
/// its credential's encryption key to be active (409 otherwise,
/// see [ensure_restored_keys_active](super::encryption_key::ensure_restored_keys_active)),
/// renamed if an active row took its name, and un-archived —
/// nothing commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_filesystem_provider_on(
  tx: &mut Transaction<'_, Postgres>,
  id: FilesystemProviderId,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let uuid = id_uuid(&id)?;
  let (name, archived): (String, bool) = sqlx::query_as(
    "SELECT name, archived IS NOT NULL FROM filesystem_providers \
    WHERE id = $1 FOR UPDATE",
  )
  .bind(uuid)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query filesystem provider")?
  .context("No FilesystemProvider matching given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  if !archived {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Filesystem provider is not archived"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  // The key its credential is encrypted under may have been
  // archived after it (409 until restored).
  super::encryption_key::ensure_restored_keys_active(
    tx,
    "filesystem_providers",
    &[uuid],
    None,
  )
  .await?;
  let free = free_restored_name(
    tx,
    "filesystem_providers",
    "",
    |query| query,
    &name,
  )
  .await?;
  sqlx::query(
    "UPDATE filesystem_providers SET archived = NULL, name = $2 \
    WHERE id = $1 RETURNING *",
  )
  .bind(uuid)
  .bind(&free)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore filesystem provider")
  .map(|row| filesystem_provider_record(&row))?
}
