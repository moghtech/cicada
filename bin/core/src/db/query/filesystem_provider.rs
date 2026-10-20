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

use super::credential::ProviderTable;
use crate::db::{
  pool,
  row::filesystem_provider_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, archive_or_purge, id_uuid, ids_uuid, parse_id,
    set_credential_envelope, set_fields, set_opt_fields,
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
  ProviderTable::Filesystem
    .list_active(terms, page, sort, filesystem_provider_record)
    .await
}

pub async fn list_archived_filesystem_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  ProviderTable::Filesystem
    .list_archived(terms, page, filesystem_provider_record)
    .await
}

/// Active filesystem provider count.
pub async fn count_filesystem_providers() -> mogh_error::Result<i64> {
  ProviderTable::Filesystem.count_active().await
}

pub async fn get_filesystem_provider(
  filesystem_provider_id: &str,
) -> mogh_error::Result<FilesystemProviderRecord> {
  ProviderTable::Filesystem
    .get(
      parse_id::<FilesystemProviderId>(filesystem_provider_id)?,
      filesystem_provider_record,
    )
    .await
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
  /// Cicada: the workload identity token file (no credential then).
  pub jwt_path: Option<String>,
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
    jwt_path,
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
  /// clearing any stored inline credential and the workload
  /// identity.
  File,
  /// Switch to the workload identity carried by the update body
  /// (`jwt_path`), clearing any stored inline credential and
  /// `token_path`.
  Jwt,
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
  pub jwt_path: Option<String>,
  /// Cicada: clear the workload identity token file (an empty
  /// string sent; the update then carries a credential).
  pub clear_jwt_path: bool,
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
  // A source switch nulls the other sources' columns in this same
  // statement, so the exclusivity CHECK never sees a row holding
  // both (see the key provider update).
  let mut set_columns: Vec<&str> = Vec::new();
  if body.token_path.is_some() {
    set_columns.push("token_path");
  }
  if body.jwt_path.is_some() || body.clear_jwt_path {
    set_columns.push("jwt_path");
  }
  set_opt_fields!(update, body: {
    name,
    endpoint,
    credential_id,
    poll_interval_secs,
    token_path,
    jwt_path,
  });
  if body.clear_credential_id {
    update.set("credential_id", Option::<String>::None);
  }
  if body.clear_jwt_path {
    update.set("jwt_path", Option::<String>::None);
  }
  let switched_off: &[&str] = match &credential {
    UpdateCredential::Jwt => &["token_path"],
    UpdateCredential::File => &["jwt_path"],
    UpdateCredential::Clear => &["token_path", "jwt_path"],
    UpdateCredential::Keep | UpdateCredential::Inline(..) => &[],
  };
  for column in switched_off {
    if !set_columns.contains(column) {
      update.set(column, Option::<String>::None);
    }
  }
  if matches!(
    credential,
    UpdateCredential::File
      | UpdateCredential::Jwt
      | UpdateCredential::Clear
  ) {
    super::key_provider::clear_envelope_columns(&mut update);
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
    // Switched (or dropped) in the update statement itself.
    UpdateCredential::File
    | UpdateCredential::Jwt
    | UpdateCredential::Clear => {}
  }
  tx.commit()
    .await
    .context("Failed to commit filesystem provider update")?;
  get_filesystem_provider(&body.id.0).await
}

/// The stored inline credential envelope, if set. Test fixtures
/// only: the credential is read with the key it rests under
/// ([provider_credential](crate::encryption::provider_credential)).
#[cfg(test)]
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
  super::credential::credential_with_key(
    ProviderTable::Filesystem,
    id_uuid(id)?,
  )
  .await
}

/// Store the (encrypted) inline credential under the key, guarded
/// on the envelope it replaces (the key rotation's
/// compare-and-swap, see `query::data_key::rewrap_data_key_if`):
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
  super::credential::store_credential_if(
    ProviderTable::Filesystem,
    id_uuid(id)?,
    encryption_key,
    credential,
    expected_credential_key,
  )
  .await
}

/// Stores the inline credential (replacing a token file), see
/// [ProviderTable::store_credential].
async fn set_provider_credential<'e, E>(
  executor: E,
  id: Uuid,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
) -> mogh_error::Result<()>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  ProviderTable::Filesystem
    .store_credential(
      executor,
      id,
      encryption_key,
      credential,
      ", token_path = NULL, jwt_path = NULL",
      None,
    )
    .await
    .map(|_| ())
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
///
/// Test fixtures only: the delete requests take the sync locks
/// around [batch_delete_filesystem_providers] and remove the
/// purged providers' repository caches.
#[cfg(test)]
pub async fn delete_filesystem_provider(
  id: String,
) -> mogh_error::Result<FilesystemProviderRecord> {
  batch_delete_filesystem_providers(vec![FilesystemProviderId(id)])
    .await?
    .deleted
    .pop()
    .context("No FilesystemProvider matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// What [batch_delete_filesystem_providers] did.
pub struct FilesystemProviderDeletes {
  /// The providers archived or purged (unknown ids are skipped).
  pub deleted: Vec<FilesystemProviderRecord>,
  /// The ids of those purged, whose repository caches go.
  pub purged: Vec<FilesystemProviderId>,
}

/// Deletes filesystem providers in a batch: archived ids are deleted
/// for real (releasing the sources pointing at them), active ids
/// are archived (keeping theirs), in one transaction.
///
/// Which is which is decided on the rows locked `FOR UPDATE` until
/// the commit (in id order, so batches over the same providers
/// queue up), as a restore locks them: a restore commits before or
/// after, never between the sources' release and the purge (which
/// would re-archive the restored provider with its sources gone).
/// Callers purging under the providers' sync locks take them for
/// every id ([sync_locks](crate::filesystem_providers::sync_locks)):
/// a guess read before this decides nothing.
pub async fn batch_delete_filesystem_providers(
  ids: Vec<FilesystemProviderId>,
) -> mogh_error::Result<FilesystemProviderDeletes> {
  let uuids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let archived = sqlx::query_as::<_, (Uuid, bool)>(
    "SELECT id, archived IS NOT NULL FROM filesystem_providers \
    WHERE id = ANY($1) ORDER BY id FOR UPDATE",
  )
  .bind(&uuids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to lock filesystem providers for delete")?
  .into_iter()
  .filter_map(|(id, archived)| archived.then_some(id))
  .collect::<Vec<_>>();
  crate::db::query::filesystem_source::release_provider_sources(
    &mut tx, &archived,
  )
  .await?;
  let deleted = archive_or_purge(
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
  Ok(FilesystemProviderDeletes {
    deleted,
    purged: archived
      .into_iter()
      .map(|id| {
        use cicada_client::entities::typeid::ResourceId as _;
        FilesystemProviderId::from_u128(id.as_u128())
      })
      .collect(),
  })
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
  filesystem_provider_record(
    &super::credential::restore_provider_on(
      tx,
      ProviderTable::Filesystem,
      id_uuid(&id)?,
    )
    .await?,
  )
}
