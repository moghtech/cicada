use std::collections::HashMap;

use cicada_client::entities::{
  EncryptedData,
  encryption_key::EncryptionKeyId,
  filesystem::FilesystemId,
  filesystem_provider::{
    FilesystemClaim, FilesystemProviderId, FilesystemProviderKind,
    FilesystemProviderRecord,
  },
  typeid::ResourceId as _,
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{PgTransaction, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::db::{
  pool,
  row::{filesystem_claim, filesystem_provider_record, opt_envelope},
  sql::{
    InsertBuilder, Page, UpdateBuilder, bind_terms, id_uuid,
    ids_uuid, parse_id, query_dyn, restored_name_candidates,
    restored_names_exhausted, set_credential_envelope, set_fields,
    set_opt_fields, terms_clause,
  },
};

/// Hydrate records from provider rows, with the claim vecs
/// fetched in one query and grouped by provider.
async fn hydrate(
  rows: Vec<PgRow>,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let ids = rows
    .iter()
    .map(|row| row.try_get::<Uuid, _>("id"))
    .collect::<Result<Vec<_>, _>>()
    .context("Failed to read filesystem provider ids")?;
  let mut claims: HashMap<Uuid, Vec<FilesystemClaim>> =
    HashMap::new();
  for row in sqlx::query(
    "SELECT * FROM filesystem_provider_filesystems \
    WHERE provider_id = ANY($1) ORDER BY subpath, filesystem",
  )
  .bind(&ids)
  .fetch_all(pool())
  .await
  .context("Failed to query filesystem provider claims")?
  {
    let provider_id = row
      .try_get::<Uuid, _>("provider_id")
      .context("Failed to read claim provider id")?;
    claims
      .entry(provider_id)
      .or_default()
      .push(filesystem_claim(&row)?);
  }
  rows
    .iter()
    .zip(ids)
    .map(|(row, id)| {
      filesystem_provider_record(
        row,
        claims.remove(&id).unwrap_or_default(),
      )
    })
    .collect()
}

pub async fn list_all_filesystem_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 3, terms);
  let rows = bind_terms(
    query_dyn(format!(
      "SELECT * FROM filesystem_providers \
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
  .context("Failed to query for FilesystemProviders")?;
  hydrate(rows).await
}

pub async fn list_archived_filesystem_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 3, terms);
  let rows = bind_terms(
    query_dyn(format!(
      "SELECT * FROM filesystem_providers \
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
  .context("Failed to query for archived FilesystemProviders")?;
  hydrate(rows).await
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
  let row =
    sqlx::query("SELECT * FROM filesystem_providers WHERE id = $1")
      .bind(parse_id::<FilesystemProviderId>(filesystem_provider_id)?)
      .fetch_optional(pool())
      .await
      .context("Failed to query database for filesystem provider")?
      .context("No filesystem provider found with given ID")
      .status_code(StatusCode::NOT_FOUND)?;
  hydrate(vec![row])
    .await?
    .pop()
    .context("Failed to hydrate filesystem provider")
    .map_err(Into::into)
}

/// The active providers due for an automatic sync: a nonzero poll
/// interval that has elapsed since the last fetch (or no fetch
/// yet).
pub async fn list_filesystem_providers_to_sync()
-> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let rows = sqlx::query(
    "SELECT * FROM filesystem_providers \
    WHERE archived IS NULL AND poll_interval_secs > 0 \
      AND (last_fetch IS NULL \
        OR last_fetch < now() - poll_interval_secs * interval '1 second')",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query filesystem providers to sync")?;
  hydrate(rows).await
}

/// The provider claiming the filesystem, if any: its id, name and
/// whether it is archived. Used by the node write guards and for
/// friendly claim conflict errors.
pub async fn provider_claiming(
  filesystem: &FilesystemId,
) -> mogh_error::Result<Option<(FilesystemProviderId, String, bool)>>
{
  let row = sqlx::query(
    "SELECT p.id, p.name, p.archived IS NOT NULL AS is_archived \
    FROM filesystem_provider_filesystems c \
    JOIN filesystem_providers p ON p.id = c.provider_id \
    WHERE c.filesystem = $1",
  )
  .bind(id_uuid(filesystem)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query the filesystem's provider claim")?;
  row
    .map(|row| {
      Ok((
        FilesystemProviderId::from_u128(
          row.try_get::<Uuid, _>("id")?.as_u128(),
        ),
        row.try_get("name")?,
        row.try_get("is_archived")?,
      ))
    })
    .transpose()
    .map_err(|e: sqlx::Error| {
      mogh_error::Error::from(
        mogh_error::anyhow::Error::from(e)
          .context("Failed to read the filesystem's provider claim"),
      )
    })
}

/// Upsert the claims for the provider inside the transaction,
/// removing claims for filesystems no longer listed. A claim kept
/// with an unchanged subpath / ref keeps its sync status; a
/// changed mapping resets it (so the next sync reconciles).
/// Released filesystems get their nodes' synced markers cleared
/// (they are hand-managed again). A filesystem claimed by another
/// provider (archived ones included, which keep their claims) is
/// a friendly error.
async fn replace_claims(
  tx: &mut PgTransaction<'_>,
  provider_id: Uuid,
  claims: &[FilesystemClaim],
) -> mogh_error::Result<()> {
  let keep = claims
    .iter()
    .map(|claim| id_uuid(&claim.filesystem))
    .collect::<mogh_error::Result<Vec<_>>>()?;
  let released: Vec<Uuid> = sqlx::query_scalar(
    "DELETE FROM filesystem_provider_filesystems \
    WHERE provider_id = $1 AND filesystem != ALL($2) \
    RETURNING filesystem",
  )
  .bind(provider_id)
  .bind(&keep)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to release filesystem provider claims")?;
  // A released filesystem is hand-managed again: clear its synced
  // markers so a later re-claim reconciles hand edits against git
  // instead of trusting stale oids.
  if !released.is_empty() {
    sqlx::query(
      "UPDATE nodes SET synced_oid = NULL \
      WHERE filesystem = ANY($1)",
    )
    .bind(&released)
    .execute(&mut **tx)
    .await
    .context("Failed to clear synced markers")?;
  }
  for claim in claims {
    let updated = sqlx::query(
      "INSERT INTO filesystem_provider_filesystems \
      (filesystem, provider_id, subpath, git_ref) \
      VALUES ($1, $2, $3, $4) \
      ON CONFLICT (filesystem) DO UPDATE SET \
        subpath = EXCLUDED.subpath, \
        git_ref = EXCLUDED.git_ref, \
        synced_commit = CASE \
          WHEN filesystem_provider_filesystems.subpath \
            = EXCLUDED.subpath \
          AND filesystem_provider_filesystems.git_ref \
            IS NOT DISTINCT FROM EXCLUDED.git_ref \
          THEN filesystem_provider_filesystems.synced_commit \
          ELSE NULL END, \
        last_sync = CASE \
          WHEN filesystem_provider_filesystems.subpath \
            = EXCLUDED.subpath \
          AND filesystem_provider_filesystems.git_ref \
            IS NOT DISTINCT FROM EXCLUDED.git_ref \
          THEN filesystem_provider_filesystems.last_sync \
          ELSE NULL END, \
        last_error = CASE \
          WHEN filesystem_provider_filesystems.subpath \
            = EXCLUDED.subpath \
          AND filesystem_provider_filesystems.git_ref \
            IS NOT DISTINCT FROM EXCLUDED.git_ref \
          THEN filesystem_provider_filesystems.last_error \
          ELSE NULL END \
      WHERE filesystem_provider_filesystems.provider_id \
        = EXCLUDED.provider_id",
    )
    .bind(id_uuid(&claim.filesystem)?)
    .bind(provider_id)
    .bind(&claim.subpath)
    .bind(&claim.git_ref)
    .execute(&mut **tx)
    .await
    .context("Failed to claim filesystem for provider")?
    .rows_affected();
    if updated == 0 {
      let holder: Option<(String, bool)> = sqlx::query_as(
        "SELECT p.name, p.archived IS NOT NULL \
        FROM filesystem_provider_filesystems c \
        JOIN filesystem_providers p ON p.id = c.provider_id \
        WHERE c.filesystem = $1",
      )
      .bind(id_uuid(&claim.filesystem)?)
      .fetch_optional(&mut **tx)
      .await
      .context("Failed to query filesystem claim holder")?;
      let (holder, archived) = holder
        .map(|(name, archived)| {
          (name, if archived { " (archived)" } else { "" })
        })
        .unwrap_or_else(|| (String::from("unknown"), ""));
      return Err(
        anyhow!(
          "Filesystem '{}' is already claimed by filesystem provider '{holder}'{archived}. \
          A filesystem can only be populated by one provider.",
          claim.filesystem.0,
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

pub struct CreateFilesystemProviderQuery {
  /// Caller generated, so the inline credential can be encrypted
  /// (with the id as associated data) before the insert.
  pub id: Uuid,
  pub name: String,
  pub kind: FilesystemProviderKind,
  pub endpoint: String,
  pub git_ref: Option<String>,
  pub poll_interval_secs: i64,
  pub token_path: Option<String>,
  pub encryption_key: Option<Uuid>,
  pub credential: Option<EncryptedData>,
  pub filesystems: Vec<FilesystemClaim>,
}

pub async fn create_filesystem_provider(
  body: CreateFilesystemProviderQuery,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let mut insert =
    InsertBuilder::with_id("filesystem_providers", body.id);
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    endpoint,
    git_ref,
    poll_interval_secs,
    token_path,
    encryption_key,
  });
  if let Some(credential) = body.credential {
    set_credential_envelope(&mut insert, credential);
  }
  insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create FilesystemProvider on database")?;
  replace_claims(&mut tx, body.id, &body.filesystems).await?;
  tx.commit()
    .await
    .context("Failed to commit filesystem provider create")?;
  get_filesystem_provider(
    &FilesystemProviderId::from_u128(body.id.as_u128()).0,
  )
  .await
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
  /// Drop the credential entirely (public repository).
  Clear,
}

pub struct UpdateFilesystemProviderQuery {
  pub id: FilesystemProviderId,
  pub name: Option<String>,
  pub endpoint: Option<String>,
  /// Some(None) clears the ref (back to the remote HEAD).
  pub git_ref: Option<Option<String>>,
  pub poll_interval_secs: Option<i64>,
  pub token_path: Option<String>,
  pub filesystems: Option<Vec<FilesystemClaim>>,
}

pub async fn update_filesystem_provider(
  body: UpdateFilesystemProviderQuery,
  credential: UpdateCredential,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let mut update = UpdateBuilder::new("filesystem_providers");
  set_opt_fields!(update, body: {
    name,
    endpoint,
    poll_interval_secs,
    token_path,
  });
  if let Some(git_ref) = &body.git_ref {
    update.set("git_ref", git_ref.clone());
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
  if let Some(filesystems) = &body.filesystems {
    replace_claims(&mut tx, id, filesystems).await?;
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
  let row = sqlx::query(
    "SELECT credential_key, credential_key_nonce, \
    credential_data, credential_data_nonce \
    FROM filesystem_providers WHERE id = $1",
  )
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query filesystem provider credential")?
  .context("No filesystem provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  Ok(opt_envelope(&row, "credential")?)
}

/// Store the (encrypted) inline credential under the key, taking
/// the provider off `token_path`.
pub async fn update_filesystem_provider_credential(
  id: &FilesystemProviderId,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
) -> mogh_error::Result<FilesystemProviderRecord> {
  set_provider_credential(
    pool(),
    id_uuid(id)?,
    encryption_key,
    credential,
  )
  .await?;
  get_filesystem_provider(&id.0).await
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

/// Record the outcome of a fetch attempt: `last_fetch` is bumped
/// on success AND failure (it drives the poll due-check, so a
/// failing remote retries at the poll interval, not every tick);
/// `last_error` carries the fetch-level error, or clears.
pub async fn update_fetch_status(
  id: &FilesystemProviderId,
  error: Option<&str>,
) -> mogh_error::Result<()> {
  match error {
    None => sqlx::query(
      "UPDATE filesystem_providers \
      SET last_fetch = now(), last_error = NULL WHERE id = $1",
    )
    .bind(id_uuid(id)?),
    Some(error) => sqlx::query(
      "UPDATE filesystem_providers \
      SET last_fetch = now(), last_error = $2 WHERE id = $1",
    )
    .bind(id_uuid(id)?)
    .bind(error),
  }
  .execute(pool())
  .await
  .context("Failed to update filesystem provider fetch status")?;
  Ok(())
}

/// Record the outcome of one claim's sync: the synced commit on
/// success, or the claim-level error (keeping the last synced
/// commit, so an intermittent failure does not force a full
/// reconcile).
pub async fn update_claim_status(
  filesystem: &FilesystemId,
  outcome: Result<&str, &str>,
) -> mogh_error::Result<()> {
  match outcome {
    Ok(commit) => sqlx::query(
      "UPDATE filesystem_provider_filesystems \
      SET synced_commit = $2, last_sync = now(), last_error = NULL \
      WHERE filesystem = $1",
    )
    .bind(id_uuid(filesystem)?)
    .bind(commit),
    Err(error) => sqlx::query(
      "UPDATE filesystem_provider_filesystems \
      SET last_error = $2 WHERE filesystem = $1",
    )
    .bind(id_uuid(filesystem)?)
    .bind(error),
  }
  .execute(pool())
  .await
  .context("Failed to update filesystem provider claim status")?;
  Ok(())
}

/// Filesystem providers whose inline credential is encrypted with
/// the key.
pub async fn list_filesystem_providers_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let rows = sqlx::query(
    "SELECT * FROM filesystem_providers \
    WHERE encryption_key = $1 ORDER BY name ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context(
    "Failed to query filesystem providers by encryption key",
  )?;
  hydrate(rows).await
}

/// Archive-before-delete: an already archived filesystem provider
/// is deleted for real (releasing its claims and clearing the
/// synced markers, so the filesystems become ordinary writable
/// filesystems), an active one is archived — which stops syncing
/// but KEEPS the claims, since they carry the per-claim config.
pub async fn delete_filesystem_provider(
  id: String,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let id = parse_id::<FilesystemProviderId>(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  release_synced_markers(&mut tx, &[id]).await?;
  let purged = sqlx::query(
    "DELETE FROM filesystem_providers \
    WHERE id = $1 AND archived IS NOT NULL RETURNING *",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to delete filesystem provider")?;
  if let Some(row) = purged {
    let record = filesystem_provider_record(&row, Vec::new())?;
    tx.commit()
      .await
      .context("Failed to commit filesystem provider delete")?;
    return Ok(record);
  }
  sqlx::query(
    "UPDATE filesystem_providers SET archived = now() \
    WHERE id = $1 RETURNING id",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to archive filesystem provider")?
  .context("No FilesystemProvider matching given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  tx.commit()
    .await
    .context("Failed to commit filesystem provider archive")?;
  get_filesystem_provider(
    &FilesystemProviderId::from_u128(id.as_u128()).0,
  )
  .await
}

/// Clear the synced markers on the nodes of filesystems claimed
/// by providers about to be purged, but only for those that ARE
/// archived (an active provider in the batch is only archived,
/// keeping its claims). Purging releases the filesystems back to
/// ordinary hand-managed ones.
async fn release_synced_markers(
  tx: &mut PgTransaction<'_>,
  provider_ids: &[Uuid],
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE nodes SET synced_oid = NULL WHERE filesystem IN ( \
      SELECT c.filesystem FROM filesystem_provider_filesystems c \
      JOIN filesystem_providers p ON p.id = c.provider_id \
      WHERE c.provider_id = ANY($1) AND p.archived IS NOT NULL)",
  )
  .bind(provider_ids)
  .execute(&mut **tx)
  .await
  .context("Failed to clear synced markers")?;
  Ok(())
}

/// Batch [delete_filesystem_provider]: archived ids are deleted
/// for real (releasing their claims), active ids are archived
/// (keeping theirs), in one transaction.
pub async fn batch_delete_filesystem_providers(
  ids: Vec<FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemProviderRecord>> {
  let uuids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  release_synced_markers(&mut tx, &uuids).await?;
  let mut deleted = sqlx::query(
    "DELETE FROM filesystem_providers \
    WHERE id = ANY($1) AND archived IS NOT NULL RETURNING *",
  )
  .bind(&uuids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to delete filesystem providers")?
  .iter()
  .map(|row| filesystem_provider_record(row, Vec::new()))
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let archived = sqlx::query(
    "UPDATE filesystem_providers SET archived = now() \
    WHERE id = ANY($1) AND archived IS NULL RETURNING id",
  )
  .bind(&uuids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to archive filesystem providers")?
  .iter()
  .map(|row| row.try_get::<Uuid, _>("id"))
  .collect::<Result<Vec<_>, _>>()
  .context("Failed to read archived filesystem provider ids")?;
  tx.commit()
    .await
    .context("Failed to commit filesystem provider deletes")?;
  for id in archived {
    deleted.push(
      get_filesystem_provider(
        &FilesystemProviderId::from_u128(id.as_u128()).0,
      )
      .await?,
    );
  }
  Ok(deleted)
}

/// Restore an archived filesystem provider, resuming its syncs
/// (the claims were kept through the archive), renaming with a
/// ` (restored)` suffix if an active provider took the name.
pub async fn restore_filesystem_provider(
  id: FilesystemProviderId,
) -> mogh_error::Result<FilesystemProviderRecord> {
  let uuid = id_uuid(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let (name, archived): (String, bool) = sqlx::query_as(
    "SELECT name, archived IS NOT NULL FROM filesystem_providers \
    WHERE id = $1 FOR UPDATE",
  )
  .bind(uuid)
  .fetch_optional(&mut *tx)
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
  let mut free = None;
  for candidate in restored_name_candidates(&name) {
    let taken: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM filesystem_providers \
      WHERE name = $1 AND archived IS NULL)",
    )
    .bind(&candidate)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to check restored filesystem provider name")?;
    if !taken {
      free = Some(candidate);
      break;
    }
  }
  let free = free.ok_or_else(|| restored_names_exhausted(&name))?;
  sqlx::query(
    "UPDATE filesystem_providers SET archived = NULL, name = $2 \
    WHERE id = $1",
  )
  .bind(uuid)
  .bind(&free)
  .execute(&mut *tx)
  .await
  .context("Failed to restore filesystem provider")?;
  tx.commit()
    .await
    .context("Failed to commit filesystem provider restore")?;
  get_filesystem_provider(&id.0).await
}
