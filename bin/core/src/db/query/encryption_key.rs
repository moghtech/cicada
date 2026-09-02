use cicada_client::{
  api::write::UpdateEncryptionKey,
  entities::{
    checkpoint::{CheckpointListItem, CheckpointRecord},
    encryption_key::{
      EncryptionKeyId, EncryptionKeyKind, EncryptionKeyRecord,
      EncryptionKeySortBy,
    },
    filesystem::FilesystemRecord,
    key_provider::KeyProviderId,
    node::{NodeListItem, NodeRecord},
    secret::{SecretListItem, SecretRecord},
    secret_provider::SecretProviderRecord,
  },
};
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::sql::{
  id_uuid, ids_uuid, parse_id, restored_name_candidates,
  restored_names_exhausted,
};
use crate::db::{
  pool,
  row::{
    CHECKPOINT_LIST_COLS, NODE_LIST_COLS, SECRET_LIST_COLS,
    checkpoint_list_item, checkpoint_record, encryption_key_record,
    filesystem_record, node_list_item, node_record, secret_list_item,
    secret_provider_record, secret_record,
  },
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for EncryptionKeySortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      EncryptionKeySortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: false,
      },
      EncryptionKeySortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      EncryptionKeySortBy::Kind => SortKeys {
        keys: &["kind"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      EncryptionKeySortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// Active encryption keys, optionally only those on a key
/// provider.
pub async fn list_all_encryption_keys(
  terms: &[String],
  page: Page,
  sort: Sort<EncryptionKeySortBy>,
  provider: Option<&KeyProviderId>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM encryption_keys \
      WHERE archived IS NULL \
        AND ($3::uuid IS NULL OR provider = $3){terms_sql} \
      ORDER BY {order} \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(provider.map(id_uuid).transpose()?),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for EncryptionKeys")?
  .iter()
  .map(encryption_key_record)
  .collect()
}

pub async fn list_archived_encryption_keys(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM encryption_keys \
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
  .context("Failed to query for archived EncryptionKeys")?
  .iter()
  .map(encryption_key_record)
  .collect()
}

/// Active encryption key count.
pub async fn count_encryption_keys() -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM encryption_keys WHERE archived IS NULL",
    )
    .fetch_one(pool())
    .await
    .context("Failed to count encryption keys")?,
  )
}

/// Whether anything references the key: filesystems /
/// environments using it as their default key, nodes / secrets /
/// checkpoints (including archived ones) pointing at it, or
/// secret / filesystem / key providers holding an inline
/// credential encrypted with it (key providers: as their
/// bootstrap key).
pub async fn encryption_key_in_use(
  id: &EncryptionKeyId,
) -> mogh_error::Result<bool> {
  sqlx::query_scalar(
    "SELECT EXISTS(SELECT 1 FROM filesystems WHERE encryption_key = $1)
      OR EXISTS(SELECT 1 FROM environments WHERE encryption_key = $1)
      OR EXISTS(SELECT 1 FROM nodes WHERE encryption_key = $1)
      OR EXISTS(SELECT 1 FROM secrets WHERE encryption_key = $1)
      OR EXISTS(SELECT 1 FROM checkpoints WHERE encryption_key = $1)
      OR EXISTS(SELECT 1 FROM secret_providers WHERE encryption_key = $1)
      OR EXISTS(SELECT 1 FROM filesystem_providers WHERE encryption_key = $1)
      OR EXISTS(SELECT 1 FROM key_providers WHERE encryption_key = $1)",
  )
  .bind(id_uuid(id)?)
  .fetch_one(pool())
  .await
  .context("Failed to query encryption key usage")
  .map_err(Into::into)
}

/// The default key for newly encrypted data when none is picked
/// explicitly: the key marked default, or the most recently
/// created active key when none is.
pub async fn default_encryption_key()
-> mogh_error::Result<EncryptionKeyRecord> {
  maybe_default_encryption_key()
    .await?
    .context("No encryption keys")
    .status_code(StatusCode::BAD_REQUEST)
}

/// [default_encryption_key], as `None` instead of an error when no
/// active keys exist at all.
pub async fn maybe_default_encryption_key()
-> mogh_error::Result<Option<EncryptionKeyRecord>> {
  sqlx::query(
    "SELECT * FROM encryption_keys WHERE archived IS NULL \
    ORDER BY is_default DESC, created_at DESC LIMIT 1",
  )
  .fetch_optional(pool())
  .await
  .context("Failed to query default encryption key")?
  .as_ref()
  .map(encryption_key_record)
  .transpose()
}

pub async fn get_encryption_key(
  encryption_key_id: &str,
) -> mogh_error::Result<EncryptionKeyRecord> {
  sqlx::query("SELECT * FROM encryption_keys WHERE id = $1")
    .bind(parse_id::<EncryptionKeyId>(encryption_key_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for encryption key")?
    .as_ref()
    .map(encryption_key_record)
    .context("No encryption key found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub struct CreateEncryptionKeyQuery {
  pub name: String,
  pub kind: EncryptionKeyKind,
  pub key: Option<String>,
  pub path: Option<String>,
  /// Remote kinds: the key provider (database CHECK: exactly the
  /// remote kinds carry one).
  pub provider: Option<uuid::Uuid>,
  pub key_id: Option<String>,
  pub verification: String,
  pub verification_encrypted: String,
  pub verification_nonce: String,
  pub default: bool,
}

pub async fn create_encryption_key(
  body: CreateEncryptionKeyQuery,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let mut insert = InsertBuilder::new("encryption_keys");
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    key,
    path,
    provider,
    key_id,
    verification,
    verification_encrypted,
    verification_nonce,
  });
  insert.set("is_default", body.default);
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // Only one key can be the default (partial unique index), so
  // creating the new default takes the flag off the current one.
  if body.default {
    clear_default_encryption_key(&mut tx, None).await?;
  }
  let encryption_key = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create EncryptionKey on database")
    .map(|row| encryption_key_record(&row))??;
  tx.commit()
    .await
    .context("Failed to commit encryption key create")?;
  Ok(encryption_key)
}

/// Take the default flag off whichever key holds it, ahead of
/// setting it on `keep` (or of just unsetting it).
async fn clear_default_encryption_key(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  keep: Option<uuid::Uuid>,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE encryption_keys SET is_default = FALSE \
    WHERE is_default AND id IS DISTINCT FROM $1",
  )
  .bind(keep)
  .execute(&mut **tx)
  .await
  .context("Failed to clear previous default encryption key")?;
  Ok(())
}

pub async fn update_encryption_key(
  body: UpdateEncryptionKey,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // Only one key can be the default (partial unique index), so
  // making this key the default takes the flag off the current one
  // first.
  if body.default == Some(true) {
    clear_default_encryption_key(&mut tx, Some(id)).await?;
  }
  let mut update = UpdateBuilder::new("encryption_keys");
  update.set_opt("is_default", body.default);
  set_opt_fields!(update, body: {
    name,
    path,
    provider => body.provider.as_ref().map(id_uuid).transpose()?,
  });
  let encryption_key = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update encryption key")?
    .as_ref()
    .map(encryption_key_record)
    .context("Failed to find encryption key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  tx.commit()
    .await
    .context("Failed to commit encryption key update")?;
  Ok(encryption_key)
}

/// Archive-before-delete: an already archived encryption key is
/// deleted for real, an active one is archived.
pub async fn delete_encryption_key(
  id: String,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let id = parse_id::<EncryptionKeyId>(&id)?;
  let purged = sqlx::query(
    "DELETE FROM encryption_keys \
    WHERE id = $1 AND archived IS NOT NULL RETURNING *",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to delete encryption key")?;
  if let Some(row) = &purged {
    return encryption_key_record(row);
  }
  // Archived keys drop the default flag, so a restored key comes
  // back non-default.
  sqlx::query(
    "UPDATE encryption_keys \
    SET archived = now(), is_default = FALSE \
    WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to archive encryption key")?
  .as_ref()
  .map(encryption_key_record)
  .context("No EncryptionKey matching given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Restore an archived encryption key, renaming with a
/// ` (restored)` suffix if an active key took the name.
pub async fn restore_encryption_key(
  id: EncryptionKeyId,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let id = id_uuid(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;

  let encryption_key = sqlx::query(
    "SELECT * FROM encryption_keys WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query encryption key")?
  .as_ref()
  .map(encryption_key_record)
  .context("No EncryptionKey matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  if encryption_key.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Encryption key is not archived"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let mut free = None;
  for name in restored_name_candidates(&encryption_key.name) {
    let taken: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM encryption_keys \
      WHERE name = $1 AND archived IS NULL)",
    )
    .bind(&name)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to check restored encryption key name")?;
    if !taken {
      free = Some(name);
      break;
    }
  }
  let name = free
    .ok_or_else(|| restored_names_exhausted(&encryption_key.name))?;

  let restored = sqlx::query(
    "UPDATE encryption_keys SET archived = NULL, name = $2 \
    WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .bind(&name)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to restore encryption key")
  .map(|row| encryption_key_record(&row))??;

  tx.commit()
    .await
    .context("Failed to commit encryption key restore")?;
  Ok(restored)
}

/// Filesystems using the key as their default encryption key.
pub async fn list_filesystems_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  sqlx::query(
    "SELECT * FROM filesystems WHERE encryption_key = $1 ORDER BY name ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query filesystems by encryption key")?
  .iter()
  .map(filesystem_record)
  .collect()
}

/// Nodes (including archived) whose data is encrypted with the key.
pub async fn list_nodes_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<NodeListItem>> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes \
    WHERE encryption_key = $1 ORDER BY filesystem, inode ASC"
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query nodes by encryption key")?
  .iter()
  .map(node_list_item)
  .collect()
}

/// Secrets (including archived) whose data is encrypted with the key.
pub async fn list_secrets_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<SecretListItem>> {
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS}, {} FROM secrets \
    WHERE encryption_key = $1 \
    ORDER BY environment_name, name ASC",
    crate::db::query::secret::environment_name_col("secrets"),
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query secrets by encryption key")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// Secret providers whose inline credential is encrypted with
/// the key.
pub async fn list_secret_providers_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<SecretProviderRecord>> {
  sqlx::query(
    "SELECT * FROM secret_providers \
    WHERE encryption_key = $1 ORDER BY name ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query secret providers by encryption key")?
  .iter()
  .map(secret_provider_record)
  .collect()
}

/// Checkpoints whose data is encrypted with the key.
pub async fn list_checkpoints_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<CheckpointListItem>> {
  query_dyn(format!(
    "SELECT {CHECKPOINT_LIST_COLS} FROM checkpoints \
    WHERE encryption_key = $1 ORDER BY created_at DESC"
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query checkpoints by encryption key")?
  .iter()
  .map(checkpoint_list_item)
  .collect()
}

/// Full node records holding data encrypted with the key,
/// for envelope key rotation.
pub async fn list_node_records_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  sqlx::query(
    "SELECT * FROM nodes \
    WHERE encryption_key = $1 AND data_key IS NOT NULL",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query node records by encryption key")?
  .iter()
  .map(node_record)
  .collect()
}

/// Full secret records holding data encrypted with the key,
/// for envelope key rotation.
pub async fn list_secret_records_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<SecretRecord>> {
  sqlx::query(
    "SELECT * FROM secrets \
    WHERE encryption_key = $1 AND data_key IS NOT NULL",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query secret records by encryption key")?
  .iter()
  .map(secret_record)
  .collect()
}

/// Full checkpoint records encrypted with the key,
/// for envelope key rotation.
pub async fn list_checkpoint_records_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<CheckpointRecord>> {
  sqlx::query("SELECT * FROM checkpoints WHERE encryption_key = $1")
    .bind(id_uuid(id)?)
    .fetch_all(pool())
    .await
    .context("Failed to query checkpoint records by encryption key")?
    .iter()
    .map(checkpoint_record)
    .collect()
}

/// Counts of rows re-pointed by [repoint_encryption_key].
pub struct RepointedCounts {
  pub filesystems: u64,
  pub environments: u64,
  pub nodes: u64,
  pub secrets: u64,
  pub secret_providers: u64,
  pub filesystem_providers: u64,
  pub key_providers: u64,
}

/// Re-points rows that reference the key without holding encrypted
/// data: all filesystems / environments (default key pointers),
/// plus nodes / secrets with no data envelope. Runs in one
/// transaction so a failure can't leave references split between
/// the two keys.
pub async fn repoint_encryption_key(
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
) -> mogh_error::Result<RepointedCounts> {
  let from = id_uuid(from)?;
  let to = id_uuid(to)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let filesystems = sqlx::query(
    "UPDATE filesystems SET encryption_key = $2 WHERE encryption_key = $1",
  )
  .bind(from)
  .bind(to)
  .execute(&mut *tx)
  .await
  .context("Failed to re-point filesystem encryption keys")?
  .rows_affected();
  let environments = sqlx::query(
    "UPDATE environments SET encryption_key = $2 WHERE encryption_key = $1",
  )
  .bind(from)
  .bind(to)
  .execute(&mut *tx)
  .await
  .context("Failed to re-point environment encryption keys")?
  .rows_affected();
  let nodes = sqlx::query(
    "UPDATE nodes SET encryption_key = $2 \
    WHERE encryption_key = $1 AND data_key IS NULL",
  )
  .bind(from)
  .bind(to)
  .execute(&mut *tx)
  .await
  .context("Failed to re-point node encryption keys")?
  .rows_affected();
  let secrets = sqlx::query(
    "UPDATE secrets SET encryption_key = $2 \
    WHERE encryption_key = $1 AND data_key IS NULL",
  )
  .bind(from)
  .bind(to)
  .execute(&mut *tx)
  .await
  .context("Failed to re-point secret encryption keys")?
  .rows_affected();
  let secret_providers = sqlx::query(
    "UPDATE secret_providers SET encryption_key = $2 \
    WHERE encryption_key = $1 AND credential_data IS NULL",
  )
  .bind(from)
  .bind(to)
  .execute(&mut *tx)
  .await
  .context("Failed to re-point secret provider encryption keys")?
  .rows_affected();
  let filesystem_providers = sqlx::query(
    "UPDATE filesystem_providers SET encryption_key = $2 \
    WHERE encryption_key = $1 AND credential_data IS NULL",
  )
  .bind(from)
  .bind(to)
  .execute(&mut *tx)
  .await
  .context("Failed to re-point filesystem provider encryption keys")?
  .rows_affected();
  let key_providers = sqlx::query(
    "UPDATE key_providers SET encryption_key = $2 \
    WHERE encryption_key = $1 AND credential_data IS NULL",
  )
  .bind(from)
  .bind(to)
  .execute(&mut *tx)
  .await
  .context("Failed to re-point key provider bootstrap keys")?
  .rows_affected();
  tx.commit()
    .await
    .context("Failed to commit encryption key re-point")?;
  Ok(RepointedCounts {
    filesystems,
    environments,
    nodes,
    secrets,
    secret_providers,
    filesystem_providers,
    key_providers,
  })
}

/// Batch [delete_encryption_key]: archived ids are deleted for
/// real, active ids are archived, in one transaction.
pub async fn batch_delete_encryption_keys(
  ids: Vec<EncryptionKeyId>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let mut deleted = sqlx::query(
    "DELETE FROM encryption_keys \
    WHERE id = ANY($1) AND archived IS NOT NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to delete encryption keys")?
  .iter()
  .map(encryption_key_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let archived = sqlx::query(
    "UPDATE encryption_keys \
    SET archived = now(), is_default = FALSE \
    WHERE id = ANY($1) AND archived IS NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to archive encryption keys")?
  .iter()
  .map(encryption_key_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  deleted.extend(archived);
  tx.commit()
    .await
    .context("Failed to commit encryption key deletes")?;
  Ok(deleted)
}
