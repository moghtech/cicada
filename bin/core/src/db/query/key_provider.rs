use cicada_client::{
  api::write::UpdateKeyProvider,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    key_provider::{
      KeyProviderId, KeyProviderKind, KeyProviderRecord,
      KeyProviderSortBy,
    },
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::sql::{
  archive_or_purge, free_restored_name, id_uuid, ids_uuid, parse_id,
};
use crate::db::{
  pool,
  row::key_provider_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for KeyProviderSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      KeyProviderSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: false,
      },
      KeyProviderSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      KeyProviderSortBy::Kind => SortKeys {
        keys: &["kind"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      KeyProviderSortBy::Endpoint => SortKeys {
        keys: &["endpoint"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      KeyProviderSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_all_key_providers(
  terms: &[String],
  page: Page,
  sort: Sort<KeyProviderSortBy>,
) -> mogh_error::Result<Vec<KeyProviderRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM key_providers \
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
  .context("Failed to query for KeyProviders")?
  .iter()
  .map(key_provider_record)
  .collect()
}

pub async fn list_archived_key_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<KeyProviderRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 3, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM key_providers \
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
  .context("Failed to query for archived KeyProviders")?
  .iter()
  .map(key_provider_record)
  .collect()
}

/// Active key provider count.
pub async fn count_key_providers() -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM key_providers WHERE archived IS NULL",
    )
    .fetch_one(pool())
    .await
    .context("Failed to count key providers")?,
  )
}

pub async fn get_key_provider(
  key_provider_id: &str,
) -> mogh_error::Result<KeyProviderRecord> {
  sqlx::query("SELECT * FROM key_providers WHERE id = $1")
    .bind(parse_id::<KeyProviderId>(key_provider_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for key provider")?
    .as_ref()
    .map(key_provider_record)
    .context("No key provider found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// Whether encryption keys live on the provider: active keys only
/// (`archived_keys = false`, gating the archive — an archived key
/// is not loaded, so it does not need its provider until restored)
/// or archived ones too (`archived_keys = true`, gating the purge,
/// which the database restricts anyway). The delete asks inside its
/// own transaction, with the provider row locked (see
/// [batch_delete_key_providers]).
async fn provider_keys_exist<'e, E>(
  executor: E,
  id: Uuid,
  archived_keys: bool,
) -> mogh_error::Result<bool>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  sqlx::query_scalar(
    "SELECT EXISTS(SELECT 1 FROM encryption_keys \
    WHERE provider = $1 AND ($2 OR archived IS NULL))",
  )
  .bind(id)
  .bind(archived_keys)
  .fetch_one(executor)
  .await
  .context("Failed to query key provider usage")
  .map_err(Into::into)
}

/// [provider_keys_exist] on the pool, for the suites.
#[cfg(test)]
pub async fn key_provider_in_use(
  id: &KeyProviderId,
  archived_keys: bool,
) -> mogh_error::Result<bool> {
  provider_keys_exist(pool(), id_uuid(id)?, archived_keys).await
}

/// The write side of the key provider archive's in-use check: an
/// encryption key created on, moved onto or restored onto the
/// provider locks its row `FOR SHARE` in the key write's own
/// transaction, and refuses one that is archived (400) or gone
/// (404). That conflicts with the `FOR UPDATE` the provider's
/// archive takes ([batch_delete_key_providers]), so an archive
/// either commits first (seen here as archived) or waits and then
/// sees the key as an active one on the provider. Without it an
/// archive checking between the key write's pre-check and its
/// commit left an active key on an archived provider (unloadable
/// after the next restart).
pub async fn lock_active_key_provider(
  tx: &mut Transaction<'_, Postgres>,
  id: Uuid,
) -> mogh_error::Result<()> {
  let (name, archived) = sqlx::query_as::<_, (String, bool)>(
    "SELECT name, archived IS NOT NULL FROM key_providers \
    WHERE id = $1 FOR SHARE",
  )
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to lock key provider")?
  .context("No key provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  if archived {
    return Err(
      anyhow!(
        "Key provider '{name}' is archived. Restore it before use."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Key providers whose inline credential is encrypted with the
/// key (as their bootstrap key).
pub async fn list_key_providers_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<KeyProviderRecord>> {
  sqlx::query(
    "SELECT * FROM key_providers \
    WHERE encryption_key = $1 ORDER BY name ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query key providers by bootstrap key")?
  .iter()
  .map(key_provider_record)
  .collect()
}

/// The first of `providers` the key's load chain passes through,
/// by name: the key's own provider, that provider's bootstrap key's
/// provider, and so on. Making the key the bootstrap key of such a
/// provider would close a loop. None when the chain ends without
/// reaching one (or `providers` is empty).
///
/// The read-only pre-check of the handlers doing work before the
/// write (re-encrypting a credential, a key-wide rotation), for a
/// 400 before anything moves; the `ensure_acyclic_key_chain`
/// trigger is the race-free guard.
pub async fn key_chain_reaches_provider(
  key: &EncryptionKeyId,
  providers: &[KeyProviderId],
) -> mogh_error::Result<Option<String>> {
  if providers.is_empty() {
    return Ok(None);
  }
  sqlx::query_scalar(
    "SELECT p.name FROM encryption_key_chain($1) c \
    JOIN key_providers p ON p.id = c.provider_id \
    WHERE p.id = ANY($2) LIMIT 1",
  )
  .bind(id_uuid(key)?)
  .bind(ids_uuid(providers)?)
  .fetch_optional(pool())
  .await
  .context("Failed to walk the encryption key's provider chain")
  .map_err(Into::into)
}

pub struct CreateKeyProviderQuery {
  /// Caller generated, so the inline credential can be encrypted
  /// (with the id as associated data) before the insert.
  pub id: Uuid,
  pub name: String,
  pub kind: KeyProviderKind,
  pub endpoint: String,
  pub auth_endpoint: Option<String>,
  pub kms_id: Option<String>,
  pub credential_id: Option<String>,
  pub token_path: Option<String>,
  pub certificate_path: Option<String>,
  pub certificate_key_path: Option<String>,
  pub encryption_key: Option<Uuid>,
  pub credential: Option<EncryptedData>,
}

pub async fn create_key_provider(
  body: CreateKeyProviderQuery,
) -> mogh_error::Result<KeyProviderRecord> {
  let mut insert = InsertBuilder::with_id("key_providers", body.id);
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    endpoint,
    auth_endpoint,
    kms_id,
    credential_id,
    token_path,
    certificate_path,
    certificate_key_path,
    encryption_key,
  });
  if let Some(credential) = body.credential {
    crate::db::sql::set_credential_envelope(&mut insert, credential);
  }
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create KeyProvider on database")
    .map(|row| key_provider_record(&row))?
}

/// How an update changes the provider's credential source.
pub enum UpdateCredential {
  /// Leave the credential columns untouched.
  Keep,
  /// Store the encrypted inline credential under the bootstrap
  /// key, clearing the credential file path columns. The last
  /// field is the wrapped credential DEK of the stored envelope
  /// the new credential keeps parts of: set, the credential lands
  /// only while the row still holds that envelope (else 409), so
  /// an update committed since it was read is never silently
  /// reverted (see [update_key_provider_credential_if]).
  Inline(EncryptionKeyId, EncryptedData, Option<String>),
  /// Switch back to credential files, clearing any stored inline
  /// credential (the update body carries the new paths).
  Clear,
}

/// The optional columns an update clears: the request fields sent
/// as an empty string (an absent field leaves its column
/// unchanged). A cleared field must be None on the update body.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClearFields {
  pub credential_id: bool,
  pub token_path: bool,
  pub certificate_path: bool,
  pub certificate_key_path: bool,
}

/// Apply an update in one transaction. `check` vets the updated
/// row before the commit, under the row lock the update holds, so
/// it also sees what concurrent updates committed since the
/// caller's own read (two updates each clearing one credential
/// file pass against their own read, not together); an error
/// rolls the update back. `guard` runs before the update, on the
/// row locked (`FOR UPDATE`) for the transaction: the checks
/// comparing the request with the stored values (the endpoint
/// re-entry rule) decide on what the update then changes.
pub async fn update_key_provider(
  body: UpdateKeyProvider,
  credential: UpdateCredential,
  clears: ClearFields,
  guard: impl FnOnce(&KeyProviderRecord) -> mogh_error::Result<()>,
  check: impl FnOnce(&KeyProviderRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<KeyProviderRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let locked = sqlx::query(
    "SELECT * FROM key_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to lock key provider")?
  .as_ref()
  .map(key_provider_record)
  .context("No key provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  guard(&locked)?;
  let mut update = UpdateBuilder::new("key_providers");
  set_opt_fields!(update, body: {
    name,
    endpoint,
    auth_endpoint,
    credential_id,
    token_path,
    certificate_path,
    certificate_key_path,
  });
  for (column, clear) in [
    ("credential_id", clears.credential_id),
    ("token_path", clears.token_path),
    ("certificate_path", clears.certificate_path),
    ("certificate_key_path", clears.certificate_key_path),
  ] {
    if clear {
      update.set(column, Option::<String>::None);
    }
  }
  let mut provider = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update key provider")?
    .as_ref()
    .map(key_provider_record)
    .context("Failed to find key provider with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  match credential {
    UpdateCredential::Keep => {}
    UpdateCredential::Inline(bootstrap, credential, expected) => {
      provider = set_credential_columns(
        &mut *tx,
        id,
        &bootstrap,
        credential,
        expected.as_deref(),
      )
      .await?;
    }
    UpdateCredential::Clear => {
      provider = sqlx::query(
        "UPDATE key_providers SET encryption_key = NULL, \
        credential_key = NULL, credential_key_nonce = NULL, \
        credential_data = NULL, credential_data_nonce = NULL \
        WHERE id = $1 RETURNING *",
      )
      .bind(id)
      .fetch_one(&mut *tx)
      .await
      .context("Failed to clear key provider credential")
      .map(|row| key_provider_record(&row))??;
    }
  }
  check(&provider)?;
  tx.commit()
    .await
    .context("Failed to commit key provider update")?;
  Ok(provider)
}

/// The stored inline credential envelope, if set.
pub async fn get_key_provider_credential(
  id: &KeyProviderId,
) -> mogh_error::Result<Option<EncryptedData>> {
  Ok(get_key_provider_credential_with_key(id).await?.1)
}

/// The key the stored credential rests under with the envelope,
/// read together (see
/// [keyed_credential](crate::db::row::keyed_credential)).
pub async fn get_key_provider_credential_with_key(
  id: &KeyProviderId,
) -> mogh_error::Result<(
  Option<EncryptionKeyId>,
  Option<EncryptedData>,
)> {
  let row = sqlx::query(
    "SELECT encryption_key, credential_key, credential_key_nonce, \
    credential_data, credential_data_nonce \
    FROM key_providers WHERE id = $1",
  )
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query key provider credential")?
  .context("No key provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  Ok(crate::db::row::keyed_credential(&row)?)
}

/// Store the (encrypted) inline credential under the bootstrap
/// key, guarded on the envelope it replaces (the key rotation's
/// compare-and-swap, see `query::secret::update_secret_data_if`):
/// it lands only while the row still holds the wrapped credential
/// DEK `expected_credential_key`. Returns whether it landed.
///
/// Every credential move is guarded this way. A plain overwrite
/// would silently revert a credential update that committed since
/// the envelope was read.
pub async fn update_key_provider_credential_if(
  id: &KeyProviderId,
  bootstrap: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE key_providers SET encryption_key = $2, \
      credential_key = $3, credential_key_nonce = $4, \
      credential_data = $5, credential_data_nonce = $6 \
      WHERE id = $1 AND credential_key = $7",
    )
    .bind(id_uuid(id)?)
    .bind(id_uuid(bootstrap)?)
    .bind(credential.key)
    .bind(credential.key_nonce)
    .bind(credential.data)
    .bind(credential.data_nonce)
    .bind(expected_credential_key)
    .execute(pool())
    .await
    .context("Failed to rotate key provider credential")?
    .rows_affected()
      > 0,
  )
}

/// Store the inline credential, compare-and-swap on the stored
/// envelope's wrapped DEK when `expected` is given (409 when the
/// row holds another one).
async fn set_credential_columns<'e, E>(
  executor: E,
  id: Uuid,
  bootstrap: &EncryptionKeyId,
  credential: EncryptedData,
  expected: Option<&str>,
) -> mogh_error::Result<KeyProviderRecord>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  let Some(row) = sqlx::query(
    "UPDATE key_providers SET encryption_key = $2, \
    credential_key = $3, credential_key_nonce = $4, \
    credential_data = $5, credential_data_nonce = $6, \
    token_path = NULL, certificate_path = NULL, \
    certificate_key_path = NULL \
    WHERE id = $1 AND ($7::TEXT IS NULL OR credential_key = $7) \
    RETURNING *",
  )
  .bind(id)
  .bind(id_uuid(bootstrap)?)
  .bind(credential.key)
  .bind(credential.key_nonce)
  .bind(credential.data)
  .bind(credential.data_nonce)
  .bind(expected)
  .fetch_optional(executor)
  .await
  .context("Failed to store key provider credential")?
  else {
    return Err(if expected.is_some() {
      anyhow!("Key provider credential changed concurrently, retry")
        .status_code(StatusCode::CONFLICT)
    } else {
      anyhow!("No key provider found with given ID")
        .status_code(StatusCode::NOT_FOUND)
    });
  };
  key_provider_record(&row)
}

/// Archive-before-delete: an already archived key provider is
/// deleted for real (database-restricted while a key references
/// it), an active one is archived. The archive is refused (400)
/// while active keys live on the provider, and the purge while any
/// (archived included) do.
pub async fn delete_key_provider(
  id: String,
) -> mogh_error::Result<KeyProviderRecord> {
  batch_delete_key_providers(vec![KeyProviderId(id)])
    .await?
    .pop()
    .context("No KeyProvider matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// Batch [delete_key_provider]: archived ids are deleted for
/// real, active ids are archived, in one transaction.
///
/// The providers are locked `FOR UPDATE` (in id order) and their
/// usage checked under the lock, in the transaction that archives
/// them: a key write pinning a provider holds it `FOR SHARE` until
/// it commits ([lock_active_key_provider]), so it either lands
/// before the check (and is seen by it) or finds the provider
/// archived.
pub async fn batch_delete_key_providers(
  ids: Vec<KeyProviderId>,
) -> mogh_error::Result<Vec<KeyProviderRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let locked = sqlx::query_as::<_, (Uuid, String, bool)>(
    "SELECT id, name, archived IS NOT NULL FROM key_providers \
    WHERE id = ANY($1) ORDER BY id FOR UPDATE",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to lock key providers")?;
  for (id, name, purging) in locked {
    if provider_keys_exist(&mut *tx, id, purging).await? {
      return Err(
        anyhow!(
          "Key provider '{name}' still has {}encryption keys on it. \
          Delete them first.",
          if purging { "(archived) " } else { "" }
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  let affected = archive_or_purge(
    &mut tx,
    "key_providers",
    &ids,
    "",
    "*",
    key_provider_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit key provider deletes")?;
  Ok(affected)
}

/// Restore an archived key provider, renaming with a
/// ` (restored)` suffix if an active provider took the name.
pub async fn restore_key_provider(
  id: KeyProviderId,
) -> mogh_error::Result<KeyProviderRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin key provider restore transaction")?;
  let restored = restore_key_provider_on(&mut tx, id).await?;
  tx.commit()
    .await
    .context("Failed to commit key provider restore transaction")?;
  Ok(restored)
}

/// [restore_key_provider] on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived and its
/// credential's bootstrap key to be active (409 otherwise, see
/// [ensure_key_active](super::encryption_key::ensure_key_active)),
/// renamed if an active row took its name, and un-archived —
/// nothing commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_key_provider_on(
  tx: &mut Transaction<'_, Postgres>,
  id: KeyProviderId,
) -> mogh_error::Result<KeyProviderRecord> {
  let id = id_uuid(&id)?;
  let provider = sqlx::query(
    "SELECT * FROM key_providers WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query key provider")?
  .as_ref()
  .map(key_provider_record)
  .context("No KeyProvider matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  if provider.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Key provider is not archived"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  // The bootstrap key its credential is encrypted under may have
  // been archived after it (409 until restored).
  super::encryption_key::ensure_key_active(
    tx,
    provider.encryption_key.as_ref(),
  )
  .await?;

  let name = free_restored_name(
    tx,
    "key_providers",
    "",
    |query| query,
    &provider.name,
  )
  .await?;

  let restored = sqlx::query(
    "UPDATE key_providers SET archived = NULL, name = $2 \
    WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .bind(&name)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore key provider")
  .map(|row| key_provider_record(&row))??;
  Ok(restored)
}
