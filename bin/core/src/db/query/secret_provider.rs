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
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::credential::ProviderTable;
use crate::db::sql::{
  archive_or_purge, i64_field, id_uuid, ids_uuid, parse_id,
};
use crate::db::{
  pool,
  row::secret_provider_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, set_fields, set_opt_fields,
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
  ProviderTable::Secret
    .list_active(terms, page, sort, secret_provider_record)
    .await
}

pub async fn list_archived_secret_providers(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<SecretProviderRecord>> {
  ProviderTable::Secret
    .list_archived(terms, page, secret_provider_record)
    .await
}

/// Active secret provider count.
pub async fn count_secret_providers() -> mogh_error::Result<i64> {
  ProviderTable::Secret.count_active().await
}

pub async fn get_secret_provider(
  secret_provider_id: &str,
) -> mogh_error::Result<SecretProviderRecord> {
  ProviderTable::Secret
    .get(
      parse_id::<SecretProviderId>(secret_provider_id)?,
      secret_provider_record,
    )
    .await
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
  /// The Vault settings, validated (None for other kinds).
  pub namespace: Option<String>,
  pub kv_mount: Option<String>,
  pub auth_mount: Option<String>,
  /// Vault: the JWT login's role (with `jwt_path`).
  pub role: Option<String>,
  /// Barbican: the federated login (with `jwt_path`).
  pub federation_idp: Option<String>,
  pub federation_protocol: Option<String>,
  pub project_id: Option<String>,
  pub token_path: Option<String>,
  /// The workload identity token file (no credential then).
  pub jwt_path: Option<String>,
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
    namespace,
    kv_mount,
    auth_mount,
    role,
    federation_idp,
    federation_protocol,
    project_id,
    token_path,
    jwt_path,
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
  /// clearing any stored inline credential and the workload
  /// identity.
  File,
  /// Switch to the workload identity carried by the update body
  /// (`jwt_path`), clearing any stored inline credential and
  /// `token_path`.
  Jwt,
}

/// The optional columns an update clears: the request fields sent
/// as an empty string (an absent field leaves its column
/// unchanged). A cleared field must be None on the update body.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClearFields {
  pub credential_id: bool,
  pub jwt_path: bool,
}

/// Apply the update in one transaction. `guard` runs first, on the
/// provider row locked (`FOR UPDATE`) for the transaction: checks
/// comparing the request with the stored values (the endpoint
/// re-entry rule) decide on what the update then changes, not on an
/// earlier read a concurrent update may have outdated.
pub async fn update_secret_provider(
  body: UpdateSecretProvider,
  credential: UpdateCredential,
  clears: ClearFields,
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
  // A source switch nulls the other source's columns in this same
  // statement, so the exclusivity CHECK never sees a row holding
  // both (see the key provider update).
  let mut set_columns: Vec<&str> = Vec::new();
  if body.token_path.is_some() {
    set_columns.push("token_path");
  }
  if body.jwt_path.is_some() {
    set_columns.push("jwt_path");
  }
  set_opt_fields!(update, body: {
    name,
    endpoint,
    auth_endpoint,
    credential_id,
    token_path,
    jwt_path,
    cache_ttl_secs => body
      .cache_ttl_secs
      .map(|ttl| i64_field(ttl, "cache_ttl_secs"))
      .transpose()?,
  });
  for (column, clear) in [
    ("credential_id", clears.credential_id),
    ("jwt_path", clears.jwt_path),
  ] {
    if clear {
      update.set(column, Option::<String>::None);
      set_columns.push(column);
    }
  }
  let switched_off: &[&str] = match &credential {
    UpdateCredential::Jwt => &["token_path"],
    UpdateCredential::File => &["jwt_path"],
    UpdateCredential::Keep | UpdateCredential::Inline(..) => &[],
  };
  for column in switched_off {
    if !set_columns.contains(column) {
      update.set(column, Option::<String>::None);
    }
  }
  if matches!(
    credential,
    UpdateCredential::Jwt | UpdateCredential::File
  ) {
    super::key_provider::clear_envelope_columns(&mut update);
  }
  // The Vault settings and the login settings, as the request
  // sends them (the handler validated them): "" clears one, absent
  // leaves it.
  for (column, value) in [
    ("namespace", body.namespace),
    ("kv_mount", body.kv_mount),
    ("auth_mount", body.auth_mount),
    ("role", body.role),
    ("federation_idp", body.federation_idp),
    ("federation_protocol", body.federation_protocol),
    ("project_id", body.project_id),
  ] {
    if let Some(value) = value {
      update.set(column, (!value.is_empty()).then_some(value));
    }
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
    // Switched to the file or to the workload identity in the
    // update statement itself (see `switched_off`).
    UpdateCredential::File | UpdateCredential::Jwt => {}
  }
  tx.commit()
    .await
    .context("Failed to commit secret provider update")?;
  Ok(provider)
}

/// The stored inline credential envelope, if set. Test fixtures
/// only: the credential is read with the key it rests under
/// ([provider_credential](crate::encryption::provider_credential)).
#[cfg(test)]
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
  super::credential::credential_with_key(
    ProviderTable::Secret,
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
pub async fn update_secret_provider_credential_if(
  id: &SecretProviderId,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  super::credential::store_credential_if(
    ProviderTable::Secret,
    id_uuid(id)?,
    encryption_key,
    credential,
    expected_credential_key,
  )
  .await
}

/// Stores the inline credential (replacing a token file), see
/// [ProviderTable::store_credential].
async fn set_credential_columns<'e, E>(
  executor: E,
  id: Uuid,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
) -> mogh_error::Result<SecretProviderRecord>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  let row = ProviderTable::Secret
    .store_credential(
      executor,
      id,
      encryption_key,
      credential,
      ", token_path = NULL, jwt_path = NULL",
      None,
    )
    .await?;
  secret_provider_record(&row)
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
  secret_provider_record(
    &super::credential::restore_provider_on(
      tx,
      ProviderTable::Secret,
      id_uuid(&id)?,
    )
    .await?,
  )
}
