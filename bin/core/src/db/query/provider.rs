use cicada_client::{
  api::write::UpdateProvider,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    provider::{
      ProviderId, ProviderKind, ProviderRecord, ProviderResource,
      ProviderSortBy,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::credential::ProviderTable;
use crate::db::sql::{
  Purge, archive_or_purge, bind_terms, i64_field, id_uuid, ids_uuid,
  parse_id, query_dyn, terms_clause,
};
use crate::db::{
  config::{Config as _, ConfigPatch, ProviderConfig},
  pool,
  row::{PROVIDER_RECORD_COLS, provider_record},
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, set_credential_envelope, set_fields,
    set_opt_fields,
  },
};

/// The longest `poll_interval_secs` (100 years), keeping the
/// poller's `now() - poll_interval_secs * interval '1 second'` in
/// the timestamp range (the `providers_poll_interval_range`
/// CHECK).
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

impl SortWhitelist for ProviderSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      ProviderSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: false,
      },
      ProviderSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      ProviderSortBy::Kind => SortKeys {
        keys: &["kind"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      ProviderSortBy::Endpoint => SortKeys {
        keys: &["endpoint"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: false,
      },
      ProviderSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// What a provider listing is narrowed to: a kind, or the kinds
/// serving a resource type (both: the kind must serve it).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProviderFilter {
  pub kind: Option<ProviderKind>,
  pub serves: Option<ProviderResource>,
}

impl ProviderFilter {
  /// The kinds the listing is narrowed to, None for every kind.
  fn kinds(self) -> Option<Vec<String>> {
    match (self.kind, self.serves) {
      (None, None) => None,
      (Some(kind), None) => Some(vec![kind.as_ref().to_string()]),
      (kind, Some(serves)) => Some(
        ProviderKind::serving(serves)
          .into_iter()
          .filter(|k| kind.is_none_or(|kind| kind == *k))
          .map(|k| k.as_ref().to_string())
          .collect(),
      ),
    }
  }
}

/// A page of the active providers matching every term (and the
/// filter), in `sort`'s order, only those of `ids` (None for every
/// provider: the listing of a client seeing them all).
pub async fn list_all_providers(
  terms: &[String],
  page: Page,
  sort: Sort<ProviderSortBy>,
  filter: ProviderFilter,
  ids: Option<&[ProviderId]>,
) -> mogh_error::Result<Vec<ProviderRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 5, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {PROVIDER_RECORD_COLS} FROM providers \
      WHERE archived IS NULL \
        AND ($3::text[] IS NULL OR kind = ANY($3)) \
        AND ($4::uuid[] IS NULL OR id = ANY($4)){terms_sql} \
      ORDER BY {order} \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(filter.kinds())
    .bind(ids.map(ids_uuid).transpose()?),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for Providers")?
  .iter()
  .map(provider_record)
  .collect()
}

/// Archived providers, only those of `ids` (None for every
/// provider).
pub async fn list_archived_providers(
  terms: &[String],
  page: Page,
  ids: Option<&[ProviderId]>,
) -> mogh_error::Result<Vec<ProviderRecord>> {
  ProviderTable::Provider
    .list_archived(
      terms,
      page,
      ids.map(ids_uuid).transpose()?,
      provider_record,
    )
    .await
}

/// Active provider count, of `ids` only (None for every
/// provider): a client counts what its listing shows it.
pub async fn count_providers(
  ids: Option<&[ProviderId]>,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM providers WHERE archived IS NULL
       AND ($1::uuid[] IS NULL OR id = ANY($1))",
    )
    .bind(ids.map(ids_uuid).transpose()?)
    .fetch_one(pool())
    .await
    .context("Failed to count providers")?,
  )
}

pub async fn get_provider(
  provider_id: &str,
) -> mogh_error::Result<ProviderRecord> {
  ProviderTable::Provider
    .get(parse_id::<ProviderId>(provider_id)?, provider_record)
    .await
}

/// The kind of each provider among `ids` (archived ones included),
/// by id, in one query: an unknown id is absent.
pub async fn kinds_of(
  ids: &[Uuid],
) -> mogh_error::Result<Vec<(Uuid, ProviderKind)>> {
  sqlx::query_as::<_, (Uuid, String)>(
    "SELECT id, kind FROM providers WHERE id = ANY($1)",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to query the kinds of providers")?
  .into_iter()
  .map(|(id, kind)| {
    kind
      .parse::<ProviderKind>()
      .map(|kind| (id, kind))
      .with_context(|| {
        format!("Invalid ProviderKind in database: {kind}")
      })
      .map_err(Into::into)
  })
  .collect()
}

/// Whether encryption keys live on the provider: active keys only
/// (`archived_keys = false`, gating the archive — an archived key
/// is not loaded, so it does not need its provider until restored)
/// or archived ones too (`archived_keys = true`, gating the purge,
/// which the database restricts anyway). The delete asks inside its
/// own transaction, with the provider row locked (see
/// [batch_delete_providers_with]).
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
  .context("Failed to query provider key usage")
  .map_err(Into::into)
}

/// The encryption keys living on the provider, archived ones
/// included: whose custody a change of its connection needs (see
/// [update_provider]).
async fn provider_key_ids<'e, E>(
  executor: E,
  id: Uuid,
) -> mogh_error::Result<Vec<EncryptionKeyId>>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  Ok(
    sqlx::query_scalar::<_, Uuid>(
      "SELECT id FROM encryption_keys WHERE provider = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(executor)
    .await
    .context("Failed to query provider key usage")?
    .into_iter()
    .map(|id| EncryptionKeyId::from_u128(id.as_u128()))
    .collect(),
  )
}

/// [provider_key_ids] on the pool: the early read of
/// UpdateProvider's custody gate (decided again on the locked row,
/// see [update_provider]).
pub async fn provider_keys(
  id: &ProviderId,
) -> mogh_error::Result<Vec<EncryptionKeyId>> {
  provider_key_ids(pool(), id_uuid(id)?).await
}

/// [provider_keys_exist] on the pool: the fixture for tests.
#[cfg(test)]
pub async fn provider_in_use(
  id: &ProviderId,
  archived_keys: bool,
) -> mogh_error::Result<bool> {
  provider_keys_exist(pool(), id_uuid(id)?, archived_keys).await
}

/// The write side of the provider archive's in-use check: an
/// encryption key created on, moved onto or restored onto the
/// provider locks its row `FOR SHARE` in the key write's own
/// transaction, and refuses one that is archived (400) or gone
/// (404). That conflicts with the `FOR UPDATE` the provider's
/// archive takes ([batch_delete_providers_with]), so an archive
/// either commits first (seen here as archived) or waits and then
/// sees the key as an active one on the provider. Without it an
/// archive checking between the key write's pre-check and its
/// commit left an active key on an archived provider (unloadable
/// after the next restart).
pub async fn lock_active_provider(
  tx: &mut Transaction<'_, Postgres>,
  id: Uuid,
) -> mogh_error::Result<()> {
  let (name, archived) = sqlx::query_as::<_, (String, bool)>(
    "SELECT name, archived IS NOT NULL FROM providers \
    WHERE id = $1 FOR SHARE",
  )
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to lock provider")?
  .context("No provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  if archived {
    return Err(
      anyhow!(
        "Provider '{name}' is archived. Restore it before use."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Providers whose inline credential is encrypted with the key
/// (as their bootstrap key).
pub async fn list_providers_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<ProviderRecord>> {
  query_dyn(format!(
    "SELECT {PROVIDER_RECORD_COLS} FROM providers \
    WHERE encryption_key = $1 ORDER BY name ASC"
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query providers by bootstrap key")?
  .iter()
  .map(provider_record)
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
  providers: &[ProviderId],
) -> mogh_error::Result<Option<String>> {
  if providers.is_empty() {
    return Ok(None);
  }
  sqlx::query_scalar(
    "SELECT p.name FROM encryption_key_chain($1) c \
    JOIN providers p ON p.id = c.provider_id \
    WHERE p.id = ANY($2) LIMIT 1",
  )
  .bind(id_uuid(key)?)
  .bind(ids_uuid(providers)?)
  .fetch_optional(pool())
  .await
  .context("Failed to walk the encryption key's provider chain")
  .map_err(Into::into)
}

/// The active providers serving filesystems that are due for an
/// automatic sync: a nonzero poll interval that has elapsed since
/// the last sync (or no sync yet).
pub async fn list_providers_to_sync()
-> mogh_error::Result<Vec<ProviderRecord>> {
  let kinds = ProviderKind::serving(ProviderResource::Filesystems)
    .into_iter()
    .map(|kind| kind.as_ref().to_string())
    .collect::<Vec<_>>();
  query_dyn(format!(
    "SELECT {PROVIDER_RECORD_COLS} FROM providers \
    WHERE archived IS NULL AND kind = ANY($1) \
      AND poll_interval_secs > 0 \
      AND (last_sync IS NULL \
        OR last_sync < now() - poll_interval_secs * interval '1 second')"
  ))
  .bind(kinds)
  .fetch_all(pool())
  .await
  .context("Failed to query providers to sync")?
  .iter()
  .map(provider_record)
  .collect()
}

/// Stamp the provider's last sync time, which schedules the next
/// automatic sync. Bumped on success AND failure (so a failing
/// remote retries at the poll interval, not every tick);
/// per-filesystem outcomes land on the sources.
pub async fn mark_synced(id: &ProviderId) -> mogh_error::Result<()> {
  sqlx::query("UPDATE providers SET last_sync = now() WHERE id = $1")
    .bind(id_uuid(id)?)
    .execute(pool())
    .await
    .context("Failed to update provider sync time")?;
  Ok(())
}

pub struct CreateProviderQuery {
  /// Caller generated, so the inline credential can be encrypted
  /// (with the id as associated data) before the insert.
  pub id: Uuid,
  pub name: String,
  pub kind: ProviderKind,
  pub endpoint: String,
  pub auth_endpoint: Option<String>,
  pub kms_id: Option<String>,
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
  pub certificate_path: Option<String>,
  pub certificate_key_path: Option<String>,
  /// The workload identity token file (no credential then).
  pub jwt_path: Option<String>,
  pub encryption_key: Option<Uuid>,
  pub credential: Option<EncryptedData>,
  pub cache_ttl_secs: i64,
  pub poll_interval_secs: i64,
}

pub async fn create_provider(
  body: CreateProviderQuery,
) -> mogh_error::Result<ProviderRecord> {
  // The settings held in the `config` column. Serializing them
  // checks each against the kind (the handlers refuse a setting its
  // kind does not accept first, with a message of their own).
  let config = ProviderConfig {
    auth_endpoint: body.auth_endpoint,
    kms_id: body.kms_id,
    credential_id: body.credential_id,
    namespace: body.namespace,
    kv_mount: body.kv_mount,
    auth_mount: body.auth_mount,
    role: body.role,
    federation_idp: body.federation_idp,
    federation_protocol: body.federation_protocol,
    project_id: body.project_id,
    cache_ttl_secs: u64::try_from(body.cache_ttl_secs)
      .map_err(|_| {
        anyhow!(
          "Invalid 'cache_ttl_secs' {}: not negative",
          body.cache_ttl_secs
        )
      })
      .status_code(StatusCode::BAD_REQUEST)?,
  }
  .to_json(body.kind)?;
  let mut insert = InsertBuilder::with_id("providers", body.id);
  insert.returning(String::from(PROVIDER_RECORD_COLS));
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    endpoint,
    config => config,
    token_path,
    certificate_path,
    certificate_key_path,
    jwt_path,
    encryption_key,
    poll_interval_secs,
  });
  if let Some(credential) = body.credential {
    set_credential_envelope(&mut insert, credential);
  }
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Provider on database")
    .map(|row| provider_record(&row))?
}

/// How an update changes the provider's credential source.
pub enum UpdateCredential {
  /// Leave the credential columns untouched.
  Keep,
  /// Store the encrypted inline credential under the bootstrap
  /// key, clearing the credential file paths and the workload
  /// identity, in the update statement itself. The last field is
  /// the wrapped credential DEK of the stored envelope the new
  /// credential keeps parts of: set, the update lands only while
  /// the row still holds that envelope (else 409), so an update
  /// committed since it was read is never silently reverted (see
  /// [update_provider_credential_if]).
  Inline(EncryptionKeyId, EncryptedData, Option<String>),
  /// Switch back to credential files, clearing any stored inline
  /// credential and the workload identity (the update body carries
  /// the new paths).
  Clear,
  /// Switch to the workload identity carried by the update body
  /// (`jwt_path`), clearing any stored inline credential and the
  /// credential file paths.
  Jwt,
  /// Drop the credential entirely (a git host serving public
  /// repositories): the inline credential, the credential files
  /// and the workload identity.
  Drop,
}

/// The optional fields an update clears (columns, and settings of
/// the `config`): the request fields sent as an empty string (an
/// absent field leaves the stored value unchanged). A cleared field
/// must be None on the update body.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClearFields {
  pub auth_endpoint: bool,
  pub credential_id: bool,
  pub token_path: bool,
  pub certificate_path: bool,
  pub certificate_key_path: bool,
  pub jwt_path: bool,
}

/// Apply an update in one transaction. `check` vets the updated
/// row before the commit, under the row lock the update holds, so
/// it also sees what concurrent updates committed since the
/// caller's own read (two updates each clearing one credential
/// file pass against their own read, not together); an error
/// rolls the update back. `guard` runs before the update, on the
/// row locked (`FOR UPDATE`) for the transaction: the checks
/// comparing the request with the stored values (the endpoint
/// re-entry rule) decide on what the update then changes. It is
/// also told whether encryption keys (active or archived) live on
/// the provider, read once the lock is held: a key created on,
/// moved onto or restored onto the provider holds the row `FOR
/// SHARE` until it commits ([lock_active_provider]), so none joins
/// unseen.
pub async fn update_provider(
  body: UpdateProvider,
  credential: UpdateCredential,
  clears: ClearFields,
  guard: impl FnOnce(
    &ProviderRecord,
    &[EncryptionKeyId],
  ) -> mogh_error::Result<()>,
  check: impl FnOnce(&ProviderRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<ProviderRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let locked =
    query_dyn(format!(
      "SELECT {PROVIDER_RECORD_COLS} FROM providers WHERE id = $1 FOR UPDATE"
    ))
      .bind(id)
      .fetch_optional(&mut *tx)
      .await
      .context("Failed to lock provider")?
      .as_ref()
      .map(provider_record)
      .context("No provider found with given ID")
      .status_code(StatusCode::NOT_FOUND)??;
  let keys = provider_key_ids(&mut *tx, id).await?;
  guard(&locked, &keys)?;
  let mut update = UpdateBuilder::new("providers");
  update.returning(String::from(PROVIDER_RECORD_COLS));
  // The path columns the body or the clears set: a source switch
  // below nulls the rest of the other sources' columns in this
  // same statement, so the exclusivity CHECKs never see a row
  // holding both (Postgres checks per statement).
  let mut set_columns: Vec<&str> = Vec::new();
  for (column, set) in [
    ("token_path", body.token_path.is_some()),
    ("certificate_path", body.certificate_path.is_some()),
    ("certificate_key_path", body.certificate_key_path.is_some()),
    ("jwt_path", body.jwt_path.is_some()),
  ] {
    if set {
      set_columns.push(column);
    }
  }
  set_opt_fields!(update, body: {
    name,
    endpoint,
    token_path,
    certificate_path,
    certificate_key_path,
    jwt_path,
    poll_interval_secs => body
      .poll_interval_secs
      .map(validate_poll_interval)
      .transpose()?,
  });
  for (column, clear) in [
    ("token_path", clears.token_path),
    ("certificate_path", clears.certificate_path),
    ("certificate_key_path", clears.certificate_key_path),
    ("jwt_path", clears.jwt_path),
  ] {
    if clear {
      update.set(column, Option::<String>::None);
      set_columns.push(column);
    }
  }
  let switched_off: &[&str] = match &credential {
    UpdateCredential::Jwt => {
      &["token_path", "certificate_path", "certificate_key_path"]
    }
    UpdateCredential::Clear => &["jwt_path"],
    UpdateCredential::Inline(..) | UpdateCredential::Drop => &[
      "token_path",
      "certificate_path",
      "certificate_key_path",
      "jwt_path",
    ],
    UpdateCredential::Keep => &[],
  };
  for column in switched_off {
    if !set_columns.contains(column) {
      update.set(column, Option::<String>::None);
    }
  }
  // The envelope moves in the same statement as the paths: an
  // inline credential stored by a statement of its own would leave
  // the first one clearing the source the provider is switched off
  // (`jwt_path: ""` next to a new credential, as the UI and
  // Terraform send it) with no credential source at all, which
  // `providers_credential_required` refuses. With the envelope the
  // credential keeps parts of, it lands only while the row still
  // holds that one: a compare-and-swap on the wrapped DEK.
  let mut expected_credential_key = None;
  match credential {
    UpdateCredential::Keep => {}
    UpdateCredential::Inline(bootstrap, credential, expected) => {
      set_envelope_columns(
        &mut update,
        id_uuid(&bootstrap)?,
        credential,
      );
      expected_credential_key = expected;
    }
    UpdateCredential::Jwt
    | UpdateCredential::Clear
    | UpdateCredential::Drop => clear_envelope_columns(&mut update),
  }
  // The settings held in the `config` column, merged into the
  // stored ones: the update changes the fields it names and keeps
  // the rest. Each one set is checked against the kind, as for a
  // create.
  let mut config = ConfigPatch::<ProviderConfig>::new(locked.kind);
  for (field, value, clear) in [
    ("auth_endpoint", body.auth_endpoint, clears.auth_endpoint),
    ("credential_id", body.credential_id, clears.credential_id),
  ] {
    if clear {
      config.clear(field)?;
    } else if let Some(value) = value {
      config.set(field, value)?;
    }
  }
  if let Some(ttl) = body.cache_ttl_secs {
    // The cap of the BIGINT column the ttl was held in.
    i64_field(ttl, "cache_ttl_secs")?;
    config.set("cache_ttl_secs", ttl)?;
  }
  // The Vault settings and the login settings, as the request
  // sends them (the handler validated them): "" clears one, absent
  // leaves it.
  for (field, value) in [
    ("namespace", body.namespace),
    ("kv_mount", body.kv_mount),
    ("auth_mount", body.auth_mount),
    ("role", body.role),
    ("federation_idp", body.federation_idp),
    ("federation_protocol", body.federation_protocol),
    ("project_id", body.project_id),
  ] {
    match value {
      Some(value) if value.is_empty() => config.clear(field)?,
      Some(value) => config.set(field, value)?,
      None => continue,
    };
  }
  update.merge_config(config);
  let cas = expected_credential_key.is_some();
  let updated = match expected_credential_key {
    Some(expected) => {
      update
        .fetch_updated_if(id, "credential_key", expected, &mut *tx)
        .await
    }
    None => update.fetch_updated(id, &mut *tx).await,
  }
  .context("Failed to update provider")?;
  let provider = match updated {
    Some(row) => provider_record(&row)?,
    // The row is locked for this transaction: only the
    // compare-and-swap misses it.
    None if cas => {
      return Err(
        anyhow!("Provider credential changed concurrently, retry")
          .status_code(StatusCode::CONFLICT),
      );
    }
    None => {
      return Err(
        anyhow!("Failed to find provider with given parameters.")
          .status_code(StatusCode::NOT_FOUND),
      );
    }
  };
  check(&provider)?;
  tx.commit()
    .await
    .context("Failed to commit provider update")?;
  Ok(provider)
}

/// Store an inline credential envelope under the bootstrap key in
/// the update statement itself.
fn set_envelope_columns(
  update: &mut UpdateBuilder,
  bootstrap: Uuid,
  credential: EncryptedData,
) {
  update
    .set("encryption_key", bootstrap)
    .set("credential_key", credential.key)
    .set("credential_key_nonce", credential.key_nonce)
    .set("credential_data", credential.data)
    .set("credential_data_nonce", credential.data_nonce);
}

/// Null the inline credential envelope in the update statement
/// itself.
pub(super) fn clear_envelope_columns(update: &mut UpdateBuilder) {
  update.set("encryption_key", Option::<Uuid>::None);
  for column in [
    "credential_key",
    "credential_key_nonce",
    "credential_data",
    "credential_data_nonce",
  ] {
    update.set(column, Option::<String>::None);
  }
}

/// The stored inline credential envelope, if set.
pub async fn get_provider_credential(
  id: &ProviderId,
) -> mogh_error::Result<Option<EncryptedData>> {
  Ok(get_provider_credential_with_key(id).await?.1)
}

/// The key the stored credential rests under with the envelope,
/// read together (see
/// [keyed_credential](crate::db::row::keyed_credential)).
pub async fn get_provider_credential_with_key(
  id: &ProviderId,
) -> mogh_error::Result<(
  Option<EncryptionKeyId>,
  Option<EncryptedData>,
)> {
  super::credential::credential_with_key(
    ProviderTable::Provider,
    id_uuid(id)?,
  )
  .await
}

/// Store the (encrypted) inline credential under the bootstrap
/// key, guarded on the envelope it replaces (the key rotation's
/// compare-and-swap, see `query::data_key::rewrap_data_key_if`):
/// it lands only while the row still holds the wrapped credential
/// DEK `expected_credential_key`. Returns whether it landed.
///
/// Every credential move is guarded this way. A plain overwrite
/// would silently revert a credential update that committed since
/// the envelope was read.
pub async fn update_provider_credential_if(
  id: &ProviderId,
  bootstrap: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  super::credential::store_credential_if(
    ProviderTable::Provider,
    id_uuid(id)?,
    bootstrap,
    credential,
    expected_credential_key,
  )
  .await
}

/// [batch_delete_providers] of one provider, the tests' shorthand
/// (the write handlers always take the batch, under the sync
/// locks): 404 when it is unknown.
#[cfg(test)]
pub async fn delete_provider(
  id: String,
) -> mogh_error::Result<ProviderRecord> {
  batch_delete_providers(vec![ProviderId(id)])
    .await?
    .deleted
    .pop()
    .context("No Provider matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// What [batch_delete_providers_with] did.
pub struct ProviderDeletes {
  /// The providers archived or purged (unknown ids are skipped).
  pub deleted: Vec<ProviderRecord>,
  /// The ids of those purged, whose repository caches go.
  pub purged: Vec<ProviderId>,
}

/// Archive-before-delete: archived ids are deleted for real
/// (database-restricted while a key references them; their mappings
/// cascade and their filesystem sources are released), active ids
/// are archived (keeping their sources and mappings), in one
/// transaction. The archive is refused (400) while active keys live
/// on a provider, and the purge while any (archived included) do.
///
/// The providers are locked `FOR UPDATE` (in id order, so batches
/// over the same providers queue up) and their key usage checked
/// under the lock, in the transaction that archives them: a key
/// write pinning a provider holds it `FOR SHARE` until it commits
/// ([lock_active_provider]), so it either lands before the check
/// (and is seen by it) or finds the provider archived. A restore
/// locks them too, so it commits before or after, never between
/// the sources' release and the purge (which would re-archive the
/// restored provider with its sources gone). Callers purging under
/// the providers' sync locks take them for every id
/// ([sync_locks](crate::filesystem_providers::sync_locks)): a
/// guess read before this decides nothing.
///
/// An archived provider is purged, skipped or refused as its
/// [Purge] says, decided on the locked row.
pub async fn batch_delete_providers_with(
  providers: Vec<(ProviderId, Purge)>,
) -> mogh_error::Result<ProviderDeletes> {
  let purges = providers
    .iter()
    .map(|(id, purge)| Ok((id_uuid(id)?, *purge)))
    .collect::<mogh_error::Result<
      std::collections::HashMap<Uuid, Purge>,
    >>()?;
  let requested = purges.keys().copied().collect::<Vec<_>>();
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let locked = sqlx::query_as::<_, (Uuid, String, bool)>(
    "SELECT id, name, archived IS NOT NULL FROM providers \
    WHERE id = ANY($1) ORDER BY id FOR UPDATE",
  )
  .bind(&requested)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to lock providers")?;
  let mut uuids = Vec::with_capacity(locked.len());
  let mut archived = Vec::new();
  for (id, name, purging) in locked {
    let purge = purges.get(&id).copied().unwrap_or(Purge::SKIPPED);
    if !purge.acts_on(purging, &format!("Provider '{name}'"))? {
      // A batch leaves it out (the client may not act on it in this
      // state): its record says why.
      crate::audit::refused_uuid_in_batch(id);
      continue;
    }
    uuids.push(id);
    if provider_keys_exist(&mut *tx, id, purging).await? {
      return Err(
        anyhow!(
          "Provider '{name}' still has {}encryption keys on it. \
          Delete them first.",
          if purging { "(archived) " } else { "" }
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if purging {
      archived.push(id);
    }
  }
  crate::db::query::filesystem_source::release_provider_sources(
    &mut tx, &archived,
  )
  .await?;
  let deleted = archive_or_purge(
    &mut tx,
    "providers",
    &uuids,
    "",
    PROVIDER_RECORD_COLS,
    provider_record,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit provider deletes")?;
  Ok(ProviderDeletes {
    deleted,
    purged: archived
      .into_iter()
      .map(|id| ProviderId::from_u128(id.as_u128()))
      .collect(),
  })
}

/// [batch_delete_providers_with] purging the archived providers:
/// the fixture for tests.
#[cfg(test)]
pub async fn batch_delete_providers(
  ids: Vec<ProviderId>,
) -> mogh_error::Result<ProviderDeletes> {
  batch_delete_providers_with(
    ids.into_iter().map(|id| (id, Purge::ALLOWED)).collect(),
  )
  .await
}

/// Restore an archived provider, renaming with a ` (restored)`
/// suffix if an active provider took the name: its mappings
/// resolve again and its filesystems sync again (both kept
/// through the archive), and archived keys on it can be restored.
pub async fn restore_provider(
  id: ProviderId,
) -> mogh_error::Result<ProviderRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin provider restore transaction")?;
  let restored = restore_provider_on(&mut tx, id).await?;
  tx.commit()
    .await
    .context("Failed to commit provider restore transaction")?;
  Ok(restored)
}

/// [restore_provider] on a caller-owned transaction: the row is
/// locked (`FOR UPDATE`), checked to be archived and its
/// credential's bootstrap key to be active (409 otherwise, see
/// [ensure_key_active](super::encryption_key::ensure_key_active)),
/// renamed if an active row took its name, and un-archived —
/// nothing commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_provider_on(
  tx: &mut Transaction<'_, Postgres>,
  id: ProviderId,
) -> mogh_error::Result<ProviderRecord> {
  provider_record(
    &super::credential::restore_provider_on(
      tx,
      ProviderTable::Provider,
      id_uuid(&id)?,
    )
    .await?,
  )
}
