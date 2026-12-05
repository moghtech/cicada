use std::collections::HashSet;

use cicada_client::{
  api::write::UpdateEncryptionKey,
  entities::{
    checkpoint::CheckpointListItem,
    encryption_key::{
      EncryptionKeyCipher, EncryptionKeyId, EncryptionKeyKind,
      EncryptionKeyRecord, EncryptionKeySortBy,
    },
    filesystem::FilesystemRecord,
    node::NodeListItem,
    provider::ProviderId,
    secret::SecretListItem,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::sql::{
  Purge, archive_or_purge, free_restored_name, id_uuid, ids_uuid,
  parse_id,
};
use crate::db::{
  pool,
  row::{
    CHECKPOINT_LIST_COLS, ENCRYPTION_KEY_RECORD_COLS, NODE_LIST_COLS,
    SECRET_LIST_COLS, checkpoint_list_item, encryption_key_record,
    filesystem_record, node_list_item, secret_list_item,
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
/// provider, and only those of `ids` (None for every key: the
/// listing of a client seeing them all).
pub async fn list_all_encryption_keys(
  terms: &[String],
  page: Page,
  sort: Sort<EncryptionKeySortBy>,
  provider: Option<&ProviderId>,
  ids: Option<&[EncryptionKeyId]>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 5, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
      WHERE archived IS NULL \
        AND ($3::uuid IS NULL OR provider = $3) \
        AND ($4::uuid[] IS NULL OR id = ANY($4)){terms_sql} \
      ORDER BY {order} \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(provider.map(id_uuid).transpose()?)
    .bind(ids.map(ids_uuid).transpose()?),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for EncryptionKeys")?
  .iter()
  .map(encryption_key_record)
  .collect()
}

/// Archived encryption keys, only those of `ids` (None for every
/// key).
pub async fn list_archived_encryption_keys(
  terms: &[String],
  page: Page,
  provider: Option<&ProviderId>,
  ids: Option<&[EncryptionKeyId]>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 5, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
      WHERE archived IS NOT NULL \
        AND ($3::uuid IS NULL OR provider = $3) \
        AND ($4::uuid[] IS NULL OR id = ANY($4)){terms_sql} \
      ORDER BY archived DESC, id \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(provider.map(id_uuid).transpose()?)
    .bind(ids.map(ids_uuid).transpose()?),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for archived EncryptionKeys")?
  .iter()
  .map(encryption_key_record)
  .collect()
}

/// Active encryption key count, of `ids` only (None for every
/// key): a client counts what its listing shows it.
pub async fn count_encryption_keys(
  ids: Option<&[EncryptionKeyId]>,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM encryption_keys WHERE archived IS NULL
       AND ($1::uuid[] IS NULL OR id = ANY($1))",
    )
    .bind(ids.map(ids_uuid).transpose()?)
    .fetch_one(pool())
    .await
    .context("Failed to count encryption keys")?,
  )
}

/// Everything that keeps a key from being archived: the *active*
/// items referencing it, one clause per table. Filesystems /
/// environments using it as their default key, nodes / secrets
/// holding data under it, checkpoints of an active node or secret
/// encrypted with it, and provider / login
/// providers holding an inline credential encrypted with it (key
/// providers: as their bootstrap key; login providers, which are
/// never archived: their client secret), and users whose TOTP
/// secret is sealed under it (users are never archived either);
/// both are the app secrets, see [app_encryption_key]. And active
/// Split keys it is a part of (holding a share under it).
///
/// Archived items do not count: they keep referencing the key
/// through its archive (an archived key is not loaded, so their
/// contents only read back once it is restored), their own
/// restore is refused while the key is archived (see
/// [ensure_keys_active]), and the key's purge stays restricted by
/// their foreign keys until they are purged.
const ENCRYPTION_KEY_IN_USE: &str = "SELECT
  EXISTS(SELECT 1 FROM filesystems
    WHERE encryption_key = $1 AND archived IS NULL)
  OR EXISTS(SELECT 1 FROM environments
    WHERE encryption_key = $1 AND archived IS NULL)
  OR EXISTS(SELECT 1 FROM nodes
    WHERE encryption_key = $1 AND archived IS NULL)
  OR EXISTS(SELECT 1 FROM secrets
    WHERE encryption_key = $1 AND archived IS NULL)
  OR EXISTS(SELECT 1 FROM checkpoints c
    WHERE c.encryption_key = $1
      AND (EXISTS(SELECT 1 FROM nodes n
             WHERE n.id = c.node_id AND n.archived IS NULL)
        OR EXISTS(SELECT 1 FROM secrets s
             WHERE s.id = c.secret_id AND s.archived IS NULL)))
  OR EXISTS(SELECT 1 FROM providers
    WHERE encryption_key = $1 AND archived IS NULL)
  OR EXISTS(SELECT 1 FROM login_providers
    WHERE encryption_key = $1)
  OR EXISTS(SELECT 1 FROM trusted_issuers
    WHERE encryption_key = $1)
  OR EXISTS(SELECT 1 FROM users
    WHERE totp_encryption_key = $1)
  OR EXISTS(SELECT 1 FROM supporter_key
    WHERE encryption_key = $1)
  OR EXISTS(SELECT 1 FROM encryption_key_parts kp
    JOIN encryption_keys s ON s.id = kp.split_key
    WHERE kp.encryption_key = $1 AND s.archived IS NULL)";

/// Whether any active item references the key, see
/// [ENCRYPTION_KEY_IN_USE]. Takes the executor: the delete asks
/// inside its own transaction (with the key row locked, see
/// [batch_delete_encryption_keys_checked]), everything else on the
/// pool.
pub async fn encryption_key_in_use<'e, E>(
  executor: E,
  id: &EncryptionKeyId,
) -> mogh_error::Result<bool>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  sqlx::query_scalar(ENCRYPTION_KEY_IN_USE)
    .bind(id_uuid(id)?)
    .fetch_one(executor)
    .await
    .context("Failed to query encryption key usage")
    .map_err(Into::into)
}

/// The restore side of [ENCRYPTION_KEY_IN_USE]: items coming back
/// from the archive must not reference an archived key, or they
/// would be active items under a key that is not loaded (their
/// data unreadable, the key archived with active references).
/// Every restore passes the keys its rows (and, for nodes and
/// secrets, their checkpoints) reference, before it writes
/// anything; any archived one is a 409 naming it.
///
/// The key rows are locked `FOR KEY SHARE` until the restore
/// commits. That conflicts with the `FOR UPDATE` the key's archive
/// takes ([batch_delete_encryption_keys_checked]), so a concurrent
/// archive either commits first (seen here as archived) or waits
/// and then sees the restored items as active references. A
/// restore moves no key column, so the trigger guarding every
/// write that takes a new key reference
/// (`refuse_archived_encryption_key`) never fires for it: this is
/// its check.
pub async fn ensure_keys_active(
  tx: &mut Transaction<'_, Postgres>,
  keys: &[uuid::Uuid],
) -> mogh_error::Result<()> {
  if keys.is_empty() {
    return Ok(());
  }
  // Ordered, so concurrent restores over the same keys lock in
  // the same order.
  let archived = sqlx::query_as::<_, (String, bool)>(
    "SELECT name, archived IS NOT NULL FROM encryption_keys
     WHERE id = ANY($1) ORDER BY id FOR KEY SHARE",
  )
  .bind(keys)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to lock encryption keys for restore")?
  .into_iter()
  .filter_map(|(name, archived)| archived.then_some(name))
  .collect::<Vec<_>>();
  match archived.as_slice() {
    [] => Ok(()),
    names => Err(
      anyhow!(
        "Encryption key{} {} {} archived. Restore the encryption key first.",
        if names.len() == 1 { "" } else { "s" },
        names
          .iter()
          .map(|name| format!("'{name}'"))
          .collect::<Vec<_>>()
          .join(", "),
        if names.len() == 1 { "is" } else { "are" },
      )
      .status_code(StatusCode::CONFLICT),
    ),
  }
}

/// [ensure_keys_active] for a restored row's own key (its
/// `encryption_key` column, when set).
pub async fn ensure_key_active(
  tx: &mut Transaction<'_, Postgres>,
  key: Option<&EncryptionKeyId>,
) -> mogh_error::Result<()> {
  let key = key.map(id_uuid).transpose()?;
  ensure_keys_active(tx, key.as_slice()).await
}

/// [ensure_keys_active] for a restore of rows of `table` (by id)
/// holding their key in an `encryption_key` column. With
/// `checkpoint_column` (`node_id` / `secret_id`), their
/// checkpoints' keys count too: they come back into use with them
/// (destroyed versions' tombstones hold none).
pub async fn ensure_restored_keys_active(
  tx: &mut Transaction<'_, Postgres>,
  table: &str,
  ids: &[uuid::Uuid],
  checkpoint_column: Option<&str>,
) -> mogh_error::Result<()> {
  let checkpoints = checkpoint_column
    .map(|column| {
      format!(
        " UNION SELECT encryption_key FROM checkpoints \
        WHERE {column} = ANY($1) AND encryption_key IS NOT NULL"
      )
    })
    .unwrap_or_default();
  let keys = sqlx::query_scalar::<_, uuid::Uuid>(
    sqlx::AssertSqlSafe(format!(
      "SELECT encryption_key FROM {table} \
      WHERE id = ANY($1) AND encryption_key IS NOT NULL{checkpoints}"
    )),
  )
  .bind(ids)
  .fetch_all(&mut **tx)
  .await
  .with_context(|| {
    format!("Failed to query the encryption keys of restored {table}")
  })?;
  ensure_keys_active(tx, &keys).await
}

/// How [maybe_default_encryption_key] picks the default key from
/// the `encryption_keys` rows: the flagged one, else the oldest
/// active one. [picked_keys] picks by it too.
const DEFAULT_KEY_PICK: &str = "WHERE archived IS NULL \
  ORDER BY is_default DESC, created_at ASC, id ASC LIMIT 1";

/// How [app_encryption_key] picks the key of new app secrets from
/// the `encryption_keys` rows. [picked_keys] picks by it too.
const APP_KEY_PICK: &str = "WHERE archived IS NULL \
  AND (is_app OR encryption_key_self_loading(id)) \
  ORDER BY is_app DESC, is_default DESC, created_at ASC, id ASC \
  LIMIT 1";

/// The default key for newly encrypted data when none is picked
/// explicitly: the key marked default, or the oldest active key
/// when none is (decision D-C5): creating a key never moves the
/// effective default, which takes `encryption_key:update` on every
/// key (see the write api's `ensure_moves_default`). Restoring a key
/// older than every active key would move it while no key holds the
/// flag: that restore takes the same capability
/// ([restore_encryption_key_guarded]). Archiving the oldest moves it
/// to the next oldest.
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
  query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
    {DEFAULT_KEY_PICK}"
  ))
  .fetch_optional(pool())
  .await
  .context("Failed to query default encryption key")?
  .as_ref()
  .map(encryption_key_record)
  .transpose()
}

/// The encryption key a new app secret (a TOTP enrollment, a
/// login provider's client secret) is sealed under: the app key
/// (any kind: a Memory one is the operator's call), else the
/// instance default key if it loads by itself, else the oldest
/// active key that does (as [default_encryption_key] falls back:
/// creating a key never moves the pick, restoring one older than the
/// pick takes `encryption_key:update` on every key, see
/// [restore_encryption_key_guarded]). "Loads by itself"
/// (`encryption_key_self_loading` in the schema) means no Memory
/// or archived key on its load chain, the key itself included, and
/// no loop: the fallback skips a key nobody chose for app secrets
/// that waits for an admin to initialize it after every restart
/// (TOTP logins under it would lock out that very admin), an
/// External key whose provider chain ends at one included. None
/// when no active key qualifies. The record's `app` tells the
/// chosen key from a fallback.
pub async fn app_encryption_key()
-> mogh_error::Result<Option<EncryptionKeyRecord>> {
  query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
    {APP_KEY_PICK}"
  ))
  .fetch_optional(pool())
  .await
  .context("Failed to query the app encryption key")?
  .as_ref()
  .map(encryption_key_record)
  .transpose()
}

/// Which of the keys load by themselves after a restart
/// (`encryption_key_self_loading` in the schema: no Memory or
/// archived key on the load chain, the key itself included, and no
/// loop), for the entities' `self_loading`. One query for a whole
/// listing; ids not found are left out.
pub async fn self_loading_encryption_keys(
  keys: &[EncryptionKeyId],
) -> mogh_error::Result<HashSet<Uuid>> {
  if keys.is_empty() {
    return Ok(HashSet::new());
  }
  let ids = sqlx::query_scalar::<_, Uuid>(
    "SELECT id FROM encryption_keys \
    WHERE id = ANY($1) AND encryption_key_self_loading(id)",
  )
  .bind(ids_uuid(keys)?)
  .fetch_all(pool())
  .await
  .context(
    "Failed to query which encryption keys load by themselves",
  )?;
  Ok(ids.into_iter().collect())
}

/// Every Disk key, archived ones included, for their key file
/// paths: no two keys share a key file.
pub async fn list_disk_encryption_keys()
-> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
    WHERE kind = 'Disk'"
  ))
  .fetch_all(pool())
  .await
  .context("Failed to query for Disk EncryptionKeys")?
  .iter()
  .map(encryption_key_record)
  .collect()
}

/// Whether any encryption key exists at all, archived ones
/// included: a new install has none, which is when Core creates
/// the first key
/// ([create_first_key_on_startup](crate::encryption::create_first_key_on_startup)).
pub async fn any_encryption_key() -> mogh_error::Result<bool> {
  let any = sqlx::query_scalar::<_, bool>(
    "SELECT EXISTS (SELECT 1 FROM encryption_keys)",
  )
  .fetch_one(pool())
  .await
  .context("Failed to query whether any encryption key exists")?;
  Ok(any)
}

/// Whether the key holds the app flag. False for an unknown or
/// malformed id (neither is ever loaded).
pub async fn is_app_encryption_key(
  key: &EncryptionKeyId,
) -> mogh_error::Result<bool> {
  let Ok(id) = id_uuid(key) else {
    return Ok(false);
  };
  let app = sqlx::query_scalar::<_, bool>(
    "SELECT EXISTS \
    (SELECT 1 FROM encryption_keys WHERE id = $1 AND is_app)",
  )
  .bind(id)
  .fetch_one(pool())
  .await
  .context("Failed to query whether the key is the app key")?;
  Ok(app)
}

/// Why a key guards the login providers' client secrets: changing
/// how it loads, unloading it or moving what rests under it takes
/// an admin, like managing the providers does. See
/// [login_secret_guard].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginSecretGuard {
  /// It is the app key: every new client secret is sealed under it.
  AppKey,
  /// A login provider's client secret rests under it (a leftover
  /// of an app flag change, or a move onto the app key that did
  /// not finish).
  HoldsSecrets,
  /// It is on the load chain of the (named) app key or key holding
  /// a client secret: that key loads through a provider whose
  /// credential this key bootstraps, directly or further down.
  LoadChain(String),
}

/// The keys guarding login providers' client secrets, as a SQL
/// condition on the `encryption_keys` alias `g`: the app key and
/// every key a client secret rests under.
macro_rules! guarding_key {
  () => {
    "(g.is_app OR EXISTS (SELECT 1 FROM login_providers lp \
    WHERE lp.encryption_key = g.id) \
    OR EXISTS (SELECT 1 FROM trusted_issuers ti \
    WHERE ti.encryption_key = g.id))"
  };
}

/// Whether (and why) the key guards the auth secrets (login
/// providers' client secrets and trusted issuers' reviewer
/// credentials): the app key, a key holding one, or a key on the
/// load chain (`encryption_key_chain`) of either. None for any
/// other, unknown or malformed key.
///
/// A read outside any lock: the keys it names only change by an
/// admin's write (the app flag, a rotation off a guarding key), so
/// anyone else's write racing one is the residual window. The
/// key-wide rotation re-checks per set at the write
/// ([crate::encryption::rotate_key_contents_checked]).
pub async fn login_secret_guard(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Option<LoginSecretGuard>> {
  let Ok(id) = id_uuid(key) else {
    return Ok(None);
  };
  let found = sqlx::query_as::<_, (String, bool, bool)>(concat!(
    "SELECT g.name, g.is_app, c.key_id = g.id FROM encryption_keys g \
    CROSS JOIN LATERAL encryption_key_chain(g.id) c WHERE ",
    guarding_key!(),
    " AND c.key_id = $1 \
    ORDER BY c.key_id = g.id DESC, g.is_app DESC, g.name ASC LIMIT 1"
  ))
  .bind(id)
  .fetch_optional(pool())
  .await
  .context(
    "Failed to query whether the key guards login providers' client secrets",
  )?;
  Ok(found.map(|(name, app, own)| match (own, app) {
    (true, true) => LoginSecretGuard::AppKey,
    (true, false) => LoginSecretGuard::HoldsSecrets,
    (false, _) => LoginSecretGuard::LoadChain(name),
  }))
}

/// The name of the app key, or of a key holding a login provider's
/// client secret, that loads through the provider (it is on
/// that key's load chain); None when no such key does. Same
/// posture as [login_secret_guard].
pub async fn provider_login_secret_guard(
  provider: &ProviderId,
) -> mogh_error::Result<Option<String>> {
  let Ok(id) = id_uuid(provider) else {
    return Ok(None);
  };
  sqlx::query_scalar::<_, String>(concat!(
    "SELECT g.name FROM encryption_keys g \
    CROSS JOIN LATERAL encryption_key_chain(g.id) c WHERE ",
    guarding_key!(),
    " AND c.provider_id = $1 \
    ORDER BY g.is_app DESC, g.name ASC LIMIT 1"
  ))
  .bind(id)
  .fetch_optional(pool())
  .await
  .context(
    "Failed to query whether the provider guards login providers' client secrets",
  )
  .map_err(Into::into)
}

/// The app secrets resting under another key than `key`: users'
/// TOTP secrets, login providers' client secrets, trusted issuers'
/// reviewer credentials and the supporter key. The app key's health
/// (`unrotated_app_secrets`): nonzero after a move onto it that did
/// not finish.
pub async fn count_unrotated_app_secrets(
  key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  let count = sqlx::query_scalar::<_, i64>(
    "SELECT \
      (SELECT COUNT(*) FROM users \
        WHERE totp_encryption_key IS NOT NULL \
          AND totp_encryption_key <> $1) \
      + (SELECT COUNT(*) FROM login_providers \
        WHERE encryption_key IS NOT NULL AND encryption_key <> $1) \
      + (SELECT COUNT(*) FROM trusted_issuers \
        WHERE encryption_key IS NOT NULL AND encryption_key <> $1) \
      + (SELECT COUNT(*) FROM supporter_key \
        WHERE encryption_key <> $1)",
  )
  .bind(id_uuid(key)?)
  .fetch_one(pool())
  .await
  .context("Failed to count unrotated app secrets")?;
  Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

/// Moves the app flag from `from` onto `to`, in one transaction,
/// if (and only if) `from` holds it. True when it moved. The key
/// wide rotation off the app key runs it before any secret moves,
/// so app secrets written meanwhile already land on `to`.
pub async fn move_app_flag(
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
) -> mogh_error::Result<bool> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let held = sqlx::query(
    "UPDATE encryption_keys SET is_app = FALSE \
    WHERE id = $1 AND is_app",
  )
  .bind(id_uuid(from)?)
  .execute(&mut *tx)
  .await
  .context("Failed to clear the app flag")?
  .rows_affected()
    > 0;
  if !held {
    return Ok(false);
  }
  // Never onto an archived key (encryption_keys_flags_active): an
  // archive of `to` that committed meanwhile wins, and the flag
  // stays on `from` (the transaction rolls back).
  let set = sqlx::query(
    "UPDATE encryption_keys SET is_app = TRUE \
    WHERE id = $1 AND archived IS NULL",
  )
  .bind(id_uuid(to)?)
  .execute(&mut *tx)
  .await
  .context("Failed to set the app flag")?
  .rows_affected()
    > 0;
  if !set {
    return Err(flag_target_gone(&mut tx, id_uuid(to)?).await);
  }
  tx.commit()
    .await
    .context("Failed to commit the app flag move")?;
  Ok(true)
}

/// The key by id, or by name among active keys (WrapKey /
/// UnwrapKey reference their key either way).
pub async fn find_encryption_key(
  id_or_name: &str,
) -> mogh_error::Result<EncryptionKeyRecord> {
  query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys
     WHERE (id = $1 OR (name = $2 AND archived IS NULL))
     ORDER BY (id = $1) IS TRUE DESC
     LIMIT 1"
  ))
  .bind(crate::db::sql::maybe_id::<EncryptionKeyId>(id_or_name))
  .bind(id_or_name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for encryption key")?
  .as_ref()
  .map(encryption_key_record)
  .context("No encryption key found with given id or name")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn get_encryption_key(
  encryption_key_id: &str,
) -> mogh_error::Result<EncryptionKeyRecord> {
  query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys WHERE id = $1"
  ))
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
  pub cipher: EncryptionKeyCipher,
  pub key: Option<String>,
  pub path: Option<String>,
  /// External kind: the provider (database CHECK: exactly the
  /// External kind carries one).
  pub provider: Option<uuid::Uuid>,
  pub key_id: Option<String>,
  pub verification: String,
  pub verification_encrypted: String,
  pub verification_nonce: String,
  pub default: bool,
  /// Create the key as the app key (taking the flag off the
  /// current holder). Moving the app secrets onto it is the
  /// caller's.
  pub app: bool,
  /// Create the key serving the WrapKey / UnwrapKey api.
  pub kms: bool,
}

/// The insert of a new key's row, the flags included: the caller
/// sees to the flags' current holders.
fn encryption_key_insert(
  body: CreateEncryptionKeyQuery,
) -> InsertBuilder {
  let mut insert = InsertBuilder::new("encryption_keys");
  insert.returning(String::from(ENCRYPTION_KEY_RECORD_COLS));
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    cipher => body.cipher.as_ref().to_string(),
    key,
    path,
    provider,
    key_id,
    verification,
    verification_encrypted,
    verification_nonce,
  });
  insert.set("is_default", body.default);
  insert.set("is_app", body.app);
  insert.set("is_kms", body.kms);
  insert
}

/// The first encryption key of a new install
/// ([create_first_key_on_startup](crate::encryption::create_first_key_on_startup)):
/// inserted only while no encryption key exists at all, archived
/// ones included, which the insert checks itself, so a key created
/// in between is never robbed of a flag (as
/// [create_encryption_key_with_shares] would, taking the flag off
/// its holder).
/// `None` when a key exists; a key committed concurrently with a
/// name or flag this one carries is a unique violation, mapped to
/// 409 by the caller (`conflict_on_unique_violation`).
pub async fn create_first_encryption_key(
  body: CreateEncryptionKeyQuery,
) -> mogh_error::Result<Option<EncryptionKeyRecord>> {
  let mut insert = encryption_key_insert(body);
  insert.only_if("NOT EXISTS (SELECT 1 FROM encryption_keys)");
  insert
    .fetch_created_opt(pool())
    .await
    .context("Failed to create the first EncryptionKey on database")?
    .as_ref()
    .map(encryption_key_record)
    .transpose()
}

/// [create_encryption_key_with_shares] without shares: the suites'
/// (and fixtures') creates of every other kind.
#[cfg(test)]
pub async fn create_encryption_key(
  body: CreateEncryptionKeyQuery,
) -> mogh_error::Result<EncryptionKeyRecord> {
  create_encryption_key_with_shares(body, &[]).await
}

/// `create_encryption_key` with a Split key's shares (sealed under
/// its parts), inserted after the key row on the same transaction:
/// the key commits with all of its shares or not at all. The schema
/// checks each share's part (active, no loop, one share each).
pub async fn create_encryption_key_with_shares(
  body: CreateEncryptionKeyQuery,
  shares: &[super::encryption_key_part::NewShare],
) -> mogh_error::Result<EncryptionKeyRecord> {
  let provider = body.provider;
  let (default, app) = (body.default, body.app);
  let insert = encryption_key_insert(body);
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // An External key's provider stays active until the key commits
  // (a concurrent archive of it waits, then sees the key).
  if let Some(provider) = provider {
    super::provider::lock_active_provider(&mut tx, provider).await?;
  }
  // Only one key can hold each flag (partial unique indexes), so
  // creating the new holder takes the flag off the current one.
  if default {
    clear_key_flag(&mut tx, KeyFlag::Default, None).await?;
  }
  if app {
    clear_key_flag(&mut tx, KeyFlag::App, None).await?;
  }
  let mut encryption_key = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create EncryptionKey on database")
    .map(|row| encryption_key_record(&row))??;
  if !shares.is_empty() {
    let id = id_uuid(&encryption_key.id)?;
    super::encryption_key_part::insert_shares(&mut tx, id, shares)
      .await?;
    // The insert's RETURNING ran before the shares existed: read the
    // record again for its parts.
    encryption_key = query_dyn(format!(
      "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
      WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to read back the created Split key")
    .map(|row| encryption_key_record(&row))??;
  }
  tx.commit()
    .await
    .context("Failed to commit encryption key create")?;
  Ok(encryption_key)
}

/// The single-holder designations on encryption keys.
#[derive(Clone, Copy)]
enum KeyFlag {
  /// `is_default`: the key for newly encrypted data.
  Default,
  /// `is_app`: the app key, which every app secret (users' TOTP
  /// secrets, login providers' client secrets) rests under.
  App,
}

/// Take `flag` off whichever key holds it, ahead of setting it on
/// `keep` (or of just unsetting it).
async fn clear_key_flag(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  flag: KeyFlag,
  keep: Option<uuid::Uuid>,
) -> mogh_error::Result<()> {
  let (query, context) = match flag {
    KeyFlag::Default => (
      "UPDATE encryption_keys SET is_default = FALSE \
      WHERE is_default AND id IS DISTINCT FROM $1",
      "Failed to clear previous default encryption key",
    ),
    KeyFlag::App => (
      "UPDATE encryption_keys SET is_app = FALSE \
      WHERE is_app AND id IS DISTINCT FROM $1",
      "Failed to clear previous app encryption key",
    ),
  };
  sqlx::query(query)
    .bind(keep)
    .execute(&mut **tx)
    .await
    .context(context)?;
  Ok(())
}

/// [update_encryption_key_guarded] without a move guard: the
/// suites' (and fixtures') updates.
#[cfg(test)]
pub async fn update_encryption_key(
  body: UpdateEncryptionKey,
) -> mogh_error::Result<EncryptionKeyRecord> {
  update_encryption_key_guarded(body, || Ok(()), None, || Ok(()))
    .await
}

/// Apply an update in one transaction. `may_move` decides a move
/// onto another provider, on the key row locked (`FOR UPDATE`)
/// for the update: the handler's admin gate, again on what
/// the row holds now rather than on its earlier read. `shares`, a
/// Split key's re-split onto `body.parts` (sealed under them), are
/// decided the same way: they replace the key's shares only when
/// the locked row's parts differ from `body.parts`, and only once
/// `may_resplit` passes. An error rolls the update back.
pub async fn update_encryption_key_guarded(
  body: UpdateEncryptionKey,
  may_move: impl FnOnce() -> mogh_error::Result<()>,
  shares: Option<&[super::encryption_key_part::NewShare]>,
  may_resplit: impl FnOnce() -> mogh_error::Result<()>,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // A Split key re-split onto other parts, decided on the locked row
  // like a provider move below: the parts it holds now, not the ones
  // the handler read. A client re-sending the parts it saw, after a
  // custodian changed them since, would otherwise split the key back.
  // Done first, so the update's RETURNING below sees the new parts.
  if let (Some(parts), Some(shares)) = (&body.parts, shares) {
    let (kind, archived) = sqlx::query_as::<_, (String, bool)>(
      "SELECT kind, archived IS NOT NULL FROM encryption_keys \
      WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to lock the encryption key")?
    .context("No encryption key found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
    if kind != EncryptionKeyKind::Split.as_ref() {
      return Err(
        anyhow!("'parts' can only be updated on Split kind keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if archived {
      return Err(
        anyhow!(
          "The encryption key was archived meanwhile: restore it \
          before changing its parts"
        )
        .status_code(StatusCode::CONFLICT),
      );
    }
    let current = sqlx::query_scalar::<_, Uuid>(
      "SELECT encryption_key FROM encryption_key_parts \
      WHERE split_key = $1",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .context("Failed to query the Split key's parts")?
    .into_iter()
    .collect::<HashSet<_>>();
    let requested =
      ids_uuid(parts)?.into_iter().collect::<HashSet<_>>();
    if current != requested {
      may_resplit()?;
      super::encryption_key_part::replace_shares(&mut tx, id, shares)
        .await?;
    }
  }
  // A key moving onto another provider: the target stays active
  // until the move commits (see create_encryption_key). Re-sending
  // the key's current provider is no move (the handler treats it
  // as a no-op, and the provider may be archived along with an
  // archived key), so it is neither locked, checked nor written:
  // were the key moved in between, the other move stands.
  let provider =
    match body.provider.as_ref().map(id_uuid).transpose()? {
      Some(target) => {
        let current = sqlx::query_scalar::<_, Option<Uuid>>(
          "SELECT provider FROM encryption_keys WHERE id = $1 \
          FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .context("Failed to query the encryption key's provider")?
        .flatten();
        if current == Some(target) {
          None
        } else {
          may_move()?;
          super::provider::lock_active_provider(&mut tx, target)
            .await?;
          Some(target)
        }
      }
      None => None,
    };
  // Only one key can hold each flag (partial unique indexes), so
  // making this key the holder takes the flag off the current one
  // first.
  if body.default == Some(true) {
    clear_key_flag(&mut tx, KeyFlag::Default, Some(id)).await?;
  }
  if body.app == Some(true) {
    clear_key_flag(&mut tx, KeyFlag::App, Some(id)).await?;
  }
  let mut update = UpdateBuilder::new("encryption_keys");
  update.returning(String::from(ENCRYPTION_KEY_RECORD_COLS));
  update.set_opt("is_default", body.default);
  update.set_opt("is_app", body.app);
  // Not a single-holder flag, and it survives the archive (wrap /
  // unwrap refuse archived keys instead).
  update.set_opt("is_kms", body.kms);
  // The handler refuses flags on an archived key, but from a read
  // taken before this transaction: an archive committing in
  // between must not end up holding the flag (see
  // encryption_keys_flags_active).
  let sets_flag =
    body.default == Some(true) || body.app == Some(true);
  if sets_flag {
    update.condition("archived IS NULL");
  }
  // A cipher sent starts a re-encryption of everything under the key
  // with it (the handler drops one that neither changes the key's
  // cipher nor finishes an unfinished run): unfinished until the
  // handler's run converts the last envelope.
  update
    .set_opt("cipher_pending", body.cipher.is_some().then_some(true));
  set_opt_fields!(update, body: {
    name,
    path,
    provider => provider,
    cipher => body.cipher.map(|cipher| cipher.as_ref().to_string()),
  });
  let Some(row) = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update encryption key")?
  else {
    return Err(if sets_flag {
      flag_target_gone(&mut tx, id).await
    } else {
      anyhow!("Failed to find encryption key with given parameters.")
        .status_code(StatusCode::NOT_FOUND)
    });
  };
  let encryption_key = encryption_key_record(&row)?;
  tx.commit()
    .await
    .context("Failed to commit encryption key update")?;
  Ok(encryption_key)
}

/// Why a flag-setting update matched no row: 409 when the key
/// exists (an archive committed after the handler's check, and
/// the flag must not land on the archived key), 404 when it is
/// gone.
async fn flag_target_gone(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  id: uuid::Uuid,
) -> mogh_error::Error {
  let exists = sqlx::query_scalar::<_, bool>(
    "SELECT EXISTS (SELECT 1 FROM encryption_keys WHERE id = $1)",
  )
  .bind(id)
  .fetch_one(&mut **tx)
  .await;
  match exists {
    Ok(true) => anyhow!(
      "The encryption key was archived by a concurrent request; \
      an archived key cannot hold the default / app flag"
    )
    .status_code(StatusCode::CONFLICT),
    Ok(false) => anyhow!("No encryption key found with given ID")
      .status_code(StatusCode::NOT_FOUND),
    Err(e) => mogh_error::anyhow::Error::from(e)
      .context("Failed to query encryption key")
      .into(),
  }
}

/// Archive-before-delete: an already archived encryption key is
/// deleted for real, an active one is archived.
///
/// Test fixtures only (the suites tear their keys down with it):
/// the api deletes go through
/// [batch_delete_encryption_keys_checked], which also refuses a
/// key that is still in use.
#[cfg(test)]
pub async fn delete_encryption_key(
  id: String,
) -> mogh_error::Result<EncryptionKeyRecord> {
  batch_delete_encryption_keys(vec![EncryptionKeyId(id)])
    .await?
    .pop()
    .context("No EncryptionKey matching given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// Restore an archived encryption key, renaming with a
/// ` (restored)` suffix if an active key took the name. Whatever it
/// moves: an admin's restore, the tests' fixture.
#[cfg(test)]
pub async fn restore_encryption_key(
  id: EncryptionKeyId,
) -> mogh_error::Result<EncryptionKeyRecord> {
  match restore_encryption_key_checked(id, true).await? {
    KeyRestore::Restored(restored) => Ok(*restored),
    KeyRestore::MovesPick { .. } => unreachable!("may move picks"),
  }
}

/// [restore_encryption_key_guarded] in a transaction of its own:
/// committed when the key was restored, rolled back when it was left
/// archived.
pub async fn restore_encryption_key_checked(
  id: EncryptionKeyId,
  may_move_picks: bool,
) -> mogh_error::Result<KeyRestore> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin encryption key restore transaction")?;
  let restore =
    restore_encryption_key_guarded(&mut tx, id, may_move_picks)
      .await?;
  if matches!(restore, KeyRestore::Restored(_)) {
    tx.commit().await.context(
      "Failed to commit encryption key restore transaction",
    )?;
  }
  Ok(restore)
}

/// A key a request picks without naming it, see [picked_keys].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPick {
  /// The default key of new data ([default_encryption_key]): what
  /// every environment, filesystem and inline provider credential
  /// created without a key lands under.
  Default,
  /// The key of new app secrets ([app_encryption_key]): every TOTP
  /// enrollment while no key is the app key.
  App,
}

/// What [restore_encryption_key_guarded] did.
#[derive(Debug)]
pub enum KeyRestore {
  /// The key is active again.
  Restored(Box<EncryptionKeyRecord>),
  /// The key stays archived: restored, it would have become the
  /// key `pick`, which no key's flag decides now.
  MovesPick { name: String, pick: KeyPick },
}

/// The ids of the keys [maybe_default_encryption_key] and
/// [app_encryption_key] pick, as `conn` sees the table (a restore's
/// transaction sees its own change).
async fn picked_keys(
  conn: &mut sqlx::PgConnection,
) -> mogh_error::Result<(Option<Uuid>, Option<Uuid>)> {
  sqlx::query_as::<_, (Option<Uuid>, Option<Uuid>)>(
    sqlx::AssertSqlSafe(format!(
      "SELECT (SELECT id FROM encryption_keys {DEFAULT_KEY_PICK}), \
      (SELECT id FROM encryption_keys {APP_KEY_PICK})"
    )),
  )
  .fetch_one(conn)
  .await
  .context("Failed to query the keys picked by default")
  .map_err(Into::into)
}

/// [restore_encryption_key_on], unless the restore would move a key
/// pick (decision D-C5) and `may_move_picks` is false (the caller
/// lacks `encryption_key:update` on every key, the capability that
/// moving the default flag takes).
///
/// A restored key comes back without the default and app flags, and
/// the picks fall back to the oldest active key while no key holds a
/// flag. So restoring a key older than the current pick moves the
/// default key of every team's new data (or the key of new app
/// secrets) onto it, as setting the flag would. Whether it does is
/// read on the transaction around the restore itself, with the
/// picks' own queries: the restore runs on a savepoint, which is
/// rolled back when the key became a pick it was not before
/// ([KeyRestore::MovesPick], nothing written). A pick that did not
/// exist before (no active key at all, or none loading by itself)
/// is not a move, as creating that first key is not.
pub async fn restore_encryption_key_guarded(
  tx: &mut Transaction<'_, Postgres>,
  id: EncryptionKeyId,
  may_move_picks: bool,
) -> mogh_error::Result<KeyRestore> {
  use sqlx::Acquire as _;
  if may_move_picks {
    return restore_encryption_key_on(tx, id)
      .await
      .map(|restored| KeyRestore::Restored(Box::new(restored)));
  }
  let (default_before, app_before) = picked_keys(tx).await?;
  let mut savepoint = tx
    .begin()
    .await
    .context("Failed to begin encryption key restore savepoint")?;
  let restored =
    restore_encryption_key_on(&mut savepoint, id).await?;
  let (default_after, app_after) =
    picked_keys(&mut savepoint).await?;
  let restored_id = Some(id_uuid(&restored.id)?);
  let moved =
    if default_before.is_some() && default_after == restored_id {
      Some(KeyPick::Default)
    } else if app_before.is_some() && app_after == restored_id {
      Some(KeyPick::App)
    } else {
      None
    };
  let Some(pick) = moved else {
    savepoint.commit().await.context(
      "Failed to release encryption key restore savepoint",
    )?;
    return Ok(KeyRestore::Restored(Box::new(restored)));
  };
  savepoint.rollback().await.context(
    "Failed to roll back encryption key restore savepoint",
  )?;
  // A batch leaves it out: its record says why.
  crate::audit::refused_in_batch(&restored.id);
  Ok(KeyRestore::MovesPick {
    name: restored.name,
    pick,
  })
}

/// `restore_encryption_key` on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived, its
/// provider (if any) and its parts (a Split key's) to be active,
/// renamed
/// if an active row took its name, and un-archived — nothing
/// commits here. The batch restore runs every id on one
/// transaction so a failure rolls back the whole batch.
pub async fn restore_encryption_key_on(
  tx: &mut Transaction<'_, Postgres>,
  id: EncryptionKeyId,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let id = id_uuid(&id)?;
  let encryption_key = query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
    WHERE id = $1 FOR UPDATE"
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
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
  // A remote key loads through its provider: restoring it while the
  // provider sits in the archive would only yield an unloadable
  // key. The handler checks first (for its message); this is the
  // race-free check, the provider locked until the restore commits
  // (see create_encryption_key).
  if let Some(provider) = &encryption_key.provider {
    super::provider::lock_active_provider(tx, id_uuid(provider)?)
      .await?;
  }
  // Likewise a Split key loads through its parts: each must be
  // active, locked (FOR KEY SHARE) against its archive until the
  // restore commits (409 naming the archived ones).
  if !encryption_key.parts.is_empty() {
    ensure_keys_active(tx, &ids_uuid(&encryption_key.parts)?).await?;
  }

  let name = free_restored_name(
    tx,
    "encryption_keys",
    "",
    |query| query,
    &encryption_key.name,
    // A plain name: no cap of its own.
    None,
  )
  .await?;

  let restored = query_dyn(format!(
    "UPDATE encryption_keys SET archived = NULL, name = $2 \
    WHERE id = $1 RETURNING {ENCRYPTION_KEY_RECORD_COLS}"
  ))
  .bind(id)
  .bind(&name)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore encryption key")
  .map(|row| encryption_key_record(&row))??;
  Ok(restored)
}

/// Filesystems using the key as their default encryption key.
pub async fn list_filesystems_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  query_dyn(format!(
    "SELECT {} FROM filesystems \
    WHERE encryption_key = $1 ORDER BY name ASC",
    super::filesystem::record_cols("filesystems"),
  ))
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

/// Counts of rows re-pointed by [repoint_encryption_key].
pub struct RepointedCounts {
  pub filesystems: u64,
  pub environments: u64,
}

/// Re-points the filesystems / environments whose default key
/// pointer names the key (they hold no data themselves). Runs in
/// one transaction so a failure can't leave references split
/// between the two keys. `to` must be active (409 otherwise),
/// checked with its row locked `FOR KEY SHARE` until the commit
/// ([ensure_keys_active]): an archive of `to` either commits first
/// or waits, then sees the re-pointed rows as active references.
///
/// Nothing else references a key without data under it: a node /
/// secret names a key exactly when it holds an envelope
/// (`nodes_data_keyed` / `secrets_data_keyed`), a provider exactly
/// when it holds an inline credential (the credential envelope
/// CHECKs), so those rows all move with their envelopes.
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
  ensure_keys_active(&mut tx, &[to]).await?;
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
  tx.commit()
    .await
    .context("Failed to commit encryption key re-point")?;
  Ok(RepointedCounts {
    filesystems,
    environments,
  })
}

/// The delete behind DeleteEncryptionKey /
/// BatchDeleteEncryptionKeys: archived ids are fully deleted (purged),
/// active ids are archived (dropping the default and app flags,
/// so a restored key comes back without them). It includes the in-use check
/// ([ENCRYPTION_KEY_IN_USE]: active items only) in the same
/// transaction and the key rows locked `FOR UPDATE`.
///
/// The lock is what makes the check hold. A write that pins a key
/// (a node, secret, checkpoint, container or credential row taking
/// a reference to it) passes the `refuse_archived_encryption_key`
/// trigger, which locks the key's row `FOR KEY SHARE` and refuses
/// an archived key, and a restore bringing items that reference it
/// back does the same itself ([ensure_keys_active]). `FOR KEY
/// SHARE` conflicts with `FOR UPDATE`: such a write either locks
/// the key first, and the in-use check here then waits for it and
/// sees its reference, or follows the archive and is refused (409).
/// The foreign key's own lock is no such check: it waits out the
/// archive, then passes on the archived row, which still exists.
/// Check and archive as separate statements would let a first
/// write land on a key that is being archived, leaving active rows
/// on a key that startup skips (data reading as uninitialized).
///
/// An active key that active items still reference is a 400, an
/// unknown id is a 404. Archiving the active app key takes an admin
/// (`admin`), and archiving or purging a key holding the kms flag
/// (it survives the archive) `encryption_key:custody` on it
/// (`custody`: the keys the client holds it on, None for every
/// key), both checked under the lock: a 403 otherwise. Archived
/// items do not hold the
/// archive back, they keep referencing the archived key. Purging an
/// archived key needs no check: the database restricts the delete
/// while anything, archived items included, references it (a 400
/// through the central constraint mapping) until they are purged.
pub async fn batch_delete_encryption_keys_checked(
  keys: Vec<(EncryptionKeyId, Purge)>,
  admin: bool,
  custody: Option<Vec<EncryptionKeyId>>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let purges = keys
    .iter()
    .map(|(id, purge)| Ok((id_uuid(id)?, *purge)))
    .collect::<mogh_error::Result<
      std::collections::HashMap<Uuid, Purge>,
    >>()?;
  let ids = purges.keys().copied().collect::<Vec<_>>();
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // Ordered, so two batches over the same keys queue up instead
  // of deadlocking.
  let locked = query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
    WHERE id = ANY($1) ORDER BY id FOR UPDATE"
  ))
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to lock encryption keys for delete")?
  .iter()
  .map(encryption_key_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let locked_ids = locked
    .iter()
    .map(|key| id_uuid(&key.id))
    .collect::<mogh_error::Result<Vec<_>>>()?;
  if ids.iter().any(|id| !locked_ids.contains(id)) {
    return Err(
      anyhow!("No encryption key found with given ID")
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  // What the delete acts on, decided under the lock: an archived
  // key is purged, skipped or refused as its [Purge] says.
  let mut acting = Vec::with_capacity(locked.len());
  for key in locked {
    let purge = purges
      .get(&id_uuid(&key.id)?)
      .copied()
      .unwrap_or(Purge::SKIPPED);
    if purge.acts_on(
      key.archived.is_some(),
      &format!("Encryption key '{}'", key.name),
    )? {
      acting.push(key);
    } else {
      // A batch leaves it out (the client may not act on it in this
      // state): its record says why.
      crate::audit::refused_in_batch(&key.id);
    }
  }
  let locked = acting;
  let ids = locked
    .iter()
    .map(|key| id_uuid(&key.id))
    .collect::<mogh_error::Result<Vec<_>>>()?;
  if !admin
    && let Some(key) =
      locked.iter().find(|key| key.archived.is_none() && key.app)
  {
    return Err(
      anyhow!(
        "Encryption key '{}' is the app key: only an admin can archive it",
        key.name
      )
      .status_code(StatusCode::FORBIDDEN),
    );
  }
  // Archiving pauses every Core wrapped under a kms key, purging
  // cuts them off for good (what they wrapped never unwraps
  // again): custody of the key, like unsetting the flag.
  let in_custody = |key: &EncryptionKeyRecord| {
    custody
      .as_ref()
      .is_none_or(|keys| keys.iter().any(|held| held.0 == key.id.0))
  };
  if let Some(key) =
    locked.iter().find(|key| key.kms && !in_custody(key))
  {
    return Err(
      anyhow!(
        "Encryption key '{}' holds the kms flag: to {} it needs \
        'encryption_key:custody' on it",
        key.name,
        if key.archived.is_some() {
          "permanently delete"
        } else {
          "archive"
        }
      )
      .status_code(StatusCode::FORBIDDEN),
    );
  }
  // A Split key of the batch goes before its parts, at any depth of
  // nesting: one archived (or purged) here no longer holds its parts
  // in use (or pins them by its shares), so a Split key and its
  // parts archive or purge in one batch, whatever the request's
  // order. Layer by layer, a layer's checks before its archive: no
  // layer holds a Split key and one of its parts. The shares are
  // read with every key of the batch locked, so no re-split changes
  // them meanwhile.
  let edges =
    super::encryption_key_part::part_edges_among(&mut *tx, &ids)
      .await?;
  let layers = super::encryption_key_part::split_layers(
    locked,
    |key| id_uuid(&key.id).ok(),
    &edges,
  );
  let mut affected = Vec::with_capacity(ids.len());
  for group in layers {
    for key in &group {
      if key.archived.is_none()
        && encryption_key_in_use(&mut *tx, &key.id).await?
      {
        return Err(
          anyhow!(
            "Encryption key '{}' is still in use by active items. Move them off of it (or delete them) before archiving.",
            key.name
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    let ids = group
      .iter()
      .map(|key| id_uuid(&key.id))
      .collect::<mogh_error::Result<Vec<_>>>()?;
    affected.extend(archive_or_purge_keys(&mut tx, &ids).await?);
  }
  tx.commit()
    .await
    .context("Failed to commit encryption key deletes")?;
  Ok(affected)
}

/// The archive / purge of the delete ([archive_or_purge]): archived
/// keys drop the default and app flags, so a restored key comes
/// back without them (the kms flag stays).
async fn archive_or_purge_keys(
  tx: &mut Transaction<'_, Postgres>,
  ids: &[Uuid],
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  archive_or_purge(
    tx,
    "encryption_keys",
    ids,
    ", is_default = FALSE, is_app = FALSE",
    ENCRYPTION_KEY_RECORD_COLS,
    encryption_key_record,
  )
  .await
}

/// Batch [delete_encryption_key]: archived ids are deleted for
/// real, active ids are archived, in one transaction. Archived
/// keys drop the default and app flags, so a restored key comes
/// back without them.
///
/// Test fixtures only, like [delete_encryption_key].
#[cfg(test)]
pub async fn batch_delete_encryption_keys(
  ids: Vec<EncryptionKeyId>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let affected = archive_or_purge_keys(&mut tx, &ids).await?;
  tx.commit()
    .await
    .context("Failed to commit encryption key deletes")?;
  Ok(affected)
}
