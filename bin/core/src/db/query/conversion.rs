//! The envelopes a cipher conversion re-encrypts
//! ([crate::encryption::convert_key_contents]): every table keeping
//! envelopes under an encryption key, listed, read and written the
//! same way over each one's column names. A row is unconverted while
//! a layer of its envelope (the wrapped data key, the data) is
//! encrypted with another cipher than the one its key now uses. The
//! layer's nonce tells (`nonce_cipher` in the schema): it is a short
//! column of the row, where the ciphertext's format marker would
//! mean reading a chunk of every file.

use std::collections::HashMap;

use cicada_client::entities::{
  EncryptedData,
  checkpoint::CheckpointId,
  encryption_key::{EncryptionKeyCipher, EncryptionKeyId},
  login_provider::LoginProviderId,
  node::NodeId,
  provider::ProviderId,
  secret::SecretId,
  trusted_issuer::TrustedIssuerId,
  typeid::ResourceId,
  user::UserId,
};
use mogh_error::anyhow::Context as _;
use sqlx::{Postgres, Row as _, postgres::PgArguments, query::Query};
use uuid::Uuid;

use crate::db::{
  payload::{payload_bytes, payload_text},
  pool,
  sql::{id_uuid, query_dyn},
};

/// A table holding envelopes under an encryption key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeHolder {
  Nodes,
  Secrets,
  Checkpoints,
  Providers,
  LoginProviders,
  TrustedIssuers,
  Users,
  SupporterKey,
  /// The shares of Split keys, each under one of its parts.
  KeyParts,
}

impl EnvelopeHolder {
  /// Every holder, in the order a conversion walks them.
  pub const ALL: [EnvelopeHolder; 9] = [
    EnvelopeHolder::Nodes,
    EnvelopeHolder::Secrets,
    EnvelopeHolder::Checkpoints,
    EnvelopeHolder::Providers,
    EnvelopeHolder::LoginProviders,
    EnvelopeHolder::TrustedIssuers,
    EnvelopeHolder::Users,
    EnvelopeHolder::SupporterKey,
    EnvelopeHolder::KeyParts,
  ];

  fn table(self) -> &'static str {
    match self {
      EnvelopeHolder::Nodes => "nodes",
      EnvelopeHolder::Secrets => "secrets",
      EnvelopeHolder::Checkpoints => "checkpoints",
      EnvelopeHolder::Providers => "providers",
      EnvelopeHolder::LoginProviders => "login_providers",
      EnvelopeHolder::TrustedIssuers => "trusted_issuers",
      EnvelopeHolder::Users => "users",
      EnvelopeHolder::SupporterKey => "supporter_key",
      EnvelopeHolder::KeyParts => "encryption_key_parts",
    }
  }

  /// The column naming the key the envelope rests under.
  fn key_column(self) -> &'static str {
    match self {
      EnvelopeHolder::Users => "totp_encryption_key",
      _ => "encryption_key",
    }
  }

  /// The prefix of the envelope's four columns (`{prefix}_key`,
  /// `{prefix}_key_nonce`, `{prefix}_data`, `{prefix}_data_nonce`).
  fn prefix(self) -> &'static str {
    match self {
      EnvelopeHolder::Nodes
      | EnvelopeHolder::Secrets
      | EnvelopeHolder::Checkpoints
      | EnvelopeHolder::SupporterKey => "data",
      EnvelopeHolder::Providers
      | EnvelopeHolder::LoginProviders
      | EnvelopeHolder::TrustedIssuers => "credential",
      EnvelopeHolder::Users => "totp",
      EnvelopeHolder::KeyParts => "share",
    }
  }

  /// Whether the table keeps the ciphertext of its envelope as
  /// bytes (`data_data BYTEA`, see [crate::db::payload]): the
  /// content tables. The others keep the text form.
  fn binary_data(self) -> bool {
    matches!(
      self,
      EnvelopeHolder::Nodes
        | EnvelopeHolder::Secrets
        | EnvelopeHolder::Checkpoints
    )
  }

  /// The SQL expression naming the row (as `alias`) in messages.
  fn name_expr(self, alias: &str) -> String {
    match self {
      EnvelopeHolder::Users => format!("{alias}.username"),
      EnvelopeHolder::SupporterKey => String::from("'supporter key'"),
      EnvelopeHolder::TrustedIssuers => {
        format!("{alias}.config->>'name'")
      }
      // A share by its Split key.
      EnvelopeHolder::KeyParts => format!(
        "(SELECT s.name FROM encryption_keys s \
        WHERE s.id = {alias}.split_key)"
      ),
      _ => format!("{alias}.name"),
    }
  }

  /// The row, as messages name it.
  pub fn noun(self) -> &'static str {
    match self {
      EnvelopeHolder::Nodes => "file",
      EnvelopeHolder::Secrets => "secret",
      EnvelopeHolder::Checkpoints => "checkpoint",
      EnvelopeHolder::Providers => "provider credential",
      EnvelopeHolder::LoginProviders => {
        "login provider client secret"
      }
      EnvelopeHolder::TrustedIssuers => {
        "trusted issuer reviewer credential"
      }
      EnvelopeHolder::Users => "user TOTP secret",
      EnvelopeHolder::SupporterKey => "supporter key",
      EnvelopeHolder::KeyParts => "Split key share",
    }
  }

  /// The associated data the row's envelope was encrypted with: the
  /// row's own id (a checkpoint's too, not its target's; a share's
  /// behind its domain prefix), and the supporter key's purpose for
  /// its single row.
  fn associated_data(self, id: Uuid) -> String {
    let id = id.as_u128();
    match self {
      EnvelopeHolder::Nodes => NodeId::from_u128(id).0,
      EnvelopeHolder::Secrets => SecretId::from_u128(id).0,
      EnvelopeHolder::Checkpoints => CheckpointId::from_u128(id).0,
      EnvelopeHolder::Providers => ProviderId::from_u128(id).0,
      EnvelopeHolder::LoginProviders => {
        LoginProviderId::from_u128(id).0
      }
      EnvelopeHolder::TrustedIssuers => {
        TrustedIssuerId::from_u128(id).0
      }
      EnvelopeHolder::Users => UserId::from_u128(id).0,
      EnvelopeHolder::SupporterKey => {
        String::from(super::supporter_key::ASSOCIATED_DATA)
      }
      EnvelopeHolder::KeyParts => {
        super::encryption_key_part::share_associated_data(
          Uuid::from_u128(id),
        )
      }
    }
  }

  /// Binds the row's id, the next parameter of `query`: the
  /// supporter key's single row is 1, whatever the id.
  fn bind_id(
    self,
    query: Query<'static, Postgres, PgArguments>,
    id: Uuid,
  ) -> Query<'static, Postgres, PgArguments> {
    match self {
      EnvelopeHolder::SupporterKey => query.bind(1i32),
      _ => query.bind(id),
    }
  }

  /// Whether the row (as `alias`) holds an envelope with a layer
  /// encrypted with another cipher than the SQL expression `cipher`.
  fn unconverted(self, alias: &str, cipher: &str) -> String {
    let prefix = self.prefix();
    format!(
      "{alias}.{prefix}_key IS NOT NULL \
      AND (nonce_cipher({alias}.{prefix}_key_nonce) IS DISTINCT FROM {cipher} \
      OR nonce_cipher({alias}.{prefix}_data_nonce) IS DISTINCT FROM {cipher})"
    )
  }

  /// The number of the table's rows under the SQL expression `key`
  /// that are unconverted to the SQL expression `cipher`.
  fn count_unconverted(self, key: &str, cipher: &str) -> String {
    format!(
      "(SELECT COUNT(*) FROM {} t WHERE t.{} = {key} AND {})",
      self.table(),
      self.key_column(),
      self.unconverted("t", cipher)
    )
  }
}

/// A row a conversion lists: what it re-reads the envelope by, and
/// what the messages name it.
#[derive(Debug, Clone)]
pub struct UnconvertedRow {
  pub holder: EnvelopeHolder,
  /// The row's id (unused for the supporter key's single row).
  pub id: Uuid,
  pub name: String,
  pub associated_data: String,
}

/// A page of the holder's rows under `key` unconverted to `cipher`,
/// in id order: at most `limit` rows, past the row `after` (the last
/// one of the previous page). Like the key rotations, a conversion
/// pages by id, so a row it leaves behind (failed, or written
/// meanwhile) is never listed again, while the rows it converted
/// drop out of the cipher filter anyway. The supporter key holds a
/// single row: listed on the first page only.
pub async fn list_unconverted(
  holder: EnvelopeHolder,
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
  after: Option<Uuid>,
  limit: i64,
) -> mogh_error::Result<Vec<UnconvertedRow>> {
  let (table, key_column) = (holder.table(), holder.key_column());
  let unconverted = holder.unconverted("t", "$2");
  let name = holder.name_expr("t");
  let query = if holder == EnvelopeHolder::SupporterKey {
    if after.is_some() {
      return Ok(Vec::new());
    }
    query_dyn(format!(
      "SELECT NULL::uuid AS id, {name} AS name FROM {table} t \
      WHERE t.{key_column} = $1 AND {unconverted}"
    ))
    .bind(id_uuid(key)?)
    .bind(cipher.as_ref().to_string())
  } else {
    query_dyn(format!(
      "SELECT t.id, {name} AS name FROM {table} t \
      WHERE t.{key_column} = $1 AND {unconverted} \
      AND t.id > $3 ORDER BY t.id LIMIT $4"
    ))
    .bind(id_uuid(key)?)
    .bind(cipher.as_ref().to_string())
    .bind(after.unwrap_or(Uuid::nil()))
    .bind(limit)
  };
  query
    .fetch_all(pool())
    .await
    .with_context(|| {
      format!("Failed to query {table} pending cipher conversion")
    })?
    .iter()
    .map(|row| -> mogh_error::Result<_> {
      let id =
        row.try_get::<Option<Uuid>, _>("id")?.unwrap_or(Uuid::nil());
      Ok(UnconvertedRow {
        holder,
        id,
        name: row.try_get("name")?,
        associated_data: holder.associated_data(id),
      })
    })
    .collect()
}

/// A row's envelope as a conversion reads it, with what is left to
/// convert to the cipher it was read for.
#[derive(Debug, Clone)]
pub struct HeldEnvelope {
  /// The key the envelope rests under now.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Whether the wrapped data key is on another cipher.
  pub key_off: bool,
  /// Whether the data is on another cipher. Only then is the data
  /// read: `envelope.data` is empty otherwise, as a rewrap of the
  /// key half alone needs no data (a file's contents can be large).
  pub data_off: bool,
  pub envelope: EncryptedData,
}

/// The row's envelope, read for a conversion to `cipher`. None for
/// a row gone, or holding no envelope (a credential cleared since).
pub async fn get_envelope(
  holder: EnvelopeHolder,
  id: Uuid,
  cipher: EncryptionKeyCipher,
) -> mogh_error::Result<Option<HeldEnvelope>> {
  let (table, key_column, prefix) =
    (holder.table(), holder.key_column(), holder.prefix());
  let row = holder
    .bind_id(
      query_dyn(format!(
        "SELECT {key_column} AS encryption_key, \
        {prefix}_key AS key, {prefix}_key_nonce AS key_nonce, \
        {prefix}_data_nonce AS data_nonce, \
        nonce_cipher({prefix}_key_nonce) IS DISTINCT FROM $2 AS key_off, \
        nonce_cipher({prefix}_data_nonce) IS DISTINCT FROM $2 AS data_off, \
        CASE WHEN nonce_cipher({prefix}_data_nonce) IS DISTINCT FROM $2 \
          THEN {prefix}_data END AS data \
        FROM {table} WHERE id = $1"
      )),
      id,
    )
    .bind(cipher.as_ref().to_string())
    .fetch_optional(pool())
    .await
    .with_context(|| {
      format!("Failed to read {} for cipher conversion", holder.noun())
    })?;
  let Some(row) = row else {
    return Ok(None);
  };
  let (Some(key), Some(key_nonce), Some(data_nonce)) = (
    row.try_get::<Option<String>, _>("key")?,
    row.try_get::<Option<String>, _>("key_nonce")?,
    row.try_get::<Option<String>, _>("data_nonce")?,
  ) else {
    return Ok(None);
  };
  let encryption_key = row
    .try_get::<Option<Uuid>, _>("encryption_key")?
    .map(|id| EncryptionKeyId::from_u128(id.as_u128()));
  let data = if holder.binary_data() {
    match row.try_get::<Option<&[u8]>, _>("data")? {
      Some(bytes) => payload_text(bytes, &data_nonce)?,
      None => String::new(),
    }
  } else {
    row
      .try_get::<Option<String>, _>("data")?
      .unwrap_or_default()
  };
  Ok(Some(HeldEnvelope {
    encryption_key,
    key_off: row.try_get("key_off")?,
    data_off: row.try_get("data_off")?,
    envelope: EncryptedData {
      key,
      key_nonce,
      data,
      data_nonce,
    },
  }))
}

/// Writes a re-encrypted envelope (both layers, under a fresh data
/// key) back onto the row, compare-and-swap on the key it rests
/// under and the wrapped data key it was read with
/// (`expected_data_key`): a row written or moved since keeps that
/// write. True when it landed.
///
/// The contents are unchanged, but the fresh nonce looks like a
/// content write to the row's `updated_at` trigger, which would have
/// devices refetch it and move the environments' fingerprints. The
/// statement says otherwise: its CTE sets `cicada.cipher_conversion`
/// for its own transaction before the row is updated (the join reads
/// the CTE's row first), and the triggers keep the stamp of a row
/// whose envelope alone changed. A single statement runs in its own
/// transaction, so the setting ends with it.
pub async fn write_reencrypted_if(
  holder: EnvelopeHolder,
  id: Uuid,
  key: &EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<bool> {
  let (table, key_column, prefix) =
    (holder.table(), holder.key_column(), holder.prefix());
  let EncryptedData {
    key: data_key,
    key_nonce,
    data,
    data_nonce,
  } = data;
  let query = holder
    .bind_id(
      query_dyn(format!(
        "WITH conversion AS (\
          SELECT set_config('cicada.cipher_conversion', 'on', true)\
        ) \
        UPDATE {table} SET {prefix}_key = $2, {prefix}_key_nonce = $3, \
        {prefix}_data = $4, {prefix}_data_nonce = $5 \
        FROM conversion \
        WHERE {table}.id = $1 AND {key_column} = $6 \
        AND {prefix}_key = $7"
      )),
      id,
    )
    .bind(data_key)
    .bind(key_nonce);
  // A file's contents: the text form goes before the bytes are
  // bound, so the two are not held with the statement's copy.
  let query = if holder.binary_data() {
    let bytes = payload_bytes(&data, &data_nonce)?;
    drop(data);
    query.bind(bytes)
  } else {
    query.bind(data)
  };
  let landed = query
    .bind(data_nonce)
    .bind(id_uuid(key)?)
    .bind(expected_data_key)
    .execute(pool())
    .await
    .with_context(|| {
      format!("Failed to write the re-encrypted {}", holder.noun())
    })?
    .rows_affected()
    > 0;
  Ok(landed)
}

/// Writes a rewrapped data key (the key half of an envelope whose
/// data is on the cipher already) back onto the row, guarded like
/// [write_reencrypted_if]. The data does not change, so the row's
/// trigger tells the rewrap apart as for a key rotation. True when
/// it landed.
pub async fn write_rewrapped_if(
  holder: EnvelopeHolder,
  id: Uuid,
  key: &EncryptionKeyId,
  data: &EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<bool> {
  let (table, key_column, prefix) =
    (holder.table(), holder.key_column(), holder.prefix());
  let landed = holder
    .bind_id(
      query_dyn(format!(
        "UPDATE {table} SET {prefix}_key = $2, {prefix}_key_nonce = $3 \
        WHERE id = $1 AND {key_column} = $4 AND {prefix}_key = $5"
      )),
      id,
    )
    .bind(&data.key)
    .bind(&data.key_nonce)
    .bind(id_uuid(key)?)
    .bind(expected_data_key)
    .execute(pool())
    .await
    .with_context(|| {
      format!("Failed to write the rewrapped {}", holder.noun())
    })?
    .rows_affected()
    > 0;
  Ok(landed)
}

/// The number of envelopes under `key` with a layer on another
/// cipher than `cipher`, over every holder: what a conversion to
/// `cipher` left behind.
pub async fn count_unconverted_under(
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
) -> mogh_error::Result<u64> {
  let sum = EnvelopeHolder::ALL
    .map(|holder| holder.count_unconverted("$1", "$2"))
    .join(" + ");
  let count = query_dyn(format!("SELECT {sum} AS unconverted"))
    .bind(id_uuid(key)?)
    .bind(cipher.as_ref().to_string())
    .fetch_one(pool())
    .await
    .context("Failed to count unconverted envelopes")?
    .try_get::<i64, _>("unconverted")?;
  Ok(u64::try_from(count).unwrap_or_default())
}

/// The keys' `unconverted_items`: for each key whose conversion is
/// unfinished (`cipher_pending`), the envelopes under it with a
/// layer on another cipher than its own. The keys without one are
/// left out (0), sparing them the scan of everything under them.
pub async fn count_unconverted_pending(
  keys: &[EncryptionKeyId],
) -> mogh_error::Result<HashMap<Uuid, u64>> {
  let ids =
    keys.iter().map(id_uuid).collect::<Result<Vec<_>, _>>()?;
  let sum = EnvelopeHolder::ALL
    .map(|holder| holder.count_unconverted("k.id", "k.cipher"))
    .join(" + ");
  query_dyn(format!(
    "SELECT k.id, {sum} AS unconverted FROM encryption_keys k \
    WHERE k.id = ANY($1) AND k.cipher_pending"
  ))
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to count unconverted envelopes")?
  .iter()
  .map(|row| -> mogh_error::Result<_> {
    let count = row.try_get::<i64, _>("unconverted")?;
    Ok((
      row.try_get::<Uuid, _>("id")?,
      u64::try_from(count).unwrap_or_default(),
    ))
  })
  .collect()
}

/// The size of the ciphertext under `key`, over every holder: about
/// what a conversion reads and writes back (archived items and
/// checkpoints included). Read off the stored lengths, never the
/// data itself: the bytes of the content rows' ciphertext, the text
/// form's length for the other (small) envelopes.
pub async fn stored_bytes(
  key: &EncryptionKeyId,
) -> mogh_error::Result<u64> {
  let sum = EnvelopeHolder::ALL
    .map(|holder| {
      format!(
        "(SELECT COALESCE(SUM(octet_length(t.{prefix}_data)), 0) \
        FROM {} t WHERE t.{} = $1)",
        holder.table(),
        holder.key_column(),
        prefix = holder.prefix(),
      )
    })
    .join(" + ");
  let bytes = query_dyn(format!("SELECT ({sum})::BIGINT AS bytes"))
    .bind(id_uuid(key)?)
    .fetch_one(pool())
    .await
    .context("Failed to sum the ciphertext under the key")?
    .try_get::<i64, _>("bytes")?;
  Ok(u64::try_from(bytes).unwrap_or_default())
}

/// A key's stored verification blob: the random value, and its
/// encryption under the key (no associated data).
#[derive(Debug, Clone)]
pub struct StoredVerification {
  pub verification: String,
  pub encrypted: String,
  pub nonce: String,
}

/// The key's verification blob when it is encrypted with another
/// cipher than `cipher` (told by its nonce, like the envelopes): what
/// a conversion to `cipher` encrypts again. None when it is on
/// `cipher` already (or the key is gone).
pub async fn verification_to_convert(
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
) -> mogh_error::Result<Option<StoredVerification>> {
  let Some(row) = sqlx::query(
    "SELECT verification, verification_encrypted, verification_nonce \
    FROM encryption_keys WHERE id = $1 \
    AND nonce_cipher(verification_nonce) IS DISTINCT FROM $2",
  )
  .bind(id_uuid(key)?)
  .bind(cipher.as_ref().to_string())
  .fetch_optional(pool())
  .await
  .context("Failed to read the key's verification blob")?
  else {
    return Ok(None);
  };
  Ok(Some(StoredVerification {
    verification: row.try_get("verification")?,
    encrypted: row.try_get("verification_encrypted")?,
    nonce: row.try_get("verification_nonce")?,
  }))
}

/// Replaces the key's verification blob with `new` (encrypted with
/// `cipher`), compare-and-swap on the blob it replaces
/// (`expected_encrypted`, as read) and on the key still using
/// `cipher`: a conversion started by a later change of the cipher
/// keeps its own. True when it landed.
pub async fn replace_verification_if(
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
  new: &StoredVerification,
  expected_encrypted: &str,
) -> mogh_error::Result<bool> {
  let landed = sqlx::query(
    "UPDATE encryption_keys SET verification = $2, \
    verification_encrypted = $3, verification_nonce = $4 \
    WHERE id = $1 AND cipher = $5 AND verification_encrypted = $6",
  )
  .bind(id_uuid(key)?)
  .bind(&new.verification)
  .bind(&new.encrypted)
  .bind(&new.nonce)
  .bind(cipher.as_ref().to_string())
  .bind(expected_encrypted)
  .execute(pool())
  .await
  .context("Failed to replace the key's verification blob")?
  .rows_affected()
    > 0;
  Ok(landed)
}

/// Whether a conversion of `key` is unfinished (`cipher_pending`):
/// what sending the key's own cipher again finishes.
pub async fn conversion_pending(
  key: &EncryptionKeyId,
) -> mogh_error::Result<bool> {
  sqlx::query_scalar(
    "SELECT cipher_pending FROM encryption_keys WHERE id = $1",
  )
  .bind(id_uuid(key)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query the key's cipher conversion")
  .map(|pending| pending.unwrap_or_default())
  .map_err(Into::into)
}

/// Ends a conversion of `key` to `cipher`: its `cipher_pending`
/// set while `left` envelopes are still on another cipher, cleared
/// otherwise. Only while the key still uses `cipher`: a change
/// meanwhile started a conversion of its own.
pub async fn finish_conversion(
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
  left: u64,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE encryption_keys SET cipher_pending = $3 \
    WHERE id = $1 AND cipher = $2 AND cipher_pending IS DISTINCT FROM $3",
  )
  .bind(id_uuid(key)?)
  .bind(cipher.as_ref().to_string())
  .bind(left > 0)
  .execute(pool())
  .await
  .context("Failed to record the cipher conversion's outcome")?;
  Ok(())
}
