//! The second factors: the TOTP enrollment (its envelope, the
//! recovery codes, the key rotations' reads and writes) and the
//! passkey.

use cicada_client::entities::{
  EncryptedData,
  encryption_key::EncryptionKeyId,
  user::{UserId, UserListItem},
};
use mogh_auth_server::passkey::Passkey;
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::{
  pool,
  records::UserRecord,
  row::{user_list_item, user_record},
  sql::{conflict_on_unique_violation, id_uuid, parse_id},
};

/// Stores a TOTP enrollment (`Some`: the sealed secret and the key
/// it rests under) or clears it (`None`), with the recovery codes'
/// bcrypt hashes in the same statement: an enrollment replaces
/// both, an unenrollment clears both. Either way the last accepted
/// step ([consume_totp_step]) is cleared: it belonged to the
/// previous secret, whose codes no longer pass the check anyway.
pub async fn update_user_totp(
  id: &str,
  totp: Option<(&EncryptionKeyId, EncryptedData)>,
  recovery_codes: Vec<String>,
) -> mogh_error::Result<UserRecord> {
  let (encryption_key, secret) = match totp {
    Some((encryption_key, secret)) => {
      (Some(id_uuid(encryption_key)?), Some(secret))
    }
    None => (None, None),
  };
  let (key, key_nonce, data, data_nonce) = match secret {
    Some(secret) => (
      Some(secret.key),
      Some(secret.key_nonce),
      Some(secret.data),
      Some(secret.data_nonce),
    ),
    None => (None, None, None, None),
  };
  sqlx::query(
    "UPDATE users SET totp_encryption_key = $2, \
    totp_key = $3, totp_key_nonce = $4, \
    totp_data = $5, totp_data_nonce = $6, \
    totp_recovery_codes = $7, totp_last_step = NULL \
    WHERE id = $1 RETURNING *",
  )
  .bind(parse_id::<UserId>(id)?)
  .bind(encryption_key)
  .bind(key)
  .bind(key_nonce)
  .bind(data)
  .bind(data_nonce)
  .bind(recovery_codes)
  .fetch_optional(pool())
  .await
  .context("Failed to update user TOTP")
  .map_err(|e| conflict_on_unique_violation(e.into()))?
  .as_ref()
  .map(user_record)
  .context("No user found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Writes a rotated TOTP envelope back under `encryption_key`,
/// guarded on the wrapped DEK `expected_key` it was read with: an
/// enrollment (or unenrollment) since the read keeps its own
/// envelope. False when the guard failed.
pub async fn update_user_totp_if(
  id: &UserId,
  encryption_key: &EncryptionKeyId,
  secret: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE users SET totp_encryption_key = $2, \
      totp_key = $3, totp_key_nonce = $4, \
      totp_data = $5, totp_data_nonce = $6 \
      WHERE id = $1 AND totp_key = $7",
    )
    .bind(id_uuid(id)?)
    .bind(id_uuid(encryption_key)?)
    .bind(secret.key)
    .bind(secret.key_nonce)
    .bind(secret.data)
    .bind(secret.data_nonce)
    .bind(expected_key)
    .execute(pool())
    .await
    .context("Failed to rotate user TOTP secret")
    .map_err(|e| conflict_on_unique_violation(e.into()))?
    .rows_affected()
      > 0,
  )
}

/// Users whose TOTP secret is encrypted with the key.
pub async fn list_users_by_totp_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<UserListItem>> {
  sqlx::query(
    "SELECT * FROM users \
    WHERE totp_encryption_key = $1 ORDER BY username ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query users by TOTP encryption key")?
  .iter()
  .map(user_list_item)
  .collect()
}

/// Full user records whose TOTP secret is encrypted with the key,
/// for key-wide rotation.
pub async fn list_user_records_by_totp_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<UserRecord>> {
  sqlx::query("SELECT * FROM users WHERE totp_encryption_key = $1")
    .bind(id_uuid(id)?)
    .fetch_all(pool())
    .await
    .context("Failed to query user records by TOTP encryption key")?
    .iter()
    .map(user_record)
    .collect()
}

/// Full user records whose TOTP secret rests under another key
/// than `key`: the users' part of moving every app secret onto the
/// app key.
pub async fn list_user_records_with_totp_off_key(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<UserRecord>> {
  sqlx::query(
    "SELECT * FROM users \
    WHERE totp_encryption_key IS NOT NULL \
      AND totp_encryption_key <> $1 \
    ORDER BY username ASC",
  )
  .bind(id_uuid(key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query users with TOTP under another key")?
  .iter()
  .map(user_record)
  .collect()
}

/// Marks the TOTP time `step` of an accepted code as used for the
/// user, if it is later than the last one accepted: true when it
/// was, false for a step already used, an earlier one, or no such
/// user. A code is then accepted once (RFC 6238 §5.2), across Core
/// restarts too, which the auth server's in-process default can't
/// hold. One conditional UPDATE: of two logins racing with the same
/// code, the second waits for the first's row lock and then sees
/// the step taken.
pub async fn consume_totp_step(
  id: &str,
  step: u64,
) -> mogh_error::Result<bool> {
  let step = i64::try_from(step).context("TOTP step out of range")?;
  let consumed = sqlx::query(
    "UPDATE users SET totp_last_step = $2 \
     WHERE id = $1 \
       AND (totp_last_step IS NULL OR totp_last_step < $2)",
  )
  .bind(parse_id::<UserId>(id)?)
  .bind(step)
  .execute(pool())
  .await
  .context("Failed to store the user's last TOTP step")?
  .rows_affected();
  Ok(consumed == 1)
}

/// Consumes one of the user's TOTP recovery codes, named by its
/// stored bcrypt hash: every code logs in once. The removal is
/// conditional on the hash still being there, so of two concurrent
/// recovery logins with the same code only one passes, the other
/// gets the 401 of an invalid code.
pub async fn remove_totp_recovery_code(
  id: &str,
  hashed_code: &str,
) -> mogh_error::Result<()> {
  let removed = sqlx::query(
    "UPDATE users
     SET totp_recovery_codes = array_remove(totp_recovery_codes, $2)
     WHERE id = $1 AND $2 = ANY(totp_recovery_codes)",
  )
  .bind(parse_id::<UserId>(id)?)
  .bind(hashed_code)
  .execute(pool())
  .await
  .context("Failed to remove TOTP recovery code")?
  .rows_affected();
  if removed == 0 {
    return Err(
      anyhow!("Invalid recovery code")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }
  Ok(())
}

/// Stores the passkey a login with it used, with its new signature
/// counter, only while the user's stored passkey is still that
/// credential (its `cred_id`): an unenrollment or a re-enrollment
/// made while the login was under way is never written over with
/// the passkey it replaced. False when it wasn't.
pub async fn update_user_passkey_counter(
  id: &str,
  passkey: &Passkey,
) -> mogh_error::Result<bool> {
  let passkey = serde_json::to_value(passkey)
    .context("Failed to serialize the passkey")?;
  let credential = passkey["cred"]["cred_id"].clone();
  if credential.is_null() {
    return Err(anyhow!("The passkey has no credential id").into());
  }
  let updated = sqlx::query(
    "UPDATE users SET passkey = $1 \
     WHERE id = $2 AND passkey -> 'cred' -> 'cred_id' = $3",
  )
  .bind(&passkey)
  .bind(parse_id::<UserId>(id)?)
  .bind(credential)
  .execute(pool())
  .await
  .context("Failed to update the user's passkey counter")?
  .rows_affected();
  Ok(updated == 1)
}

pub async fn update_user_passkey(
  id: String,
  passkey: Option<Passkey>,
) -> mogh_error::Result<UserRecord> {
  let passkey: Option<serde_json::Value> =
    if let Some(passkey) = passkey {
      serde_json::from_str(&serde_json::to_string(&passkey)?)?
    } else {
      None
    };
  sqlx::query(
    "UPDATE users SET passkey = $1 WHERE id = $2 RETURNING *",
  )
  .bind(passkey)
  .bind(parse_id::<UserId>(&id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to update user passkey")
  .map_err(|e| conflict_on_unique_violation(e.into()))?
  .as_ref()
  .map(user_record)
  .context("No user update result")
  .status_code(StatusCode::NOT_FOUND)?
}
