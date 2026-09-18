use cicada_client::{
  api::write::{CreateDevice, UpdateDevice},
  entities::device::{
    DeviceId, DevicePublicKey, DeviceRecord, DeviceSortBy,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  pool,
  row::device_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for DeviceSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      DeviceSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      DeviceSortBy::Enabled => SortKeys {
        keys: &["enabled"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: true,
      },
      // Live state, not a table column: the `connected` output
      // column [list_all_devices] derives from the registry's id
      // set. Within each group, most recently seen first, never
      // connected last.
      DeviceSortBy::Connected => SortKeys {
        keys: &["connected"],
        tiebreak: &[
          "last_seen_at DESC NULLS LAST",
          "LOWER(name)",
          "name",
        ],
        natural_desc: true,
      },
      DeviceSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      DeviceSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// When a key of device `d` stops authenticating: the device's
/// `key_max_age_secs` after the later of the key's `created_at`
/// and the last change of the max age (`key_max_age_set_at`), so
/// a change never expires a key at once; NULL when the device's
/// keys never expire. `{k}` is the key row's alias.
macro_rules! key_expires_sql {
  ($k:literal) => {
    concat!(
      "CASE WHEN d.key_max_age_secs > 0 THEN GREATEST(",
      $k,
      ".created_at, d.key_max_age_set_at) \
       + d.key_max_age_secs * interval '1 second' END"
    )
  };
}

/// The device's public keys (`device_public_keys`) aggregated into
/// one json column, oldest first, each with its `expires_at`. The row mapper
/// (`row::device_record`) requires it, so every select of a device
/// row lists `d.*, PUBLIC_KEYS_COL` over `devices d` (or over the
/// `d` CTE of a delete: a data-modifying CTE and the subqueries of
/// its outer statement share one snapshot, so the deleted device's
/// keys are still visible to it).
pub(crate) const PUBLIC_KEYS_COL: &str = concat!(
  "(SELECT COALESCE(json_agg(json_build_object(",
  "'public_key', k.public_key, 'created_at', k.created_at, ",
  "'expires_at', ",
  key_expires_sql!("k"),
  ") ORDER BY k.created_at, k.public_key), '[]'::json) ",
  "FROM device_public_keys k WHERE k.device_id = d.id) AS public_keys"
);

/// The shortest nonzero `key_max_age_secs`: a rotation reconnects
/// the websocket, and the periphery rotates at two thirds of the
/// age, so anything shorter reads as a typo.
pub const MIN_KEY_MAX_AGE_SECS: u64 = 60 * 60;
/// The longest `key_max_age_secs` (100 years), keeping the expiry
/// arithmetic in range.
pub const MAX_KEY_MAX_AGE_SECS: u64 = 100 * 365 * 24 * 60 * 60;

/// Validates a `key_max_age_secs` / `device_key_max_age_secs`: 0
/// (never expires) or [MIN_KEY_MAX_AGE_SECS] ..=
/// [MAX_KEY_MAX_AGE_SECS], 400 otherwise.
pub fn validate_key_max_age(secs: u64) -> mogh_error::Result<i64> {
  if secs != 0
    && !(MIN_KEY_MAX_AGE_SECS..=MAX_KEY_MAX_AGE_SECS).contains(&secs)
  {
    return Err(
      anyhow!(
        "Invalid key max age {secs}s: 0 (never expires), or \
        {MIN_KEY_MAX_AGE_SECS}s (an hour) up to \
        {MAX_KEY_MAX_AGE_SECS}s (100 years)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(secs as i64)
}

/// A public key as stored and matched: whitespace trimmed, never
/// empty (400).
pub fn normalize_public_key(
  public_key: &str,
) -> mogh_error::Result<String> {
  let public_key = public_key.trim();
  if public_key.is_empty() {
    return Err(
      anyhow!("A device public key cannot be empty")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(public_key.to_string())
}

/// [normalize_public_key] over a device's key list: entries
/// trimmed, blanks dropped, repeats removed (order kept), and at
/// least one key left (400): a device without a key could never
/// authenticate again, and only an admin could repair it.
pub fn normalize_public_keys(
  public_keys: Vec<String>,
) -> mogh_error::Result<Vec<String>> {
  let mut keys: Vec<String> = Vec::with_capacity(public_keys.len());
  for key in public_keys {
    let key = key.trim();
    if !key.is_empty() && !keys.iter().any(|k| k == key) {
      keys.push(key.to_string());
    }
  }
  if keys.is_empty() {
    return Err(
      anyhow!("A device needs at least one public key")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(keys)
}

/// `connected` is the live websocket registry's device id set
/// (see `crate::ws::registry`), selected as a derived `connected`
/// column so [DeviceSortBy::Connected] can order on it server
/// side, across pages. Callers without live state (tests) pass an
/// empty slice. The record mapper ignores the column: the read api
/// overlays the full live state itself.
pub async fn list_all_devices(
  terms: &[String],
  connected: &[DeviceId],
  page: Page,
  sort: Sort<DeviceSortBy>,
) -> mogh_error::Result<Vec<DeviceRecord>> {
  let (limit, offset) = page.binds();
  let connected = ids_uuid(connected)?;
  let order = sort.order();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT d.*, {PUBLIC_KEYS_COL}, (d.id = ANY($3)) AS connected
       FROM devices d
       WHERE TRUE{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(connected),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query for Devices")?
  .iter()
  .map(device_record)
  .collect()
}

pub async fn get_device(
  device_id: &str,
) -> mogh_error::Result<DeviceRecord> {
  find_device_uuid(parse_id::<DeviceId>(device_id)?)
    .await?
    .context("No device found with given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// The device row by id, or None when it no longer exists — for
/// callers (the ws session recheck) that must distinguish a
/// removed device from a transient query failure.
pub async fn find_device(
  id: &DeviceId,
) -> mogh_error::Result<Option<DeviceRecord>> {
  find_device_uuid(parse_id::<DeviceId>(&id.0)?).await
}

async fn find_device_uuid(
  id: Uuid,
) -> mogh_error::Result<Option<DeviceRecord>> {
  query_dyn(format!(
    "SELECT d.*, {PUBLIC_KEYS_COL} FROM devices d WHERE d.id = $1"
  ))
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for device")?
  .as_ref()
  .map(device_record)
  .transpose()
}

/// The device one of whose keys is `public_key` (the signature
/// authentication lookup), or None.
pub async fn find_device_with_public_key(
  public_key: String,
) -> mogh_error::Result<Option<DeviceRecord>> {
  query_dyn(format!(
    "SELECT d.*, {PUBLIC_KEYS_COL} FROM devices d
     WHERE d.id = (
       SELECT device_id FROM device_public_keys WHERE public_key = $1
     )"
  ))
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for device")?
  .as_ref()
  .map(device_record)
  .transpose()
}

/// One of the device's keys (with its `created_at` and
/// `expires_at`) and the device's `key_max_age_secs`, or None when
/// the device does not have the key.
pub async fn find_device_public_key(
  device_id: &DeviceId,
  public_key: &str,
) -> mogh_error::Result<Option<(DevicePublicKey, u64)>> {
  sqlx::query(concat!(
    "SELECT k.public_key, k.created_at, d.key_max_age_secs, ",
    key_expires_sql!("k"),
    " AS expires_at
     FROM device_public_keys k JOIN devices d ON d.id = k.device_id
     WHERE k.device_id = $1 AND k.public_key = $2"
  ))
  .bind(id_uuid(device_id)?)
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for device public key")?
  .map(|row| {
    Ok((
      DevicePublicKey {
        public_key: row.try_get("public_key")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
      },
      row.try_get::<i64, _>("key_max_age_secs")? as u64,
    ))
  })
  .transpose()
}

/// Persist a connected device's last_seen (see
/// `crate::ws::registry`). Monotonic: never moves the column
/// backwards (a stale flush racing a fresher one).
pub async fn set_device_last_seen(
  id: &DeviceId,
  last_seen: chrono::DateTime<chrono::Utc>,
) -> mogh_error::Result<()> {
  sqlx::query(
    "UPDATE devices
     SET last_seen_at = GREATEST(COALESCE(last_seen_at, 'epoch'), $2)
     WHERE id = $1",
  )
  .bind(parse_id::<DeviceId>(&id.0)?)
  .bind(last_seen)
  .execute(pool())
  .await
  .context("Failed to persist device last_seen")?;
  Ok(())
}

/// Adds the keys the device does not have yet. A key held by
/// another device hits the primary key (23505, mapped to 409 by
/// the dispatcher).
async fn insert_public_keys(
  tx: &mut Transaction<'_, Postgres>,
  device_id: Uuid,
  public_keys: &[String],
  created_at: chrono::DateTime<chrono::Utc>,
) -> mogh_error::Result<()> {
  sqlx::query(
    "INSERT INTO device_public_keys (public_key, device_id, created_at)
     SELECT k, $1, $2 FROM unnest($3::text[]) AS k
     WHERE NOT EXISTS (
       SELECT 1 FROM device_public_keys e
       WHERE e.public_key = k AND e.device_id = $1
     )",
  )
  .bind(device_id)
  .bind(created_at)
  .bind(public_keys)
  .execute(&mut **tx)
  .await
  .context("Failed to add device public keys")?;
  Ok(())
}

/// Locks the device row for the rest of the transaction (key list
/// changes serialize on it), 404 when the device is gone. Returns
/// whether the device is enabled.
async fn lock_device(
  tx: &mut Transaction<'_, Postgres>,
  device_id: Uuid,
) -> mogh_error::Result<bool> {
  sqlx::query_scalar(
    "SELECT enabled FROM devices WHERE id = $1 FOR UPDATE",
  )
  .bind(device_id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to lock device")?
  .context("No device found with given ID")
  .status_code(StatusCode::NOT_FOUND)
}

/// A key list change is a config change: bumps `updated_at` (the
/// devices trigger leaves an explicit value alone).
async fn touch_device(
  tx: &mut Transaction<'_, Postgres>,
  device_id: Uuid,
) -> mogh_error::Result<()> {
  sqlx::query("UPDATE devices SET updated_at = now() WHERE id = $1")
    .bind(device_id)
    .execute(&mut **tx)
    .await
    .context("Failed to touch device")?;
  Ok(())
}

pub async fn create_device(
  mut body: CreateDevice,
) -> mogh_error::Result<DeviceRecord> {
  let public_keys =
    normalize_public_keys(std::mem::take(&mut body.public_keys))?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  let mut insert = InsertBuilder::new("devices");
  set_fields!(insert, body: {
    name,
    enabled,
    groups,
    cidr_whitelist,
    key_max_age_secs => validate_key_max_age(body.key_max_age_secs)?,
  });
  let row = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create Device on database")?;
  let id: Uuid = row.try_get("id")?;
  let created_at = row.try_get("created_at")?;
  insert_public_keys(&mut tx, id, &public_keys, created_at).await?;
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(
    find_device_uuid(id)
      .await?
      .context("Failed to read back the created device")?,
  )
}

/// Updates the row fields, and when `public_keys` is given
/// replaces the key list: keys kept keep their `created_at`,
/// dropped ones are removed, new ones added.
pub async fn update_device(
  mut body: UpdateDevice,
) -> mogh_error::Result<DeviceRecord> {
  let public_keys = body
    .public_keys
    .take()
    .map(normalize_public_keys)
    .transpose()?;
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  let mut update = UpdateBuilder::new("devices");
  let key_max_age_secs = body
    .key_max_age_secs
    .map(validate_key_max_age)
    .transpose()?;
  // The keys' expiry counts from the last max age change (see
  // key_expires_sql), a change of value: the same value sent again
  // (Terraform re-sends every field on an update) must not move it.
  if let Some(new_max_age) = key_max_age_secs
    && let Some(current) = sqlx::query_scalar::<_, i64>(
      "SELECT key_max_age_secs FROM devices WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to lock device")?
    && current != new_max_age
  {
    update.set("key_max_age_set_at", chrono::Utc::now());
  }
  set_opt_fields!(update, body: {
    name,
    enabled,
    groups,
    cidr_whitelist,
    key_max_age_secs => key_max_age_secs,
  });
  update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update device")?
    .context("Failed to find device with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  if let Some(public_keys) = public_keys {
    sqlx::query(
      "DELETE FROM device_public_keys
       WHERE device_id = $1 AND NOT (public_key = ANY($2))",
    )
    .bind(id)
    .bind(&public_keys)
    .execute(&mut *tx)
    .await
    .context("Failed to remove device public keys")?;
    insert_public_keys(&mut tx, id, &public_keys, chrono::Utc::now())
      .await?;
  }
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(
    find_device_uuid(id)
      .await?
      .context("Failed to read back the updated device")?,
  )
}

/// Adds one key to the device (no-op for a key it already has).
pub async fn add_device_public_key(
  id: &DeviceId,
  public_key: &str,
) -> mogh_error::Result<DeviceRecord> {
  let public_key = normalize_public_key(public_key)?;
  let id = id_uuid(id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  lock_device(&mut tx, id).await?;
  insert_public_keys(
    &mut tx,
    id,
    std::slice::from_ref(&public_key),
    chrono::Utc::now(),
  )
  .await?;
  touch_device(&mut tx, id).await?;
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(
    find_device_uuid(id)
      .await?
      .context("Failed to read back the updated device")?,
  )
}

/// Removes every key of the device except `keep`, in one
/// transaction under the device row lock, so a key added
/// concurrently either lands before (and is removed) or waits for
/// the commit (and sees only `keep`). 404 when `keep` itself is no
/// longer on the device: a session whose key was already retired
/// must not strip the device of every key. Returns the removed
/// keys, oldest first.
pub async fn retire_other_device_public_keys(
  id: &DeviceId,
  keep: &str,
) -> mogh_error::Result<Vec<DevicePublicKey>> {
  let id = id_uuid(id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  lock_device(&mut tx, id).await?;
  let kept = sqlx::query(
    "SELECT 1 FROM device_public_keys
     WHERE device_id = $1 AND public_key = $2",
  )
  .bind(id)
  .bind(keep)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query device public key")?
  .is_some();
  if !kept {
    return Err(
      anyhow!(
        "The key this request was signed with is no longer on the \
        device"
      )
      .status_code(StatusCode::NOT_FOUND),
    );
  }
  let mut retired = sqlx::query(concat!(
    "DELETE FROM device_public_keys k USING devices d
     WHERE d.id = k.device_id AND k.device_id = $1
       AND k.public_key <> $2
     RETURNING k.public_key, k.created_at, ",
    key_expires_sql!("k"),
    " AS expires_at"
  ))
  .bind(id)
  .bind(keep)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to retire device public keys")?
  .iter()
  .map(|row| {
    Ok(DevicePublicKey {
      public_key: row.try_get("public_key")?,
      created_at: row.try_get("created_at")?,
      expires_at: row.try_get("expires_at")?,
    })
  })
  .collect::<mogh_error::Result<Vec<_>>>()?;
  if !retired.is_empty() {
    touch_device(&mut tx, id).await?;
  }
  tx.commit().await.context("Failed to commit transaction")?;
  retired.sort_by(|a, b| {
    (a.created_at, &a.public_key).cmp(&(b.created_at, &b.public_key))
  });
  Ok(retired)
}

/// Uses the recovery key `recovery_key_id`: sets its
/// `consumed_at` (only if unused and unexpired, 401 otherwise) and
/// replaces the device's public keys with `public_key`, in one
/// transaction. A disabled device (403) or a key held by another
/// device (23505 → 409) rolls everything back, the recovery key
/// included. Returns the recovered device.
pub async fn recover_device(
  recovery_key_id: Uuid,
  public_key: &str,
) -> mogh_error::Result<DeviceRecord> {
  let public_key = normalize_public_key(public_key)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  // The UPDATE row lock serializes concurrent uses: the second
  // sees consumed_at set and matches nothing.
  let device_id: Uuid = sqlx::query_scalar(
    "UPDATE recovery_keys SET consumed_at = now()
     WHERE id = $1 AND consumed_at IS NULL
       AND (expires_at IS NULL OR expires_at > now())
     RETURNING device_id",
  )
  .bind(recovery_key_id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to consume recovery key")?
  .context("Invalid client credentials")
  .status_code(StatusCode::UNAUTHORIZED)?;
  if !lock_device(&mut tx, device_id).await? {
    // Dropping the transaction keeps the recovery key unused.
    return Err(
      anyhow!(
        "Device is disabled: recovery restores its key, not the \
        access an admin revoked"
      )
      .status_code(StatusCode::FORBIDDEN),
    );
  }
  sqlx::query("DELETE FROM device_public_keys WHERE device_id = $1")
    .bind(device_id)
    .execute(&mut *tx)
    .await
    .context("Failed to remove device public keys")?;
  insert_public_keys(
    &mut tx,
    device_id,
    std::slice::from_ref(&public_key),
    chrono::Utc::now(),
  )
  .await?;
  touch_device(&mut tx, device_id).await?;
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(
    find_device_uuid(device_id)
      .await?
      .context("Failed to read back the recovered device")?,
  )
}

pub async fn delete_device(
  id: String,
) -> mogh_error::Result<DeviceRecord> {
  query_dyn(format!(
    "WITH d AS (DELETE FROM devices WHERE id = $1 RETURNING *)
     SELECT d.*, {PUBLIC_KEYS_COL} FROM d"
  ))
  .bind(parse_id::<DeviceId>(&id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to delete device")?
  .as_ref()
  .map(device_record)
  .context("No Device matching given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_devices(
  ids: Vec<DeviceId>,
) -> mogh_error::Result<Vec<DeviceRecord>> {
  let ids = ids_uuid(&ids)?;
  query_dyn(format!(
    "WITH d AS (DELETE FROM devices WHERE id = ANY($1) RETURNING *)
     SELECT d.*, {PUBLIC_KEYS_COL} FROM d"
  ))
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to delete devices")?
  .iter()
  .map(device_record)
  .collect()
}
