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
  "'public_key', k.public_key, 'post_quantum', k.post_quantum, ",
  "'created_at', k.created_at, ",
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

/// The shortest nonzero `delete_after_disconnect_secs` (ten
/// minutes): a healthy device cut off from Core is counted gone
/// from its last frame, takes up to Core's liveness timeout to
/// notice itself, then backs off between reconnection attempts up
/// to `ws_reconnect_max_backoff_secs` (five minutes by default),
/// and the sweep looks once a minute. Ten minutes covers that with
/// room; an operator raising the device's backoff raises the window
/// along.
pub const MIN_DELETE_AFTER_DISCONNECT_SECS: u64 = 10 * 60;

/// Validates a `delete_after_disconnect_secs` /
/// `device_delete_after_disconnect_secs`: 0 (the device is kept) or
/// [MIN_DELETE_AFTER_DISCONNECT_SECS] ..= [MAX_KEY_MAX_AGE_SECS],
/// 400 otherwise.
pub fn validate_delete_after_disconnect(
  secs: u64,
) -> mogh_error::Result<i64> {
  if secs != 0
    && !(MIN_DELETE_AFTER_DISCONNECT_SECS..=MAX_KEY_MAX_AGE_SECS)
      .contains(&secs)
  {
    return Err(
      anyhow!(
        "Invalid delete after disconnect {secs}s: 0 (the device is \
        kept), or {MIN_DELETE_AFTER_DISCONNECT_SECS}s (ten minutes) \
        up to {MAX_KEY_MAX_AGE_SECS}s (100 years)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(secs as i64)
}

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

/// Whose public key [normalize_public_key] is given: the kind of
/// key its errors name. The rule is the same for each.
#[derive(Debug, Clone, Copy)]
pub enum PublicKeyKind {
  Device,
  OnboardingKey,
}

/// A public key a request registers for a credential which signs
/// requests ([normalize_public_key]): the Ed25519 public key as
/// stored and matched, and the fingerprint of its ML-DSA-65 key
/// when it was given with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenKey {
  /// The canonical base64 spki der a signed request names its
  /// signer by.
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key (`mogh_pki::pq::PqFingerprint`),
  /// given as `<public key>.<fingerprint>`, which enrolls the key.
  pub post_quantum: Option<String>,
}

/// A public key given in a request, as stored and matched: an
/// Ed25519 public key, as pem (the `.pub` file beside a key file)
/// or base64 spki der, surrounding whitespace ignored, stored as
/// the canonical base64 spki der a signed request names its signer
/// by. The signer is looked up by exact string, so a key stored in
/// any other form could never match one. It may be followed by the
/// fingerprint of its ML-DSA-65 key (`<public key>.<fingerprint>`,
/// `mogh_pki::pq::HybridPublicKey`, as Cicada's clients register the
/// keys they hold), kept as [GivenKey::post_quantum].
///
/// 400 when empty; when it is a key of another algorithm, saying
/// which one is needed (an X25519 key, as these keys were before
/// requests were signed with Ed25519); when the fingerprint is
/// malformed; and, with the cause, for anything else mogh_pki
/// refuses (no public key, a low order point, a non canonical
/// encoding). The errors never contain the given value: they are
/// logged and audited, and it may be a private key, given by
/// mistake.
pub fn normalize_public_key(
  kind: PublicKeyKind,
  public_key: &str,
) -> mogh_error::Result<GivenKey> {
  let (empty, not_ed25519) = match kind {
    PublicKeyKind::Device => (
      "A device public key cannot be empty",
      "Invalid public key: device keys are Ed25519 keys",
    ),
    PublicKeyKind::OnboardingKey => (
      "An onboarding key's public key cannot be empty",
      "Invalid public key: onboarding keys are Ed25519 keys",
    ),
  };
  let public_key = public_key.trim();
  if public_key.is_empty() {
    return Err(anyhow!(empty).status_code(StatusCode::BAD_REQUEST));
  }
  mogh_pki::pq::HybridPublicKey::parse(
    mogh_pki::PkiKind::Signature,
    public_key,
  )
  .map(|key| GivenKey {
    public_key: key.public_key.into_inner(),
    post_quantum: key
      .post_quantum
      .map(mogh_pki::pq::PqFingerprint::into_inner),
  })
  .map_err(|e| {
    // The part after the last `.` is the fingerprint, as the parse
    // splits it: told apart from a key which is none.
    let bad_fingerprint = public_key
      .rsplit_once(mogh_pki::pq::HYBRID_SEPARATOR)
      .is_some_and(|(_, fingerprint)| {
        mogh_pki::pq::PqFingerprint::parse(fingerprint).is_err()
      });
    if bad_fingerprint {
      e.context(INVALID_FINGERPRINT)
    } else if e.is::<mogh_pki::WrongKeyAlgorithm>() {
      e.context(not_ed25519)
    } else {
      e.context("Invalid public key")
    }
  })
  .status_code(StatusCode::BAD_REQUEST)
}

/// How the refusal (400) of a public key given with a fingerprint
/// which is none starts.
pub const INVALID_FINGERPRINT: &str = "Invalid public key: the part after the last '.' is not the fingerprint of a post-quantum key (<public key>.<fingerprint>, the fingerprint the base64 of 32 bytes)";

/// The fingerprint a key a credential has keeps through a write
/// which names it again (`given`): the stored one when the key is
/// given without one (a config holding plain public keys never
/// un-enrolls a key), the given one where none is stored (the key is
/// enrolled), the same one again. Another one than the stored one is
/// refused (409): un-enrolling or replacing the post-quantum key of a
/// key is removing the key, then adding it again.
pub fn kept_post_quantum(
  stored: Option<&str>,
  given: Option<&str>,
) -> mogh_error::Result<Option<String>> {
  match (stored, given) {
    (Some(stored), Some(given)) if stored != given => Err(
      anyhow!(
        "{POST_QUANTUM_KEY_CONFLICT}: to change it, remove the key and add it again"
      )
      .status_code(StatusCode::CONFLICT),
    ),
    (Some(stored), _) => Ok(Some(stored.to_string())),
    (None, given) => Ok(given.map(str::to_string)),
  }
}

/// How the refusal (409) of a key given with another fingerprint than
/// the one it is enrolled with starts ([kept_post_quantum]).
pub const POST_QUANTUM_KEY_CONFLICT: &str = "This public key is enrolled with another post-quantum key than the fingerprint given";

/// [normalize_public_key] over a device's key list: each entry
/// normalized (one that is no key refuses the list, 400), blanks
/// dropped, and repeats removed by the canonical form (a pem and
/// its base64 are the same key; order kept), a fingerprint given
/// with any of them kept. The same key given with two fingerprints
/// is refused (400). None may be left: whether a device may hold no
/// key is the caller's rule ([require_public_key]). Linear in the
/// list: an onboarding key's holder reaches this with no capability
/// at all.
pub fn normalize_public_keys(
  public_keys: Vec<String>,
) -> mogh_error::Result<Vec<GivenKey>> {
  let mut keys = Vec::<GivenKey>::new();
  let mut at = std::collections::HashMap::<String, usize>::new();
  for key in public_keys.iter().filter(|key| !key.trim().is_empty()) {
    let key = normalize_public_key(PublicKeyKind::Device, key)?;
    match at.get(&key.public_key) {
      None => {
        at.insert(key.public_key.clone(), keys.len());
        keys.push(key);
      }
      Some(&i) => match (&keys[i].post_quantum, key.post_quantum) {
        (Some(first), Some(again)) if *first != again => {
          return Err(
            anyhow!(
              "A public key is given twice, with two post-quantum fingerprints"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        (None, again @ Some(_)) => keys[i].post_quantum = again,
        _ => {}
      },
    }
  }
  Ok(keys)
}

/// At least one key in a list, as given or normalized (blanks are
/// none, 400). The rule of an update, which never leaves a device
/// without a key (it could not authenticate again), and of an
/// onboarding device, which registers the key it signs with. Only a
/// user creates a device without one ([create_device]): a recovery
/// key gives it its first.
pub fn require_public_key(
  public_keys: &[String],
) -> mogh_error::Result<()> {
  if public_keys.iter().all(|key| key.trim().is_empty()) {
    return Err(no_public_key());
  }
  Ok(())
}

/// The refusal (400) of a device left without a key, see
/// [require_public_key].
fn no_public_key() -> mogh_error::Error {
  anyhow!("A device needs at least one public key")
    .status_code(StatusCode::BAD_REQUEST)
}

/// The devices whose groups all fall within `managed_groups`
/// (None: every device). `connected` is the live websocket
/// registry's device id set
/// (see `crate::ws::registry`), selected as a derived `connected`
/// column so [DeviceSortBy::Connected] can order on it server
/// side, across pages. Callers without live state (tests) pass an
/// empty slice. The record mapper ignores the column: the read api
/// overlays the full live state itself.
pub async fn list_all_devices(
  terms: &[String],
  groups: &[String],
  connected: &[DeviceId],
  page: Page,
  sort: Sort<DeviceSortBy>,
  managed_groups: Option<std::collections::HashSet<String>>,
) -> mogh_error::Result<Vec<DeviceRecord>> {
  let (limit, offset) = page.binds();
  let connected = ids_uuid(connected)?;
  let order = sort.order();
  let terms_sql = terms_clause("name", 6, terms);
  let managed_groups = managed_groups
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  bind_terms(
    query_dyn(format!(
      "SELECT d.*, {PUBLIC_KEYS_COL}, (d.id = ANY($3)) AS connected
       FROM devices d
       WHERE ($4::text[] IS NULL
         OR within_groups(d.groups, $4))
         AND (cardinality($5::text[]) = 0 OR d.groups && $5){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(connected)
    .bind(managed_groups)
    .bind(groups),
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
    "SELECT k.public_key, k.post_quantum, k.created_at, ",
    "d.key_max_age_secs, ",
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
        post_quantum: row.try_get("post_quantum")?,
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

/// [set_device_last_seen] for many devices in one statement: the
/// periodic flush of every connected device. Monotonic like it; a
/// device given more than once moves to its latest stamp.
pub async fn set_devices_last_seen(
  seen: &[(DeviceId, chrono::DateTime<chrono::Utc>)],
) -> mogh_error::Result<()> {
  if seen.is_empty() {
    return Ok(());
  }
  let mut ids = Vec::with_capacity(seen.len());
  let mut stamps = Vec::with_capacity(seen.len());
  for (id, last_seen) in seen {
    ids.push(id_uuid(id)?);
    stamps.push(*last_seen);
  }
  sqlx::query(
    "UPDATE devices d
     SET last_seen_at = GREATEST(COALESCE(d.last_seen_at, 'epoch'), v.seen)
     FROM (
       SELECT id, MAX(seen) AS seen
       FROM unnest($1::uuid[], $2::timestamptz[]) AS v(id, seen)
       GROUP BY id
     ) v
     WHERE d.id = v.id",
  )
  .bind(ids)
  .bind(stamps)
  .execute(pool())
  .await
  .context("Failed to persist devices' last_seen")?;
  Ok(())
}

/// Adds the keys the device does not have yet, with the fingerprint
/// each is given with. A key the device has keeps its fingerprint
/// ([kept_post_quantum]): one given with a fingerprint where it has
/// none is enrolled, one given with another one than its own is
/// refused (409). A key left without one is refused (400) where Core
/// only takes enrolled keys
/// ([require_fingerprint](crate::auth::post_quantum::require_fingerprint)).
/// A key held by another device hits the primary key (23505, mapped
/// to 409 by the dispatcher).
///
/// Run under the device row lock (or on a device created in `tx`),
/// which every key list change holds: the keys' rows are read
/// `FOR UPDATE` too, so an enrollment by a request
/// ([pin_device_public_key_post_quantum]) either lands before (and
/// is compared) or waits for the commit (and finds the key enrolled).
async fn insert_public_keys(
  tx: &mut Transaction<'_, Postgres>,
  device_id: Uuid,
  keys: &[GivenKey],
  created_at: chrono::DateTime<chrono::Utc>,
) -> mogh_error::Result<()> {
  let public_keys = keys
    .iter()
    .map(|key| key.public_key.clone())
    .collect::<Vec<_>>();
  let stored = sqlx::query_as::<_, (String, Option<String>)>(
    "SELECT public_key, post_quantum FROM device_public_keys
     WHERE device_id = $1 AND public_key = ANY($2)
     FOR UPDATE",
  )
  .bind(device_id)
  .bind(&public_keys)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to read device public keys")?
  .into_iter()
  .collect::<std::collections::HashMap<_, _>>();
  // The keys the device has, enrolled by this write.
  let mut enrolled = (Vec::new(), Vec::new());
  for key in keys {
    let Some(stored) = stored.get(&key.public_key) else {
      crate::auth::post_quantum::require_fingerprint(
        key.post_quantum.as_deref(),
      )?;
      continue;
    };
    let kept = kept_post_quantum(
      stored.as_deref(),
      key.post_quantum.as_deref(),
    )?;
    crate::auth::post_quantum::require_fingerprint(kept.as_deref())?;
    if stored.is_none()
      && let Some(fingerprint) = kept
    {
      enrolled.0.push(key.public_key.clone());
      enrolled.1.push(fingerprint);
    }
  }
  if !enrolled.0.is_empty() {
    sqlx::query(
      "UPDATE device_public_keys k SET post_quantum = v.fingerprint
       FROM unnest($2::text[], $3::text[]) AS v(public_key, fingerprint)
       WHERE k.device_id = $1 AND k.public_key = v.public_key
         AND k.post_quantum IS NULL",
    )
    .bind(device_id)
    .bind(&enrolled.0)
    .bind(&enrolled.1)
    .execute(&mut **tx)
    .await
    .context("Failed to enroll device public keys")?;
  }
  let post_quantum = keys
    .iter()
    .map(|key| key.post_quantum.clone())
    .collect::<Vec<_>>();
  sqlx::query(
    "INSERT INTO device_public_keys
       (public_key, device_id, created_at, post_quantum)
     SELECT k, $1, $2, pq
     FROM unnest($3::text[], $4::text[]) AS t(k, pq)
     WHERE NOT EXISTS (
       SELECT 1 FROM device_public_keys e
       WHERE e.public_key = k AND e.device_id = $1
     )",
  )
  .bind(device_id)
  .bind(created_at)
  .bind(&public_keys)
  .bind(&post_quantum)
  .execute(&mut **tx)
  .await
  .context("Failed to add device public keys")?;
  Ok(())
}

/// Enrolls the device key `public_key` with the ML-DSA-65 key of
/// `fingerprint`, the one its first request signed with both keys
/// proved (see the auth middleware): only where the key has none,
/// in one statement, so of two first requests arriving together
/// one wins and a stored fingerprint is never replaced. Returns the
/// fingerprint the key has after it (`fingerprint`, or the one it
/// was enrolled with first), `None` when no device has the public
/// key. The device's `updated_at` stays: the key list is the same.
pub async fn pin_device_public_key_post_quantum(
  public_key: &str,
  fingerprint: &str,
) -> mogh_error::Result<Option<String>> {
  sqlx::query_scalar(
    "UPDATE device_public_keys
     SET post_quantum = COALESCE(post_quantum, $1)
     WHERE public_key = $2
     RETURNING post_quantum",
  )
  .bind(fingerprint)
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to enroll device public key")
  .map_err(Into::into)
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

/// Creates the device with its keys. Without one it exists, with
/// its groups and settings, and can't authenticate: a recovery key
/// (`recover_device`) or an update gives it its first key.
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
    delete_after_disconnect_secs => validate_delete_after_disconnect(
      body.delete_after_disconnect_secs,
    )?,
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

/// The device's groups, its row locked for the write in `tx`: what
/// the identity scope of a write is checked on (see
/// [update_device_checked], and the delete of one of the device's
/// recovery keys). 404 for an unknown device.
pub(super) async fn lock_device_groups(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  id: uuid::Uuid,
) -> mogh_error::Result<Vec<String>> {
  sqlx::query_scalar(
    "SELECT groups FROM devices WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to lock device")?
  .context("No device found with given ID")
  .status_code(StatusCode::NOT_FOUND)
}

/// [update_device_checked] without a check: the tests' way to set
/// up devices.
#[cfg(test)]
pub async fn update_device(
  body: UpdateDevice,
) -> mogh_error::Result<DeviceRecord> {
  update_device_checked(body, |_| Ok(())).await
}

/// Updates the row fields, and when `public_keys` is given
/// replaces the key list: keys kept keep their `created_at` and
/// fingerprint (see [insert_public_keys]), dropped ones are
/// removed, new ones added. `check` runs first on
/// the device's groups as the write locked its row: who may edit
/// it holds against a concurrent change of its groups, which a
/// read before the write would miss.
pub async fn update_device_checked(
  mut body: UpdateDevice,
  check: impl FnOnce(&[String]) -> mogh_error::Result<()>,
) -> mogh_error::Result<DeviceRecord> {
  let public_keys = body
    .public_keys
    .take()
    .map(normalize_public_keys)
    .transpose()?;
  if public_keys.as_ref().is_some_and(Vec::is_empty) {
    return Err(no_public_key());
  }
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  check(&lock_device_groups(&mut tx, id).await?)?;
  let mut update = UpdateBuilder::new("devices");
  let key_max_age_secs = body
    .key_max_age_secs
    .map(validate_key_max_age)
    .transpose()?;
  let delete_after_disconnect_secs = body
    .delete_after_disconnect_secs
    .map(validate_delete_after_disconnect)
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
    delete_after_disconnect_secs => delete_after_disconnect_secs,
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
    .bind(
      public_keys
        .iter()
        .map(|key| key.public_key.as_str())
        .collect::<Vec<_>>(),
    )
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

/// Adds one key to the device (for a key it already has, only its
/// fingerprint may be set, see [insert_public_keys]).
pub async fn add_device_public_key(
  id: &DeviceId,
  public_key: &str,
) -> mogh_error::Result<DeviceRecord> {
  let public_key =
    normalize_public_key(PublicKeyKind::Device, public_key)?;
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
     RETURNING k.public_key, k.post_quantum, k.created_at, ",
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
      post_quantum: row.try_get("post_quantum")?,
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
///
/// `public_key` is validated first ([normalize_public_key], 400),
/// before the transaction: a key no request could be signed with
/// must not use up the recovery key and leave the device with it.
/// It is stored as given, with its fingerprint or without: the
/// device's keys are replaced, the one given included should the
/// device have had it.
pub async fn recover_device(
  recovery_key_id: Uuid,
  public_key: &str,
) -> mogh_error::Result<DeviceRecord> {
  let public_key =
    normalize_public_key(PublicKeyKind::Device, public_key)?;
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

/// An ephemeral device due for deletion, see
/// [devices_due_for_deletion].
pub struct DueDevice {
  pub id: DeviceId,
  pub name: String,
  /// Since when the device has been gone, as counted.
  pub absent_since: chrono::DateTime<chrono::Utc>,
}

/// Since when a device counts as gone, over `$1` = this Core's
/// start: the latest of its last sign of life (`last_seen_at`, its
/// creation before any), the newest of its keys, and Core's start.
/// A key just registered had no time to be used: the first key of a
/// device created without one (from a recovery key, or set by a
/// manager) starts the window, however long ago the device was
/// created. Core's start gives the devices reconnecting after an
/// outage of Core's own their whole window again.
macro_rules! absent_since_sql {
  () => {
    "GREATEST(COALESCE(last_seen_at, created_at),
       (SELECT max(k.created_at) FROM device_public_keys k
        WHERE k.device_id = devices.id),
       $1)"
  };
}

/// The condition of a device due for deletion, over `$1` = this
/// Core's start: ephemeral (`delete_after_disconnect_secs` set),
/// enabled (a disabled device is an admin's hold, kept until the
/// admin says otherwise), holding a key (one created without a key
/// was never there to be gone), and gone for longer than its
/// window ([absent_since_sql]).
const DUE_SQL: &str = concat!(
  "delete_after_disconnect_secs > 0 AND enabled
       AND EXISTS (
         SELECT 1 FROM device_public_keys k WHERE k.device_id = devices.id
       )
       AND ",
  absent_since_sql!(),
  "
         + make_interval(secs => delete_after_disconnect_secs::double precision)
         <= now()"
);

/// The devices due for deletion as of `started_at` ([DUE_SQL]).
/// Connected devices are the caller's to leave out (the registry
/// knows them: their `last_seen_at` is flushed every so often
/// only), and the delete checks again ([delete_device_if_due]).
pub async fn devices_due_for_deletion(
  started_at: chrono::DateTime<chrono::Utc>,
) -> mogh_error::Result<Vec<DueDevice>> {
  query_dyn(format!(
    "SELECT id, name, {} AS absent_since
     FROM devices
     WHERE {DUE_SQL}
     ORDER BY absent_since, id",
    absent_since_sql!()
  ))
  .bind(started_at)
  .fetch_all(pool())
  .await
  .context("Failed to query the devices due for deletion")?
  .iter()
  .map(|row| {
    Ok(DueDevice {
      id: super::super::row::get_id::<DeviceId>(row, "id")?,
      name: row.try_get("name")?,
      absent_since: row.try_get("absent_since")?,
    })
  })
  .collect()
}

/// Deletes the device if it is still due ([DUE_SQL]) in the same
/// statement: one which connected since it was listed (its
/// `last_seen_at` is written at connect) stays, None. The caller
/// kicks any session it has all the same.
pub async fn delete_device_if_due(
  id: &DeviceId,
  started_at: chrono::DateTime<chrono::Utc>,
) -> mogh_error::Result<Option<DeviceRecord>> {
  query_dyn(format!(
    "WITH d AS (
       DELETE FROM devices WHERE id = $2 AND {DUE_SQL} RETURNING *
     )
     SELECT d.*, {PUBLIC_KEYS_COL} FROM d"
  ))
  .bind(started_at)
  .bind(parse_id::<DeviceId>(&id.0)?)
  .fetch_optional(pool())
  .await
  .context("Failed to delete the device due")?
  .as_ref()
  .map(device_record)
  .transpose()
}

/// [delete_device_checked] without a check.
#[cfg(test)]
pub async fn delete_device(
  id: String,
) -> mogh_error::Result<DeviceRecord> {
  delete_device_checked(id, |_| Ok(())).await
}

/// Deletes the device once `check` passed on its groups as the
/// delete locked its row, see [update_device_checked].
pub async fn delete_device_checked(
  id: String,
  check: impl FnOnce(&[String]) -> mogh_error::Result<()>,
) -> mogh_error::Result<DeviceRecord> {
  let id = parse_id::<DeviceId>(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  check(&lock_device_groups(&mut tx, id).await?)?;
  let device = query_dyn(format!(
    "WITH d AS (DELETE FROM devices WHERE id = $1 RETURNING *)
     SELECT d.*, {PUBLIC_KEYS_COL} FROM d"
  ))
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to delete device")?
  .as_ref()
  .map(device_record)
  .context("No Device matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(device)
}

/// Deletes the devices of `ids` whose groups all fall within
/// `managed_groups` (None: every device), as the delete finds them:
/// the others are left out (the batch rule).
pub async fn batch_delete_devices(
  ids: Vec<DeviceId>,
  managed_groups: Option<std::collections::HashSet<String>>,
) -> mogh_error::Result<Vec<DeviceRecord>> {
  let ids = ids_uuid(&ids)?;
  let managed_groups = managed_groups
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  query_dyn(format!(
    "WITH d AS (
       DELETE FROM devices
       WHERE id = ANY($1) AND ($2::text[] IS NULL
         OR within_groups(groups, $2))
       RETURNING *
     )
     SELECT d.*, {PUBLIC_KEYS_COL} FROM d"
  ))
  .bind(ids)
  .bind(managed_groups)
  .fetch_all(pool())
  .await
  .context("Failed to delete devices")?
  .iter()
  .map(device_record)
  .collect()
}

#[cfg(test)]
mod tests {
  use mogh_pki::{EncodedKeyPair, PkiKind};

  use super::*;
  use crate::db::tests::{
    test_public_key, test_public_key_pem as pem,
    test_x25519_public_key,
  };

  const KINDS: [PublicKeyKind; 2] =
    [PublicKeyKind::Device, PublicKeyKind::OnboardingKey];

  #[test]
  fn public_keys_normalize_to_canonical_spki() {
    let canonical = test_public_key("normalize");
    // What a signed request names its signer by.
    assert_eq!(canonical.len(), 60);
    assert!(canonical.starts_with("MCowBQYDK2VwAyEA"));
    for kind in KINDS {
      for given in [
        canonical.clone(),
        format!("  {canonical}\n"),
        pem(&canonical),
        format!("\n {}\n", pem(&canonical)),
      ] {
        assert_eq!(
          normalize_public_key(kind, &given).unwrap(),
          GivenKey {
            public_key: canonical.clone(),
            post_quantum: None,
          },
          "{kind:?} {given:?}"
        );
      }
    }
  }

  /// A key given with the fingerprint of its ML-DSA-65 key
  /// (`<public key>.<fingerprint>`, as the clients holding the
  /// private key register it) is the same key, with the
  /// fingerprint kept, whichever form the key is in.
  #[test]
  fn public_keys_take_their_post_quantum_fingerprint() {
    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let hybrid = keys.hybrid_public_key(PkiKind::Signature).unwrap();
    let fingerprint =
      hybrid.post_quantum.clone().unwrap().into_inner();
    let canonical = keys.public.as_str().to_string();
    let expected = GivenKey {
      public_key: canonical.clone(),
      post_quantum: Some(fingerprint.clone()),
    };
    for kind in KINDS {
      for given in [
        hybrid.to_string(),
        format!(" {hybrid}\n"),
        format!("{canonical}.{fingerprint}"),
        format!("{}.{fingerprint}", pem(&canonical)),
      ] {
        assert_eq!(
          normalize_public_key(kind, &given).unwrap(),
          expected,
          "{kind:?} {given:?}"
        );
      }
      // A fingerprint which is none: 400, said, never repeated.
      for fingerprint in [
        String::from("not-a-fingerprint"),
        String::new(),
        fingerprint[..fingerprint.len() - 4].to_string(),
        format!("{fingerprint}AAAA"),
      ] {
        let given = format!("{canonical}.{fingerprint}");
        let err = normalize_public_key(kind, &given).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST, "{given:?}");
        assert_eq!(err.error.to_string(), INVALID_FINGERPRINT);
        let chain = format!("{:#}", err.error);
        assert!(!chain.contains(&canonical), "{chain}");
      }
      // A key of another algorithm stays told so with a
      // fingerprint.
      let x25519 = test_x25519_public_key();
      let err = normalize_public_key(
        kind,
        &format!("{x25519}.{fingerprint}"),
      )
      .unwrap_err();
      assert!(
        err.error.to_string().ends_with("are Ed25519 keys"),
        "{:#}",
        err.error
      );
    }
  }

  /// A key a credential has, named again: without a fingerprint it
  /// keeps its own, with one where it has none it is enrolled, with
  /// another one it is refused (409, the key is removed and added
  /// again to change it).
  #[test]
  fn kept_keys_keep_their_post_quantum_fingerprint() {
    assert_eq!(kept_post_quantum(None, None).unwrap(), None);
    assert_eq!(
      kept_post_quantum(None, Some("given")).unwrap().as_deref(),
      Some("given")
    );
    assert_eq!(
      kept_post_quantum(Some("stored"), None).unwrap().as_deref(),
      Some("stored")
    );
    assert_eq!(
      kept_post_quantum(Some("stored"), Some("stored"))
        .unwrap()
        .as_deref(),
      Some("stored")
    );
    let err =
      kept_post_quantum(Some("stored"), Some("other")).unwrap_err();
    assert_eq!(err.status, StatusCode::CONFLICT);
    assert!(
      err.error.to_string().starts_with(POST_QUANTUM_KEY_CONFLICT),
      "{:#}",
      err.error
    );
  }

  #[test]
  fn public_keys_of_another_algorithm_are_told_so() {
    let x25519 = test_x25519_public_key();
    for (kind, says) in [
      (
        PublicKeyKind::Device,
        "Invalid public key: device keys are Ed25519 keys",
      ),
      (
        PublicKeyKind::OnboardingKey,
        "Invalid public key: onboarding keys are Ed25519 keys",
      ),
    ] {
      for given in [x25519.clone(), pem(&x25519)] {
        let err = normalize_public_key(kind, &given).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.error.to_string(), says);
        // Neither as given nor the key in it.
        let chain = format!("{:#}", err.error);
        assert!(!chain.contains(given.trim()), "{chain}");
        assert!(!chain.contains(&x25519), "{chain}");
      }
    }
  }

  #[test]
  fn invalid_public_keys_are_refused_with_the_cause_alone() {
    let private = EncodedKeyPair::generate(PkiKind::Signature)
      .unwrap()
      .private;
    let canonical = test_public_key("normalize");
    let invalid = [
      String::from("not a key"),
      String::from("AAAA"),
      String::from("-----BEGIN PUBLIC KEY-----"),
      // A valid key, cut short.
      canonical[..canonical.len() - 4].to_string(),
      // A private key is no public key (and the reason no error
      // repeats what it was given).
      private.as_str().to_string(),
      private.as_pem(),
      // The identity: a low order point, which a signature can be
      // made for without a private key.
      String::from(
        "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      ),
    ];
    for kind in KINDS {
      for given in &invalid {
        let err = normalize_public_key(kind, given).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST, "{given:?}");
        assert_eq!(err.error.to_string(), "Invalid public key");
        let chain = format!("{:#}", err.error);
        assert!(
          chain.len() > "Invalid public key: ".len(),
          "{chain}"
        );
        assert!(!chain.contains(given.trim()), "{chain}");
        assert!(!chain.contains(private.as_str()), "{chain}");
      }
    }
  }

  #[test]
  fn empty_public_keys_are_refused() {
    for (kind, says) in [
      (PublicKeyKind::Device, "A device public key cannot be empty"),
      (
        PublicKeyKind::OnboardingKey,
        "An onboarding key's public key cannot be empty",
      ),
    ] {
      for given in ["", " \n"] {
        let err = normalize_public_key(kind, given).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.error.to_string(), says);
      }
    }
  }

  #[test]
  fn public_key_lists_drop_blanks_and_repeats() {
    let [a, b] = ["normalize-a", "normalize-b"].map(test_public_key);
    // One key however often and in whichever form it is given, in
    // the order of its first mention.
    let keys = normalize_public_keys(vec![
      format!(" {b} "),
      String::new(),
      pem(&a),
      a.clone(),
      String::from("  "),
      pem(&b),
    ])
    .unwrap();
    let public = |keys: &[GivenKey]| {
      keys
        .iter()
        .map(|key| key.public_key.clone())
        .collect::<Vec<_>>()
    };
    assert_eq!(public(&keys), [b.clone(), a.clone()]);
    // None is a list as well: the caller decides whether a device
    // may hold no key.
    for none in [Vec::new(), vec![String::from(" "), String::new()]] {
      // As given (blanks are none), and normalized.
      let err = require_public_key(&none).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      assert_eq!(
        err.error.to_string(),
        "A device needs at least one public key"
      );
      let keys = normalize_public_keys(none).unwrap();
      assert!(keys.is_empty(), "{keys:?}");
    }
    assert!(require_public_key(&public(&keys)).is_ok());
    // A key given with its fingerprint and without is one entry,
    // with the fingerprint; given with two, the list is refused.
    let [fp1, fp2] =
      [1u8, 2].map(|byte| data_encoding::BASE64.encode(&[byte; 32]));
    let keys = normalize_public_keys(vec![
      a.clone(),
      format!("{a}.{fp1}"),
      pem(&a),
      b.clone(),
    ])
    .unwrap();
    assert_eq!(
      keys,
      [
        GivenKey {
          public_key: a.clone(),
          post_quantum: Some(fp1.clone()),
        },
        GivenKey {
          public_key: b.clone(),
          post_quantum: None,
        },
      ]
    );
    let err = normalize_public_keys(vec![
      format!("{a}.{fp1}"),
      format!("{a}.{fp2}"),
    ])
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    // One entry that is no key refuses the list.
    for (invalid, says) in [
      (
        test_x25519_public_key(),
        "Invalid public key: device keys are Ed25519 keys",
      ),
      (String::from("not a key"), "Invalid public key"),
    ] {
      let err =
        normalize_public_keys(vec![a.clone(), invalid]).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      assert_eq!(err.error.to_string(), says);
    }
  }

  /// An onboarding key's holder posts CreateDevice with no
  /// capability: a 2 MiB body is ~33,000 distinct keys. Their
  /// repeats are found in linear time, so what a list costs is
  /// the parse of each key and nothing per pair of keys. The parse
  /// is timed on its own first: the list may take it twice over
  /// and a second more (a scan of the kept keys per key took
  /// several seconds more here, in a debug build).
  #[test]
  fn public_key_lists_dedupe_in_linear_time() {
    const COUNT: usize = 30_000;
    let distinct = (0..COUNT)
      .map(|i| test_public_key(&format!("linear-{i}")))
      .collect::<Vec<_>>();
    // Each key twice: one entry per key.
    let given = [distinct.clone(), distinct.clone()].concat();
    let started = std::time::Instant::now();
    for key in &given {
      normalize_public_key(PublicKeyKind::Device, key).unwrap();
    }
    let parse = started.elapsed();
    let started = std::time::Instant::now();
    let keys = normalize_public_keys(given).unwrap();
    let took = started.elapsed();
    assert_eq!(
      keys
        .into_iter()
        .map(|key| key.public_key)
        .collect::<Vec<_>>(),
      distinct
    );
    assert!(
      took < parse * 2 + std::time::Duration::from_secs(1),
      "{} keys took {took:?}, their parse {parse:?}",
      2 * COUNT
    );
  }
}
