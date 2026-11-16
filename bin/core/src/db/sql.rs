use std::collections::HashSet;

use cicada_client::entities::{
  EncryptedData, Iso8601Timestamp, typeid::ResourceId,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{
  Postgres, QueryBuilder, Transaction,
  postgres::{PgArguments, PgRow},
};
use uuid::Uuid;

use super::config::{Config, ConfigPatch};
use super::payload::payload_bytes;

/// Maps the constraint violations a write can hit to the client
/// error they are.
///
/// - a unique violation (SQLSTATE 23505) to 409 CONFLICT: the
///   name-availability pre-checks race with concurrent writes and
///   the (partial) unique indexes enforce this. So do the
///   single-holder encryption key flags (default, app), when two
///   writes set one on different keys at once.
/// - a restrict violation (SQLSTATE 23001) to 400 BAD REQUEST: a
///   purge of a row an ON DELETE RESTRICT reference still pins (an
///   encryption key still in use, a provider a key uses, an
///   environment with children). The handlers check first; this is
///   the purge that lost a race with a concurrent write adding the
///   reference.
/// - a foreign key violation (SQLSTATE 23503) to 400 BAD REQUEST:
///   a request naming the well formed id of a row that does not
///   exist (an unknown filesystem in a policy's list) is the
///   caller's mistake.
/// - the key chain check (SQLSTATE 23514 on
///   `encryption_key_chain_acyclic`, raised by the
///   `ensure_acyclic_key_chain` trigger) to 400 BAD REQUEST: a
///   provider move or bootstrap key change that would make an
///   External key load through itself. The handlers doing work
///   before the write check first; this is the one guard every
///   writer passes, race free.
/// - the archived key flags check (23514 on
///   `encryption_keys_flags_active`) to 409 CONFLICT: a default /
///   app flag write that raced the key's archive, which won.
/// - the archived key reference check (23514 on
///   `encryption_key_active`, raised by the
///   `refuse_archived_encryption_key` trigger) to 409 CONFLICT
///   with the trigger's message: a write storing data or a
///   credential under a key archived since the handler checked it.
///   The retry picks its key afresh.
/// - any other CHECK violation (23514) to 400 BAD REQUEST naming the
///   constraint: the handlers validate the same rules up front
///   (value ranges, envelope shapes), so what reaches the database
///   is a bad request that slipped past them, not a server fault.
/// - a deadlock (40P01) or serialization failure (40001) to 409
///   CONFLICT: two concurrent writes locked the same rows in
///   opposite orders (eg. crossing environment reparents, each
///   moving under the other's subtree) and Postgres aborted one.
///   Its transaction rolled back, and a retry sees the winner's
///   result.
/// - a NUL character in a text value (22021, or 22P05 inside JSON)
///   to 400 BAD REQUEST: Postgres text cannot hold U+0000, and
///   only names refuse it up front (search terms, descriptions and
///   the like reach the database as they came).
///
/// Applied centrally by the write and read dispatchers and the
/// Vault error conversion (the /auth surface maps its own).
/// Everything else passes through unchanged.
pub fn conflict_on_unique_violation(
  e: mogh_error::Error,
) -> mogh_error::Error {
  let violation = e.error.chain().find_map(|cause| {
    cause
      .downcast_ref::<sqlx::Error>()
      .and_then(|e| e.as_database_error())
      .and_then(|db| match db.code().as_deref() {
        // A device public key is one device's: the table's primary
        // key, not a name.
        Some("23505")
          if db.constraint() == Some("device_public_keys_pkey") =>
        {
          Some((
            StatusCode::CONFLICT,
            String::from(
              "The public key is already registered to a device",
            ),
          ))
        }
        // Every credential's public key is one credential's (the
        // registry kept by triggers, and the unique columns of the
        // credentials themselves): not a name. Whose it is stays
        // unsaid.
        Some("23505")
          if matches!(
            db.constraint(),
            Some(
              "credential_public_keys_pkey"
                | "signing_keys_public_key_key"
                | "onboarding_keys_public_key_key"
                | "recovery_keys_public_key_key"
            )
          ) =>
        {
          Some((
            StatusCode::CONFLICT,
            String::from("This public key is already in use"),
          ))
        }
        // The single-holder key flags: a concurrent write gave the
        // flag to another key between this one's clear and set.
        Some("23505")
          if matches!(
            db.constraint(),
            Some(
              "encryption_keys_single_default"
                | "encryption_keys_single_app"
            )
          ) =>
        {
          Some((
            StatusCode::CONFLICT,
            String::from(
              "A concurrent change gave the flag to another key; \
              retry the request",
            ),
          ))
        }
        // External login links: identities, not names. Both
        // uniques race real flows (two sign-ins linking the same
        // identity, a user double-linking a provider), where the
        // catch-all's name wording would mislead.
        Some("23505")
          if db.constraint()
            == Some("external_logins_provider_id_external_id_key") =>
        {
          Some((
            StatusCode::CONFLICT,
            String::from(
              "This external identity is already linked to a user",
            ),
          ))
        }
        Some("23505")
          if db.constraint()
            == Some("external_logins_user_id_provider_id_key") =>
        {
          Some((
            StatusCode::CONFLICT,
            String::from(
              "The user already has a link with this login provider",
            ),
          ))
        }
        // One onboarding key per trusted issuer rule: the rule is
        // what is taken, not the name.
        Some("23505")
          if db.constraint() == Some("onboarding_keys_issuer_rule_key") =>
        {
          Some((
            StatusCode::CONFLICT,
            String::from(
              "Another onboarding key is already bound to this \
              trusted issuer rule",
            ),
          ))
        }
        Some("23505") => Some((
          StatusCode::CONFLICT,
          format!(
            "The name is already taken (a concurrent write may \
            have taken it first; unique constraint: {})",
            db.constraint().unwrap_or("unique constraint")
          ),
        )),
        Some("23001") => Some((
          StatusCode::BAD_REQUEST,
          format!(
            "The resource is still referenced ({}); delete what \
            references it first",
            db.constraint().unwrap_or("foreign key constraint")
          ),
        )),
        Some("23503") => Some((
          StatusCode::BAD_REQUEST,
          format!(
            "The request references a resource that does not \
            exist (foreign key constraint: {})",
            db.constraint().unwrap_or("foreign key constraint")
          ),
        )),
        Some("23514")
          if db.constraint()
            == Some("encryption_key_chain_acyclic") =>
        {
          Some((StatusCode::BAD_REQUEST, db.message().to_string()))
        }
        // A flag write that raced the key's archive: the archive
        // committed first (and cleared the flags).
        Some("23514")
          if db.constraint() == Some("encryption_keys_flags_active") =>
        {
          Some((
            StatusCode::CONFLICT,
            String::from(
              "A concurrent archive of the key won; retry the request",
            ),
          ))
        }
        // A write under a key whose archive committed after the
        // handler's check (the trigger's message names the key).
        Some("23514")
          if db.constraint() == Some("encryption_key_active") =>
        {
          Some((StatusCode::CONFLICT, db.message().to_string()))
        }
        // Any other CHECK: the handlers validate the same rules up
        // front, so this is a request that slipped past them (or
        // raced a concurrent change), never a server fault.
        Some("23514") => Some((
          StatusCode::BAD_REQUEST,
          format!(
            "The request violates a database constraint ({})",
            db.constraint().unwrap_or("check constraint")
          ),
        )),
        // A value too large for an index entry (a btree caps them
        // at about 2.7 kB) or a column: an over-long name or path
        // the handlers' caps did not cover. The client's to fix.
        Some("54000" | "22001") => Some((
          StatusCode::BAD_REQUEST,
          String::from(
            "A value in the request is too long to store (an \
            over-long name, say); shorten it",
          ),
        )),
        Some("40P01" | "40001") => Some((
          StatusCode::CONFLICT,
          String::from(
            "A concurrent change to the same resources won and \
            this write was rolled back; retry the request",
          ),
        )),
        Some("22021" | "22P05") => Some((
          StatusCode::BAD_REQUEST,
          String::from(
            "A value in the request contains a character that \
            cannot be stored (a NUL, U+0000); remove it",
          ),
        )),
        _ => None,
      })
  });
  match violation {
    Some((status, context)) => {
      e.error.context(context).status_code(status)
    }
    None => e,
  }
}

/// An unsigned api field stored in a BIGINT column: 400 when it does
/// not fit an i64 (an `as` cast would wrap it negative, which the
/// column's non-negative CHECK then refuses, or worse, stores).
pub fn i64_field(value: u64, field: &str) -> mogh_error::Result<i64> {
  i64::try_from(value)
    .map_err(|_| {
      anyhow!("Invalid '{field}' {value}: at most {}", i64::MAX)
    })
    .status_code(StatusCode::BAD_REQUEST)
}

/// An `expires` request field (unix milliseconds, 0 for never) as
/// the stored expiry. A value outside chrono's range would wrap
/// negative and land as "never expires": refused (400) instead.
///
/// The one rule for every credential carrying an `expires`: api
/// keys (the auth api's `CreateApiKey`), onboarding keys and
/// recovery keys.
pub fn expires_at_from_millis(
  millis: u64,
) -> mogh_error::Result<Option<Iso8601Timestamp>> {
  if millis == 0 {
    return Ok(None);
  }
  i64::try_from(millis)
    .ok()
    .and_then(|millis| Iso8601Timestamp::from_timestamp(millis / 1_000, 0))
    .map(Some)
    .context(
      "Invalid 'expires': not a representable unix millisecond timestamp",
    )
    .status_code(StatusCode::BAD_REQUEST)
}

/// A new resource id: UUIDv7, so ids sort by creation time and
/// inserts append at the end of the primary key index.
pub fn new_id() -> Uuid {
  Uuid::now_v7()
}

/// The database value of a resource id. A malformed id, or one of
/// another resource type (wrong prefix), is a bad request.
pub fn id_uuid<T: ResourceId>(id: &T) -> mogh_error::Result<Uuid> {
  id.to_u128()
    .map(Uuid::from_u128)
    .map_err(|e| anyhow!(e))
    .status_code(StatusCode::BAD_REQUEST)
}

pub fn ids_uuid<T: ResourceId>(
  ids: &[T],
) -> mogh_error::Result<Vec<Uuid>> {
  ids.iter().map(id_uuid).collect()
}

/// Parses a bare string as an id of resource type `T`.
pub fn parse_id<T: ResourceId>(id: &str) -> mogh_error::Result<Uuid> {
  id_uuid(&T::from_id_string(id.to_string()))
}

/// For lookups which accept either an id or a name: the database
/// id when the string is a well formed id of type `T`, else None
/// (so the string is matched as a name).
pub fn maybe_id<T: ResourceId>(id_or_name: &str) -> Option<Uuid> {
  T::from_id_string(id_or_name.to_string())
    .to_u128()
    .ok()
    .map(Uuid::from_u128)
}

/// Builder for partial UPDATE statements, replacing the old
/// `UPDATE $id MERGE fn::object_strip_none($body)` idiom.
/// `None` fields are left untouched. `updated_at` is always bumped.
pub struct UpdateBuilder {
  qb: QueryBuilder<Postgres>,
  any_set: bool,
  returning: String,
  /// Extra static predicates ANDed onto `WHERE id = $id`.
  conditions: Vec<&'static str>,
}

impl UpdateBuilder {
  pub fn new(table: &str) -> Self {
    let mut qb = QueryBuilder::new("UPDATE ");
    qb.push(table).push(" SET ");
    Self {
      qb,
      any_set: false,
      returning: String::from("*"),
      conditions: Vec::new(),
    }
  }

  /// Also require a static predicate on the row (eg.
  /// `archived IS NULL`), so the update only lands while it holds,
  /// re-checked by Postgres against the latest committed row
  /// version after any lock wait. A row it excludes fetches as
  /// `Ok(None)`, like a missing one.
  pub fn condition(&mut self, predicate: &'static str) -> &mut Self {
    self.conditions.push(predicate);
    self
  }

  /// The `RETURNING` column list (default `*`), for tables whose
  /// row mapper needs derived columns alongside `*` (see the
  /// `record_cols` helpers of the
  /// environment query modules).
  pub fn returning(&mut self, cols: String) -> &mut Self {
    self.returning = cols;
    self
  }

  pub fn set<T>(&mut self, col: &str, val: T) -> &mut Self
  where
    T: 'static
      + Send
      + sqlx::Encode<'static, Postgres>
      + sqlx::Type<Postgres>,
  {
    if self.any_set {
      self.qb.push(", ");
    }
    self.any_set = true;
    self.qb.push(col).push(" = ").push_bind(val);
    self
  }

  /// Sets or clears the row's own `checkpoint_retention` (secrets,
  /// environments, nodes, filesystems) as an update request asks:
  /// `value` sets it, `clear: true` sets it back to NULL (inherit),
  /// neither leaves it as it is. The handlers refuse the two at once
  /// and a value out of range first
  /// (`api::write::checkpoint::checked_retention_update`); the
  /// schema's range check refuses the rest.
  pub fn set_retention(
    &mut self,
    value: Option<u32>,
    clear: Option<bool>,
  ) -> &mut Self {
    match (value, clear) {
      (Some(value), _) => self.set(
        "checkpoint_retention",
        Some(i32::try_from(value).unwrap_or(i32::MAX)),
      ),
      (None, Some(true)) => {
        self.set("checkpoint_retention", None::<i32>)
      }
      _ => self,
    }
  }

  pub fn set_opt<T>(&mut self, col: &str, val: Option<T>) -> &mut Self
  where
    T: 'static
      + Send
      + sqlx::Encode<'static, Postgres>
      + sqlx::Type<Postgres>,
  {
    if let Some(val) = val {
      self.set(col, val);
    }
    self
  }

  /// Merges a patch into the row's `config` json, in the statement
  /// itself: the fields the patch sets replace the stored ones, the
  /// fields it clears are removed, and every other field stays
  /// exactly as stored, including the fields only a newer Cicada
  /// knows. A whole-object write would drop those. An empty patch
  /// leaves the column alone.
  pub fn merge_config<T: Config>(
    &mut self,
    patch: ConfigPatch<T>,
  ) -> &mut Self {
    if patch.is_empty() {
      return self;
    }
    let (set, cleared) = patch.into_parts();
    if self.any_set {
      self.qb.push(", ");
    }
    self.any_set = true;
    // `||` replaces the top level fields the patch sets, and
    // `- text[]` removes the ones it clears. Neither touches another
    // field.
    self
      .qb
      .push("config = (config || ")
      .push_bind(set)
      .push(") - ")
      .push_bind(cleared)
      .push("::text[]");
    self
  }

  /// Finish with `updated_at = now, WHERE id = $id RETURNING *`
  /// and fetch the updated row. Returns `Ok(None)` if no row matched.
  pub async fn fetch_updated<'e, E>(
    self,
    id: Uuid,
    executor: E,
  ) -> sqlx::Result<Option<PgRow>>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
  {
    self.finish(id, None::<(&str, String)>, executor).await
  }

  /// [UpdateBuilder::fetch_updated] as a compare-and-swap: the
  /// update also requires `guard_col = guard_val`, so it only
  /// lands on the row version the caller read. `Ok(None)` when no
  /// row matched — including a row that exists but was written in
  /// between (the caller re-reads or skips it). Used by the key
  /// rotations, which re-encrypt an envelope read outside any
  /// transaction: an unguarded write-back would overwrite a
  /// concurrent data update with the re-encrypted old contents.
  pub async fn fetch_updated_if<'e, E, T>(
    self,
    id: Uuid,
    guard_col: &str,
    guard_val: T,
    executor: E,
  ) -> sqlx::Result<Option<PgRow>>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
    T: 'static
      + Send
      + sqlx::Encode<'static, Postgres>
      + sqlx::Type<Postgres>,
  {
    self
      .finish(id, Some((guard_col, guard_val)), executor)
      .await
  }

  async fn finish<'e, E, T>(
    mut self,
    id: Uuid,
    guard: Option<(&str, T)>,
    executor: E,
  ) -> sqlx::Result<Option<PgRow>>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
    T: 'static
      + Send
      + sqlx::Encode<'static, Postgres>
      + sqlx::Type<Postgres>,
  {
    // updated_at is enforced by a database trigger on every UPDATE;
    // setting it here just guarantees valid SQL when no other field
    // was set (the trigger overwrites the value — except on the
    // tables with telemetry columns: users (workload_subject),
    // devices, filesystems and providers, whose triggers
    // only bump for config-column changes so liveness / sync-stamp
    // writes stay invisible; this explicit now() keeps their
    // Update* apis bumping updated_at like every other update. The
    // envelope tables' trigger overwrites it either way, keeping the
    // previous value for a rewrap, see envelope_bump_updated_at).
    self.set("updated_at", chrono::Utc::now());
    self.qb.push(" WHERE id = ").push_bind(id);
    for predicate in &self.conditions {
      self.qb.push(" AND (").push(*predicate).push(")");
    }
    if let Some((col, val)) = guard {
      self.qb.push(" AND ").push(col).push(" = ").push_bind(val);
    }
    self.qb.push(" RETURNING ").push(self.returning.as_str());
    self.qb.build().fetch_optional(executor).await
  }
}

type BindFn = Box<dyn FnOnce(&mut QueryBuilder<Postgres>) + Send>;

/// Builder for INSERT statements, keeping each column name and its
/// value at a single call site (no positional `$N` alignment).
///
/// [InsertBuilder::new] generates a fresh UUIDv7 `id` and sets
/// `created_at` / `updated_at` to now, so callers only provide the
/// table's own fields. The created row (including the generated id)
/// comes back from [InsertBuilder::fetch_created].
pub struct InsertBuilder {
  table: &'static str,
  columns: Vec<&'static str>,
  binds: Vec<BindFn>,
  on_conflict: Option<&'static str>,
  only_if: Option<&'static str>,
  returning: String,
}

impl InsertBuilder {
  pub fn new(table: &'static str) -> Self {
    Self::with_id(table, new_id())
  }

  /// An [InsertBuilder::new] inserting a caller generated `id`,
  /// for rows whose other columns depend on the id up front (eg.
  /// data encrypted with the id as associated data).
  pub fn with_id(table: &'static str, id: Uuid) -> Self {
    let mut builder = Self {
      table,
      columns: Vec::new(),
      binds: Vec::new(),
      on_conflict: None,
      only_if: None,
      returning: String::from("*"),
    };
    let now = chrono::Utc::now();
    builder
      .set("id", id)
      .set("created_at", now)
      .set("updated_at", now);
    builder
  }

  pub fn set<T>(&mut self, col: &'static str, val: T) -> &mut Self
  where
    T: 'static
      + Send
      + sqlx::Encode<'static, Postgres>
      + sqlx::Type<Postgres>,
  {
    self.columns.push(col);
    self.binds.push(Box::new(move |qb| {
      qb.push_bind(val);
    }));
    self
  }

  /// An `ON CONFLICT ...` clause appended between VALUES and
  /// RETURNING, turning the insert into an upsert (the audit log
  /// read dedupe).
  pub fn on_conflict(&mut self, clause: &'static str) -> &mut Self {
    self.on_conflict = Some(clause);
    self
  }

  /// The `RETURNING` column list (default `*`), see
  /// [UpdateBuilder::returning].
  pub fn returning(&mut self, cols: String) -> &mut Self {
    self.returning = cols;
    self
  }

  /// A condition the insert itself evaluates (`INSERT ... SELECT
  /// ... WHERE clause` in place of `VALUES`), so a pre-check and
  /// the insert cannot race: the row is inserted only while the
  /// clause holds, in the statement's own snapshot. Read the
  /// result with [InsertBuilder::fetch_created_opt].
  pub fn only_if(&mut self, clause: &'static str) -> &mut Self {
    self.only_if = Some(clause);
    self
  }

  /// Runs `INSERT INTO table (cols...) VALUES (...) RETURNING *`
  /// and returns the created row.
  pub async fn fetch_created<'e, E>(
    self,
    executor: E,
  ) -> sqlx::Result<PgRow>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
  {
    self.build().build().fetch_one(executor).await
  }

  /// [InsertBuilder::fetch_created] for an insert that may insert
  /// nothing (an [InsertBuilder::only_if] clause that did not
  /// hold): `None` then.
  pub async fn fetch_created_opt<'e, E>(
    self,
    executor: E,
  ) -> sqlx::Result<Option<PgRow>>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
  {
    self.build().build().fetch_optional(executor).await
  }

  fn build(self) -> QueryBuilder<Postgres> {
    let mut qb = QueryBuilder::<Postgres>::new("INSERT INTO ");
    qb.push(self.table).push(" (");
    for (i, col) in self.columns.iter().enumerate() {
      if i > 0 {
        qb.push(", ");
      }
      qb.push(*col);
    }
    qb.push(if self.only_if.is_some() {
      ") SELECT "
    } else {
      ") VALUES ("
    });
    for (i, bind) in self.binds.into_iter().enumerate() {
      if i > 0 {
        qb.push(", ");
      }
      bind(&mut qb);
    }
    match self.only_if {
      Some(clause) => {
        qb.push(" WHERE ").push(clause);
      }
      None => {
        qb.push(")");
      }
    }
    if let Some(clause) = self.on_conflict {
      qb.push(" ").push(clause);
    }
    qb.push(" RETURNING ").push(self.returning.as_str());
    qb
  }
}

/// What a delete may do to a row it locks: archive an active one
/// (the request's `:delete` capability) and purge, delete for real,
/// an archived one (its `:purge`). Decided on the rows the delete
/// holds locked, so a row archived by another request in between is
/// never purged by a client that may not purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Purge {
  /// What the delete does to an active row.
  pub archive: Allowance,
  /// What the delete does to an archived row.
  pub purge: Allowance,
}

/// Whether a delete acts on a row (see [Purge]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowance {
  /// It does.
  Allowed,
  /// The row refuses the delete (403): a single delete by a client
  /// lacking the capability.
  Refused,
  /// The row is left as it is: a batch delete by a client lacking
  /// the capability, which drops it like the ids it lacks permission
  /// for (the batch rule: only permission failures are skipped).
  Skipped,
}

impl Purge {
  /// Every row acted on: an admin's delete, and the fixtures'.
  pub const ALLOWED: Purge = Purge {
    archive: Allowance::Allowed,
    purge: Allowance::Allowed,
  };

  /// Every row left: the mode of an id a batch has none for.
  pub const SKIPPED: Purge = Purge {
    archive: Allowance::Skipped,
    purge: Allowance::Skipped,
  };

  /// Whether the delete leaves the rows it may not act on rather
  /// than refusing them: a batch's.
  pub fn skips(self) -> bool {
    self.archive == Allowance::Skipped
      || self.purge == Allowance::Skipped
  }

  /// Whether the delete acts on a locked row (`archived` is its
  /// state under the lock): an active row is archived, an archived
  /// one purged, each as its allowance says (refused naming `what`).
  pub fn acts_on(
    self,
    archived: bool,
    what: &str,
  ) -> mogh_error::Result<bool> {
    let (allowance, refusal) = if archived {
      (
        self.purge,
        "is archived: permanently deleting it takes its purge capability",
      )
    } else {
      (
        self.archive,
        "is active: archiving it takes its delete capability",
      )
    };
    match allowance {
      Allowance::Allowed => Ok(true),
      Allowance::Skipped => Ok(false),
      Allowance::Refused => Err(
        anyhow!("{what} {refusal}")
          .status_code(StatusCode::FORBIDDEN),
      ),
    }
  }
}

/// The archive-before-delete write shared by every archivable
/// table: of the given ids, already archived rows are deleted for
/// real and active rows are stamped `archived = now()` (plus
/// `extra_archive_set`, eg. dropping the default flag off an
/// encryption key), within the caller's transaction. Returns the
/// affected rows (purged first, then archived), each mapped with
/// `map` — `returning` is the column list for both statements.
/// A single delete is the one-id case: an empty result means no
/// row matched.
pub async fn archive_or_purge<T>(
  tx: &mut Transaction<'_, Postgres>,
  table: &str,
  ids: &[Uuid],
  extra_archive_set: &str,
  returning: &str,
  map: impl Fn(&PgRow) -> mogh_error::Result<T>,
) -> mogh_error::Result<Vec<T>> {
  let mut affected = query_dyn(format!(
    "DELETE FROM {table} \
    WHERE id = ANY($1) AND archived IS NOT NULL RETURNING {returning}"
  ))
  .bind(ids.to_vec())
  .fetch_all(&mut **tx)
  .await
  .with_context(|| format!("Failed to delete {table}"))?
  .iter()
  .map(&map)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let archived = query_dyn(format!(
    "UPDATE {table} SET archived = now(){extra_archive_set} \
    WHERE id = ANY($1) AND archived IS NULL RETURNING {returning}"
  ))
  .bind(ids.to_vec())
  .fetch_all(&mut **tx)
  .await
  .with_context(|| format!("Failed to archive {table}"))?
  .iter()
  .map(&map)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  affected.extend(archived);
  Ok(affected)
}

/// Bind an inline credential envelope's four `credential_*`
/// columns on an insert (providers / encryption keys).
pub fn set_credential_envelope(
  insert: &mut InsertBuilder,
  credential: EncryptedData,
) {
  insert
    .set("credential_key", credential.key)
    .set("credential_key_nonce", credential.key_nonce)
    .set("credential_data", credential.data)
    .set("credential_data_nonce", credential.data_nonce);
}

/// An [UpdateBuilder] pre-populated with a new encrypted data
/// envelope (`encryption_key` plus the four `data_*` columns):
/// the shared shape of the checkpoint / node / secret data updates.
/// The ciphertext is bound as bytes ([payload_bytes]), its text form
/// dropped before the statement is built.
pub fn encrypted_data_update(
  table: &str,
  encryption_key: Uuid,
  data: EncryptedData,
) -> mogh_error::Result<UpdateBuilder> {
  let EncryptedData {
    key,
    key_nonce,
    data: text,
    data_nonce,
  } = data;
  let bytes = payload_bytes(&text, &data_nonce)?;
  drop(text);
  let mut update = UpdateBuilder::new(table);
  update
    .set("encryption_key", encryption_key)
    .set("data_key", key)
    .set("data_key_nonce", key_nonce)
    .set("data_data", bytes)
    .set("data_data_nonce", data_nonce);
  Ok(update)
}

/// Sets struct fields on an [InsertBuilder], with the column name
/// derived from the field name. Fields needing a transform (or a
/// different column name) take an explicit `=> expr`:
///
/// ```ignore
/// set_fields!(insert, body: {
///   name,
///   enabled,
///   groups => body.groups.unwrap_or_default(),
/// });
/// ```
macro_rules! set_fields {
  ($builder:ident, $body:ident: {
    $($field:ident $(=> $value:expr)?),* $(,)?
  }) => {
    $builder
      $(.set(
        stringify!($field),
        $crate::db::sql::set_fields!(@val $body, $field $(, $value)?),
      ))*;
  };
  (@val $body:ident, $field:ident) => { $body.$field };
  (@val $body:ident, $field:ident, $value:expr) => { $value };
}
pub(crate) use set_fields;

/// [set_fields!], but via [UpdateBuilder::set_opt]: `None` fields
/// are left untouched (partial update semantics).
macro_rules! set_opt_fields {
  ($builder:ident, $body:ident: {
    $($field:ident $(=> $value:expr)?),* $(,)?
  }) => {
    $builder
      $(.set_opt(
        stringify!($field),
        $crate::db::sql::set_fields!(@val $body, $field $(, $value)?),
      ))*;
  };
}
pub(crate) use set_opt_fields;

/// The pagination params shared by the `List*` apis. Requests
/// which omit `limit` get [Page::DEFAULT_LIMIT] items; an explicit
/// `limit` of 0 disables pagination, returning everything in one
/// response (clients which need the complete list, such as
/// periphery mounts, terraform lookups, or pickers, must ask
/// for it).
#[derive(Debug, Clone, Copy, Default)]
pub struct Page {
  /// Items per page. 0 disables pagination.
  pub limit: u32,
  /// The zero-indexed page to fetch.
  pub page: u32,
}

impl Page {
  /// The page size for requests which don't specify one.
  pub const DEFAULT_LIMIT: u32 = 30;

  /// The full list, pagination disabled, for internal callers
  /// which need every row (permission checks, key rotation, tests).
  pub const ALL: Page = Page { limit: 0, page: 0 };

  /// From the optional wire params on a `List*` request.
  pub fn api(limit: Option<u32>, page: Option<u32>) -> Page {
    Page {
      limit: limit.unwrap_or(Self::DEFAULT_LIMIT),
      page: page.unwrap_or(0),
    }
  }

  /// At most `max` items per page, for a listing too large to serve
  /// whole: an explicit `0` (everything) or a larger `limit`
  /// becomes `max`, and the pages after the first stay reachable.
  pub fn capped(self, max: u32) -> Page {
    Page {
      limit: match self.limit {
        0 => max,
        limit => limit.min(max),
      },
      page: self.page,
    }
  }

  /// Bind values for a ` LIMIT NULLIF($a, 0) OFFSET $b` tail on a
  /// list query: `LIMIT NULL` (no limit) when pagination is
  /// disabled, so the tail can be part of the static SQL.
  ///
  /// The offset saturates: both params come off the wire, and a
  /// `limit * page` past [i64::MAX] would wrap into a negative
  /// OFFSET (a 500, or a panic in a debug build). Any page that
  /// far out is empty either way.
  pub fn binds(self) -> (i64, i64) {
    (
      self.limit as i64,
      (self.limit as i64).saturating_mul(self.page as i64),
    )
  }

  /// Paginates a list assembled in memory rather than in SQL
  /// (environments, groups aggregate rows across tables in Rust).
  /// The skip saturates, like [Page::binds].
  pub fn slice<T>(self, items: Vec<T>) -> Vec<T> {
    if self.limit == 0 {
      return items;
    }
    items
      .into_iter()
      .skip((self.limit as usize).saturating_mul(self.page as usize))
      .take(self.limit as usize)
      .collect()
  }
}

/// The sort params shared by the `List*` apis, riding alongside
/// [Page]: the requested column and an optional direction
/// override (`desc: None` = the column's natural direction).
/// [Sort::default] is the listing's previous fixed ordering, for
/// internal callers which don't care about order.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sort<T> {
  pub by: T,
  pub desc: Option<bool>,
}

impl<T: SortWhitelist> Sort<T> {
  /// From the wire params on a `List*` request.
  pub fn api(by: T, desc: Option<bool>) -> Sort<T> {
    Sort { by, desc }
  }

  /// The rendered `ORDER BY` key list for this sort.
  pub fn order(self) -> String {
    let keys = self.by.sort_keys();
    let dir = if self.desc.unwrap_or(keys.natural_desc) {
      " DESC"
    } else {
      ""
    };
    keys
      .keys
      .iter()
      .map(|key| format!("{key}{dir}"))
      .chain(keys.tiebreak.iter().map(|key| key.to_string()))
      .collect::<Vec<_>>()
      .join(", ")
  }
}

/// A `List*` api's `sort_by` enum, mapped to its whitelisted
/// `ORDER BY` shape. Implemented in each query module (the SQL
/// knowledge stays out of the client crate), honoring the
/// [query_dyn] safety contract: user input only ever picks an
/// enum variant, which resolves to compile-time constant column
/// expressions here — never raw SQL.
pub trait SortWhitelist: Copy {
  fn sort_keys(self) -> SortKeys;
}

/// One sortable column's `ORDER BY` shape.
pub struct SortKeys {
  /// The sorted expressions; the requested direction applies to
  /// each. A multi-expression sort (eg. `LOWER(name), name`)
  /// flips as a whole.
  pub keys: &'static [&'static str],
  /// Direction-independent tiebreak appended as written, so equal
  /// sort keys keep one deterministic order (names A to Z) in
  /// both directions. Nullable sorted keys follow Postgres
  /// defaults: NULLS LAST ascending, first descending.
  pub tiebreak: &'static [&'static str],
  /// The direction when the request omits `sort_desc`.
  pub natural_desc: bool,
}

/// `ILIKE` pattern matching names which contain `term` as a
/// (case insensitive) substring: LIKE wildcards escaped, wrapped
/// in `%`.
pub fn like_pattern(term: &str) -> String {
  format!(
    "%{}%",
    term
      .replace('\\', "\\\\")
      .replace('%', "\\%")
      .replace('_', "\\_")
  )
}

/// The [like_pattern]s for a terms search, bound by [bind_terms].
pub fn like_patterns(terms: &[String]) -> Vec<String> {
  terms.iter().map(|term| like_pattern(term)).collect()
}

/// The most search terms a listing takes (the `terms` of the List*
/// reads): each is one `ILIKE` Postgres evaluates per row, see
/// [terms_clause].
pub const MAX_SEARCH_TERMS: usize = 10;

/// The longest search term, and the longest Search keyword, in
/// characters. Postgres case folds an `ILIKE` pattern on every
/// comparison and builds the trigram set of a `%` / `similarity()`
/// argument on every call, so a term's length multiplies what each
/// compared row costs: a 2 MB keyword cost ~140 ms of CPU per row.
/// A name search never needs more than this.
pub const MAX_SEARCH_TERM_CHARS: usize = 256;

/// The most groups a listing's group filter takes (the `groups` of
/// the principal and policy listings, the `names` of ListGroups):
/// each is one array element compared per row.
pub const MAX_FILTER_GROUPS: usize = 100;

/// Refuses (400) a group filter (the request field `field`) past
/// [MAX_FILTER_GROUPS] groups, or with one longer than
/// [MAX_SEARCH_TERM_CHARS] characters or holding a NUL, like
/// [check_search_terms]. The error never repeats a group.
pub fn check_group_filter(
  field: &str,
  groups: &[String],
) -> mogh_error::Result<()> {
  if groups.len() > MAX_FILTER_GROUPS {
    return Err(
      anyhow!(
        "Too many groups to filter by: {}, at most {MAX_FILTER_GROUPS}",
        groups.len()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  for group in groups {
    check_search_term(&format!("A group in '{field}'"), group)?;
  }
  Ok(())
}

/// Refuses (400) search terms past the caps every query taking
/// them relies on: more than [MAX_SEARCH_TERMS] terms, or one
/// longer than [MAX_SEARCH_TERM_CHARS] characters (or holding a
/// NUL, see [check_search_term]). The read
/// dispatch checks every request's terms with it before the
/// request resolves (`ReadRequest::check_bounds`), so no query
/// building a [terms_clause] (or matching [terms_match]) sees
/// unbounded terms. The error never repeats a term.
pub fn check_search_terms(
  terms: &[String],
) -> mogh_error::Result<()> {
  if terms.len() > MAX_SEARCH_TERMS {
    return Err(
      anyhow!(
        "Too many search terms: {}, at most {MAX_SEARCH_TERMS}",
        terms.len()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  for term in terms {
    check_search_term("A search term in 'terms'", term)?;
  }
  Ok(())
}

/// Refuses (400) one search term (or the Search keyword) longer
/// than [MAX_SEARCH_TERM_CHARS] characters, see
/// [check_search_terms]. `what` names it and its request field in
/// the error, which never repeats it. Counting stops right past the
/// cap, so an oversized term costs no more to refuse than an
/// allowed one. A term holding a NUL (U+0000) is refused too: it
/// is bound as text, which cannot hold one in Postgres, and the
/// statement would fail with the database's error as the message.
pub fn check_search_term(
  what: &str,
  term: &str,
) -> mogh_error::Result<()> {
  if term.chars().nth(MAX_SEARCH_TERM_CHARS).is_some() {
    return Err(
      anyhow!(
        "{what} is too long: at most {MAX_SEARCH_TERM_CHARS} \
        characters"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if term.contains('\0') {
    return Err(
      anyhow!(
        "{what} holds a NUL (U+0000), which cannot be searched \
        for. Remove it."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// SQL fragment of ` AND {column} ILIKE $n` clauses, one per
/// search term, numbered from `first` (the position after the
/// query's fixed binds; [bind_terms] the patterns last). Entries
/// match when the column contains every term as a (case
/// insensitive) substring; no terms adds no clauses. Written as
/// individual clauses rather than `ILIKE ALL(array)` because only
/// these are served by the trigram indexes (0001_init.sql). The
/// terms come bounded ([check_search_terms]).
pub fn terms_clause(
  column: &str,
  first: usize,
  terms: &[String],
) -> String {
  (0..terms.len())
    .map(|i| format!(" AND {column} ILIKE ${}", first + i))
    .collect()
}

/// Binds the [like_patterns] for a [terms_clause], after the
/// query's fixed binds.
pub fn bind_terms(
  mut query: sqlx::query::Query<
    'static,
    Postgres,
    sqlx::postgres::PgArguments,
  >,
  terms: &[String],
) -> sqlx::query::Query<'static, Postgres, sqlx::postgres::PgArguments>
{
  for pattern in like_patterns(terms) {
    query = query.bind(pattern);
  }
  query
}

/// Whether a name contains every term as a case insensitive
/// substring: the in-memory equivalent of [like_patterns] +
/// `ILIKE ALL` for lists aggregated in Rust (environments, groups).
pub fn terms_match(name: &str, terms: &[String]) -> bool {
  let name = name.to_lowercase();
  terms.iter().all(|term| name.contains(&term.to_lowercase()))
}

/// [sqlx::query()] for SQL assembled with `format!`. sqlx 0.9
/// requires explicitly asserting that dynamic SQL is injection
/// safe: everything cicada interpolates into query strings is a
/// compile-time constant (table names, column lists), never
/// user input; user values always go through bind parameters.
pub fn query_dyn(
  sql: String,
) -> sqlx::query::Query<'static, Postgres, sqlx::postgres::PgArguments>
{
  sqlx::query(sqlx::AssertSqlSafe(sql))
}

/// The candidate names for restoring an archived resource: the
/// original name, then the [restored_name] variants of 100
/// attempts which fit `max_bytes`.
fn restored_name_candidates(
  base: &str,
  max_bytes: Option<usize>,
) -> Vec<String> {
  std::iter::once(base.to_string())
    .chain((1..=100).filter_map(move |attempt| {
      restored_name(base, attempt, max_bytes)
    }))
    .collect()
}

/// A scalar query yielding taken names, see [free_restored_name].
pub type NamesQuery =
  sqlx::query::QueryScalar<'static, Postgres, String, PgArguments>;

/// The name an archived row of `table` comes back under: its
/// original `base` name when no active row holds it, else the
/// first free [restored_name] variant. One round trip: every
/// candidate is checked at once (`name = ANY($1)`), scoped by
/// `scope_sql` (` AND environment = $2` for secrets, the sibling
/// set for nodes; empty for globally named tables) whose binds
/// `bind_scope` appends after the candidates. Runs on the
/// restore's transaction, after the row is locked. A base name
/// with every variant taken (or none fitting) is a bad request
/// rather than a collision with the partial unique index (a raw
/// 500).
///
/// `max_bytes` is the cap of the table's names, as the api enforces
/// it on every create and rename ([crate::names]: 255 bytes for
/// nodes, filesystems and environments, 1024 for secrets; None for
/// the plain names of keys and providers, which have none of their
/// own): the variants are shortened to fit it, so a restore never
/// brings back a name no write could set (a node name a device
/// could never materialize).
pub async fn free_restored_name(
  tx: &mut Transaction<'_, Postgres>,
  table: &str,
  scope_sql: &str,
  bind_scope: impl FnOnce(NamesQuery) -> NamesQuery,
  base: &str,
  max_bytes: Option<usize>,
) -> mogh_error::Result<String> {
  let candidates = restored_name_candidates(base, max_bytes);
  let query = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
    "SELECT name FROM {table} \
    WHERE name = ANY($1) AND archived IS NULL{scope_sql}"
  )))
  .bind(candidates.clone());
  let taken: HashSet<String> = bind_scope(query)
    .fetch_all(&mut **tx)
    .await
    .with_context(|| {
      format!("Failed to check restored name availability on {table}")
    })?
    .into_iter()
    .collect();
  candidates
    .into_iter()
    .find(|candidate| !taken.contains(candidate))
    .ok_or_else(|| {
      let cap = max_bytes
        .map(|max| format!(" of at most {max} bytes"))
        .unwrap_or_default();
      mogh_error::Error::from(anyhow!(
        "Failed to find a free restored name{cap} for '{base}'. \
        Rename or delete the active one holding the name, or some \
        of the '(restored)' entries."
      ))
      .status_code(StatusCode::BAD_REQUEST)
    })
}

/// The name to try on the `attempt`-th collision when restoring an
/// archived resource whose name was taken in the meantime:
/// `data.json` -> `data (restored).json` -> `data (restored 2).json`.
/// The marker goes before the extension of the name's last `/`
/// segment (its final `.suffix`, ignoring the segment's leading
/// dot as in `.env`): a secret named like a path keeps its earlier
/// segments, its folders on the Vault api, as they are
/// (`v1.2/key` -> `v1.2/key (restored)`).
///
/// With `max_bytes`, the part of the last segment before the
/// marker is shortened (on a character boundary, trailing
/// whitespace dropped) so the name fits; None when even one
/// character of it would not (the marker and the extension take
/// the whole cap).
fn restored_name(
  name: &str,
  attempt: u32,
  max_bytes: Option<usize>,
) -> Option<String> {
  let marker = if attempt <= 1 {
    String::from(" (restored)")
  } else {
    format!(" (restored {attempt})")
  };
  let segment = name.rfind('/').map_or(0, |slash| slash + 1);
  let split = match name[segment..].rfind('.') {
    Some(dot) if dot > 0 => segment + dot,
    _ => name.len(),
  };
  let (mut stem, extension) = name.split_at(split);
  if let Some(max) = max_bytes {
    let budget = max.checked_sub(marker.len() + extension.len())?;
    if stem.len() > budget {
      stem = stem[..stem.floor_char_boundary(budget)].trim_end();
      // Never into (or onto) the earlier segments.
      if stem.len() <= segment {
        return None;
      }
    }
  }
  Some(format!("{stem}{marker}{extension}"))
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    device::DeviceSortBy, filesystem::FilesystemId, log::LogSortBy,
    node::NodeId, user::UserSortBy,
  };

  use super::*;

  /// Search terms are bounded in count and in characters (not
  /// bytes: a multi-byte term as long as the cap passes), and the
  /// refusal never repeats the term.
  #[test]
  fn search_terms_are_bounded() {
    let longest = "é".repeat(MAX_SEARCH_TERM_CHARS);
    check_search_terms(&[]).unwrap();
    check_search_terms(&vec![longest.clone(); MAX_SEARCH_TERMS])
      .unwrap();
    check_search_term("The keyword", &longest).unwrap();
    let too_long = format!("{longest}secret-looking-tail");
    for refused in [
      check_search_terms(&vec![
        String::from("a");
        MAX_SEARCH_TERMS + 1
      ]),
      check_search_terms(&[String::from("a"), too_long.clone()]),
      check_search_term("The keyword", &too_long),
    ] {
      let e = refused.unwrap_err();
      assert_eq!(e.status, StatusCode::BAD_REQUEST);
      let message = format!("{:#}", e.error);
      assert!(!message.contains("secret-looking-tail"), "{message}");
    }
  }

  /// 0 is "never expires", a sane millisecond timestamp converts,
  /// and a value chrono cannot represent is refused with 400
  /// rather than quietly becoming a never-expiring credential.
  #[test]
  fn expires_at_refuses_unrepresentable_timestamps() {
    assert_eq!(expires_at_from_millis(0).unwrap(), None);
    assert_eq!(
      expires_at_from_millis(1_700_000_000_000).unwrap(),
      Iso8601Timestamp::from_timestamp(1_700_000_000, 0)
    );
    for invalid in [u64::MAX, u64::MAX / 1_000, 1 << 60] {
      let err = expires_at_from_millis(invalid).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{invalid}");
    }
  }

  /// The rendered ORDER BY: `desc: None` takes the column's
  /// natural direction, an explicit direction suffixes every
  /// sorted key but never the tiebreak, and a pre-directed
  /// tiebreak (`created_at DESC`) is appended as written.
  #[test]
  fn sort_order_renders_direction_and_tiebreaks() {
    // Enabled: natural desc, tiebreak username A to Z.
    assert_eq!(
      Sort::api(UserSortBy::Enabled, None).order(),
      "enabled DESC, LOWER(username), username"
    );
    assert_eq!(
      Sort::api(UserSortBy::Enabled, Some(false)).order(),
      "enabled, LOWER(username), username"
    );
    assert_eq!(
      Sort::api(UserSortBy::Enabled, Some(true)).order(),
      "enabled DESC, LOWER(username), username"
    );
    // Username: natural asc, both keys flip together, no tiebreak.
    assert_eq!(
      Sort::api(UserSortBy::Username, None).order(),
      "LOWER(username), username"
    );
    assert_eq!(
      Sort::api(UserSortBy::Username, Some(true)).order(),
      "LOWER(username) DESC, username DESC"
    );
    // Log Method: the tiebreak carries its own direction, which
    // the request direction never touches.
    assert_eq!(
      Sort::api(LogSortBy::Method, None).order(),
      "method, created_at DESC, id DESC"
    );
    assert_eq!(
      Sort::api(LogSortBy::Method, Some(true)).order(),
      "method DESC, created_at DESC, id DESC"
    );
    // Device Connected: the derived column, natural desc, with
    // a pre-directed last seen tiebreak.
    assert_eq!(
      Sort::api(DeviceSortBy::Connected, None).order(),
      "connected DESC, last_seen_at DESC NULLS LAST, LOWER(name), name"
    );
    assert_eq!(
      Sort::api(DeviceSortBy::Connected, Some(false)).order(),
      "connected, last_seen_at DESC NULLS LAST, LOWER(name), name"
    );
    // The default sort is the listing's previous fixed ordering.
    assert_eq!(
      Sort::<LogSortBy>::default().order(),
      "created_at DESC, id DESC"
    );
  }

  #[test]
  fn ids_round_trip_and_wrong_types_are_bad_requests() {
    let uuid = new_id();
    let id = FilesystemId::from_u128(uuid.as_u128());
    assert!(id.0.starts_with("fs_"), "{id}");
    assert_eq!(id_uuid(&id).unwrap(), uuid);
    assert_eq!(parse_id::<FilesystemId>(&id.0).unwrap(), uuid);

    // A node id where a filesystem id is expected.
    let node = NodeId::from_u128(uuid.as_u128());
    let err = id_uuid(&FilesystemId(node.0.clone())).unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert!(parse_id::<FilesystemId>("not an id").is_err());

    // Id or name lookups only treat well formed ids as ids.
    assert_eq!(maybe_id::<FilesystemId>(&id.0), Some(uuid));
    assert_eq!(maybe_id::<FilesystemId>("my-filesystem"), None);
    assert_eq!(maybe_id::<FilesystemId>(&node.0), None);

    // Later ids sort later (UUIDv7), in both forms.
    std::thread::sleep(std::time::Duration::from_millis(2));
    let later = FilesystemId::from_u128(new_id().as_u128());
    assert!(later.0 > id.0);
  }

  #[test]
  fn capped_pages_keep_paging() {
    // Everything and larger limits become the cap, the page stays.
    for (limit, capped) in
      [(0, 1000), (5000, 1000), (1000, 1000), (7, 7)]
    {
      let page = Page::api(Some(limit), Some(2)).capped(1000);
      assert_eq!((page.limit, page.page), (capped, 2), "{limit}");
    }
    assert_eq!(
      Page::api(None, None).capped(1000).limit,
      Page::DEFAULT_LIMIT
    );
    assert_eq!(
      Page::api(Some(0), Some(1)).capped(1000).binds(),
      (1000, 1000)
    );
  }

  #[test]
  fn page_defaults_and_explicit_zero() {
    // Omitted limit = the default page size, explicit 0 = all.
    let default = Page::api(None, None);
    assert_eq!(default.limit, Page::DEFAULT_LIMIT);
    assert_eq!(default.binds(), (Page::DEFAULT_LIMIT as i64, 0));
    assert_eq!(Page::api(Some(0), Some(3)).binds(), (0, 0));
    assert_eq!(Page::api(Some(20), Some(3)).binds(), (20, 60));
    let items = (0..120).collect::<Vec<_>>();
    assert_eq!(Page::ALL.slice(items.clone()).len(), 120);
    assert_eq!(
      default.slice(items.clone()),
      (0..Page::DEFAULT_LIMIT as i32).collect::<Vec<_>>()
    );
    assert_eq!(
      Page { limit: 50, page: 2 }.slice(items.clone()),
      (100..120).collect::<Vec<_>>()
    );
    // Wire params whose product overflows saturate into an empty
    // page instead of a negative OFFSET (a 500, and a panic in a
    // debug build). The db suite runs the same page through
    // ListLogs, against Postgres.
    let overflow = Page {
      limit: u32::MAX,
      page: u32::MAX,
    };
    assert_eq!(overflow.binds(), (u32::MAX as i64, i64::MAX));
    assert!(overflow.slice(items).is_empty());
  }

  #[test]
  fn restored_names_go_before_the_extension() {
    let restored = |name: &str, attempt| {
      restored_name(name, attempt, None).unwrap()
    };
    assert_eq!(restored("data.json", 1), "data (restored).json");
    assert_eq!(restored("data.json", 2), "data (restored 2).json");
    assert_eq!(
      restored("archive.tar.gz", 1),
      "archive.tar (restored).gz"
    );
    assert_eq!(restored("Dockerfile", 1), "Dockerfile (restored)");
    assert_eq!(restored(".env", 1), ".env (restored)");
    assert_eq!(restored("my-fs", 3), "my-fs (restored 3)");
    // The extension of the last `/` segment only: an earlier
    // segment (a Vault folder) is never split.
    assert_eq!(restored("v1.2/key", 1), "v1.2/key (restored)");
    assert_eq!(
      restored("app/db/creds.json", 1),
      "app/db/creds (restored).json"
    );
    assert_eq!(restored("app.d/.env", 2), "app.d/.env (restored 2)");
  }

  /// A restored name fits the cap of its kind: the stem before the
  /// marker is shortened (whole characters, never into an earlier
  /// segment), the extension kept; no variant fits when nothing of
  /// the last segment's stem would remain.
  #[test]
  fn restored_names_fit_the_name_cap() {
    let max = crate::names::MAX_NAME_BYTES;
    let long = format!("{}.yaml", "a".repeat(250));
    let restored = restored_name(&long, 1, Some(max)).unwrap();
    assert_eq!(restored.len(), max);
    assert!(restored.ends_with("a (restored).yaml"), "{restored}");
    let restored = restored_name(&long, 100, Some(max)).unwrap();
    assert_eq!(restored.len(), max);
    assert!(
      restored.ends_with("a (restored 100).yaml"),
      "{restored}"
    );
    // Short names are untouched by the cap.
    assert_eq!(
      restored_name("data.json", 1, Some(max)).unwrap(),
      "data (restored).json"
    );
    // Multi-byte characters are cut whole: the budget (244 bytes)
    // ends inside a two byte one, which goes.
    let wide = format!("x{}", "é".repeat(127));
    let restored = restored_name(&wide, 1, Some(max)).unwrap();
    assert_eq!(restored, format!("x{} (restored)", "é".repeat(121)));
    // Trailing whitespace of the cut stem goes.
    let spaced = format!("{} {}", "b".repeat(243), "c".repeat(11));
    let restored = restored_name(&spaced, 1, Some(max)).unwrap();
    assert_eq!(restored, format!("{} (restored)", "b".repeat(243)));
    // A secret name: only its last segment shortens.
    let secret_max = crate::names::MAX_SECRET_NAME_BYTES;
    let path = format!("{}/{}", "f".repeat(900), "k".repeat(123));
    let restored = restored_name(&path, 1, Some(secret_max)).unwrap();
    assert_eq!(restored.len(), secret_max);
    assert!(
      restored.starts_with(&format!("{}/k", "f".repeat(900))),
      "{restored}"
    );
    // Nothing of the last segment would remain: no variant.
    let deep = format!("{}/k", "f".repeat(1015));
    assert_eq!(restored_name(&deep, 1, Some(secret_max)), None);
    let all_extension = format!("x.{}", "e".repeat(250));
    assert_eq!(restored_name(&all_extension, 1, Some(max)), None);
    assert_eq!(
      restored_name_candidates(&all_extension, Some(max)),
      std::slice::from_ref(&all_extension)
    );
  }
}
