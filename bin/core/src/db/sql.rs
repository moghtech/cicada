use cicada_client::entities::{EncryptedData, typeid::ResourceId};
use mogh_error::{AddStatusCode as _, StatusCode, anyhow::anyhow};
use sqlx::{Postgres, QueryBuilder, postgres::PgRow};
use uuid::Uuid;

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
}

impl UpdateBuilder {
  pub fn new(table: &str) -> Self {
    let mut qb = QueryBuilder::new("UPDATE ");
    qb.push(table).push(" SET ");
    Self { qb, any_set: false }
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

  /// Finish with `updated_at = now, WHERE id = $id RETURNING *`
  /// and fetch the updated row. Returns `Ok(None)` if no row matched.
  pub async fn fetch_updated<'e, E>(
    mut self,
    id: Uuid,
    executor: E,
  ) -> sqlx::Result<Option<PgRow>>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
  {
    // updated_at is enforced by a database trigger on every UPDATE;
    // setting it here just guarantees valid SQL when no other field
    // was set (the trigger overwrites the value anyway).
    self.set("updated_at", chrono::Utc::now());
    self
      .qb
      .push(" WHERE id = ")
      .push_bind(id)
      .push(" RETURNING *");
    self.qb.build().fetch_optional(executor).await
  }
}

type BindFn = Box<dyn FnOnce(&mut QueryBuilder<Postgres>) + Send>;

/// Builder for INSERT statements, keeping each column name and its
/// value at a single call site (no positional `$N` alignment).
///
/// [InsertBuilder::new] generates a fresh ULID `id` and sets
/// `created_at` / `updated_at` to now, so callers only provide the
/// table's own fields. The created row (including the generated id)
/// comes back from [InsertBuilder::fetch_created].
pub struct InsertBuilder {
  table: &'static str,
  columns: Vec<&'static str>,
  binds: Vec<BindFn>,
}

impl InsertBuilder {
  pub fn new(table: &'static str) -> Self {
    let mut builder = Self {
      table,
      columns: Vec::new(),
      binds: Vec::new(),
    };
    let now = chrono::Utc::now();
    builder
      .set("id", new_id())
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

  /// Runs `INSERT INTO table (cols...) VALUES (...) RETURNING *`
  /// and returns the created row.
  pub async fn fetch_created<'e, E>(
    self,
    executor: E,
  ) -> sqlx::Result<PgRow>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
  {
    let mut qb = QueryBuilder::<Postgres>::new("INSERT INTO ");
    qb.push(self.table).push(" (");
    for (i, col) in self.columns.iter().enumerate() {
      if i > 0 {
        qb.push(", ");
      }
      qb.push(*col);
    }
    qb.push(") VALUES (");
    for (i, bind) in self.binds.into_iter().enumerate() {
      if i > 0 {
        qb.push(", ");
      }
      bind(&mut qb);
    }
    qb.push(") RETURNING *");
    qb.build().fetch_one(executor).await
  }
}

/// An [UpdateBuilder] pre-populated with a new encrypted data
/// envelope (`encryption_key` plus the four `data_*` columns) —
/// the shared shape of the checkpoint / node / secret data updates.
pub fn encrypted_data_update(
  table: &str,
  encryption_key: Uuid,
  data: EncryptedData,
) -> UpdateBuilder {
  let mut update = UpdateBuilder::new(table);
  update
    .set("encryption_key", encryption_key)
    .set("data_key", data.key)
    .set("data_key_nonce", data.key_nonce)
    .set("data_data", data.data)
    .set("data_data_nonce", data.data_nonce);
  update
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

/// [sqlx::query] for SQL assembled with `format!`. sqlx 0.9
/// requires explicitly asserting that dynamic SQL is injection
/// safe: everything cicada interpolates into query strings is a
/// compile-time constant (table names, column lists), never
/// user input — user values always go through bind parameters.
pub fn query_dyn(
  sql: String,
) -> sqlx::query::Query<'static, Postgres, sqlx::postgres::PgArguments>
{
  sqlx::query(sqlx::AssertSqlSafe(sql))
}

/// The name to try on the `attempt`-th collision when restoring an
/// archived resource whose name was taken in the meantime:
/// `data.json` -> `data (restored).json` -> `data (restored 2).json`.
/// The marker goes before the file extension (a final `.suffix`,
/// ignoring a leading dot as in `.env`).
pub fn restored_name(name: &str, attempt: u32) -> String {
  let marker = if attempt <= 1 {
    String::from(" (restored)")
  } else {
    format!(" (restored {attempt})")
  };
  match name.rfind('.') {
    Some(i) if i > 0 => {
      format!("{}{marker}{}", &name[..i], &name[i..])
    }
    _ => format!("{name}{marker}"),
  }
}

/// If the error is a unique constraint violation, returns the
/// violated constraint's name (empty string if the driver
/// did not report one).
pub fn unique_violation(e: &sqlx::Error) -> Option<String> {
  match e {
    sqlx::Error::Database(db)
      if db.kind() == sqlx::error::ErrorKind::UniqueViolation =>
    {
      Some(db.constraint().unwrap_or_default().to_string())
    }
    _ => None,
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    filesystem::FilesystemId, node::NodeId,
  };

  use super::*;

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
  fn restored_names_go_before_the_extension() {
    assert_eq!(restored_name("data.json", 1), "data (restored).json");
    assert_eq!(
      restored_name("data.json", 2),
      "data (restored 2).json"
    );
    assert_eq!(
      restored_name("archive.tar.gz", 1),
      "archive.tar (restored).gz"
    );
    assert_eq!(
      restored_name("Dockerfile", 1),
      "Dockerfile (restored)"
    );
    assert_eq!(restored_name(".env", 1), ".env (restored)");
    assert_eq!(restored_name("my-fs", 3), "my-fs (restored 3)");
  }
}
