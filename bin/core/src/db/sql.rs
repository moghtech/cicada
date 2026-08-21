use cicada_client::entities::EncryptedData;
use sqlx::{Postgres, QueryBuilder, postgres::PgRow};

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
    id: String,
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
      .set("id", ulid::Ulid::generate().to_string())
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
  encryption_key: String,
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
