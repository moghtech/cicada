use sqlx::{Postgres, QueryBuilder, postgres::PgRow};

/// Builder for partial UPDATE statements, replacing the old
/// `UPDATE $id MERGE fn::object_strip_none($body)` idiom.
/// `None` fields are left untouched. `updated_at` is always bumped.
pub struct UpdateBuilder {
  qb: QueryBuilder<'static, Postgres>,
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
    // Always bump updated_at, even for otherwise-empty updates.
    // This matches the previous `VALUE time::now()` behavior, and
    // guarantees valid SQL when no other field was set.
    self.set("updated_at", chrono::Utc::now());
    self
      .qb
      .push(" WHERE id = ")
      .push_bind(id)
      .push(" RETURNING *");
    self.qb.build().fetch_optional(executor).await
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
