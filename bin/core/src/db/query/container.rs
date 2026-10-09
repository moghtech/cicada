//! The two containers of encrypted children: filesystems, holding
//! nodes, and environments, holding secrets. Each carries the key
//! its children's data is written under and an `archived` stamp
//! that hides them, and the rules over the pair are the same: the
//! statements live here once, the filesystem / environment and node
//! / secret modules naming their table (and keeping their typed
//! entry points).

use cicada_client::entities::{
  encryption_key::EncryptionKeyId, typeid::ResourceId as _,
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::{
  pool,
  sql::{id_uuid, query_dyn},
};

/// A container table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Container {
  /// `filesystems`, holding `nodes`.
  Filesystem,
  /// `environments`, holding `secrets`.
  Environment,
}

impl Container {
  fn table(self) -> &'static str {
    match self {
      Container::Filesystem => "filesystems",
      Container::Environment => "environments",
    }
  }

  /// The container, as messages name it.
  fn noun(self) -> &'static str {
    match self {
      Container::Filesystem => "filesystem",
      Container::Environment => "environment",
    }
  }

  /// The children's table and the column naming their container.
  fn children(self) -> (&'static str, &'static str) {
    match self {
      Container::Filesystem => ("nodes", "filesystem"),
      Container::Environment => ("secrets", "environment"),
    }
  }

  /// A child, as messages name it, and where it sits ("on an
  /// archived filesystem").
  fn child(self) -> (&'static str, &'static str) {
    match self {
      Container::Filesystem => ("Node", "on an archived filesystem"),
      Container::Environment => {
        ("Secret", "in an archived environment")
      }
    }
  }

  /// Selects the count of the container's children (archived
  /// included) still holding data under a key other than the
  /// container's alongside `*` (as `unrotated_nodes` /
  /// `unrotated_secrets`), so records carry the derived rotation
  /// health (row::filesystem_record / row::environment_record).
  /// `table` names / aliases the container table in the surrounding
  /// query. Served by the partial `nodes_fs_key` / `secrets_env_key`
  /// index, whose predicate names the key (a child holds data
  /// exactly when it names one: `nodes_data_keyed` /
  /// `secrets_data_keyed`). Every read of a container pays for it
  /// (each inheriting file read and interpolated read too), so
  /// "another key" is the two index ranges below and above the
  /// container's key, which hold only the unrotated children
  /// (normally none): `IS DISTINCT FROM` is no index range and walks
  /// every keyed child, and neither is an `OR` of the two ranges. A
  /// container without a key counts all keyed children.
  pub(super) fn unrotated_col(self, table: &str) -> String {
    let (children, column) = self.children();
    let alias = match self {
      Container::Filesystem => "unrotated_nodes",
      Container::Environment => "unrotated_secrets",
    };
    format!(
      "(CASE WHEN {table}.encryption_key IS NULL THEN \
        (SELECT COUNT(*) FROM {children} c \
        WHERE c.{column} = {table}.id AND c.encryption_key IS NOT NULL) \
      ELSE \
        (SELECT COUNT(*) FROM {children} c \
        WHERE c.{column} = {table}.id \
        AND c.encryption_key < {table}.encryption_key) \
        + (SELECT COUNT(*) FROM {children} c \
        WHERE c.{column} = {table}.id \
        AND c.encryption_key > {table}.encryption_key) \
      END) AS {alias}"
    )
  }

  /// Whether the container with the id is archived (false for an
  /// active or unknown one), on the executor: the pool for a read,
  /// a write's transaction for its check after its locks.
  pub(super) async fn is_archived<'e, E>(
    self,
    executor: E,
    id: Uuid,
  ) -> mogh_error::Result<bool>
  where
    E: sqlx::Executor<'e, Database = Postgres>,
  {
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
      "SELECT EXISTS (SELECT 1 FROM {} \
      WHERE id = $1 AND archived IS NOT NULL)",
      self.table()
    )))
    .bind(id)
    .fetch_one(executor)
    .await
    .with_context(|| {
      format!("Failed to query database for {}", self.noun())
    })
    .map_err(Into::into)
  }

  /// Adopts `key` as the container's key only if it has none yet (a
  /// container created before any encryption key existed): the
  /// first child write pins the container-wide key, so every later
  /// child lands on the same one.
  ///
  /// Returns the container's key after the pin: `key`, or the one a
  /// concurrent pin (or an update) set first, which the caller then
  /// encrypts under instead. Read in its own statement after the
  /// update, so under READ COMMITTED it sees a concurrent pin the
  /// update waited for.
  pub(super) async fn pin_key(
    self,
    id: Uuid,
    key: &EncryptionKeyId,
  ) -> mogh_error::Result<EncryptionKeyId> {
    let (table, noun) = (self.table(), self.noun());
    query_dyn(format!(
      "UPDATE {table} SET encryption_key = $2 \
      WHERE id = $1 AND encryption_key IS NULL"
    ))
    .bind(id)
    .bind(id_uuid(key)?)
    .execute(pool())
    .await
    .with_context(|| {
      format!("Failed to pin {noun} encryption key")
    })?;
    let pinned: Option<Uuid> =
      sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT encryption_key FROM {table} WHERE id = $1"
      )))
      .bind(id)
      .fetch_optional(pool())
      .await
      .with_context(|| {
        format!("Failed to query {noun} encryption key")
      })?
      .with_context(|| format!("No {noun} found with given ID"))
      .status_code(StatusCode::NOT_FOUND)?;
    Ok(match pinned {
      Some(pinned) => EncryptionKeyId::from_u128(pinned.as_u128()),
      // Cleared again in between: write under the requested key.
      None => key.clone(),
    })
  }

  /// Writes change active children only (400 otherwise): an
  /// archived child, or one in an archived container, stays as it
  /// was archived until it is restored, which (with the purge) is
  /// the only write left to it.
  pub(super) fn ensure_child_active(
    self,
    name: &str,
    archived: bool,
    container_archived: bool,
  ) -> mogh_error::Result<()> {
    let (child, place) = self.child();
    let message = if archived {
      format!("{child} '{name}' is archived: restore it first")
    } else if container_archived {
      format!(
        "{child} '{name}' is {place}: restore the {} first",
        self.noun()
      )
    } else {
      return Ok(());
    };
    Err(
      mogh_error::Error::from(anyhow!(message))
        .status_code(StatusCode::BAD_REQUEST),
    )
  }

  /// [Container::ensure_child_active] up front, from the caller's
  /// read of the child, so a refused write does no work first
  /// (encrypting, pinning the container's key). The write checks
  /// again on the child row it locks
  /// ([Container::ensure_child_active_on]).
  pub(super) async fn ensure_child_writable(
    self,
    name: &str,
    archived: bool,
    container: Uuid,
  ) -> mogh_error::Result<()> {
    let container_archived =
      !archived && self.is_archived(pool(), container).await?;
    self.ensure_child_active(name, archived, container_archived)
  }

  /// [Container::ensure_child_active] in the write's transaction,
  /// `archived` read on the child row it holds locked: an archive
  /// committing first is seen, one committing later waits for the
  /// write. The container's state is read after that lock; a
  /// container archived after the read only follows the write.
  pub(super) async fn ensure_child_active_on(
    self,
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
    archived: bool,
    container: Uuid,
  ) -> mogh_error::Result<()> {
    if archived {
      return self.ensure_child_active(name, true, false);
    }
    let container_archived =
      self.is_archived(&mut **tx, container).await?;
    self.ensure_child_active(name, false, container_archived)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// One rule, each container's words: the messages the node and
  /// secret writes answered with before they shared it.
  #[test]
  fn children_are_refused_in_their_container_words() {
    let message = |container: Container, archived, in_archived| {
      let e = container
        .ensure_child_active("x", archived, in_archived)
        .unwrap_err();
      assert_eq!(e.status, StatusCode::BAD_REQUEST);
      format!("{:#}", e.error)
    };
    assert_eq!(
      message(Container::Filesystem, true, false),
      "Node 'x' is archived: restore it first"
    );
    assert_eq!(
      message(Container::Filesystem, false, true),
      "Node 'x' is on an archived filesystem: restore the \
      filesystem first"
    );
    assert_eq!(
      message(Container::Environment, true, true),
      "Secret 'x' is archived: restore it first"
    );
    assert_eq!(
      message(Container::Environment, false, true),
      "Secret 'x' is in an archived environment: restore the \
      environment first"
    );
    for container in [Container::Filesystem, Container::Environment] {
      container.ensure_child_active("x", false, false).unwrap();
    }
  }

  /// The derived count reads each container's own children, under
  /// the column name its record mapper requires.
  #[test]
  fn unrotated_counts_name_their_children() {
    let filesystem = Container::Filesystem.unrotated_col("f");
    assert!(filesystem.contains("FROM nodes c"), "{filesystem}");
    assert!(
      filesystem.contains("c.filesystem = f.id"),
      "{filesystem}"
    );
    assert!(
      filesystem.ends_with("AS unrotated_nodes"),
      "{filesystem}"
    );
    let environment = Container::Environment.unrotated_col("e");
    assert!(environment.contains("FROM secrets c"), "{environment}");
    assert!(
      environment.contains("c.environment = e.id"),
      "{environment}"
    );
    assert!(
      environment.ends_with("AS unrotated_secrets"),
      "{environment}"
    );
  }
}
