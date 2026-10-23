//! The writes that can stand an admin down, inside the
//! [AdminGuard].

use cicada_client::{api::write::UpdateUser, entities::user::UserId};
use mogh_error::{
  AddStatusCode, AddStatusCodeError, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::{
  pool,
  records::UserRecord,
  row::user_record,
  sql::{UpdateBuilder, id_uuid, ids_uuid, set_opt_fields},
};

/// The writes that can stand an admin down —
/// [update_user_checked] (demoting, disabling),
/// [delete_user_checked] and [batch_delete_users]
/// — run inside this guard, which refuses to commit a write that
/// took the number of *acting* admins (enabled and admin) from
/// some to none: with none left, nobody could grant the flag again,
/// nor exercise the powers no capability grants. The resolvers
/// already keep a caller from standing themselves down, so this
/// catches the remaining way there: two admins demoting or
/// deleting each other at once. An advisory lock serializes the
/// guarded writes, otherwise each would see the other still
/// standing and both would commit.
///
/// [update_user_fields] (the auth surface's own-profile edits)
/// never touches the flags or `enabled`, so it stays unguarded.
///
/// [sign_up_user] takes the guard for its lock alone: the write
/// that hands the first user the flag has to be serialized
/// against every other sign up, not just against the ones that
/// could remove them.
///
/// [update_user_fields]: super::crud::update_user_fields
/// [sign_up_user]: super::crud::sign_up_user
pub(super) struct AdminGuard {
  pub(super) tx: Transaction<'static, Postgres>,
  /// Acting admins before the write.
  before: i64,
}

/// The guard's lock, for the tests holding it as a concurrent
/// guarded write would.
#[cfg(test)]
pub(crate) const ADMIN_LOCK: i64 = AdminGuard::LOCK;

impl AdminGuard {
  /// Any constant: the key only has to be the same for every
  /// guarded write.
  const LOCK: i64 = 0x5375_7065_7241_646d;

  pub(super) async fn begin() -> mogh_error::Result<AdminGuard> {
    let mut tx = pool()
      .begin()
      .await
      .context("Failed to begin database transaction")?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
      .bind(Self::LOCK)
      .execute(&mut *tx)
      .await
      .context("Failed to lock admin writes")?;
    let before = Self::acting_admins(&mut tx).await?;
    Ok(AdminGuard { tx, before })
  }

  async fn acting_admins(
    tx: &mut Transaction<'static, Postgres>,
  ) -> mogh_error::Result<i64> {
    let count = sqlx::query_scalar(
      "SELECT COUNT(*) FROM users WHERE enabled AND admin",
    )
    .fetch_one(&mut **tx)
    .await
    .context("Failed to count admins")?;
    Ok(count)
  }

  /// Commits, unless the write stood the last admin down: CONFLICT,
  /// and the write rolls back with the dropped transaction.
  pub(super) async fn commit(mut self) -> mogh_error::Result<()> {
    if self.before > 0
      && Self::acting_admins(&mut self.tx).await? == 0
    {
      return Err(
        anyhow!(
          "Refusing to remove the last admin: at least one enabled \
          admin must remain"
        )
        .status_code(StatusCode::CONFLICT),
      );
    }
    self
      .tx
      .commit()
      .await
      .context("Failed to commit user write")?;
    Ok(())
  }
}

/// The user's row, locked for the rest of the guarded write's
/// transaction. 404 when the user is gone.
async fn lock_user(
  guard: &mut AdminGuard,
  id: Uuid,
) -> mogh_error::Result<UserRecord> {
  sqlx::query("SELECT * FROM users WHERE id = $1 FOR UPDATE")
    .bind(id)
    .fetch_optional(&mut *guard.tx)
    .await
    .context("Failed to query database for user")?
    .as_ref()
    .map(user_record)
    .context("No user found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// [update_user_checked] without a check: the tests' way to set
/// up users (the resolver checks its caller against the target).
#[cfg(test)]
pub async fn update_user(
  body: UpdateUser,
) -> mogh_error::Result<UserRecord> {
  update_user_checked(body, |_| Ok(())).await
}

/// Guarded: see [AdminGuard]. Updates the user once `check`
/// passed on its row as the write locked it, under the guard's
/// lock: the rules about who may edit whom (UpdateUser's) hold
/// against a concurrent promotion of the user, which a read
/// before the write would miss.
pub async fn update_user_checked(
  body: UpdateUser,
  check: impl FnOnce(&UserRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<UserRecord> {
  let id = id_uuid(&body.id)?;
  let mut update = UpdateBuilder::new("users");
  set_opt_fields!(update, body: {
    username,
    enabled,
    groups,
    admin,
    cidr_whitelist,
  });
  let mut guard = AdminGuard::begin().await?;
  check(&lock_user(&mut guard, id).await?)?;
  let user = update
    .fetch_updated(id, &mut *guard.tx)
    .await
    .context("Failed to update user")?
    .as_ref()
    .map(user_record)
    .context("Failed to find user with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  guard.commit().await?;
  Ok(user)
}

/// [delete_user_checked] without a check, like `update_user`.
#[cfg(test)]
pub async fn delete_user(
  id: UserId,
) -> mogh_error::Result<UserRecord> {
  delete_user_checked(id, |_| Ok(())).await
}

/// Guarded: see [AdminGuard]. Deletes the user once `check`
/// passed on its row as the delete locked it, see
/// [update_user_checked].
pub async fn delete_user_checked(
  id: UserId,
  check: impl FnOnce(&UserRecord) -> mogh_error::Result<()>,
) -> mogh_error::Result<UserRecord> {
  let id = id_uuid(&id)?;
  let mut guard = AdminGuard::begin().await?;
  check(&lock_user(&mut guard, id).await?)?;
  let user =
    sqlx::query("DELETE FROM users WHERE id = $1 RETURNING *")
      .bind(id)
      .fetch_optional(&mut *guard.tx)
      .await
      .context("Failed to delete user")?
      .as_ref()
      .map(user_record)
      .context("No User matching given ID")
      .status_code(StatusCode::NOT_FOUND)??;
  guard.commit().await?;
  Ok(user)
}

/// Guarded: see [AdminGuard]. A batch holding the last admin is
/// refused whole (nothing is deleted), like the other
/// all-or-nothing batch refusals. `spare_admins` leaves the admins
/// among `ids` alone (a batch of a caller without admin, see
/// BatchDeleteUsers), and `managed_groups` (None: all) the users
/// with a group outside them, as the delete finds the rows under
/// the guard's lock.
pub async fn batch_delete_users(
  ids: Vec<UserId>,
  spare_admins: bool,
  managed_groups: Option<std::collections::HashSet<String>>,
) -> mogh_error::Result<Vec<UserRecord>> {
  let ids = ids_uuid(&ids)?;
  let managed_groups = managed_groups
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  let mut guard = AdminGuard::begin().await?;
  let users = sqlx::query(
    "DELETE FROM users
     WHERE id = ANY($1) AND NOT ($2 AND admin)
       AND ($3::text[] IS NULL
         OR (groups <@ $3 AND cardinality(groups) > 0))
     RETURNING *",
  )
  .bind(ids)
  .bind(spare_admins)
  .bind(managed_groups)
  .fetch_all(&mut *guard.tx)
  .await
  .context("Failed to delete users")?
  .iter()
  .map(user_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  guard.commit().await?;
  Ok(users)
}
