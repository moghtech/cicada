//! The credentials a user owns and manages alike: api keys and
//! signing keys (`user_id` is the owner).

use cicada_client::entities::{
  api_key::ApiKeyId, signing_key::SigningKeyId, typeid::ResourceId,
  user::UserId,
};
use mogh_error::anyhow::Context as _;
use sqlx::Row as _;

use crate::db::{
  pool,
  sql::{id_uuid, ids_uuid, query_dyn},
};

/// The id of a credential a user owns.
pub trait OwnedCredentialId: ResourceId {
  /// The credential's table.
  const TABLE: &'static str;
  /// What the credential is called in messages.
  const LABEL: &'static str;
}

impl OwnedCredentialId for ApiKeyId {
  const TABLE: &'static str = "api_keys";
  const LABEL: &'static str = "api key";
}

impl OwnedCredentialId for SigningKeyId {
  const TABLE: &'static str = "signing_keys";
  const LABEL: &'static str = "signing key";
}

/// A credential's owner as the rule managing it sees them.
pub struct Owner {
  pub id: UserId,
  /// An admin (an admin counts as one).
  pub admin: bool,
  pub groups: Vec<String>,
}

/// The owner of the credential, None when no credential matches.
pub async fn find_owner_role<Id: OwnedCredentialId>(
  id: &Id,
) -> mogh_error::Result<Option<Owner>> {
  let owner = query_dyn(format!(
    "SELECT u.id, u.admin, u.groups \
    FROM {} k JOIN users u ON u.id = k.user_id WHERE k.id = $1",
    Id::TABLE
  ))
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .with_context(|| {
    format!("Failed to query database for {} owner", Id::LABEL)
  })?;
  owner
    .map(|row| {
      let owner: uuid::Uuid = row.try_get("id")?;
      Ok(Owner {
        id: UserId::from_u128(owner.as_u128()),
        admin: row.try_get("admin")?,
        groups: row.try_get("groups")?,
      })
    })
    .transpose()
}

/// The owners of those of the credentials `ids` which exist, by
/// credential id, the owners' rows locked (`FOR SHARE`) for the
/// transaction `tx`: who may manage a credential is decided on its
/// owner as of the write (see [lock_access]).
async fn lock_owners<Id: OwnedCredentialId>(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  ids: &[uuid::Uuid],
) -> mogh_error::Result<std::collections::HashMap<uuid::Uuid, Owner>>
{
  query_dyn(format!(
    "SELECT k.id, u.id AS owner, u.admin, u.groups \
    FROM {} k JOIN users u ON u.id = k.user_id \
    WHERE k.id = ANY($1) FOR SHARE OF u",
    Id::TABLE
  ))
  .bind(ids)
  .fetch_all(&mut **tx)
  .await
  .with_context(|| format!("Failed to lock {} owners", Id::LABEL))?
  .iter()
  .map(|row| {
    let id: uuid::Uuid = row.try_get("id")?;
    let owner: uuid::Uuid = row.try_get("owner")?;
    Ok((
      id,
      Owner {
        id: UserId::from_u128(owner.as_u128()),
        admin: row.try_get("admin")?,
        groups: row.try_get("groups")?,
      },
    ))
  })
  .collect()
}

/// What an owned credential lets in now: whether it is enabled,
/// and its source ip whitelist (empty: every address); and its
/// owner, for the rule of who may manage it.
pub struct CredentialAccess {
  pub enabled: bool,
  pub cidr_whitelist: Vec<String>,
  pub owner: Owner,
}

/// The access of the credential `id`, its row locked (`FOR UPDATE`)
/// for the transaction `tx`, and its owner's row locked (`FOR
/// SHARE`), for an update to decide on what it grants and on who
/// may make it before it writes (see
/// `api::write::owned_credential::widening_gate` and
/// `owned_credential_rule`). The owner's lock holds a promotion or
/// a regrouping of the owner off until the update committed, and
/// makes the update wait for one already in flight and then see it:
/// a read before the transaction would miss both. The owner is
/// locked first, as a user's delete locks the user and then, by the
/// cascade, its keys. None when no credential has the id.
pub async fn lock_access<Id: OwnedCredentialId>(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  id: uuid::Uuid,
) -> mogh_error::Result<Option<CredentialAccess>> {
  let Some(owner) = lock_owners::<Id>(tx, &[id]).await?.remove(&id)
  else {
    return Ok(None);
  };
  query_dyn(format!(
    "SELECT enabled, cidr_whitelist FROM {} WHERE id = $1 \
    FOR UPDATE",
    Id::TABLE
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .with_context(|| format!("Failed to lock {}", Id::LABEL))?
  .map(|row| {
    Ok(CredentialAccess {
      enabled: row.try_get("enabled")?,
      cidr_whitelist: row.try_get("cidr_whitelist")?,
      owner,
    })
  })
  .transpose()
}

/// Deletes those of the credentials `ids` whose owner `permitted`
/// accepts (`Ok(false)` leaves the credential alone, an error fails
/// the batch), decided on the owners' rows as the delete's
/// transaction locked them (see [lock_access]). A malformed id is
/// refused (400). The deleted rows, in no particular order.
pub async fn batch_delete_permitted<Id: OwnedCredentialId>(
  ids: &[Id],
  permitted: impl Fn(&Owner) -> mogh_error::Result<bool>,
) -> mogh_error::Result<Vec<sqlx::postgres::PgRow>> {
  let ids = ids_uuid(ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let owners = lock_owners::<Id>(&mut tx, &ids).await?;
  let mut deleting = Vec::with_capacity(owners.len());
  for (id, owner) in &owners {
    if permitted(owner)? {
      deleting.push(*id);
    } else {
      // The batch leaves it out: its record says why.
      crate::audit::refused_uuid_in_batch(*id);
    }
  }
  let deleted = query_dyn(format!(
    "DELETE FROM {} WHERE id = ANY($1) RETURNING *",
    Id::TABLE
  ))
  .bind(&deleting)
  .fetch_all(&mut *tx)
  .await
  .with_context(|| format!("Failed to delete {}s", Id::LABEL))?;
  tx.commit().await.with_context(|| {
    format!("Failed to commit {} delete", Id::LABEL)
  })?;
  Ok(deleted)
}
