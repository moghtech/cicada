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

/// [find_owner_role] for many credentials at once (a batch delete):
/// the owner of each credential which exists, by credential id. One
/// query for the batch.
pub async fn find_owner_roles<Id: OwnedCredentialId>(
  ids: &[Id],
) -> mogh_error::Result<std::collections::HashMap<uuid::Uuid, Owner>>
{
  let ids = ids_uuid(ids)?;
  query_dyn(format!(
    "SELECT k.id, u.id AS owner, u.admin, \
    u.groups FROM {} k JOIN users u ON u.id = k.user_id \
    WHERE k.id = ANY($1)",
    Id::TABLE
  ))
  .bind(&ids)
  .fetch_all(pool())
  .await
  .with_context(|| {
    format!("Failed to query database for {} owners", Id::LABEL)
  })?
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
/// and its source ip whitelist (empty: every address).
pub struct CredentialAccess {
  pub enabled: bool,
  pub cidr_whitelist: Vec<String>,
}

/// The access of the credential `id`, its row locked (`FOR UPDATE`)
/// for the transaction `tx`, for an update to decide on what it
/// grants before it writes (see
/// `api::write::owned_credential::widening_gate`). None when no
/// credential has the id.
pub async fn lock_access<Id: OwnedCredentialId>(
  tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
  id: uuid::Uuid,
) -> mogh_error::Result<Option<CredentialAccess>> {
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
    })
  })
  .transpose()
}
