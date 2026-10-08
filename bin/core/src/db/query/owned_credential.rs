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
  sql::{id_uuid, query_dyn},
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

/// The owner of the credential with whether they are a super
/// admin, None when no credential matches.
pub async fn find_owner_role<Id: OwnedCredentialId>(
  id: &Id,
) -> mogh_error::Result<Option<(UserId, bool)>> {
  let owner = query_dyn(format!(
    "SELECT u.id, u.super_admin FROM {} k \
    JOIN users u ON u.id = k.user_id WHERE k.id = $1",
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
      Ok((
        UserId::from_u128(owner.as_u128()),
        row.try_get("super_admin")?,
      ))
    })
    .transpose()
}
