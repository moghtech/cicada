use cicada_client::{
  api::write::UpdateSigningKey,
  entities::{
    Iso8601Timestamp,
    signing_key::{SigningKeyId, SigningKeyRecord, SigningKeySortBy},
    typeid::ResourceId as _,
    user::UserId,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool,
  row::signing_key_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, conflict_on_unique_violation, id_uuid,
    ids_uuid, query_dyn, set_fields, set_opt_fields, terms_clause,
  },
};

impl SortWhitelist for SigningKeySortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      SigningKeySortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &["public_key"],
        natural_desc: false,
      },
      SigningKeySortBy::PublicKey => SortKeys {
        keys: &["public_key"],
        tiebreak: &[],
        natural_desc: false,
      },
      SigningKeySortBy::Enabled => SortKeys {
        keys: &["enabled"],
        tiebreak: &["LOWER(name)", "name", "public_key"],
        natural_desc: true,
      },
      SigningKeySortBy::ExpiresAt => SortKeys {
        keys: &["expires_at"],
        tiebreak: &["LOWER(name)", "name", "public_key"],
        natural_desc: false,
      },
      SigningKeySortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      SigningKeySortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_signing_keys(
  user: UserId,
  terms: &[String],
  page: Page,
  sort: Sort<SigningKeySortBy>,
) -> mogh_error::Result<Vec<SigningKeyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM signing_keys
       WHERE user_id = $1{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(id_uuid(&user)?)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for signing keys")?
  .iter()
  .map(signing_key_record)
  .collect()
}

/// The signing key with the public key, usable or not (disabled,
/// expired), None when there is none.
pub async fn find_signing_key(
  public_key: &str,
) -> mogh_error::Result<Option<SigningKeyRecord>> {
  sqlx::query("SELECT * FROM signing_keys WHERE public_key = $1")
    .bind(public_key)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for signing key")?
    .as_ref()
    .map(signing_key_record)
    .transpose()
}

/// The owner of the signing key with whether they are a super
/// admin, None when no key matches.
pub async fn find_signing_key_owner_role(
  id: &SigningKeyId,
) -> mogh_error::Result<Option<(UserId, bool)>> {
  let owner = sqlx::query_as::<_, (uuid::Uuid, bool)>(
    "SELECT u.id, u.super_admin FROM signing_keys k \
    JOIN users u ON u.id = k.user_id WHERE k.id = $1",
  )
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for signing key owner")?;
  Ok(owner.map(|(owner, super_admin)| {
    (UserId::from_u128(owner.as_u128()), super_admin)
  }))
}

/// The kind of credential holding the public key (`Device`,
/// `OnboardingKey`, `RecoveryKey`, `SigningKey`: the
/// `credential_public_keys` registry), None when none does.
pub async fn find_credential_public_key_kind(
  public_key: &str,
) -> mogh_error::Result<Option<String>> {
  sqlx::query_scalar(
    "SELECT kind FROM credential_public_keys WHERE public_key = $1",
  )
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for the public key's credential")
  .map_err(Into::into)
}

/// How many stored public keys per credential kind (`Device`,
/// `OnboardingKey`, `RecoveryKey`, `SigningKey`) are no Ed25519
/// keys in the form a signed request names its signer by (base64
/// spki der): such a credential can never authenticate. Kinds
/// without any are left out.
///
/// Only credentials which could authenticate otherwise are counted,
/// the ones somebody may be waiting on: not a recovery key which is
/// used up (those stay with their device) or expired, nor an
/// onboarding or signing key which is disabled or expired.
pub async fn count_unusable_public_keys()
-> mogh_error::Result<Vec<(String, i64)>> {
  sqlx::query_as(
    "SELECT kind, count(*) FROM (
      SELECT 'Device' AS kind, public_key FROM device_public_keys
      UNION ALL
      SELECT 'OnboardingKey', public_key FROM onboarding_keys
        WHERE enabled AND (expires_at IS NULL OR expires_at > now())
      UNION ALL
      SELECT 'RecoveryKey', public_key FROM recovery_keys
        WHERE consumed_at IS NULL
          AND (expires_at IS NULL OR expires_at > now())
      UNION ALL
      SELECT 'SigningKey', public_key FROM signing_keys
        WHERE enabled AND (expires_at IS NULL OR expires_at > now())
    ) AS keys
    WHERE NOT starts_with(public_key, $1)
    GROUP BY kind ORDER BY kind",
  )
  .bind(ED25519_SPKI_PREFIX)
  .fetch_all(pool())
  .await
  .context("Failed to query database for unusable public keys")
  .map_err(Into::into)
}

/// What the base64 spki der of every Ed25519 public key starts
/// with (the algorithm, ahead of the key bytes).
const ED25519_SPKI_PREFIX: &str = "MCowBQYDK2VwAyEA";

pub struct CreateSigningKeyQuery {
  pub user: UserId,
  pub name: String,
  pub public_key: String,
  pub enabled: bool,
  pub expires_at: Option<Iso8601Timestamp>,
  pub cidr_whitelist: Vec<String>,
}

pub async fn create_signing_key(
  query: CreateSigningKeyQuery,
) -> mogh_error::Result<SigningKeyRecord> {
  let mut insert = InsertBuilder::new("signing_keys");
  set_fields!(insert, query: {
    user_id => id_uuid(&query.user)?,
    name,
    public_key,
    enabled,
    expires_at => query.expires_at,
    cidr_whitelist,
  });
  // Reached from the /auth surface, outside the write dispatcher's
  // central mapping: a taken name (per user) or public key (of any
  // credential, the registry) is a conflict.
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create SigningKey on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| signing_key_record(&row))?
}

pub async fn update_signing_key(
  body: UpdateSigningKey,
) -> mogh_error::Result<SigningKeyRecord> {
  let mut update = UpdateBuilder::new("signing_keys");
  set_opt_fields!(update, body: { name, enabled, cidr_whitelist });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update signing key")?
    .as_ref()
    .map(signing_key_record)
    .context("Failed to find signing key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

/// Deletes the signing key with the public key, 404 when there is
/// none.
pub async fn delete_signing_key_with_public_key(
  public_key: &str,
) -> mogh_error::Result<SigningKeyRecord> {
  sqlx::query(
    "DELETE FROM signing_keys WHERE public_key = $1 RETURNING *",
  )
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to delete signing key")?
  .as_ref()
  .map(signing_key_record)
  .context("No signing key found")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_signing_keys(
  ids: Vec<SigningKeyId>,
) -> mogh_error::Result<Vec<SigningKeyRecord>> {
  let ids = ids_uuid(&ids)?;
  sqlx::query(
    "DELETE FROM signing_keys WHERE id = ANY($1) RETURNING *",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to delete signing keys")?
  .iter()
  .map(signing_key_record)
  .collect()
}
