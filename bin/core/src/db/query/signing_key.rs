use cicada_client::{
  api::write::UpdateSigningKey,
  entities::{
    ClientType, Iso8601Timestamp,
    signing_key::{SigningKeyId, SigningKeyRecord, SigningKeySortBy},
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
    query_dyn, set_fields, set_opt_fields, terms_clause,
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

/// The fingerprint of a credential after [enroll_post_quantum].
pub struct Enrollment {
  pub post_quantum: String,
  /// TRUE if the enrollment set the fingerprint, FALSE if the
  /// credential had one before.
  pub new: bool,
}

/// Enrolls the credential of `kind` that has `public_key` with the
/// ML-DSA-65 key of `fingerprint`, which signed its request. A
/// credential that has a fingerprint keeps it: of two first requests,
/// only one sets the fingerprint. `None` if no credential of the kind
/// has the public key, and for a recovery key (Core makes each one
/// with its fingerprint).
pub async fn enroll_post_quantum(
  kind: ClientType,
  public_key: &str,
  fingerprint: &str,
) -> mogh_error::Result<Option<Enrollment>> {
  let table = match kind {
    ClientType::User => "signing_keys",
    ClientType::Device => "device_public_keys",
    ClientType::OnboardingKey => "onboarding_keys",
    // Core makes each recovery key with its fingerprint, and no
    // credential signs as Core's own audit actor: no request enrolls
    // either.
    ClientType::RecoveryKey | ClientType::System => return Ok(None),
  };
  let enrolled = query_dyn(format!(
    "UPDATE {table} SET post_quantum = $1
     WHERE public_key = $2 AND post_quantum IS NULL"
  ))
  .bind(fingerprint)
  .bind(public_key)
  .execute(pool())
  .await
  .context("Failed to enroll public key")?;
  if enrolled.rows_affected() > 0 {
    return Ok(Some(Enrollment {
      post_quantum: fingerprint.to_string(),
      new: true,
    }));
  }
  // Enrolled by another request since it was found, or deleted.
  let kept = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
    "SELECT post_quantum FROM {table}
     WHERE public_key = $1 AND post_quantum IS NOT NULL"
  )))
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for enrolled public key")?;
  Ok(kept.map(|post_quantum| Enrollment {
    post_quantum,
    new: false,
  }))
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

/// Gets the stored Ed25519 public keys that have no post-quantum key.
/// For each kind of credential (`Device`, `OnboardingKey`,
/// `SigningKey`), the result has their number and the first 10 names.
/// The result does not contain a kind that has no such key.
///
/// These keys are not included:
/// - The keys of a disabled device or user.
/// - Onboarding keys and signing keys that are disabled or expired.
/// - Recovery keys. Core makes them, and stores the post-quantum key
///   of each one.
pub async fn public_keys_without_post_quantum()
-> mogh_error::Result<Vec<(String, i64, Vec<String>)>> {
  sqlx::query_as(
    "SELECT kind, count(*), (array_agg(name ORDER BY name))[1:10]
    FROM (
      SELECT 'Device' AS kind, d.name, k.public_key, k.post_quantum
        FROM device_public_keys k JOIN devices d ON d.id = k.device_id
        WHERE d.enabled
      UNION ALL
      SELECT 'OnboardingKey', name, public_key, post_quantum
        FROM onboarding_keys
        WHERE enabled AND (expires_at IS NULL OR expires_at > now())
      UNION ALL
      SELECT 'SigningKey', u.username || ': ' || k.name,
          k.public_key, k.post_quantum
        FROM signing_keys k JOIN users u ON u.id = k.user_id
        WHERE u.enabled AND k.enabled
          AND (k.expires_at IS NULL OR k.expires_at > now())
    ) AS keys
    WHERE post_quantum IS NULL AND starts_with(public_key, $1)
    GROUP BY kind ORDER BY kind",
  )
  .bind(ED25519_SPKI_PREFIX)
  .fetch_all(pool())
  .await
  .context(
    "Failed to query database for public keys without post-quantum key",
  )
  .map_err(Into::into)
}

/// What the base64 spki der of every Ed25519 public key starts
/// with (the algorithm, ahead of the key bytes).
const ED25519_SPKI_PREFIX: &str = "MCowBQYDK2VwAyEA";

pub struct CreateSigningKeyQuery {
  pub user: UserId,
  pub name: String,
  pub public_key: String,
  /// The fingerprint of the key's ML-DSA-65 key when it was given
  /// with it (`<public key>.<fingerprint>`): the key is enrolled.
  pub post_quantum: Option<String>,
  pub enabled: bool,
  pub expires_at: Option<Iso8601Timestamp>,
  pub cidr_whitelist: Vec<String>,
}

/// The insert of [create_signing_key], for a caller running it in
/// a transaction of its own (the init admin's key, created with the
/// user: [super::user::create_first_user]).
pub fn signing_key_insert(
  query: CreateSigningKeyQuery,
) -> mogh_error::Result<InsertBuilder> {
  let mut insert = InsertBuilder::new("signing_keys");
  set_fields!(insert, query: {
    user_id => id_uuid(&query.user)?,
    name,
    public_key,
    post_quantum,
    enabled,
    expires_at => query.expires_at,
    cidr_whitelist,
  });
  Ok(insert)
}

/// The created row of a [signing_key_insert]. Reached from the
/// /auth surface, outside the write dispatcher's central mapping: a
/// taken name (per user) or public key (of any credential, the
/// registry) is a conflict.
pub fn created_signing_key(
  row: sqlx::Result<sqlx::postgres::PgRow>,
) -> mogh_error::Result<SigningKeyRecord> {
  row
    .context("Failed to create SigningKey on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| signing_key_record(&row))?
}

pub async fn create_signing_key(
  query: CreateSigningKeyQuery,
) -> mogh_error::Result<SigningKeyRecord> {
  created_signing_key(
    signing_key_insert(query)?.fetch_created(pool()).await,
  )
}

/// [update_signing_key_checked] without a check: the fixtures', which
/// set up a key as they need it.
#[cfg(test)]
pub async fn update_signing_key(
  body: UpdateSigningKey,
) -> mogh_error::Result<SigningKeyRecord> {
  update_signing_key_checked(body, |_| Ok(())).await
}

/// `update_signing_key` once `check` passed on the credential's
/// access and owner as the update's transaction locked their rows
/// (see [super::owned_credential::lock_access]): what the update
/// grants, and who may make it, is decided on what it changes, not
/// on an earlier read a concurrent update, promotion or regrouping
/// may have outdated. A key that does not exist is the update's
/// 404, unchecked.
pub async fn update_signing_key_checked(
  body: UpdateSigningKey,
  check: impl FnOnce(
    &super::owned_credential::CredentialAccess,
  ) -> mogh_error::Result<()>,
) -> mogh_error::Result<SigningKeyRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  if let Some(access) =
    super::owned_credential::lock_access::<SigningKeyId>(&mut tx, id)
      .await?
  {
    check(&access)?;
  }
  let mut update = UpdateBuilder::new("signing_keys");
  set_opt_fields!(update, body: { name, enabled, cidr_whitelist });
  let key = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update signing key")?
    .as_ref()
    .map(signing_key_record)
    .context("Failed to find signing key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  tx.commit()
    .await
    .context("Failed to commit signing key update")?;
  Ok(key)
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

/// Deletes the signing keys `ids` whose owner `permitted` accepts,
/// on the owners' rows as the delete locked them (see
/// [super::owned_credential::batch_delete_permitted]).
pub async fn batch_delete_signing_keys_checked(
  ids: &[SigningKeyId],
  permitted: impl Fn(
    &super::owned_credential::Owner,
  ) -> mogh_error::Result<bool>,
) -> mogh_error::Result<Vec<SigningKeyRecord>> {
  super::owned_credential::batch_delete_permitted(ids, permitted)
    .await?
    .iter()
    .map(signing_key_record)
    .collect()
}
