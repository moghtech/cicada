use cicada_client::entities::{
  EncryptedData,
  encryption_key::EncryptionKeyId,
  login_provider::{LoginProviderId, LoginProviderRecord},
};
use mogh_auth_client::config::{
  ExternalLoginProviderConfig, TokenExchangeConfig,
};
use mogh_error::{
  AddStatusCode, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::db::{
  pool,
  row::{
    login_provider_config, login_provider_record,
    login_provider_record_with, login_provider_token_exchange,
    opt_envelope,
  },
  sql::{
    InsertBuilder, UpdateBuilder, conflict_on_unique_violation,
    id_uuid, parse_id, set_credential_envelope,
  },
};

/// A login provider row as the auth layer needs it: the record,
/// the configuration (client secret blanked) and the client secret
/// envelope, if one is stored.
pub struct StoredLoginProvider {
  pub record: LoginProviderRecord,
  pub config: ExternalLoginProviderConfig,
  pub token_exchange: TokenExchangeConfig,
  pub secret: Option<EncryptedData>,
}

fn stored_login_provider(
  row: &PgRow,
) -> mogh_error::Result<StoredLoginProvider> {
  let config = login_provider_config(row)?;
  let token_exchange = login_provider_token_exchange(row)?;
  Ok(StoredLoginProvider {
    record: login_provider_record_with(
      row,
      &config,
      &token_exchange,
    )?,
    config,
    token_exchange,
    secret: opt_envelope(row, "credential")?,
  })
}

/// The stored login providers in creation order (the order of the
/// login page's buttons).
pub async fn list_login_providers()
-> mogh_error::Result<Vec<LoginProviderRecord>> {
  sqlx::query("SELECT * FROM login_providers ORDER BY created_at, id")
    .fetch_all(pool())
    .await
    .context("Failed to query for LoginProviders")?
    .iter()
    .map(login_provider_record)
    .collect()
}

/// [list_login_providers] with the configuration and the client
/// secret envelope. A row that fails to map (a configuration the
/// auth server no longer understands) is an `Err` entry rather
/// than failing the whole listing: one bad row must not take the
/// other providers off the login page.
pub async fn list_stored_login_providers()
-> mogh_error::Result<Vec<mogh_error::Result<StoredLoginProvider>>> {
  Ok(
    sqlx::query(
      "SELECT * FROM login_providers ORDER BY created_at, id",
    )
    .fetch_all(pool())
    .await
    .context("Failed to query for LoginProviders")?
    .iter()
    .map(stored_login_provider)
    .collect(),
  )
}

pub async fn get_login_provider(
  login_provider_id: &str,
) -> mogh_error::Result<LoginProviderRecord> {
  sqlx::query("SELECT * FROM login_providers WHERE id = $1")
    .bind(parse_id::<LoginProviderId>(login_provider_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for login provider")?
    .as_ref()
    .map(login_provider_record)
    .context("No login provider found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// Find a stored provider by its auth id
/// (`login_providers.provider_id`).
pub async fn find_stored_login_provider(
  provider_id: &str,
) -> mogh_error::Result<Option<StoredLoginProvider>> {
  sqlx::query("SELECT * FROM login_providers WHERE provider_id = $1")
    .bind(provider_id)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for login provider")?
    .as_ref()
    .map(stored_login_provider)
    .transpose()
}

pub struct CreateLoginProviderQuery {
  /// Caller generated, so the client secret can be encrypted
  /// (with the id as associated data) before the insert.
  pub id: Uuid,
  pub provider_id: String,
  pub name: String,
  pub slug: String,
  pub registration_disabled: bool,
  /// The kind tagged configuration json, client secret blanked.
  pub config: serde_json::Value,
  /// The TokenExchangeConfig json.
  pub token_exchange: serde_json::Value,
  /// The key and the client secret envelope under it, if the
  /// provider has a client secret.
  pub secret: Option<(Uuid, EncryptedData)>,
}

pub async fn create_login_provider(
  body: CreateLoginProviderQuery,
) -> mogh_error::Result<LoginProviderRecord> {
  let mut insert = InsertBuilder::with_id("login_providers", body.id);
  insert
    .set("provider_id", body.provider_id)
    .set("name", body.name)
    .set("slug", body.slug)
    .set("registration_disabled", body.registration_disabled)
    .set("config", body.config)
    .set("token_exchange", body.token_exchange);
  if let Some((encryption_key, secret)) = body.secret {
    insert.set("encryption_key", encryption_key);
    set_credential_envelope(&mut insert, secret);
  }
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create LoginProvider on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| login_provider_record(&row))?
}

/// How an update changes the provider's stored client secret.
pub enum UpdateSecret {
  /// Leave the envelope untouched (the secret did not change).
  Keep,
  /// Store the encrypted client secret under the key.
  Set(EncryptionKeyId, EncryptedData),
  /// The provider no longer has a client secret: drop the
  /// envelope and its key reference.
  Clear,
}

pub struct UpdateLoginProviderQuery {
  pub id: LoginProviderId,
  pub name: String,
  pub slug: String,
  pub registration_disabled: bool,
  /// The kind tagged configuration json, client secret blanked.
  pub config: serde_json::Value,
  /// The TokenExchangeConfig json.
  pub token_exchange: serde_json::Value,
  pub secret: UpdateSecret,
}

/// Replaces the provider's name and configuration (the auth api's
/// update is a full replace), and its client secret as told.
pub async fn update_login_provider(
  body: UpdateLoginProviderQuery,
) -> mogh_error::Result<LoginProviderRecord> {
  let mut update = UpdateBuilder::new("login_providers");
  update
    .set("name", body.name)
    .set("slug", body.slug)
    .set("registration_disabled", body.registration_disabled)
    .set("config", body.config)
    .set("token_exchange", body.token_exchange);
  match body.secret {
    UpdateSecret::Keep => {}
    UpdateSecret::Set(encryption_key, secret) => {
      update
        .set("encryption_key", Some(id_uuid(&encryption_key)?))
        .set("credential_key", Some(secret.key))
        .set("credential_key_nonce", Some(secret.key_nonce))
        .set("credential_data", Some(secret.data))
        .set("credential_data_nonce", Some(secret.data_nonce));
    }
    UpdateSecret::Clear => {
      update
        .set("encryption_key", None::<Uuid>)
        .set("credential_key", None::<String>)
        .set("credential_key_nonce", None::<String>)
        .set("credential_data", None::<String>)
        .set("credential_data_nonce", None::<String>);
    }
  }
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update login provider")
    .map_err(|e| conflict_on_unique_violation(e.into()))?
    .as_ref()
    .map(login_provider_record)
    .context("No login provider found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// The stored client secret envelope, if set.
pub async fn get_login_provider_credential(
  id: &LoginProviderId,
) -> mogh_error::Result<Option<EncryptedData>> {
  Ok(get_login_provider_credential_with_key(id).await?.1)
}

/// The key the stored credential rests under with the envelope,
/// read together (see
/// [keyed_credential](crate::db::row::keyed_credential)).
pub async fn get_login_provider_credential_with_key(
  id: &LoginProviderId,
) -> mogh_error::Result<(
  Option<EncryptionKeyId>,
  Option<EncryptedData>,
)> {
  let row = sqlx::query(
    "SELECT encryption_key, credential_key, credential_key_nonce, \
    credential_data, credential_data_nonce \
    FROM login_providers WHERE id = $1",
  )
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query login provider credential")?
  .context("No login provider found with given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  Ok(crate::db::row::keyed_credential(&row)?)
}

/// Store the (encrypted) client secret under the key, guarded on
/// the envelope it replaces (the key rotation's compare-and-swap,
/// see `query::secret::update_secret_data_if`): it lands only
/// while the row still holds the wrapped DEK
/// `expected_credential_key`. Returns whether it landed.
pub async fn update_login_provider_credential_if(
  id: &LoginProviderId,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE login_providers SET encryption_key = $2, \
      credential_key = $3, credential_key_nonce = $4, \
      credential_data = $5, credential_data_nonce = $6 \
      WHERE id = $1 AND credential_key = $7",
    )
    .bind(id_uuid(id)?)
    .bind(id_uuid(encryption_key)?)
    .bind(credential.key)
    .bind(credential.key_nonce)
    .bind(credential.data)
    .bind(credential.data_nonce)
    .bind(expected_credential_key)
    .execute(pool())
    .await
    .context("Failed to rotate login provider credential")?
    .rows_affected()
      > 0,
  )
}

/// Login providers whose client secret is encrypted with the key.
pub async fn list_login_providers_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<LoginProviderRecord>> {
  sqlx::query(
    "SELECT * FROM login_providers \
    WHERE encryption_key = $1 ORDER BY name ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query login providers by encryption key")?
  .iter()
  .map(login_provider_record)
  .collect()
}

/// Login providers whose client secret rests under another key
/// than `key`: the providers' part of moving every app secret onto
/// the app key.
pub async fn list_login_providers_with_secret_off_key(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<LoginProviderRecord>> {
  sqlx::query(
    "SELECT * FROM login_providers \
    WHERE encryption_key IS NOT NULL AND encryption_key <> $1 \
    ORDER BY name ASC",
  )
  .bind(id_uuid(key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query login providers under another key")?
  .iter()
  .map(login_provider_record)
  .collect()
}

/// Deletes the stored provider along with every user's link to it,
/// in one transaction. The links take what they mapped onto their
/// users (groups, the admin flag) with them, see
/// [remove_link_grants](crate::db::query::user::remove_link_grants):
/// access the provider granted does not outlive it. Users whose
/// only login was this provider can then no longer log in.
pub async fn delete_login_provider(
  provider_id: &str,
) -> mogh_error::Result<LoginProviderRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let provider = sqlx::query(
    "DELETE FROM login_providers WHERE provider_id = $1 RETURNING *",
  )
  .bind(provider_id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to delete login provider")?
  .as_ref()
  .map(login_provider_record)
  .ok_or_else(|| anyhow!("No login provider found with given ID"))
  .status_code(StatusCode::NOT_FOUND)??;
  crate::db::query::user::remove_link_grants(
    &mut tx,
    None,
    provider_id,
  )
  .await?;
  sqlx::query("DELETE FROM external_logins WHERE provider_id = $1")
    .bind(provider_id)
    .execute(&mut *tx)
    .await
    .context("Failed to delete the login provider's user links")?;
  tx.commit()
    .await
    .context("Failed to commit login provider delete")?;
  Ok(provider)
}
