use std::collections::BTreeMap;

use cicada_client::{
  api::{read::FindSecret, write::UpdateSecret},
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    policy::PolicyId,
    secret::{
      EnvironmentEntity, SecretId, SecretListItem, SecretRecord,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};
use uuid::Uuid;

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  pool,
  row::{SECRET_LIST_COLS, secret_list_item, secret_record},
  sql::{
    InsertBuilder, UpdateBuilder, encrypted_data_update, query_dyn,
    set_fields, set_opt_fields,
  },
};

/// Secrets in the given environments, or all when empty.
pub async fn list_secrets(
  environments: &[String],
) -> mogh_error::Result<Vec<SecretListItem>> {
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS} FROM secrets
       WHERE cardinality($1::text[]) = 0 OR environment = ANY($1)
       ORDER BY LOWER(name), name, environment"
  ))
  .bind(environments)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// Secrets with any of the given names, in any of the given
/// environments. Layering by environment order is done by the caller.
pub async fn list_secrets_matching(
  names: &[String],
  environments: &[String],
) -> mogh_error::Result<Vec<SecretRecord>> {
  if names.is_empty() || environments.is_empty() {
    return Ok(Vec::new());
  }
  sqlx::query(
    "SELECT * FROM secrets
     WHERE name = ANY($1) AND environment = ANY($2)
     ORDER BY LOWER(name), name, environment",
  )
  .bind(names)
  .bind(environments)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_record)
  .collect()
}

/// The distinct environments in use, with the secrets in each and
/// the policies granting access to each.
pub async fn list_environments()
-> mogh_error::Result<Vec<EnvironmentEntity>> {
  let secrets = sqlx::query_as::<_, (Uuid, String)>(
    "SELECT id, environment FROM secrets",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query secrets for environments")?;
  let policies = sqlx::query_as::<_, (Uuid, Vec<String>)>(
    "SELECT id, environments FROM policies
     WHERE cardinality(environments) > 0",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query policies for environments")?;

  // BTreeMap for deterministic ordering by environment name.
  let mut environments: BTreeMap<String, EnvironmentEntity> =
    BTreeMap::new();
  for (id, name) in secrets {
    environment_entry(&mut environments, name)
      .secrets
      .push(SecretId::from_u128(id.as_u128()));
  }
  for (id, names) in policies {
    for name in names {
      environment_entry(&mut environments, name)
        .policies
        .push(PolicyId::from_u128(id.as_u128()));
    }
  }
  Ok(environments.into_values().collect())
}

fn environment_entry(
  environments: &mut BTreeMap<String, EnvironmentEntity>,
  name: String,
) -> &mut EnvironmentEntity {
  environments.entry(name).or_insert_with_key(|name| {
    EnvironmentEntity {
      name: name.clone(),
      secrets: Vec::new(),
      policies: Vec::new(),
      // Filled in per client by the api layer
      read: false,
      write: false,
    }
  })
}

pub async fn get_secret(
  secret_id: &str,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query("SELECT * FROM secrets WHERE id = $1")
    .bind(parse_id::<SecretId>(secret_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for secret")?
    .as_ref()
    .map(secret_record)
    .context("No secret found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn find_secret(
  body: FindSecret,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query(
    "SELECT * FROM secrets WHERE name = $1 AND environment = $2",
  )
  .bind(body.name)
  .bind(body.environment)
  .fetch_optional(pool())
  .await
  .context("Failed to query database")?
  .as_ref()
  .map(secret_record)
  .context("Failed to find Secret with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
}

pub struct CreateSecretQuery {
  pub name: String,
  pub environment: String,
  pub description: String,
}

pub async fn create_secret(
  body: CreateSecretQuery,
) -> mogh_error::Result<SecretRecord> {
  let mut insert = InsertBuilder::new("secrets");
  set_fields!(insert, body: { name, environment, description });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Secret on database")
    .map(|row| secret_record(&row))?
}

pub async fn update_secret(
  body: UpdateSecret,
) -> mogh_error::Result<SecretRecord> {
  let mut update = UpdateBuilder::new("secrets");
  set_opt_fields!(update, body: { name, environment, description });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update secret")?
    .as_ref()
    .map(secret_record)
    .context("Failed to find secret with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn update_secret_data(
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<SecretRecord> {
  encrypted_data_update("secrets", id_uuid(&encryption_key)?, data)
    .fetch_updated(id_uuid(&id)?, pool())
    .await
    .context("Failed to update Secret on database")?
    .as_ref()
    .map(secret_record)
    .context("Failed to update Secret on database: No update result")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_secret(
  id: String,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query("DELETE FROM secrets WHERE id = $1 RETURNING *")
    .bind(parse_id::<SecretId>(&id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to delete secret")?
    .as_ref()
    .map(secret_record)
    .context("No Secret matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn list_secrets_by_ids(
  ids: &[SecretId],
) -> mogh_error::Result<Vec<SecretListItem>> {
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS} FROM secrets WHERE id = ANY($1)"
  ))
  .bind(ids_uuid(ids)?)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_list_item)
  .collect()
}

pub async fn batch_delete_secrets(
  ids: Vec<SecretId>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  let ids = ids_uuid(&ids)?;
  sqlx::query("DELETE FROM secrets WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete secrets")?
    .iter()
    .map(secret_record)
    .collect()
}
