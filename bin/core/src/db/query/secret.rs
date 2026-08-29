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
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use uuid::Uuid;

use crate::db::sql::{
  id_uuid, ids_uuid, parse_id, restored_name_candidates,
  restored_names_exhausted,
};
use crate::db::{
  pool,
  row::{SECRET_LIST_COLS, secret_list_item, secret_record},
  sql::{
    InsertBuilder, Page, UpdateBuilder, bind_terms,
    encrypted_data_update, query_dyn, set_fields, set_opt_fields,
    terms_clause, terms_match,
  },
};

/// Secrets in the given environments, or all when empty.
pub async fn list_secrets(
  environments: &[String],
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<SecretListItem>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {SECRET_LIST_COLS} FROM secrets
       WHERE (cardinality($1::text[]) = 0 OR environment = ANY($1))
         AND archived IS NULL{terms_sql}
       ORDER BY LOWER(name), name, environment
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(environments)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// A secret's list item (no data envelope) by id.
pub async fn get_secret_list_item(
  secret_id: &str,
) -> mogh_error::Result<SecretListItem> {
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS} FROM secrets WHERE id = $1"
  ))
  .bind(parse_id::<SecretId>(secret_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_list_item)
  .context("No secret found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// Active secret count.
pub async fn count_secrets() -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM secrets WHERE archived IS NULL",
    )
    .fetch_one(pool())
    .await
    .context("Failed to count secrets")?,
  )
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
       AND archived IS NULL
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
pub async fn list_environments(
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<EnvironmentEntity>> {
  let secrets = sqlx::query_as::<_, (Uuid, String)>(
    "SELECT id, environment FROM secrets WHERE archived IS NULL",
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
  let claims =
    crate::db::query::secret_mapping::list_environment_claims()
      .await?;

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
  // An environment claimed by a mapping exists even with no
  // local secrets or policies referencing it.
  for (name, mapping, provider) in claims {
    let entry = environment_entry(&mut environments, name);
    entry.mapping = Some(mapping);
    entry.provider = Some(provider);
  }
  Ok(
    page.slice(
      environments
        .into_values()
        .filter(|environment| terms_match(&environment.name, terms))
        .collect(),
    ),
  )
}

/// A single environment by name: the active secrets in it and the
/// policies granting it. 404 when nothing references the
/// environment. `read` / `write` are filled in per client by the
/// api layer.
pub async fn get_environment(
  name: &str,
) -> mogh_error::Result<EnvironmentEntity> {
  let secrets = sqlx::query_scalar::<_, Uuid>(
    "SELECT id FROM secrets
     WHERE environment = $1 AND archived IS NULL
     ORDER BY id",
  )
  .bind(name)
  .fetch_all(pool())
  .await
  .context("Failed to query secrets for environment")?;
  let policies = sqlx::query_scalar::<_, Uuid>(
    "SELECT id FROM policies WHERE $1 = ANY(environments)
     ORDER BY id",
  )
  .bind(name)
  .fetch_all(pool())
  .await
  .context("Failed to query policies for environment")?;
  let claim = sqlx::query_as::<_, (Uuid, Uuid)>(
    "SELECT e.mapping_id, m.provider_id
     FROM secret_mapping_environments e
     JOIN secret_mappings m ON m.id = e.mapping_id
     WHERE e.environment = $1",
  )
  .bind(name)
  .fetch_optional(pool())
  .await
  .context("Failed to query mapping claim for environment")?;
  if secrets.is_empty() && policies.is_empty() && claim.is_none() {
    return Err(
      anyhow!("No environment named {name} is in use")
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  Ok(EnvironmentEntity {
    name: name.to_string(),
    secrets: secrets
      .into_iter()
      .map(|id| SecretId::from_u128(id.as_u128()))
      .collect(),
    policies: policies
      .into_iter()
      .map(|id| PolicyId::from_u128(id.as_u128()))
      .collect(),
    mapping: claim.map(|(id, _)| {
      cicada_client::entities::secret_mapping::SecretMappingId::from_u128(
        id.as_u128(),
      )
    }),
    provider: claim.map(|(_, id)| {
      cicada_client::entities::secret_provider::SecretProviderId::from_u128(
        id.as_u128(),
      )
    }),
    // Filled in per client by the api layer
    read: false,
    write: false,
  })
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
      mapping: None,
      provider: None,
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
    "SELECT * FROM secrets
     WHERE name = $1 AND environment = $2 AND archived IS NULL",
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

/// Archive-before-delete: an already archived secret is deleted
/// for real, an active one is archived.
pub async fn delete_secret(
  id: String,
) -> mogh_error::Result<SecretRecord> {
  let id = parse_id::<SecretId>(&id)?;
  let purged = sqlx::query(
    "DELETE FROM secrets
     WHERE id = $1 AND archived IS NOT NULL RETURNING *",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to delete secret")?;
  if let Some(row) = &purged {
    return secret_record(row);
  }
  sqlx::query(
    "UPDATE secrets SET archived = now() WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to archive secret")?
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

/// See [delete_secret]: already archived ids are deleted for real,
/// active ids are archived.
pub async fn batch_delete_secrets(
  ids: Vec<SecretId>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let mut deleted = sqlx::query(
    "DELETE FROM secrets
     WHERE id = ANY($1) AND archived IS NOT NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to delete secrets")?
  .iter()
  .map(secret_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  let archived = sqlx::query(
    "UPDATE secrets SET archived = now()
     WHERE id = ANY($1) AND archived IS NULL RETURNING *",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to archive secrets")?
  .iter()
  .map(secret_record)
  .collect::<mogh_error::Result<Vec<_>>>()?;
  tx.commit()
    .await
    .context("Failed to commit secret delete transaction")?;
  deleted.extend(archived);
  Ok(deleted)
}

/// Archived secrets, optionally only the given environments
/// (permission narrowing for non admin clients).
pub async fn list_archived_secrets(
  environments: Option<Vec<String>>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<SecretListItem>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {SECRET_LIST_COLS} FROM secrets
       WHERE archived IS NOT NULL
         AND ($1::text[] IS NULL OR environment = ANY($1))
         {terms_sql}
       ORDER BY archived DESC, LOWER(name), name, environment
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(environments)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for archived secrets")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// Restore an archived secret, renaming it with a ` (restored)`
/// suffix if an active secret took its name in the environment in
/// the meantime.
pub async fn restore_secret(
  id: SecretId,
) -> mogh_error::Result<SecretRecord> {
  let id = id_uuid(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  let secret =
    sqlx::query("SELECT * FROM secrets WHERE id = $1 FOR UPDATE")
      .bind(id)
      .fetch_optional(&mut *tx)
      .await
      .context("Failed to query database for secret")?
      .as_ref()
      .map(secret_record)
      .context("No Secret matching given ID")
      .status_code(StatusCode::NOT_FOUND)??;
  if secret.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Secret is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let mut free = None;
  for name in restored_name_candidates(&secret.name) {
    let taken: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM secrets
       WHERE name = $1 AND environment = $2 AND archived IS NULL)",
    )
    .bind(&name)
    .bind(&secret.environment)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to check secret name availability")?;
    if !taken {
      free = Some(name);
      break;
    }
  }
  let name =
    free.ok_or_else(|| restored_names_exhausted(&secret.name))?;

  let restored = sqlx::query(
    "UPDATE secrets SET archived = NULL, name = $2
     WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .bind(&name)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to restore secret")
  .map(|row| secret_record(&row))??;

  tx.commit()
    .await
    .context("Failed to commit secret restore transaction")?;

  Ok(restored)
}

// The by-(environment, name) lookups below serve the Vault
// compatible API (`api/vault`), which addresses secrets by path
// and distinguishes active from archived rows.

/// The active secret at (environment, name), if any.
pub async fn find_active_secret(
  environment: &str,
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  sqlx::query(
    "SELECT * FROM secrets
     WHERE environment = $1 AND name = $2 AND archived IS NULL",
  )
  .bind(environment)
  .bind(name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// The secret at (environment, name): the active row when one
/// exists, otherwise the most recently archived one (Vault soft
/// deleted paths still serve their old versions).
pub async fn find_secret_any(
  environment: &str,
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  sqlx::query(
    "SELECT * FROM secrets
     WHERE environment = $1 AND name = $2
     ORDER BY archived IS NOT NULL, archived DESC
     LIMIT 1",
  )
  .bind(environment)
  .bind(name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// The most recently archived secret at (environment, name), for
/// Vault undelete. Ignores any active row holding the name.
pub async fn find_archived_secret(
  environment: &str,
  name: &str,
) -> mogh_error::Result<Option<SecretRecord>> {
  sqlx::query(
    "SELECT * FROM secrets
     WHERE environment = $1 AND name = $2 AND archived IS NOT NULL
     ORDER BY archived DESC
     LIMIT 1",
  )
  .bind(environment)
  .bind(name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for secret")?
  .as_ref()
  .map(secret_record)
  .transpose()
}

/// All active secrets in the environment, with data envelopes (the
/// Vault Map mode environment read decrypts every one).
pub async fn list_environment_secrets(
  environment: &str,
) -> mogh_error::Result<Vec<SecretRecord>> {
  sqlx::query(
    "SELECT * FROM secrets
     WHERE environment = $1 AND archived IS NULL
     ORDER BY LOWER(name), name",
  )
  .bind(environment)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_record)
  .collect()
}

/// Environments with active secrets, for the Vault mount root LIST.
pub async fn list_environment_names()
-> mogh_error::Result<Vec<String>> {
  sqlx::query_scalar(
    "SELECT DISTINCT environment FROM secrets
     WHERE archived IS NULL
     ORDER BY environment",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for environments")
  .map_err(Into::into)
}

/// Active secret names in the environment, for Vault LIST.
pub async fn list_secret_names(
  environment: &str,
) -> mogh_error::Result<Vec<String>> {
  sqlx::query_scalar(
    "SELECT name FROM secrets
     WHERE environment = $1 AND archived IS NULL
     ORDER BY name",
  )
  .bind(environment)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secret names")
  .map_err(Into::into)
}
