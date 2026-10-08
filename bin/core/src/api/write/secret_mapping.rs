use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    secret_mapping::{SecretMappingMode, SecretMappingRecord},
    secret_provider::{SecretProviderKind, SecretProviderRecord},
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::anyhow;
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, trimmed},
  db::{
    query::{self, secret_mapping::CreateSecretMappingQuery},
    sql::{i64_field, id_uuid, new_id},
  },
  secret_providers::{provider_cache, test_mapping},
};

/// Kind / mode specific requirements on the final (merged)
/// values, applied at both create and update time, so an update
/// cannot flip `mode` or blank `path` into a broken config. Returns
/// the path to store (normalized for Cicada providers).
fn validate_mapping_config(
  kind: SecretProviderKind,
  mode: SecretMappingMode,
  path: &str,
  field: Option<&str>,
) -> mogh_error::Result<String> {
  match kind {
    SecretProviderKind::Vault => {
      if path.trim_matches('/').is_empty() {
        return Err(
          anyhow!(
            "Vault providers require 'path' (KV v2 location, `mount/sub/path`)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    SecretProviderKind::Barbican => {
      if field.is_some() {
        return Err(
          anyhow!(
            "'field' only applies to mappings on 'Vault' kind providers"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if matches!(mode, SecretMappingMode::Map) && path.is_empty() {
        return Err(
          anyhow!(
            "Barbican Map mode requires 'path' (the name of the secret holding the map)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    // The mapping serves a whole remote environment: its full
    // resolved view (ancestors, own secrets, its mappings' values).
    SecretProviderKind::Cicada => {
      if matches!(mode, SecretMappingMode::Path) {
        return Err(
          anyhow!(
            "Cicada mappings resolve a whole remote environment: \
            use Map mode"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if field.is_some() {
        return Err(
          anyhow!(
            "'field' only applies to mappings on 'Vault' kind providers"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      return crate::names::normalize_environment_reference(
        "path", path,
      );
    }
  }
  Ok(path.to_string())
}

/// The mapping's provider, required active for config changes
/// (an archived provider does not resolve, so a mapping pointed
/// at one could not be verified).
async fn active_provider(
  id: &cicada_client::entities::secret_provider::SecretProviderId,
) -> mogh_error::Result<SecretProviderRecord> {
  let provider = query::secret_provider::get_secret_provider(&id.0)
    .await
    .map_err(|e| e.error.context("Secret provider not found"))
    .status_code(StatusCode::BAD_REQUEST)?;
  if provider.archived.is_some() {
    return Err(
      anyhow!(
        "Secret provider '{}' is archived. Restore it before \
        pointing mappings at it.",
        provider.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(provider)
}

/// Proves the mapping against the remote store (Map mode reads the
/// map; Path mode verifies auth), at create and whenever an update
/// changes what the remote serves: any failure is a 400.
async fn verify_mapping(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> mogh_error::Result<()> {
  test_mapping(mapping, provider)
    .await
    .map_err(|e| {
      e.error.context("Secret mapping verification failed")
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  Ok(())
}

impl Resolve<WriteArgs> for CreateSecretMapping {
  #[instrument(
    "CreateSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = self.name,
      environment = self.environment.0,
      provider = self.provider.0,
      position = self.position,
      mode = ?self.mode,
      path = self.path,
      field = self.field,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let name = crate::names::validate_mapping_name(&self.name)?;
    // The environment must exist and be active.
    let environment =
      query::environment::get_environment(&self.environment.0)
        .await
        .map_err(|e| e.error.context("Environment not found"))
        .status_code(StatusCode::BAD_REQUEST)?;
    let position =
      i64_field(self.position.unwrap_or_default(), "position")?;
    let provider = active_provider(&self.provider).await?;
    let mode = self.mode.unwrap_or_default();
    let field = trimmed(self.field);
    let path = validate_mapping_config(
      provider.kind,
      mode,
      &trimmed(self.path).unwrap_or_default(),
      field.as_deref(),
    )?;

    // Prove the mapping against the remote store before it is
    // created (Map mode reads the map; Path mode verifies auth).
    let id = new_id();
    let candidate = SecretMappingRecord {
      id:
        cicada_client::entities::secret_mapping::SecretMappingId::from_u128(
          id.as_u128(),
        ),
      name: name.clone(),
      environment: environment.id.clone(),
      environment_name: environment.path.clone(),
      provider: provider.id.clone(),
      position: self.position.unwrap_or_default(),
      mode,
      path: path.clone(),
      field: field.clone(),
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    verify_mapping(&candidate, &provider).await?;

    query::secret_mapping::create_secret_mapping(
      CreateSecretMappingQuery {
        id,
        name,
        environment: id_uuid(&environment.id)?,
        provider: id_uuid(&provider.id)?,
        position,
        mode,
        path,
        field,
      },
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretMapping {
  #[instrument(
    "UpdateSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = self.id.0,
      name = self.name,
      environment = super::span::id(&self.environment),
      provider = super::span::id(&self.provider),
      position = self.position,
      mode = ?self.mode,
      path = self.path,
      field = self.field,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let mapping =
      query::secret_mapping::get_secret_mapping(&self.id.0).await?;
    if let Some(position) = self.position {
      i64_field(position, "position")?;
    }
    // A name is required: an empty one is refused, not a clear.
    if let Some(name) = &self.name {
      self.name = Some(crate::names::validate_mapping_name(name)?);
    }
    // A destination environment must exist and be active, by id or
    // path: the mapping moves to its id.
    if let Some(environment) = &self.environment
      && *environment != mapping.environment
    {
      let destination =
        query::environment::get_environment(&environment.0)
          .await
          .map_err(|e| e.error.context("Environment not found"))
          .status_code(StatusCode::BAD_REQUEST)?;
      self.environment = Some(destination.id);
    }
    let provider = active_provider(
      self.provider.as_ref().unwrap_or(&mapping.provider),
    )
    .await?;
    self.path = self.path.map(|p| p.trim().to_string());
    self.field = self.field.map(|f| f.trim().to_string());
    let mode = self.mode.unwrap_or(mapping.mode);
    // An empty string clears the field.
    let field = match &self.field {
      Some(field) => Some(field.clone()).filter(|f| !f.is_empty()),
      None => mapping.field.clone(),
    };
    // Validate the merged config, so the update cannot flip mode
    // or blank fields into a combination create would reject.
    let path = validate_mapping_config(
      provider.kind,
      mode,
      self.path.as_deref().unwrap_or(&mapping.path),
      field.as_deref(),
    )?;
    // A changed provider, mode or path is verified against the
    // remote store before it is stored, as at create (fields left
    // null, or sent unchanged, never reach the remote).
    if provider.id.0 != mapping.provider.0
      || mode != mapping.mode
      || path != mapping.path
    {
      let candidate = SecretMappingRecord {
        provider: provider.id.clone(),
        mode,
        path: path.clone(),
        field,
        ..mapping.clone()
      };
      verify_mapping(&candidate, &provider).await?;
    }
    // Store the normalized path: a sent one always (even when it
    // normalizes to the stored one), a stored one when a move to a
    // Cicada provider normalizes it.
    if self.path.is_some() || path != mapping.path {
      self.path = Some(path);
    }
    let updated =
      query::secret_mapping::update_secret_mapping(&self).await?;
    // Drop cached values so config changes apply immediately.
    provider_cache().invalidate(&updated.id.0);
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for TestSecretMapping {
  #[instrument(
    "TestSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let mapping =
      query::secret_mapping::get_secret_mapping(&self.id.0).await?;
    let provider = query::secret_provider::get_secret_provider(
      &mapping.provider.0,
    )
    .await?;
    // A Test reaches the remote even right after a refusal: the
    // remote side may have been fixed since.
    crate::clients::cicada::clear_backoff(&provider.id.0);
    let names =
      test_mapping(&mapping, &provider).await.map_err(|e| {
        e.error.context(format!(
          "Secret mapping '{}' verification failed",
          mapping.name
        ))
      })?;
    Ok(TestSecretMappingResponse { names })
  }
}

//

impl Resolve<WriteArgs> for DeleteSecretMapping {
  #[instrument(
    "DeleteSecretMapping",
    skip_all,
    fields(
      operator = %client,
      secret_mapping = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let deleted =
      query::secret_mapping::delete_secret_mapping(self.id.0).await?;
    provider_cache().invalidate(&deleted.id.0);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteSecretMappings {
  #[instrument(
    "BatchDeleteSecretMappings",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let deleted =
      query::secret_mapping::batch_delete_secret_mappings(self.ids)
        .await?;
    for mapping in &deleted {
      provider_cache().invalidate(&mapping.id.0);
    }
    Ok(deleted)
  }
}
