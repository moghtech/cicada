use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    encryption_key::EncryptionKeyId,
    secret_provider::{
      SecretProviderId, SecretProviderKind, SecretProviderMode,
      SecretProviderRecord,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  db::{
    query::{
      self,
      secret_provider::{
        CreateSecretProviderQuery, UpdateCredential,
      },
    },
    sql::{id_uuid, new_id},
  },
  encryption::{
    encrypt_data, rotate_encryption_key, rotate_envelope_key,
  },
  providers::{provider_cache, test_provider},
};

/// The default TTL for provider value caching, in seconds.
const DEFAULT_CACHE_TTL_SECS: u64 = 120;

fn trimmed(field: Option<String>) -> Option<String> {
  field.and_then(|f| {
    let t = f.trim();
    if t.is_empty() {
      None
    } else {
      Some(t.to_string())
    }
  })
}

/// Trims the environment names, dropping empties and duplicates
/// (a duplicate would conflict with the provider's own claim).
fn fix_environments(environments: Vec<String>) -> Vec<String> {
  let mut fixed = Vec::<String>::new();
  for environment in environments {
    let environment = environment.trim();
    if environment.is_empty()
      || fixed.iter().any(|e| e == environment)
    {
      continue;
    }
    fixed.push(environment.to_string());
  }
  fixed
}

/// Kind / mode specific config requirements, applied to the final
/// (merged) values at both create and update time, so an update
/// cannot flip `mode` or blank `path` into a broken config.
fn validate_kind_config(
  kind: SecretProviderKind,
  mode: SecretProviderMode,
  path: &str,
  auth_endpoint: Option<&str>,
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  match kind {
    SecretProviderKind::Vault => {
      if path.trim_matches('/').is_empty() {
        return Err(
          anyhow!(
            "Vault kind requires 'path' (KV v2 location, `mount/sub/path`)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    SecretProviderKind::Barbican => {
      if auth_endpoint.is_none() {
        return Err(
          anyhow!(
            "Barbican kind requires 'auth_endpoint' (Keystone identity endpoint)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if credential_id.is_none() {
        return Err(
          anyhow!(
            "Barbican kind requires 'credential_id' (Keystone application credential id)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if matches!(mode, SecretProviderMode::Map) && path.is_empty() {
        return Err(
          anyhow!(
            "Barbican Map mode requires 'path' (the name of the secret holding the map)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
  }
  Ok(())
}

/// The encryption key for an inline credential: the requested key
/// (checked to exist and be active), the provider's current key,
/// or the most recently created key.
async fn credential_encryption_key(
  requested: Option<EncryptionKeyId>,
  current: Option<EncryptionKeyId>,
) -> mogh_error::Result<EncryptionKeyId> {
  if let Some(id) = requested {
    let key =
      query::encryption_key::get_encryption_key(&id.0).await?;
    if key.archived.is_some() {
      return Err(
        anyhow!(
          "Encryption key '{}' is archived. Restore it before use.",
          key.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    return Ok(key.id);
  }
  if let Some(id) = current {
    return Ok(id);
  }
  Ok(query::encryption_key::default_encryption_key().await?.id)
}

impl Resolve<WriteArgs> for CreateSecretProvider {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    let mode = self.mode.unwrap_or_default();
    let endpoint = trimmed(Some(self.endpoint))
      .context("Secret provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    let credential = self.credential.filter(|c| !c.is_empty());
    let token_path = trimmed(self.token_path);
    match (&credential, &token_path) {
      (None, None) => {
        return Err(
          anyhow!(
            "Secret provider requires a credential: 'credential' (stored encrypted on the database) or 'token_path' (credential file on the Core host)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      (Some(_), Some(_)) => {
        return Err(
          anyhow!("Provide only one of 'credential' / 'token_path'")
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
      _ => {}
    }
    if self.encryption_key.is_some() && credential.is_none() {
      return Err(
        anyhow!(
          "'encryption_key' only applies to an inline 'credential'"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let path = trimmed(self.path).unwrap_or_default();
    let mut auth_endpoint = trimmed(self.auth_endpoint);
    let credential_id = trimmed(self.credential_id);
    let mut field = trimmed(self.field);

    match self.kind {
      SecretProviderKind::Vault => {
        // credential_id doubles as the optional AppRole role id.
        auth_endpoint = None;
      }
      SecretProviderKind::Barbican => {
        field = None;
      }
    }
    validate_kind_config(
      self.kind,
      mode,
      &path,
      auth_endpoint.as_deref(),
      credential_id.as_deref(),
    )?;

    let cache_ttl_secs =
      self.cache_ttl_secs.unwrap_or(DEFAULT_CACHE_TTL_SECS);

    // Prove the config / credentials against the remote store
    // before the provider is created.
    let candidate = SecretProviderRecord {
      id: SecretProviderId(String::new()),
      name: self.name.clone(),
      kind: self.kind,
      mode,
      environments: Vec::new(),
      endpoint: endpoint.clone(),
      auth_endpoint: auth_endpoint.clone(),
      credential_id: credential_id.clone(),
      credential_set: false,
      encryption_key: None,
      token_path: token_path.clone(),
      path: path.clone(),
      field: field.clone(),
      cache_ttl_secs,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    test_provider(&candidate, credential.clone())
      .await
      .map_err(|e| {
        e.error.context("Secret provider verification failed")
      })
      .status_code(StatusCode::BAD_REQUEST)?;

    // The id is generated up front so the inline credential can
    // be encrypted (with the id as associated data) and inserted
    // atomically with the provider row.
    let id = new_id();
    let (encryption_key, credential) = match credential {
      Some(credential) => {
        let encryption_key =
          credential_encryption_key(self.encryption_key, None)
            .await?;
        let encrypted = encrypt_data(
          &encryption_key.0,
          credential.as_bytes(),
          &SecretProviderId::from_u128(id.as_u128()).0,
        )
        .await?;
        (Some(id_uuid(&encryption_key)?), Some(encrypted))
      }
      None => (None, None),
    };

    query::secret_provider::create_secret_provider(
      CreateSecretProviderQuery {
        id,
        name: self.name,
        kind: self.kind,
        mode,
        environments: fix_environments(self.environments),
        endpoint,
        auth_endpoint,
        credential_id,
        token_path,
        encryption_key,
        credential,
        path,
        field,
        cache_ttl_secs: cache_ttl_secs as i64,
      },
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretProvider {
  async fn resolve(
    mut self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    if self.auth_endpoint.is_some()
      && !matches!(provider.kind, SecretProviderKind::Barbican)
    {
      return Err(
        anyhow!(
          "'auth_endpoint' can only be updated on 'Barbican' kind providers"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if self.field.is_some()
      && !matches!(provider.kind, SecretProviderKind::Vault)
    {
      return Err(
        anyhow!(
          "'field' can only be updated on 'Vault' kind providers"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let credential = self.credential.take().filter(|c| !c.is_empty());
    self.endpoint = trimmed(self.endpoint);
    self.auth_endpoint = trimmed(self.auth_endpoint);
    self.credential_id = trimmed(self.credential_id);
    self.token_path = trimmed(self.token_path);
    self.path = self.path.map(|p| p.trim().to_string());
    self.field = trimmed(self.field);
    if credential.is_some() && self.token_path.is_some() {
      return Err(
        anyhow!("Provide only one of 'credential' / 'token_path'")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Validate the merged config, so the update cannot flip mode
    // or blank fields into a combination create would reject.
    validate_kind_config(
      provider.kind,
      self.mode.unwrap_or(provider.mode),
      self.path.as_deref().unwrap_or(&provider.path),
      self
        .auth_endpoint
        .as_deref()
        .or(provider.auth_endpoint.as_deref()),
      self
        .credential_id
        .as_deref()
        .or(provider.credential_id.as_deref()),
    )?;
    let encryption_key = self.encryption_key.take();
    if encryption_key.is_some() && credential.is_none() {
      return Err(
        anyhow!(
          "'encryption_key' only applies alongside 'credential'; \
          use UpdateSecretProviderEncryptionKey to move the stored credential to another key"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let credential = match credential {
      Some(credential) => {
        let encryption_key = credential_encryption_key(
          encryption_key,
          provider.encryption_key.clone(),
        )
        .await?;
        let encrypted = encrypt_data(
          &encryption_key.0,
          credential.as_bytes(),
          &provider.id.0,
        )
        .await?;
        UpdateCredential::Inline(encryption_key, encrypted)
      }
      None if self.token_path.is_some() => UpdateCredential::File,
      None => UpdateCredential::Keep,
    };
    self.environments = self.environments.map(fix_environments);
    let updated = query::secret_provider::update_secret_provider(
      self, credential,
    )
    .await?;
    // Drop cached values so config changes apply immediately.
    provider_cache().invalidate(&updated.id.0);
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretProviderEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    let Some(data) =
      query::secret_provider::get_secret_provider_credential(
        &provider.id,
      )
      .await?
    else {
      // Nothing stored to move: token_path providers no-op.
      return Ok(provider);
    };
    let encryption_key = provider.encryption_key.as_ref().context(
      "Secret provider has a credential but no encryption key",
    )?;

    // Re encrypt the envelope key with the new master key.
    let data = rotate_encryption_key(
      &encryption_key.0,
      data,
      &provider.id.0,
      &self.encryption_key.0,
    )
    .await?;

    query::secret_provider::update_secret_provider_credential(
      &provider.id,
      &self.encryption_key,
      data,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for RotateSecretProviderEnvelopeKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    let Some(data) =
      query::secret_provider::get_secret_provider_credential(
        &provider.id,
      )
      .await?
    else {
      // Nothing stored to rotate: token_path providers no-op.
      return Ok(provider);
    };
    let encryption_key = provider.encryption_key.as_ref().context(
      "Secret provider has a credential but no encryption key",
    )?;

    // Re encrypt the credential with a fresh envelope key.
    let data =
      rotate_envelope_key(&encryption_key.0, data, &provider.id.0)
        .await?;

    query::secret_provider::update_secret_provider_credential(
      &provider.id,
      encryption_key,
      data,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for TestSecretProvider {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    let names =
      test_provider(&provider, None).await.map_err(|e| {
        e.error.context(format!(
          "Secret provider '{}' verification failed",
          provider.name
        ))
      })?;
    Ok(TestSecretProviderResponse { names })
  }
}

//

impl Resolve<WriteArgs> for DeleteSecretProvider {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let deleted =
      query::secret_provider::delete_secret_provider(self.id.0)
        .await?;
    // Drop any cached values along with the archive / purge.
    provider_cache().invalidate(&deleted.id.0);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteSecretProviders {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let deleted =
      query::secret_provider::batch_delete_secret_providers(self.ids)
        .await?;
    for provider in &deleted {
      // Drop any cached values along with the archive / purge.
      provider_cache().invalidate(&provider.id.0);
    }
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreSecretProvider {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let restored =
      query::secret_provider::restore_secret_provider(self.id)
        .await?;
    // The config may have been edited while archived.
    provider_cache().invalidate(&restored.id.0);
    Ok(restored)
  }
}
