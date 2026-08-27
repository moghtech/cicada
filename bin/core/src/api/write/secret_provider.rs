use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::secret_provider::{
    SecretProviderId, SecretProviderKind, SecretProviderMode,
    SecretProviderRecord,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  db::query::{self, secret_provider::CreateSecretProviderQuery},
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
    let token_path = trimmed(Some(self.token_path))
      .context("Secret provider requires 'token_path' (credential file on the Core host)")
      .status_code(StatusCode::BAD_REQUEST)?;
    let path = trimmed(self.path).unwrap_or_default();
    let mut auth_endpoint = trimmed(self.auth_endpoint);
    let credential_id = trimmed(self.credential_id);
    let mut field = trimmed(self.field);

    match self.kind {
      SecretProviderKind::Vault => {
        // credential_id doubles as the optional AppRole role id.
        auth_endpoint = None;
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
        field = None;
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
        if matches!(mode, SecretProviderMode::Map) && path.is_empty()
        {
          return Err(
            anyhow!(
              "Barbican Map mode requires 'path' (the name of the secret holding the map)"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
      }
    }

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
      token_path: token_path.clone(),
      path: path.clone(),
      field: field.clone(),
      cache_ttl_secs,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    test_provider(&candidate)
      .await
      .map_err(|e| {
        e.error.context("Secret provider verification failed")
      })
      .status_code(StatusCode::BAD_REQUEST)?;

    query::secret_provider::create_secret_provider(
      CreateSecretProviderQuery {
        name: self.name,
        kind: self.kind,
        mode,
        environments: fix_environments(self.environments),
        endpoint,
        auth_endpoint,
        credential_id,
        token_path,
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
    self.environments = self.environments.map(fix_environments);
    let updated =
      query::secret_provider::update_secret_provider(self).await?;
    // Drop cached values so config changes apply immediately.
    provider_cache().invalidate(&updated.id.0);
    Ok(updated)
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
    let names = test_provider(&provider).await.map_err(|e| {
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
