use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    secret_provider::{
      SecretProviderId, SecretProviderKind, SecretProviderRecord,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs, credential_id_moved, encryption_key::is_super_admin,
    endpoint_moved, ensure_credential_id_reentered,
    ensure_credential_id_unchanged, ensure_credential_reentered,
    ensure_host_path_allowed, ensure_probed_endpoint_unchanged,
    merged_credential_id, restore_all_in_tx, trimmed,
  },
  clients::{cicada, ensure_endpoint_no_userinfo},
  db::{
    query::{
      self,
      secret_provider::{
        CreateSecretProviderQuery, UpdateCredential,
      },
    },
    sql::{i64_field, id_uuid, new_id},
  },
  encryption::{
    encrypt_data, rotate_encryption_key, rotate_envelope_key,
  },
  secret_providers::{invalidate_provider_mappings, probe_provider},
};

/// The default TTL for provider value caching, in seconds.
const DEFAULT_CACHE_TTL_SECS: u64 = 120;

/// Kind specific connection requirements, applied to the final
/// (merged) values at both create and update time, so an update
/// cannot blank fields into a broken config.
fn validate_kind_config(
  kind: SecretProviderKind,
  endpoint: &str,
  auth_endpoint: Option<&str>,
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  // auth_endpoint is Barbican's Keystone endpoint. Other kinds are
  // refused it, never silently store it: a client must not mistake
  // an ignored field for an honored one.
  if auth_endpoint.is_some()
    && !matches!(kind, SecretProviderKind::Barbican)
  {
    return Err(
      anyhow!("'auth_endpoint' only applies to Barbican providers")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if matches!(kind, SecretProviderKind::Cicada) {
    // http stays allowed, as for Vault (in-cluster setups).
    cicada::ensure_cicada_endpoint(endpoint)?;
    if let Some(credential_id) = credential_id {
      cicada::validate_api_key_id(credential_id)
        .status_code(StatusCode::BAD_REQUEST)?;
    }
  }
  if matches!(kind, SecretProviderKind::Barbican) {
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
  }
  Ok(())
}

use super::credential_encryption_key;

/// The stored inline credential of a secret provider, decrypted
/// (a probe of the provider under changed config).
async fn resolve_stored_credential(
  provider: &SecretProviderRecord,
) -> mogh_error::Result<secrecy::SecretString> {
  let encryption_key = provider.encryption_key.as_ref().context(
    "Secret provider has an inline credential but no encryption key",
  )?;
  let data = query::secret_provider::get_secret_provider_credential(
    &provider.id,
  )
  .await?
  .context(
    "Secret provider inline credential missing from database",
  )?;
  let value = crate::encryption::decrypt_string(
    &encryption_key.0,
    data,
    &provider.id.0,
  )
  .await?
  .context(
    "Secret provider credential encryption key is not initialized",
  )?;
  Ok(secrecy::SecretString::from(value.to_string()))
}

/// The endpoint re-entry rule ([ensure_credential_reentered]) for
/// an update of `stored` moving `endpoint` / `auth_endpoint` (the
/// normalized request values, None = left out). The Barbican
/// `auth_endpoint` counts like `endpoint`: the application
/// credential secret is sent to Keystone there. `reentered`: the
/// request carries an inline credential, or a super admin's
/// `token_path`.
fn ensure_repoint_allowed(
  stored: &SecretProviderRecord,
  endpoint: Option<&str>,
  auth_endpoint: Option<&str>,
  reentered: bool,
) -> mogh_error::Result<()> {
  ensure_credential_reentered(
    endpoint_moved(endpoint, Some(&stored.endpoint))
      || endpoint_moved(
        auth_endpoint,
        stored.auth_endpoint.as_deref(),
      ),
    stored.credential_set || stored.token_path.is_some(),
    reentered,
  )
}

impl Resolve<WriteArgs> for CreateSecretProvider {
  #[instrument(
    "CreateSecretProvider",
    skip_all,
    fields(
      operator = %client,
      secret_provider = self.name,
      kind = ?self.kind,
      endpoint = self.endpoint,
      auth_endpoint = self.auth_endpoint,
      inline_credential = self.credential.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      cache_ttl_secs = self.cache_ttl_secs,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    let endpoint = trimmed(Some(self.endpoint))
      .context("Secret provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    // `http://` stays allowed here: an in-cluster OpenBao over
    // plain http is a common (and contained) deployment.
    ensure_endpoint_no_userinfo(&endpoint)?;
    let credential = self.credential.filter(|c| !c.is_empty());
    let token_path = trimmed(self.token_path);
    // Before the probe below reads the file.
    ensure_host_path_allowed(
      client,
      "token_path",
      token_path.as_deref(),
      None,
    )?;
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
    let auth_endpoint = trimmed(self.auth_endpoint);
    let credential_id = trimmed(self.credential_id);
    if let Some(auth_endpoint) = &auth_endpoint {
      ensure_endpoint_no_userinfo(auth_endpoint)?;
    }
    validate_kind_config(
      self.kind,
      &endpoint,
      auth_endpoint.as_deref(),
      credential_id.as_deref(),
    )?;
    // A Cicada credential is parsed for its auth mode before
    // anything reaches the remote, and stored canonical.
    let credential = match credential {
      Some(credential)
        if matches!(self.kind, SecretProviderKind::Cicada) =>
      {
        Some(
          cicada::canonical_credential(
            credential_id.as_deref(),
            &credential,
          )
          .context("Invalid Cicada credential")
          .status_code(StatusCode::BAD_REQUEST)?
          .to_string(),
        )
      }
      credential => credential,
    };
    if matches!(self.kind, SecretProviderKind::Cicada) {
      cicada::warn_http(
        &format!("Cicada secret provider '{}'", self.name),
        &endpoint,
        credential_id.as_deref(),
        "secret values",
      );
    }

    let cache_ttl_secs =
      self.cache_ttl_secs.unwrap_or(DEFAULT_CACHE_TTL_SECS);
    let cache_ttl_secs_db =
      i64_field(cache_ttl_secs, "cache_ttl_secs")?;

    // Prove the connection / credentials against the remote store
    // before the provider is created.
    let candidate = SecretProviderRecord {
      id: SecretProviderId(String::new()),
      name: self.name.clone(),
      kind: self.kind,
      endpoint: endpoint.clone(),
      auth_endpoint: auth_endpoint.clone(),
      credential_id: credential_id.clone(),
      credential_set: false,
      encryption_key: None,
      token_path: token_path.clone(),
      cache_ttl_secs,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    probe_provider(
      &candidate,
      credential.clone().map(secrecy::SecretString::from),
    )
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
        endpoint,
        auth_endpoint,
        credential_id,
        token_path,
        encryption_key,
        credential,
        cache_ttl_secs: cache_ttl_secs_db,
      },
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretProvider {
  #[instrument(
    "UpdateSecretProvider",
    skip_all,
    fields(
      operator = %client,
      secret_provider = self.id.0,
      name = self.name,
      endpoint = self.endpoint,
      auth_endpoint = self.auth_endpoint,
      credential_updated = self.credential.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      cache_ttl_secs = self.cache_ttl_secs,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    if let Some(ttl) = self.cache_ttl_secs {
      i64_field(ttl, "cache_ttl_secs")?;
    }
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
    let credential = self.credential.take().filter(|c| !c.is_empty());
    self.endpoint = trimmed(self.endpoint);
    self.auth_endpoint = trimmed(self.auth_endpoint);
    for endpoint in
      [self.endpoint.as_deref(), self.auth_endpoint.as_deref()]
        .into_iter()
        .flatten()
    {
      ensure_endpoint_no_userinfo(endpoint)?;
    }
    // An empty string clears the optional credential id (an absent
    // field leaves it unchanged).
    let clear_credential_id = self
      .credential_id
      .as_deref()
      .is_some_and(|id| id.trim().is_empty());
    self.credential_id = trimmed(self.credential_id);
    self.token_path = trimmed(self.token_path);
    ensure_host_path_allowed(
      client,
      "token_path",
      self.token_path.as_deref(),
      provider.token_path.as_deref(),
    )?;
    if credential.is_some() && self.token_path.is_some() {
      return Err(
        anyhow!("Provide only one of 'credential' / 'token_path'")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // A plain admin's `token_path` can only be the stored one (the
    // host path gate above): that does not enter the credential.
    let reentered = credential.is_some()
      || (is_super_admin(client) && self.token_path.is_some());
    ensure_repoint_allowed(
      &provider,
      self.endpoint.as_deref(),
      self.auth_endpoint.as_deref(),
      reentered,
    )?;
    // Validate the merged config, so the update cannot blank
    // fields into a combination create would reject (clearing the
    // credential id on Barbican, which requires one, fails here).
    let merged_id = merged_credential_id(
      provider.credential_id.as_deref(),
      self.credential_id.as_deref(),
      clear_credential_id,
    )
    .map(str::to_string);
    validate_kind_config(
      provider.kind,
      self.endpoint.as_deref().unwrap_or(&provider.endpoint),
      self
        .auth_endpoint
        .as_deref()
        .or(provider.auth_endpoint.as_deref()),
      merged_id.as_deref(),
    )?;
    let cicada_kind =
      matches!(provider.kind, SecretProviderKind::Cicada);
    let credential_id_changed = cicada_kind
      && credential_id_moved(
        provider.credential_id.as_deref(),
        self.credential_id.as_deref(),
        clear_credential_id,
      );
    ensure_credential_id_reentered(credential_id_changed, reentered)?;
    // An inline Cicada credential is parsed against the merged
    // credential id (the auth mode), and stored canonical. The locked
    // row must still merge to that id.
    let validated_credential_id =
      (cicada_kind && reentered).then(|| merged_id.clone());
    let credential = match credential {
      Some(credential) if cicada_kind => Some(
        cicada::canonical_credential(
          merged_id.as_deref(),
          &credential,
        )
        .context("Invalid Cicada credential")
        .status_code(StatusCode::BAD_REQUEST)?
        .to_string(),
      ),
      credential => credential,
    };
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
    // A Cicada provider moving to another endpoint or credential is
    // verified like at create (another Core, and the credential
    // authenticates there), before anything is stored.
    let mut probed_endpoint = None;
    if cicada_kind
      && (endpoint_moved(
        self.endpoint.as_deref(),
        Some(&provider.endpoint),
      ) || reentered
        || credential_id_changed)
    {
      let endpoint =
        self.endpoint.clone().unwrap_or(provider.endpoint.clone());
      cicada::warn_http(
        &format!("Cicada secret provider '{}'", provider.name),
        &endpoint,
        merged_id.as_deref(),
        "secret values",
      );
      // A re-sent token file replaces the stored inline credential.
      let credential_set = credential.is_none()
        && self.token_path.is_none()
        && provider.credential_set;
      let candidate = SecretProviderRecord {
        id: SecretProviderId(String::new()),
        endpoint,
        credential_id: merged_id.clone(),
        credential_set,
        token_path: self
          .token_path
          .clone()
          .or(provider.token_path.clone()),
        ..provider.clone()
      };
      let credential = match &credential {
        Some(credential) => {
          Some(secrecy::SecretString::from(credential.clone()))
        }
        // The stored inline credential (re-parsed under the merged
        // credential id), or the (new) token file.
        None
          if self.token_path.is_none() && provider.credential_set =>
        {
          Some(resolve_stored_credential(&provider).await?)
        }
        None => None,
      };
      probed_endpoint = Some(candidate.endpoint.clone());
      probe_provider(&candidate, credential)
        .await
        .map_err(|e| {
          e.error.context("Secret provider verification failed")
        })
        .status_code(StatusCode::BAD_REQUEST)?;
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
    let (endpoint, auth_endpoint, token_path, credential_id) = (
      self.endpoint.clone(),
      self.auth_endpoint.clone(),
      self.token_path.clone(),
      self.credential_id.clone(),
    );
    let updated = query::secret_provider::update_secret_provider(
      self,
      credential,
      clear_credential_id,
      // Decisive: the gates comparing with the stored values, again
      // on the locked row.
      |stored| {
        ensure_host_path_allowed(
          client,
          "token_path",
          token_path.as_deref(),
          stored.token_path.as_deref(),
        )?;
        ensure_repoint_allowed(
          stored,
          endpoint.as_deref(),
          auth_endpoint.as_deref(),
          reentered,
        )?;
        if cicada_kind {
          ensure_credential_id_reentered(
            credential_id_moved(
              stored.credential_id.as_deref(),
              credential_id.as_deref(),
              clear_credential_id,
            ),
            reentered,
          )?;
          ensure_credential_id_unchanged(
            validated_credential_id
              .as_ref()
              .map(|validated| validated.as_deref()),
            merged_credential_id(
              stored.credential_id.as_deref(),
              credential_id.as_deref(),
              clear_credential_id,
            ),
          )?;
          ensure_probed_endpoint_unchanged(
            probed_endpoint.as_deref(),
            endpoint.as_deref(),
            &stored.endpoint,
          )?;
        }
        Ok(())
      },
    )
    .await?;
    // Drop the mappings' cached values so connection changes
    // apply immediately.
    invalidate_provider_mappings(&updated.id).await;
    Ok(updated)
  }
}

//

/// Write a re-wrapped credential back, compare-and-swap on the
/// envelope it was read from (`expected_key`, the wrapped DEK).
/// It's the same guard `encryption::rotation` uses for every other
/// envelope move.
///
/// Without it an UpdateSecretProvider committing a fresh
/// credential between this handler's read and its write would be
/// silently reverted to the old one, and the provider would keep
/// working until the old secret is destroyed remotely.
pub(crate) async fn store_moved_credential(
  id: &SecretProviderId,
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<SecretProviderRecord> {
  if !query::secret_provider::update_secret_provider_credential_if(
    id,
    encryption_key,
    data,
    expected_key,
  )
  .await?
  {
    return Err(
      anyhow!(
        "Secret provider credential changed concurrently, retry"
      )
      .status_code(StatusCode::CONFLICT),
    );
  }
  query::secret_provider::get_secret_provider(&id.0).await
}

impl Resolve<WriteArgs> for UpdateSecretProviderEncryptionKey {
  #[instrument(
    "UpdateSecretProviderEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      secret_provider = self.id.0,
      encryption_key = self.encryption_key.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
    let expected_key = data.key.clone();

    // Re encrypt the envelope key with the new master key.
    let data = rotate_encryption_key(
      &encryption_key.0,
      data,
      &provider.id.0,
      &self.encryption_key.0,
    )
    .await?;

    store_moved_credential(
      &provider.id,
      &self.encryption_key,
      data,
      &expected_key,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for RotateSecretProviderEnvelopeKey {
  #[instrument(
    "RotateSecretProviderEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      secret_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
    let expected_key = data.key.clone();

    // Re encrypt the credential with a fresh envelope key.
    let data =
      rotate_envelope_key(&encryption_key.0, data, &provider.id.0)
        .await?;

    store_moved_credential(
      &provider.id,
      encryption_key,
      data,
      &expected_key,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for TestSecretProvider {
  #[instrument(
    "TestSecretProvider",
    skip_all,
    fields(
      operator = %client,
      secret_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    // A Test reaches the remote even right after a refusal: the
    // remote side may have been fixed since.
    cicada::clear_backoff(&provider.id.0);
    probe_provider(&provider, None).await.map_err(|e| {
      e.error.context(format!(
        "Secret provider '{}' verification failed",
        provider.name
      ))
    })?;
    Ok(TestSecretProviderResponse {})
  }
}

//

impl Resolve<WriteArgs> for DeleteSecretProvider {
  #[instrument(
    "DeleteSecretProvider",
    skip_all,
    fields(
      operator = %client,
      secret_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // Before the purge cascades the mappings away.
    let id = SecretProviderId(self.id.0.clone());
    invalidate_provider_mappings(&id).await;
    query::secret_provider::delete_secret_provider(self.id.0).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteSecretProviders {
  #[instrument(
    "BatchDeleteSecretProviders",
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
    // Before the purges cascade the mappings away.
    for id in &self.ids {
      invalidate_provider_mappings(id).await;
    }
    query::secret_provider::batch_delete_secret_providers(self.ids)
      .await
  }
}

//

impl Resolve<WriteArgs> for RestoreSecretProvider {
  #[instrument(
    "RestoreSecretProvider",
    skip_all,
    fields(
      operator = %client,
      secret_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let restored =
      query::secret_provider::restore_secret_provider(self.id)
        .await?;
    // The config may have been edited while archived.
    invalidate_provider_mappings(&restored.id).await;
    Ok(restored)
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreSecretProviders {
  #[instrument(
    "BatchRestoreSecretProviders",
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
    let restored = restore_all_in_tx(self.ids, |tx, id| {
      Box::pin(query::secret_provider::restore_secret_provider_on(
        tx, id,
      ))
    })
    .await?;
    // The configs may have been edited while archived. After the
    // commit: an invalidation for a restore that then rolls back
    // would be harmless but pointless.
    for provider in &restored {
      invalidate_provider_mappings(&provider.id).await;
    }
    Ok(restored)
  }
}
