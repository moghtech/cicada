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
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;
use secrecy::ExposeSecret as _;

use crate::{
  api::write::{WriteArgs, restore_all_in_tx, trimmed},
  clients::{
    bitwarden::{self, Credential as BitwardenCredential},
    ensure_endpoint_no_userinfo,
  },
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
  secret_providers::{
    invalidate_provider_mappings, probe_provider, resolve_credential,
  },
};

/// The default TTL for provider value caching, in seconds.
const DEFAULT_CACHE_TTL_SECS: u64 = 120;

/// Kind specific connection requirements, applied to the final
/// (merged) values at both create and update time, so an update
/// cannot blank fields into a broken config.
fn validate_kind_config(
  kind: SecretProviderKind,
  auth_endpoint: Option<&str>,
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  match kind {
    SecretProviderKind::Vault => {}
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
    }
    SecretProviderKind::Bitwarden => {
      bitwarden::validate_client_id(credential_id)?;
    }
  }
  Ok(())
}

/// `password` is the second part of a Bitwarden credential and
/// nothing else: 400 on other kinds.
fn validate_password_kind(
  kind: SecretProviderKind,
  password: Option<&str>,
) -> mogh_error::Result<()> {
  if password.is_some()
    && !matches!(kind, SecretProviderKind::Bitwarden)
  {
    return Err(
      anyhow!(
        "'password' only applies to 'Bitwarden' kind providers"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The inline credential a create stores: for Bitwarden the two
/// parts (both required) as one JSON document, else the credential
/// itself. Wiped on drop; encrypted right after.
fn compose_credential(
  kind: SecretProviderKind,
  credential: Option<String>,
  password: Option<String>,
) -> mogh_error::Result<Option<Zeroizing<String>>> {
  if !matches!(kind, SecretProviderKind::Bitwarden) {
    return Ok(credential.map(Zeroizing::new));
  }
  match (credential.map(Zeroizing::new), password.map(Zeroizing::new)) {
    (None, None) => Ok(None),
    (Some(credential), Some(password)) => Ok(Some(
      BitwardenCredential::new(&credential, &password)
        .status_code(StatusCode::BAD_REQUEST)?
        .to_json(),
    )),
    (Some(_), None) => Err(
      anyhow!(
        "Bitwarden kind requires 'password' (the account master password) alongside 'credential' (the API key client secret)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
    (None, Some(_)) => Err(
      anyhow!(
        "'password' only applies alongside 'credential'; a 'token_path' file carries both parts"
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
  }
}

/// The inline credential an update stores: for Bitwarden a single
/// supplied part is merged with the stored other part (so rotating
/// the API key does not need the master password re-entered), else
/// the credential itself.
async fn merge_credential(
  provider: &SecretProviderRecord,
  credential: Option<String>,
  password: Option<String>,
) -> mogh_error::Result<Option<Zeroizing<String>>> {
  if !matches!(provider.kind, SecretProviderKind::Bitwarden) {
    return Ok(credential.map(Zeroizing::new));
  }
  let (credential, password) = match (
    credential.map(Zeroizing::new),
    password.map(Zeroizing::new),
  ) {
    (None, None) => return Ok(None),
    (Some(credential), Some(password)) => (credential, password),
    (credential, password) => {
      if !provider.credential_set {
        return Err(
            anyhow!(
              "Bitwarden providers on 'token_path' need both 'credential' and 'password' to switch to an inline credential"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
      }
      let stored = BitwardenCredential::from_source(
        &resolve_credential(provider).await?,
      )
      .await?;
      (
        credential.unwrap_or_else(|| {
          Zeroizing::new(
            stored.client_secret.expose_secret().to_string(),
          )
        }),
        password.unwrap_or_else(|| {
          Zeroizing::new(stored.password.expose_secret().to_string())
        }),
      )
    }
  };
  Ok(Some(
    BitwardenCredential::new(&credential, &password)
      .status_code(StatusCode::BAD_REQUEST)?
      .to_json(),
  ))
}

use super::credential_encryption_key;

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
      inline_password = self.password.is_some(),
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
    let password = self.password.filter(|p| !p.is_empty());
    validate_password_kind(self.kind, password.as_deref())?;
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
    let credential =
      compose_credential(self.kind, credential, password)?;
    let mut auth_endpoint = trimmed(self.auth_endpoint);
    let credential_id = trimmed(self.credential_id);
    if let Some(auth_endpoint) = &auth_endpoint {
      ensure_endpoint_no_userinfo(auth_endpoint)?;
    }

    if !self.kind.uses_auth_endpoint() {
      // Vault: credential_id doubles as the optional AppRole role
      // id, and there is no separate identity endpoint.
      auth_endpoint = None;
    }
    validate_kind_config(
      self.kind,
      auth_endpoint.as_deref(),
      credential_id.as_deref(),
    )?;

    let cache_ttl_secs =
      self.cache_ttl_secs.unwrap_or(DEFAULT_CACHE_TTL_SECS);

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
      credential
        .as_deref()
        .map(|c| secrecy::SecretString::from(c.to_string())),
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
        cache_ttl_secs: cache_ttl_secs as i64,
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
      password_updated = self.password.is_some(),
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
    if self.auth_endpoint.is_some()
      && !provider.kind.uses_auth_endpoint()
    {
      return Err(
        anyhow!(
          "'auth_endpoint' can only be updated on kinds with an identity endpoint ('Barbican' / 'Bitwarden')"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let credential = self.credential.take().filter(|c| !c.is_empty());
    let password = self.password.take().filter(|p| !p.is_empty());
    validate_password_kind(provider.kind, password.as_deref())?;
    // An empty string clears the identity endpoint override
    // (Bitwarden; Barbican requires one, which the merged
    // validation below refuses). An absent field leaves it.
    let clear_auth_endpoint = self
      .auth_endpoint
      .as_deref()
      .is_some_and(|a| a.trim().is_empty());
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
    if (credential.is_some() || password.is_some())
      && self.token_path.is_some()
    {
      return Err(
        anyhow!(
          "Provide only one of 'credential' / 'password' and 'token_path'"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Validate the merged config, so the update cannot blank
    // fields into a combination create would reject (clearing the
    // credential id on Barbican, which requires one, fails here).
    validate_kind_config(
      provider.kind,
      if clear_auth_endpoint {
        None
      } else {
        self
          .auth_endpoint
          .as_deref()
          .or(provider.auth_endpoint.as_deref())
      },
      if clear_credential_id {
        None
      } else {
        self
          .credential_id
          .as_deref()
          .or(provider.credential_id.as_deref())
      },
    )?;
    let encryption_key = self.encryption_key.take();
    // Either inline part counts: a Bitwarden password-only
    // rotation may pick the key too.
    if encryption_key.is_some()
      && credential.is_none()
      && password.is_none()
    {
      return Err(
        anyhow!(
          "'encryption_key' only applies alongside 'credential' / 'password'; \
          use UpdateSecretProviderEncryptionKey to move the stored credential to another key"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let credential =
      merge_credential(&provider, credential, password).await?;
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
    let updated = query::secret_provider::update_secret_provider(
      self,
      credential,
      clear_credential_id,
      clear_auth_endpoint,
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
