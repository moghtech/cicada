use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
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
    WriteArgs, ensure_host_path_allowed, in_request_order,
    provider_rules::{
      CicadaCredentialPlan, Identity, IdentityLogin,
      canonical_cicada_credential, endpoint_moved,
      ensure_barbican_connection, ensure_cicada_connection,
      ensure_credential_reentered, ensure_host_paths_allowed,
      login_setting, move_credential_to, rotate_credential_envelope,
      seal_provider_credential, test_failed, validate_identity,
      validate_vault_settings, vault_setting,
    },
    restore_all_in_tx, trimmed,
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
  names::validate_plain_name,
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
  federated: bool,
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
  match kind {
    // http stays allowed, as for Vault (in-cluster setups).
    SecretProviderKind::Cicada => {
      ensure_cicada_connection(Some(endpoint), credential_id)
    }
    SecretProviderKind::Barbican => ensure_barbican_connection(
      auth_endpoint,
      credential_id,
      federated,
    ),
    _ => Ok(()),
  }
}

/// What the kind does with a workload identity token (`jwt_path`).
fn identity_login(kind: SecretProviderKind) -> IdentityLogin {
  match kind {
    SecretProviderKind::Vault => IdentityLogin::Vault,
    SecretProviderKind::Barbican => IdentityLogin::Barbican,
    SecretProviderKind::Cicada => IdentityLogin::Cicada,
  }
}

/// Whether an update field was sent as an empty (or whitespace
/// only) string: the "clear it" of the fields documented so. An
/// absent field leaves the stored value unchanged instead.
fn blank(field: &Option<String>) -> bool {
  field
    .as_deref()
    .is_some_and(|field| field.trim().is_empty())
}

/// An optional field's value after an update: cleared, replaced
/// by the (trimmed) update, or else the stored value.
fn merged<'a>(
  clear: bool,
  update: Option<&'a str>,
  stored: Option<&'a str>,
) -> Option<&'a str> {
  if clear { None } else { update.or(stored) }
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
    stored.credential_set
      || stored.token_path.is_some()
      || stored.jwt_path.is_some(),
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
      namespace = self.namespace,
      kv_mount = self.kv_mount,
      auth_mount = self.auth_mount,
      inline_credential = self.credential.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      jwt_path = self.jwt_path,
      role = self.role,
      cache_ttl_secs = self.cache_ttl_secs,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    self.name = validate_plain_name("secret provider", &self.name)?;

    let endpoint = trimmed(Some(self.endpoint))
      .context("Secret provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    // `http://` stays allowed here: an in-cluster OpenBao over
    // plain http is a common (and contained) deployment.
    ensure_endpoint_no_userinfo(&endpoint)?;
    let credential = trimmed(self.credential);
    let token_path = trimmed(self.token_path);
    let jwt_path = trimmed(self.jwt_path);
    let role = login_setting("role", self.role)?;
    let federation_idp =
      login_setting("federation_idp", self.federation_idp)?;
    let federation_protocol =
      login_setting("federation_protocol", self.federation_protocol)?;
    let project_id = login_setting("project_id", self.project_id)?;
    // Before the probe below reads the files.
    for (field, path) in
      [("token_path", &token_path), ("jwt_path", &jwt_path)]
    {
      ensure_host_path_allowed(client, field, path.as_deref(), None)?;
    }
    match (&credential, &token_path) {
      (None, None) => {
        if jwt_path.is_none() {
          return Err(
            anyhow!(
              "Secret provider requires a credential: 'credential' (stored encrypted on the database) or 'token_path' (credential file on the Core host), or a workload identity ('jwt_path')"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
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
      jwt_path.is_some(),
    )?;
    validate_identity(
      self.kind.as_ref(),
      identity_login(self.kind),
      Identity {
        jwt_path: jwt_path.as_deref(),
        role: role.as_deref(),
        federation_idp: federation_idp.as_deref(),
        federation_protocol: federation_protocol.as_deref(),
        project_id: project_id.as_deref(),
      },
      credential_id.as_deref(),
      credential.is_some() || token_path.is_some(),
    )?;
    validate_vault_settings(
      matches!(self.kind, SecretProviderKind::Vault),
      [
        ("namespace", self.namespace.as_deref()),
        ("kv_mount", self.kv_mount.as_deref()),
        ("auth_mount", self.auth_mount.as_deref()),
      ],
    )?;
    let namespace = vault_setting(self.namespace);
    let kv_mount = vault_setting(self.kv_mount);
    let auth_mount = vault_setting(self.auth_mount);
    // A Cicada credential is parsed for its auth mode before
    // anything reaches the remote, and stored canonical.
    let credential = match credential {
      Some(credential)
        if matches!(self.kind, SecretProviderKind::Cicada) =>
      {
        Some(
          canonical_cicada_credential(
            credential_id.as_deref(),
            &credential,
          )?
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
      namespace: namespace.clone(),
      kv_mount: kv_mount.clone(),
      auth_mount: auth_mount.clone(),
      role: role.clone(),
      credential_set: false,
      encryption_key: None,
      token_path: token_path.clone(),
      federation_idp: federation_idp.clone(),
      federation_protocol: federation_protocol.clone(),
      project_id: project_id.clone(),
      jwt_path: jwt_path.clone(),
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
        let (encryption_key, encrypted) = seal_provider_credential(
          self.encryption_key,
          None,
          &credential,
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
        namespace,
        kv_mount,
        auth_mount,
        role,
        federation_idp,
        federation_protocol,
        project_id,
        token_path,
        jwt_path,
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
      namespace = self.namespace,
      kv_mount = self.kv_mount,
      auth_mount = self.auth_mount,
      credential_updated = self.credential.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      jwt_path = self.jwt_path,
      role = self.role,
      cache_ttl_secs = self.cache_ttl_secs,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // The login settings: trimmed in place ("" stays a clear), and
    // validated like at create.
    for field in [
      &mut self.role,
      &mut self.federation_idp,
      &mut self.federation_protocol,
      &mut self.project_id,
    ] {
      *field = field.as_deref().map(|value| value.trim().to_string());
    }
    let role = login_setting("role", self.role.clone())?;
    let federation_idp =
      login_setting("federation_idp", self.federation_idp.clone())?;
    let federation_protocol = login_setting(
      "federation_protocol",
      self.federation_protocol.clone(),
    )?;
    let project_id =
      login_setting("project_id", self.project_id.clone())?;
    let provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    self.name = self
      .name
      .map(|name| validate_plain_name("secret provider", &name))
      .transpose()?;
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
    // A Vault setting is a plain update: it changes where on the
    // same Vault the provider reads (its namespace, mounts), never
    // which server the stored credential goes to, so it needs no
    // credential again. "" clears one, as for `credential_id`.
    validate_vault_settings(
      matches!(provider.kind, SecretProviderKind::Vault),
      [
        ("namespace", self.namespace.as_deref()),
        ("kv_mount", self.kv_mount.as_deref()),
        ("auth_mount", self.auth_mount.as_deref()),
      ],
    )?;
    let credential = trimmed(self.credential.take());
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
    let clear_jwt_path = blank(&self.jwt_path);
    self.jwt_path = trimmed(self.jwt_path);
    let jwt_field = self.jwt_path.is_some();
    // Setting the workload identity replaces the stored credential,
    // its id included (the AppRole role id, the application
    // credential id, the remote api key): a request leaving
    // `credential_id` alone clears it.
    let clear_credential_id = clear_credential_id
      || (jwt_field
        && self.credential_id.is_none()
        && provider.credential_id.is_some());
    ensure_host_paths_allowed(
      client,
      &[
        (
          "token_path",
          self.token_path.as_deref(),
          provider.token_path.as_deref(),
        ),
        (
          "jwt_path",
          self.jwt_path.as_deref(),
          provider.jwt_path.as_deref(),
        ),
      ],
    )?;
    if credential.is_some() && self.token_path.is_some() {
      return Err(
        anyhow!("Provide only one of 'credential' / 'token_path'")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if jwt_field
      && (credential.is_some() || self.token_path.is_some())
    {
      return Err(
        anyhow!(
          "'jwt_path' cannot be combined with 'credential' / \
          'token_path': a provider authenticates with its workload \
          identity or with a credential"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // A plain admin's `token_path` / `jwt_path` can only be the
    // stored one (the host path gate above): that does not enter
    // the credential.
    let reentered = credential.is_some()
      || (client.is_super_admin_user()
        && (self.token_path.is_some() || jwt_field));
    ensure_repoint_allowed(
      &provider,
      self.endpoint.as_deref(),
      self.auth_endpoint.as_deref(),
      reentered,
    )?;
    // The Cicada credential id rules, planned on this read and
    // checked again on the locked row.
    let mut plan = CicadaCredentialPlan::new(
      matches!(provider.kind, SecretProviderKind::Cicada),
      provider.credential_id.as_deref(),
      self.credential_id.as_deref(),
      clear_credential_id,
      reentered,
      self.endpoint.as_deref(),
    )?;
    // Validate the merged config, so the update cannot blank
    // fields into a combination create would reject (clearing the
    // credential id on Barbican, which requires one, fails here).
    // The workload identity after the update: set by the request,
    // or the stored one unless cleared or replaced by a credential.
    let jwt_path = if jwt_field {
      self.jwt_path.as_deref()
    } else if clear_jwt_path
      || credential.is_some()
      || self.token_path.is_some()
    {
      None
    } else {
      provider.jwt_path.as_deref()
    };
    // Leaving the workload identity clears its companions the
    // request leaves alone: they would otherwise stay behind and
    // refuse the update as companions without `jwt_path`.
    if provider.jwt_path.is_some() && jwt_path.is_none() {
      for field in [
        &mut self.role,
        &mut self.federation_idp,
        &mut self.federation_protocol,
        &mut self.project_id,
      ] {
        if field.is_none() {
          *field = Some(String::new());
        }
      }
    }
    validate_kind_config(
      provider.kind,
      self.endpoint.as_deref().unwrap_or(&provider.endpoint),
      self
        .auth_endpoint
        .as_deref()
        .or(provider.auth_endpoint.as_deref()),
      plan.merged_id(),
      jwt_path.is_some(),
    )?;
    // Whether a credential is held after the update: a new one, or
    // the stored one not replaced by the workload identity.
    let holds_credential = credential.is_some()
      || self.token_path.is_some()
      || (!jwt_field
        && (provider.credential_set
          || provider.token_path.is_some()));
    validate_identity(
      provider.kind.as_ref(),
      identity_login(provider.kind),
      Identity {
        jwt_path,
        role: merged(
          blank(&self.role),
          role.as_deref(),
          provider.role.as_deref(),
        ),
        federation_idp: merged(
          blank(&self.federation_idp),
          federation_idp.as_deref(),
          provider.federation_idp.as_deref(),
        ),
        federation_protocol: merged(
          blank(&self.federation_protocol),
          federation_protocol.as_deref(),
          provider.federation_protocol.as_deref(),
        ),
        project_id: merged(
          blank(&self.project_id),
          project_id.as_deref(),
          provider.project_id.as_deref(),
        ),
      },
      plan.merged_id(),
      holds_credential,
    )?;
    if clear_jwt_path
      && provider.jwt_path.is_some()
      && !holds_credential
    {
      return Err(
        anyhow!(
          "Clearing 'jwt_path' leaves the secret provider without a \
          credential: send 'credential' or 'token_path' in the same \
          request"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let credential = credential
      .map(|credential| plan.stored_credential(credential))
      .transpose()?;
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
    // verified like at create, before anything is stored.
    if let Some(endpoint) = plan.probe_endpoint(&provider.endpoint) {
      cicada::warn_http(
        &format!("Cicada secret provider '{}'", provider.name),
        &endpoint,
        plan.merged_id(),
        "secret values",
      );
      // A re-sent token file (or workload identity) replaces the
      // stored inline credential.
      let credential_set = credential.is_none()
        && self.token_path.is_none()
        && !jwt_field
        && provider.credential_set;
      let candidate = SecretProviderRecord {
        id: SecretProviderId(String::new()),
        endpoint,
        credential_id: plan.merged_id().map(str::to_string),
        credential_set,
        token_path: if jwt_field {
          None
        } else {
          self.token_path.clone().or(provider.token_path.clone())
        },
        jwt_path: jwt_path.map(str::to_string),
        ..provider.clone()
      };
      // Inline, or the (new) token file the candidate names.
      let credential =
        credential.clone().map(secrecy::SecretString::from);
      probe_provider(&candidate, credential)
        .await
        .map_err(|e| {
          e.error.context("Secret provider verification failed")
        })
        .status_code(StatusCode::BAD_REQUEST)?;
    }
    let credential = match credential {
      Some(credential) => {
        let (encryption_key, encrypted) = seal_provider_credential(
          encryption_key,
          provider.encryption_key.clone(),
          &credential,
          &provider.id.0,
        )
        .await?;
        UpdateCredential::Inline(encryption_key, encrypted)
      }
      None if jwt_field => UpdateCredential::Jwt,
      None if self.token_path.is_some() => UpdateCredential::File,
      None => UpdateCredential::Keep,
    };
    let (endpoint, auth_endpoint, token_path, jwt_path) = (
      self.endpoint.clone(),
      self.auth_endpoint.clone(),
      self.token_path.clone(),
      self.jwt_path.clone(),
    );
    let updated = query::secret_provider::update_secret_provider(
      self,
      credential,
      query::secret_provider::ClearFields {
        credential_id: clear_credential_id,
        jwt_path: clear_jwt_path,
      },
      // Decisive: the gates comparing with the stored values, again
      // on the locked row.
      |stored| {
        ensure_host_paths_allowed(
          client,
          &[
            (
              "token_path",
              token_path.as_deref(),
              stored.token_path.as_deref(),
            ),
            (
              "jwt_path",
              jwt_path.as_deref(),
              stored.jwt_path.as_deref(),
            ),
          ],
        )?;
        ensure_repoint_allowed(
          stored,
          endpoint.as_deref(),
          auth_endpoint.as_deref(),
          reentered,
        )?;
        plan.ensure_unchanged(
          stored.credential_id.as_deref(),
          &stored.endpoint,
        )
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
    move_credential_to(&self.id.0, self.encryption_key).await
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
    rotate_credential_envelope(&self.id.0).await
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
      test_failed(
        e,
        format!(
          "Secret provider '{}' verification failed",
          provider.name
        ),
      )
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
    let mut deleted =
      query::secret_provider::batch_delete_secret_providers(
        self.ids.clone(),
      )
      .await?;
    in_request_order(&mut deleted, &self.ids, |provider| {
      &provider.id
    });
    Ok(deleted)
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
    let mut restored =
      restore_all_in_tx(self.ids.clone(), |tx, id| {
        Box::pin(query::secret_provider::restore_secret_provider_on(
          tx, id,
        ))
      })
      .await?;
    in_request_order(&mut restored, &self.ids, |provider| {
      &provider.id
    });
    // The configs may have been edited while archived. After the
    // commit: an invalidation for a restore that then rolls back
    // would be harmless but pointless.
    for provider in &restored {
      invalidate_provider_mappings(&provider.id).await;
    }
    Ok(restored)
  }
}
