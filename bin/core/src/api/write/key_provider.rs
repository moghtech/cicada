use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    key_provider::{
      KeyProviderId, KeyProviderKind, KeyProviderRecord,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, restore_all_in_tx, trimmed},
  clients::{KeyCredential, bitwarden, ensure_endpoint_no_userinfo},
  db::{
    query::{
      self,
      key_provider::{CreateKeyProviderQuery, UpdateCredential},
    },
    sql::{id_uuid, new_id},
  },
  encryption::{
    encrypt_data,
    key_provider::{
      ensure_bootstrap_kind, invalidate_key_provider,
      probe_key_provider, resolve_provider_credential,
    },
    rotate_encryption_key, rotate_envelope_key,
  },
};

/// Kind specific connection requirements, applied to the final
/// (merged) values at both create and update time, so an update
/// cannot blank fields into a broken config.
fn validate_kind_config(
  kind: KeyProviderKind,
  auth_endpoint: Option<&str>,
  kms_id: Option<&str>,
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  match kind {
    KeyProviderKind::OvhKms => {
      if kms_id.is_none() {
        return Err(
          anyhow!(
            "OvhKms kind requires 'kms_id' (the KMS domain id)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    KeyProviderKind::Barbican => {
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
    KeyProviderKind::Vault => {}
    KeyProviderKind::Bitwarden => {
      bitwarden::validate_client_id(credential_id)?;
    }
  }
  Ok(())
}

/// The inline credential parts of a create / update request:
/// trimmed token, the certificate PEM with a separately passed
/// private key PEM appended, and the Bitwarden master password
/// (taken as given: surrounding whitespace can be part of it).
fn inline_credential(
  credential: Option<String>,
  certificate: Option<String>,
  certificate_key: Option<String>,
  password: Option<String>,
) -> mogh_error::Result<Option<KeyCredential>> {
  let token = trimmed(credential);
  let password = password.filter(|p| !p.is_empty());
  let certificate =
    certificate.filter(|c| !c.trim().is_empty()).map(|c| {
      match certificate_key.as_ref().filter(|k| !k.trim().is_empty())
      {
        Some(key) => format!("{}\n{}", c.trim_end(), key.trim()),
        None => c.trim().to_string(),
      }
    });
  if certificate.is_none()
    && certificate_key.is_some_and(|k| !k.trim().is_empty())
  {
    return Err(
      anyhow!("'certificate_key' requires 'certificate'")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if token.is_none() && certificate.is_none() && password.is_none() {
    return Ok(None);
  }
  Ok(Some(KeyCredential {
    token: token.map(secrecy::SecretString::from),
    certificate: certificate.map(secrecy::SecretString::from),
    password: password.map(secrecy::SecretString::from),
  }))
}

/// The inline-credential request checks shared by create and
/// update: `certificate` only for OvhKms, `password` only for
/// Bitwarden, and no mixing with credential file paths on the
/// Core host.
fn validate_inline_credential(
  kind: KeyProviderKind,
  inline: &KeyCredential,
  has_file_paths: bool,
) -> mogh_error::Result<()> {
  if inline.certificate.is_some()
    && !matches!(kind, KeyProviderKind::OvhKms)
  {
    return Err(
      anyhow!(
        "'certificate' only applies to 'OvhKms' kind providers"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if inline.password.is_some()
    && !matches!(kind, KeyProviderKind::Bitwarden)
  {
    return Err(
      anyhow!(
        "'password' only applies to 'Bitwarden' kind providers"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if has_file_paths {
    return Err(
      anyhow!(
        "An inline 'credential' / 'certificate' cannot be combined \
        with credential file paths on the Core host"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Whether an inline credential update leaves out a part the kind
/// stores alongside the token (so the stored part must be kept):
/// OvhKms token + certificate, Bitwarden token + password.
fn misses_stored_part(
  kind: KeyProviderKind,
  inline: &KeyCredential,
) -> bool {
  match kind {
    KeyProviderKind::OvhKms => {
      inline.token.is_none() || inline.certificate.is_none()
    }
    KeyProviderKind::Bitwarden => {
      inline.token.is_none() || inline.password.is_none()
    }
    KeyProviderKind::Barbican | KeyProviderKind::Vault => false,
  }
}

/// A Bitwarden inline credential is complete with both parts: the
/// API key client secret (`credential`) and the master password.
/// Checked on the final (merged) parts, so a partial update can
/// supply one and keep the stored other.
fn ensure_bitwarden_parts(
  kind: KeyProviderKind,
  inline: &KeyCredential,
) -> mogh_error::Result<()> {
  if matches!(kind, KeyProviderKind::Bitwarden) {
    // The one definition of a complete Bitwarden credential.
    bitwarden::Credential::from_key_credential(inline)
      .context(
        "Bitwarden kind requires both 'credential' (the API key client secret) and 'password' (the account master password)",
      )
      .status_code(StatusCode::BAD_REQUEST)?;
  }
  Ok(())
}

/// The credential file path checks shared by create and update:
/// certificate paths only for OvhKms, and a key path needs its
/// certificate path.
fn validate_file_paths(
  kind: KeyProviderKind,
  certificate_path: Option<&str>,
  certificate_key_path: Option<&str>,
) -> mogh_error::Result<()> {
  if (certificate_path.is_some() || certificate_key_path.is_some())
    && !matches!(kind, KeyProviderKind::OvhKms)
  {
    return Err(
      anyhow!(
        "'certificate_path' / 'certificate_key_path' only apply to 'OvhKms' kind providers"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if certificate_key_path.is_some() && certificate_path.is_none() {
    return Err(
      anyhow!("'certificate_key_path' requires 'certificate_path'")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Load and vet the bootstrap key an inline credential is
/// encrypted under.
async fn bootstrap_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<
  cicada_client::entities::encryption_key::EncryptionKeyRecord,
> {
  let key = query::encryption_key::get_encryption_key(&id.0).await?;
  ensure_bootstrap_kind(&key)?;
  Ok(key)
}

/// Encrypt the inline credential under the bootstrap key, with
/// the provider id as associated data.
async fn encrypt_credential(
  bootstrap: &EncryptionKeyId,
  inline: &KeyCredential,
  provider_id: &str,
) -> mogh_error::Result<cicada_client::entities::EncryptedData> {
  let payload = serde_json::to_vec(inline)
    .context("Failed to serialize key provider credential")?;
  encrypt_data(&bootstrap.0, &payload, &provider_id)
    .await
    .map_err(|e| {
      e.error
        .context(
          "Failed to encrypt the credential under the bootstrap key (is it initialized?)",
        )
        .into()
    })
}

impl Resolve<WriteArgs> for CreateKeyProvider {
  #[instrument(
    "CreateKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.name,
      kind = ?self.kind,
      endpoint = self.endpoint,
      auth_endpoint = self.auth_endpoint,
      kms_id = self.kms_id,
      inline_credential = self.credential.is_some(),
      inline_certificate = self.certificate.is_some(),
      inline_password = self.password.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      certificate_path = self.certificate_path,
      certificate_key_path = self.certificate_key_path,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    let endpoint = trimmed(Some(self.endpoint))
      .context("Key provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    // `http://` stays allowed here, an in-cluster OpenBao over
    // plain http is a common (and contained) deployment.
    ensure_endpoint_no_userinfo(&endpoint)?;
    let mut auth_endpoint = trimmed(self.auth_endpoint);
    if let Some(auth_endpoint) = &auth_endpoint {
      ensure_endpoint_no_userinfo(auth_endpoint)?;
    }
    let mut kms_id = trimmed(self.kms_id);
    let credential_id = trimmed(self.credential_id);
    let token_path = trimmed(self.token_path);
    let certificate_path = trimmed(self.certificate_path);
    let certificate_key_path = trimmed(self.certificate_key_path);
    let has_file_paths = token_path.is_some()
      || certificate_path.is_some()
      || certificate_key_path.is_some();

    match self.kind {
      KeyProviderKind::OvhKms => auth_endpoint = None,
      KeyProviderKind::Barbican => kms_id = None,
      KeyProviderKind::Vault => {
        // credential_id doubles as the optional AppRole role id.
        auth_endpoint = None;
        kms_id = None;
      }
      // credential_id is the API key client id; auth_endpoint the
      // optional identity server override.
      KeyProviderKind::Bitwarden => kms_id = None,
    }
    validate_kind_config(
      self.kind,
      auth_endpoint.as_deref(),
      kms_id.as_deref(),
      credential_id.as_deref(),
    )?;
    validate_file_paths(
      self.kind,
      certificate_path.as_deref(),
      certificate_key_path.as_deref(),
    )?;

    let inline = inline_credential(
      self.credential,
      self.certificate,
      self.certificate_key,
      self.password,
    )?;
    let bootstrap = match (&inline, self.encryption_key) {
      (Some(inline), Some(id)) => {
        validate_inline_credential(
          self.kind,
          inline,
          has_file_paths,
        )?;
        ensure_bitwarden_parts(self.kind, inline)?;
        Some(bootstrap_key(&id).await?)
      }
      (Some(_), None) => {
        return Err(
          anyhow!(
            "Inline credentials require 'encryption_key': the local \
            'Disk' or 'Memory' kind bootstrap key to encrypt the credential under"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      (None, Some(_)) => {
        return Err(
          anyhow!(
            "'encryption_key' only applies alongside an inline \
            'credential' / 'certificate'"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      (None, None) => {
        if !has_file_paths {
          return Err(
            anyhow!(
              "Key provider requires a credential: 'credential' (stored encrypted on the database under a bootstrap key) or 'token_path' / 'certificate_path' (credential files on the Core host)"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        None
      }
    };

    // Prove the connection / credentials against the KMS before
    // the provider is created.
    let candidate = KeyProviderRecord {
      id: KeyProviderId(String::new()),
      name: self.name.clone(),
      kind: self.kind,
      endpoint: endpoint.clone(),
      auth_endpoint: auth_endpoint.clone(),
      kms_id: kms_id.clone(),
      credential_id: credential_id.clone(),
      credential_set: false,
      encryption_key: None,
      token_path: token_path.clone(),
      certificate_path: certificate_path.clone(),
      certificate_key_path: certificate_key_path.clone(),
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    probe_key_provider(&candidate, inline.clone())
      .await
      .map_err(|e| {
        e.error.context("Key provider verification failed")
      })
      .status_code(StatusCode::BAD_REQUEST)?;

    // The id is generated up front so the inline credential can
    // be encrypted (with the id as associated data) and inserted
    // atomically with the provider row.
    let id = new_id();
    let credential = match (&inline, &bootstrap) {
      (Some(inline), Some(bootstrap)) => Some(
        encrypt_credential(
          &bootstrap.id,
          inline,
          &KeyProviderId::from_u128(id.as_u128()).0,
        )
        .await?,
      ),
      _ => None,
    };

    query::key_provider::create_key_provider(CreateKeyProviderQuery {
      id,
      name: self.name,
      kind: self.kind,
      endpoint,
      auth_endpoint,
      kms_id,
      credential_id,
      token_path,
      certificate_path,
      certificate_key_path,
      encryption_key: bootstrap
        .as_ref()
        .map(|b| id_uuid(&b.id))
        .transpose()?,
      credential,
    })
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateKeyProvider {
  #[instrument(
    "UpdateKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
      name = self.name,
      endpoint = self.endpoint,
      auth_endpoint = self.auth_endpoint,
      credential_updated = self.credential.is_some(),
      certificate_updated = self.certificate.is_some(),
      password_updated = self.password.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      certificate_path = self.certificate_path,
      certificate_key_path = self.certificate_key_path,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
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
    // An empty string clears the identity endpoint override
    // (Bitwarden; Barbican requires one, which the merged
    // validation below refuses). An absent field leaves it.
    let clear_auth_endpoint = self
      .auth_endpoint
      .as_deref()
      .is_some_and(|a| a.trim().is_empty());
    if self.credential_id.is_some()
      && matches!(provider.kind, KeyProviderKind::OvhKms)
    {
      return Err(
        anyhow!(
          "'credential_id' does not apply to '{}' kind providers",
          provider.kind
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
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
    self.certificate_path = trimmed(self.certificate_path);
    self.certificate_key_path = trimmed(self.certificate_key_path);
    let file_field = self.token_path.is_some()
      || self.certificate_path.is_some()
      || self.certificate_key_path.is_some();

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
      provider.kms_id.as_deref(),
      if clear_credential_id {
        None
      } else {
        self
          .credential_id
          .as_deref()
          .or(provider.credential_id.as_deref())
      },
    )?;
    validate_file_paths(
      provider.kind,
      self
        .certificate_path
        .as_deref()
        .or(provider.certificate_path.as_deref()),
      self
        .certificate_key_path
        .as_deref()
        .or(provider.certificate_key_path.as_deref()),
    )?;

    let inline = inline_credential(
      self.credential.take(),
      self.certificate.take(),
      self.certificate_key.take(),
      self.password.take(),
    )?;
    let bootstrap_id = self.encryption_key.take();
    let credential = if let Some(mut inline) = inline {
      validate_inline_credential(provider.kind, &inline, file_field)?;
      // OvhKms (token + certificate) and Bitwarden (client secret
      // + master password) store their parts as one blob: a
      // partial update merges with the stored parts, so supplying
      // a fresh token does not wipe the stored certificate /
      // password.
      if misses_stored_part(provider.kind, &inline)
        && provider.credential_set
        && let Some(stored) =
          resolve_provider_credential(&provider).await?
      {
        inline.token = inline.token.or(stored.token);
        inline.certificate =
          inline.certificate.or(stored.certificate);
        inline.password = inline.password.or(stored.password);
      }
      ensure_bitwarden_parts(provider.kind, &inline)?;
      let bootstrap_id = bootstrap_id
        .or_else(|| provider.encryption_key.clone())
        .context(
          "Storing an inline credential requires 'encryption_key': \
          the local 'Disk' or 'Memory' kind bootstrap key to encrypt the credential under",
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      let bootstrap = bootstrap_key(&bootstrap_id).await?;
      let encrypted =
        encrypt_credential(&bootstrap.id, &inline, &provider.id.0)
          .await?;
      UpdateCredential::Inline(bootstrap.id, encrypted)
    } else if file_field && provider.credential_set {
      // Providing credential file paths switches the provider off
      // (and clears) its stored inline credential — otherwise the
      // stored credential would silently keep winning.
      UpdateCredential::Clear
    } else {
      if bootstrap_id.is_some() {
        return Err(
          anyhow!(
            "'encryption_key' only applies alongside an inline \
            'credential' / 'certificate'; use UpdateKeyProviderEncryptionKey \
            to move a stored credential to another bootstrap key"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      UpdateCredential::Keep
    };
    let updated = query::key_provider::update_key_provider(
      self,
      credential,
      clear_credential_id,
      clear_auth_endpoint,
    )
    .await?;
    // A session logged in under the previous connection /
    // credential must not outlive the update.
    invalidate_key_provider(&updated.id.0);
    Ok(updated)
  }
}

//

/// Write a re-wrapped credential back, compare-and-swap on the
/// envelope it was read from (`expected_key`, the wrapped DEK).
/// It's the same guard `encryption::rotation` uses for every other
/// envelope move.
///
/// Without it an UpdateKeyProvider committing a fresh credential
/// between this handler's read and its write would be silently
/// reverted to the old one, and the provider would keep working
/// until the old credential is destroyed remotely.
pub(crate) async fn store_moved_credential(
  id: &KeyProviderId,
  bootstrap: &EncryptionKeyId,
  data: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<KeyProviderRecord> {
  if !query::key_provider::update_key_provider_credential_if(
    id,
    bootstrap,
    data,
    expected_key,
  )
  .await?
  {
    return Err(
      anyhow!("Key provider credential changed concurrently, retry")
        .status_code(StatusCode::CONFLICT),
    );
  }
  query::key_provider::get_key_provider(&id.0).await
}

impl Resolve<WriteArgs> for UpdateKeyProviderEncryptionKey {
  #[instrument(
    "UpdateKeyProviderEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
      encryption_key = self.encryption_key.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
    let Some(data) =
      query::key_provider::get_key_provider_credential(&provider.id)
        .await?
    else {
      // Nothing stored to move: credential-file providers no-op.
      return Ok(provider);
    };
    let bootstrap = bootstrap_key(&self.encryption_key).await?;
    let current = provider.encryption_key.as_ref().context(
      "Key provider has a credential but no bootstrap key",
    )?;
    let expected_key = data.key.clone();

    // Re encrypt the envelope key with the new master key.
    let data = rotate_encryption_key(
      &current.0,
      data,
      &provider.id.0,
      &bootstrap.id.0,
    )
    .await?;

    store_moved_credential(
      &provider.id,
      &bootstrap.id,
      data,
      &expected_key,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for RotateKeyProviderEnvelopeKey {
  #[instrument(
    "RotateKeyProviderEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
    let Some(data) =
      query::key_provider::get_key_provider_credential(&provider.id)
        .await?
    else {
      // Nothing stored to rotate: credential-file providers no-op.
      return Ok(provider);
    };
    let bootstrap = provider.encryption_key.as_ref().context(
      "Key provider has a credential but no bootstrap key",
    )?;
    let expected_key = data.key.clone();

    // Re encrypt the credential with a fresh envelope key.
    let data =
      rotate_envelope_key(&bootstrap.0, data, &provider.id.0).await?;

    store_moved_credential(
      &provider.id,
      bootstrap,
      data,
      &expected_key,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for TestKeyProvider {
  #[instrument(
    "TestKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
    probe_key_provider(&provider, None).await.map_err(|e| {
      e.error.context(format!(
        "Key provider '{}' verification failed",
        provider.name
      ))
    })?;
    Ok(TestKeyProviderResponse {})
  }
}

//

/// An active key provider can only be archived while no active
/// encryption key lives on it (an archived provider would leave
/// them unloadable); archived keys keep pinning it, so the purge
/// is refused while any key (archived included) references it,
/// and restoring such a key requires the provider back first.
async fn ensure_not_in_use(
  id: &KeyProviderId,
) -> mogh_error::Result<()> {
  let provider = query::key_provider::get_key_provider(&id.0).await?;
  let purging = provider.archived.is_some();
  if query::key_provider::key_provider_in_use(id, purging).await? {
    return Err(
      anyhow!(
        "Key provider '{}' still has {}encryption keys on it. Delete them first.",
        provider.name,
        if purging { "(archived) " } else { "" }
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

impl Resolve<WriteArgs> for DeleteKeyProvider {
  #[instrument(
    "DeleteKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    ensure_not_in_use(&self.id).await?;
    // Cached sessions (account keys, decrypted vault) must not
    // outlive the provider.
    invalidate_key_provider(&self.id.0);
    query::key_provider::delete_key_provider(self.id.0).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteKeyProviders {
  #[instrument(
    "BatchDeleteKeyProviders",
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
    for id in &self.ids {
      ensure_not_in_use(id).await?;
      invalidate_key_provider(&id.0);
    }
    query::key_provider::batch_delete_key_providers(self.ids).await
  }
}

//

impl Resolve<WriteArgs> for RestoreKeyProvider {
  #[instrument(
    "RestoreKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    invalidate_key_provider(&self.id.0);
    query::key_provider::restore_key_provider(self.id).await
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreKeyProviders {
  #[instrument(
    "BatchRestoreKeyProviders",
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
    for id in &self.ids {
      invalidate_key_provider(&id.0);
    }
    restore_all_in_tx(self.ids, |tx, id| {
      Box::pin(query::key_provider::restore_key_provider_on(tx, id))
    })
    .await
  }
}
