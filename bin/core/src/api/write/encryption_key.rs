use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::encryption_key::{
    EncryptionKeyId, EncryptionKeyKind, EncryptionKeyRecord,
  },
  entities::typeid::ResourceId as _,
};
use mogh_encryption::{BASE64URL, xchacha20poly1305};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::{
    read::encryption_key::convert_encryption_key, write::WriteArgs,
  },
  clients::{KeyCredential, ProviderCredential},
  db::{
    query::{
      self,
      encryption_key::{
        CreateEncryptionKeyQuery, UpdateKeyCredential,
      },
    },
    sql::new_id,
  },
  encryption::{base64url_to_array, encrypt_data, encryption_keys},
};

/// The local, self-loading kinds an inline credential may be
/// encrypted under. `Database` is excluded on purpose: a
/// credential wrapped by a key stored in the same database would
/// collapse the separation the inline storage exists for.
fn ensure_bootstrap_kind(
  key: &EncryptionKeyRecord,
) -> mogh_error::Result<()> {
  if key.archived.is_some() {
    return Err(
      anyhow!(
        "Bootstrap key '{}' is archived. Restore it before use.",
        key.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if !matches!(
    key.kind,
    EncryptionKeyKind::Disk | EncryptionKeyKind::Memory
  ) {
    return Err(
      anyhow!(
        "Bootstrap key '{}' has kind '{}'. Inline credentials \
        must be encrypted under a local 'Disk' or 'Memory' kind key.",
        key.name,
        key.kind
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The inline-credential request checks shared by create and
/// update: remote kinds only, `certificate` only for OvhKms, and
/// no mixing with credential file paths on the Core host.
fn validate_inline_credential(
  kind: EncryptionKeyKind,
  inline: &KeyCredential,
  has_file_paths: bool,
) -> mogh_error::Result<()> {
  if !matches!(
    kind,
    EncryptionKeyKind::OvhKms
      | EncryptionKeyKind::Barbican
      | EncryptionKeyKind::Vault
  ) {
    return Err(
      anyhow!(
        "'credential' / 'certificate' only apply to remote KMS kind keys"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if inline.certificate.is_some()
    && !matches!(kind, EncryptionKeyKind::OvhKms)
  {
    return Err(
      anyhow!("'certificate' only applies to 'OvhKms' kind keys")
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

/// The inline credential parts of a create / update request:
/// trimmed token, and the certificate PEM with a separately
/// passed private key PEM appended.
fn inline_credential(
  credential: Option<String>,
  certificate: Option<String>,
  certificate_key: Option<String>,
) -> mogh_error::Result<Option<KeyCredential>> {
  let token = credential
    .map(|c| c.trim().to_string())
    .filter(|c| !c.is_empty());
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
  if token.is_none() && certificate.is_none() {
    return Ok(None);
  }
  Ok(Some(KeyCredential { token, certificate }))
}

impl Resolve<WriteArgs> for CreateEncryptionKey {
  async fn resolve(
    mut self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    // Parse or generate key
    let provided_key = self
      .key
      .take()
      .map(|k| k.trim().to_string())
      .filter(|k| !k.is_empty());
    let (mut key, mut encoded_key) = if let Some(key) = &provided_key
    {
      (base64url_to_array::<32>(key.as_bytes())?, key.clone())
    } else {
      let key = rand::random::<[u8; 32]>();
      (key, BASE64URL.encode(&key))
    };

    let mut path = self
      .path
      .take()
      .map(|p| p.trim().to_string())
      .filter(|p| !p.is_empty());

    let trimmed = |field: Option<String>| {
      field
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty())
    };
    let mut endpoint = trimmed(self.endpoint.take());
    let mut auth_endpoint = trimmed(self.auth_endpoint.take());
    let mut kms_id = trimmed(self.kms_id.take());
    let mut key_id = trimmed(self.key_id.take());
    let mut token_path = trimmed(self.token_path.take());
    let mut certificate_path = trimmed(self.certificate_path.take());
    let mut certificate_key_path =
      trimmed(self.certificate_key_path.take());

    let inline = inline_credential(
      self.credential.take(),
      self.certificate.take(),
      self.certificate_key.take(),
    )?;
    let bootstrap_id = self.credential_encryption_key.take();
    if let Some(inline) = &inline {
      validate_inline_credential(
        self.kind,
        inline,
        token_path.is_some()
          || certificate_path.is_some()
          || certificate_key_path.is_some(),
      )?;
      if bootstrap_id.is_none() {
        return Err(
          anyhow!(
            "Inline credentials require 'credential_encryption_key': \
            the local 'Disk' or 'Memory' kind key to encrypt the credential under"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    let bootstrap = match (&inline, bootstrap_id) {
      (Some(_), Some(id)) => {
        let key =
          query::encryption_key::get_encryption_key(&id.0).await?;
        ensure_bootstrap_kind(&key)?;
        Some(key)
      }
      (None, Some(_)) => {
        return Err(
          anyhow!(
            "'credential_encryption_key' only applies alongside an \
            inline 'credential' / 'certificate'"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      _ => None,
    };

    // Fix the stored data
    match self.kind {
      EncryptionKeyKind::Memory => {
        path = None;
        (
          endpoint,
          auth_endpoint,
          kms_id,
          key_id,
          token_path,
          certificate_path,
          certificate_key_path,
        ) = Default::default();
      }

      EncryptionKeyKind::Database => {
        path = None;
        (
          endpoint,
          auth_endpoint,
          kms_id,
          key_id,
          token_path,
          certificate_path,
          certificate_key_path,
        ) = Default::default();
        self.key = Some(encoded_key.clone());
      }

      EncryptionKeyKind::OvhKms => {
        path = None;
        auth_endpoint = None;
        // The KMS datakey flow has no way to wrap caller
        // provided bytes, only keys it generates itself.
        if provided_key.is_some() {
          return Err(
            anyhow!(
              "OvhKms keys are generated inside the KMS and cannot use a pre-existing key. \
              Create the key fresh and migrate existing data with key rotation."
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        if certificate_key_path.is_some()
          && certificate_path.is_none()
        {
          return Err(
            anyhow!(
              "'certificate_key_path' requires 'certificate_path'"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        let (token_source, certificate_source) = match &inline {
          Some(credential) => (
            credential.token.clone().map(ProviderCredential::Inline),
            credential
              .certificate
              .clone()
              .map(crate::clients::okms::CertificateSource::Inline),
          ),
          None => (
            token_path.clone().map(ProviderCredential::File),
            certificate_path.clone().map(|certificate_path| {
              crate::clients::okms::CertificateSource::Files {
                certificate_path,
                key_path: certificate_key_path.clone(),
              }
            }),
          ),
        };
        let okms = crate::clients::okms::Okms::new(
          endpoint.clone(),
          kms_id.clone(),
          key_id.clone(),
          token_source,
          certificate_source,
        )
        .status_code(StatusCode::BAD_REQUEST)?;
        // Generate the key in the KMS, storing only the wrapped
        // blob on the row. Also proves the KMS config /
        // credentials work before the key is created.
        let (kms_key, wrapped) = okms
          .generate_datakey(&self.name)
          .await
          .context("Failed to generate data key with OVH KMS")?;
        key = kms_key.try_into().map_err(|_| {
          anyhow!("OVH KMS returned invalid key length")
        })?;
        encoded_key = BASE64URL.encode(&key);
        self.key = Some(wrapped);
      }

      EncryptionKeyKind::Barbican => {
        path = None;
        (certificate_path, certificate_key_path) = Default::default();
        let secret = match &inline {
          Some(credential) => ProviderCredential::Inline(
            credential
              .token
              .clone()
              .context(
                "Barbican kind requires 'credential' (the application credential secret) or 'token_path'",
              )
              .status_code(StatusCode::BAD_REQUEST)?,
          ),
          None => ProviderCredential::File(
            token_path
              .clone()
              .context(
                "Barbican kind requires 'credential' (the application credential secret) or 'token_path' (secret file on the Core host)",
              )
              .status_code(StatusCode::BAD_REQUEST)?,
          ),
        };
        let barbican =
          crate::clients::barbican::Barbican::with_credential(
            endpoint.clone(),
            auth_endpoint.clone(),
            kms_id.clone(),
            secret,
          )
          .status_code(StatusCode::BAD_REQUEST)?;
        // Store the (generated or provided) key as a Key Manager
        // secret, keeping only its ref on the row. Also proves the
        // config / credentials work before the key is created.
        let secret_ref = barbican
          .store_secret(&self.name, &encoded_key)
          .await
          .context("Failed to store key in Barbican")?;
        self.key = Some(secret_ref);
      }

      EncryptionKeyKind::Vault => {
        // kms_id doubles as the optional AppRole role id.
        (
          auth_endpoint,
          key_id,
          certificate_path,
          certificate_key_path,
        ) = Default::default();
        let location = path
          .take()
          .context(
            "Vault kind requires 'path' (KV v2 location, `mount/sub/path`)",
          )
          .status_code(StatusCode::BAD_REQUEST)?;
        let token = match &inline {
          Some(credential) => ProviderCredential::Inline(
            credential
              .token
              .clone()
              .context(
                "Vault kind requires 'credential' (the Vault token) or 'token_path'",
              )
              .status_code(StatusCode::BAD_REQUEST)?,
          ),
          None => ProviderCredential::File(
            token_path
              .clone()
              .context(
                "Vault kind requires 'credential' (the Vault token) or 'token_path' (token file on the Core host)",
              )
              .status_code(StatusCode::BAD_REQUEST)?,
          ),
        };
        let vault = crate::clients::vault::Vault::new(
          endpoint
            .as_deref()
            .context("Vault kind requires 'endpoint'")
            .status_code(StatusCode::BAD_REQUEST)?,
          &location,
          token,
          kms_id.clone(),
        )
        .status_code(StatusCode::BAD_REQUEST)?;
        // Store the (generated or provided) key as a KV secret,
        // keeping only its location on the row. Also proves the
        // config / credentials work before the key is created.
        match vault
          .fetch_key()
          .await
          .context("Failed to read Vault key location")?
        {
          Some(existing) => {
            // An existing key secret at the location is the
            // source of truth, mirroring Disk key files.
            let existing_encoded = existing.trim().to_string();
            let existing_key =
              base64url_to_array::<32>(existing_encoded.as_bytes())?;
            if provided_key.is_some() && existing_key != key {
              return Err(
                anyhow!(
                  "Vault already holds a key at path that does not match the provided key"
                )
                .status_code(StatusCode::BAD_REQUEST),
              );
            }
            (key, encoded_key) = (existing_key, existing_encoded);
          }
          None => {
            vault
              .store_key(&encoded_key)
              .await
              .context("Failed to store key in Vault")?;
          }
        }
        self.key = Some(vault.kv_location());
      }

      EncryptionKeyKind::Disk => {
        (
          endpoint,
          auth_endpoint,
          kms_id,
          key_id,
          token_path,
          certificate_path,
          certificate_key_path,
        ) = Default::default();
        let path = path
          .as_deref()
          .context("Disk kind requires 'path' to a key file on the Core host")
          .status_code(StatusCode::BAD_REQUEST)?;
        match tokio::fs::read_to_string(path).await {
          Ok(contents) => {
            // An existing key file is the source of truth.
            let file_encoded = contents.trim().to_string();
            let file_key =
              base64url_to_array::<32>(contents.trim().as_bytes())?;
            if provided_key.is_some() && file_key != key {
              return Err(
                anyhow!(
                  "Key file at path already exists and does not match the provided key"
                )
                .status_code(StatusCode::BAD_REQUEST),
              );
            }
            (key, encoded_key) = (file_key, file_encoded);
          }
          Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_key_file(path, &encoded_key).await?;
          }
          Err(e) => {
            return Err(
              mogh_error::anyhow::Error::from(e)
                .context("Failed to read key file at path")
                .into(),
            );
          }
        }
      }
    }
    let verification: [u8; 32] = rand::random();
    let mogh_encryption::EncryptedData {
      data: verification_encrypted,
      nonce: verification_nonce,
    } = xchacha20poly1305::EncryptionProvider::default().encrypt(
      &verification,
      key,
      &(),
    )?;
    // The id is generated up front so the inline credential can
    // be encrypted (with the id as associated data) and inserted
    // atomically with the key row.
    let id = new_id();
    let credential = match (&inline, &bootstrap) {
      (Some(inline), Some(bootstrap)) => {
        let payload = serde_json::to_vec(inline)
          .context("Failed to serialize encryption key credential")?;
        Some(
          encrypt_data(
            &bootstrap.id.0,
            &payload,
            &EncryptionKeyId::from_u128(id.as_u128()).0,
          )
          .await
          .map_err(|e| {
            e.error.context(
              "Failed to encrypt the credential under the bootstrap key (is it initialized?)",
            )
          })?,
        )
      }
      _ => None,
    };
    let mut encryption_key =
      query::encryption_key::create_encryption_key(
        CreateEncryptionKeyQuery {
          id,
          name: self.name,
          kind: self.kind,
          key: self.key,
          path,
          endpoint,
          auth_endpoint,
          kms_id,
          key_id,
          token_path,
          certificate_path,
          certificate_key_path,
          credential_encryption_key: bootstrap
            .as_ref()
            .map(|b| crate::db::sql::id_uuid(&b.id))
            .transpose()?,
          credential,
          verification: BASE64URL.encode(&verification),
          verification_encrypted,
          verification_nonce,
          default: self.default,
        },
      )
      .await?;
    // Insert the key into the in memory map for immediate usage.
    encryption_keys().insert(encryption_key.id.0.clone(), key);
    // This response always includes the encoded key,
    // if in memory key then this is only time it is made available to user.
    encryption_key.key = Some(encoded_key);
    Ok(encryption_key)
  }
}

/// Write a fresh Disk key file, readable only by the Core process user.
async fn write_key_file(
  path: &str,
  encoded_key: &str,
) -> mogh_error::Result<()> {
  use tokio::io::AsyncWriteExt as _;
  let mut options = tokio::fs::OpenOptions::new();
  options.write(true).create_new(true);
  #[cfg(unix)]
  options.mode(0o600);
  let mut file = options
    .open(path)
    .await
    .context("Failed to create key file at path")?;
  file
    .write_all(encoded_key.as_bytes())
    .await
    .context("Failed to write key file at path")?;
  Ok(())
}

//

impl Resolve<WriteArgs> for UpdateEncryptionKey {
  async fn resolve(
    mut self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let encryption_key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    if self.default == Some(true) && encryption_key.archived.is_some()
    {
      return Err(
        anyhow!("An archived key cannot be made the default")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let remote_field = self.endpoint.is_some()
      || self.auth_endpoint.is_some()
      || self.token_path.is_some();
    let certificate_field = self.certificate_path.is_some()
      || self.certificate_key_path.is_some();
    if self.path.is_some()
      && !matches!(encryption_key.kind, EncryptionKeyKind::Disk)
    {
      return Err(
        anyhow!("'path' can only be updated on 'Disk' kind keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if remote_field
      && !matches!(
        encryption_key.kind,
        EncryptionKeyKind::OvhKms
          | EncryptionKeyKind::Barbican
          | EncryptionKeyKind::Vault
      )
    {
      return Err(
        anyhow!(
          "'endpoint' / 'auth_endpoint' / 'token_path' can only be updated on remote KMS kind keys"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if certificate_field
      && !matches!(encryption_key.kind, EncryptionKeyKind::OvhKms)
    {
      return Err(
        anyhow!(
          "'certificate_path' / 'certificate_key_path' can only be updated on 'OvhKms' kind keys"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    let inline = inline_credential(
      self.credential.take(),
      self.certificate.take(),
      self.certificate_key.take(),
    )?;
    let bootstrap_id = self.credential_encryption_key.take();
    let credential = if let Some(mut inline) = inline {
      validate_inline_credential(
        encryption_key.kind,
        &inline,
        self.token_path.is_some() || certificate_field,
      )?;
      // OvhKms stores token and certificate as one blob: a
      // partial update merges with the stored parts, so supplying
      // a fresh token does not wipe the stored certificate.
      if matches!(encryption_key.kind, EncryptionKeyKind::OvhKms)
        && encryption_key.credential_set
        && (inline.token.is_none() || inline.certificate.is_none())
        && let Some(stored) =
          crate::encryption::resolve_key_credential(&encryption_key)
            .await?
      {
        inline.token = inline.token.or(stored.token);
        inline.certificate =
          inline.certificate.or(stored.certificate);
      }
      let bootstrap_id = bootstrap_id
        .or_else(|| encryption_key.credential_encryption_key.clone())
        .context(
          "Storing an inline credential requires 'credential_encryption_key': \
          the local 'Disk' or 'Memory' kind key to encrypt the credential under",
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      let bootstrap =
        query::encryption_key::get_encryption_key(&bootstrap_id.0)
          .await?;
      ensure_bootstrap_kind(&bootstrap)?;
      let payload = serde_json::to_vec(&inline)
        .context("Failed to serialize encryption key credential")?;
      let encrypted = encrypt_data(
        &bootstrap.id.0,
        &payload,
        &encryption_key.id.0,
      )
      .await
      .map_err(|e| {
        e.error.context(
          "Failed to encrypt the credential under the bootstrap key (is it initialized?)",
        )
      })?;
      UpdateKeyCredential::Inline(bootstrap.id, encrypted)
    } else if (self.token_path.is_some() || certificate_field)
      && encryption_key.credential_set
    {
      // Providing credential file paths switches the key off
      // (and clears) its stored inline credential — otherwise the
      // stored credential would silently keep winning.
      UpdateKeyCredential::Clear
    } else {
      if bootstrap_id.is_some() {
        return Err(
          anyhow!(
            "'credential_encryption_key' only applies alongside an inline \
            'credential' / 'certificate'; use UpdateEncryptionKeyCredentialKey \
            to move a stored credential to another bootstrap key"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      UpdateKeyCredential::Keep
    };
    query::encryption_key::update_encryption_key(self, credential)
      .await
  }
}

//

impl Resolve<WriteArgs> for UpdateEncryptionKeyCredentialKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let encryption_key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    let Some(data) =
      query::encryption_key::get_encryption_key_credential(
        &encryption_key.id,
      )
      .await?
    else {
      // Nothing stored to move: credential-file keys no-op.
      return Ok(encryption_key);
    };
    let bootstrap = query::encryption_key::get_encryption_key(
      &self.credential_encryption_key.0,
    )
    .await?;
    ensure_bootstrap_kind(&bootstrap)?;
    let current =
      encryption_key.credential_encryption_key.as_ref().context(
        "Encryption key has a credential but no bootstrap key",
      )?;

    // Re encrypt the envelope key with the new master key.
    let data = crate::encryption::rotate_encryption_key(
      &current.0,
      data,
      &encryption_key.id.0,
      &bootstrap.id.0,
    )
    .await?;

    query::encryption_key::update_encryption_key_credential(
      &encryption_key.id,
      &bootstrap.id,
      data,
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for InitializeEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    let encryption_key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;

    if encryption_key.archived.is_some() {
      return Err(
        anyhow!("Encryption key is archived. Restore it before use.")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // For remote KMS kinds this is a manual override: the backed
    // up key from the create response can be submitted when the
    // KMS is unreachable or gone.
    if !encryption_key.kind.tracks_initialization() {
      return Err(
        anyhow!("Key kind does not support initialization")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // Get the decoded master key
    let key = base64url_to_array::<32>(self.key.as_bytes())?;

    // Test verification decrypt
    crate::encryption::verify_master_key(
      &encryption_key.verification,
      encryption_key.verification_encrypted,
      encryption_key.verification_nonce,
      key,
    )
    .status_code(StatusCode::BAD_REQUEST)?;

    // After verified, insert the key for active use.
    encryption_keys().insert(encryption_key.id.0, key);

    info!(
      "Encryption key '{}' (kind: {}) has been initialized",
      encryption_key.name, encryption_key.kind
    );

    Ok(InitializeEncryptionKeyResponse {})
  }
}

//

impl Resolve<WriteArgs> for UninitializeEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    Ok(UninitializeEncryptionKeyResponse {
      removed: encryption_keys().remove(&self.id.0),
    })
  }
}

//

impl Resolve<WriteArgs> for RotateEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    if self.from.0 == self.to.0 {
      return Err(
        anyhow!("Cannot rotate a key onto itself")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Both keys must be usable before touching any rows.
    encryption_keys().get_or_insert(&self.from.0).await?;
    encryption_keys().get_or_insert(&self.to.0).await?;

    // Inline credentials of remote keys bootstrapped by `from`
    // can only move onto another local bootstrap key; check
    // before any rows move.
    let dependent_keys =
      query::encryption_key::list_encryption_keys_by_credential_key(
        &self.from,
      )
      .await?;
    if !dependent_keys.is_empty() {
      let to_key =
        query::encryption_key::get_encryption_key(&self.to.0).await?;
      ensure_bootstrap_kind(&to_key).map_err(|e| {
        e.error.context(format!(
          "Key '{}' bootstraps the credentials of {} remote encryption key(s)",
          self.from.0,
          dependent_keys.len()
        ))
      })?;
    }

    // Envelope-rotate every row holding data under the old key.
    // A failure part way leaves already-moved rows on the new key;
    // re-running the rotation moves the remainder.
    let mut nodes = 0u32;
    for node in
      query::encryption_key::list_node_records_by_encryption_key(
        &self.from,
      )
      .await?
    {
      let Some(data) = node.data else { continue };
      let data = crate::encryption::rotate_encryption_key(
        &self.from.0,
        data,
        &node.id.0,
        &self.to.0,
      )
      .await?;
      query::node::update_node_data(node.id, self.to.clone(), data)
        .await?;
      nodes += 1;
    }

    let mut secrets = 0u32;
    for secret in
      query::encryption_key::list_secret_records_by_encryption_key(
        &self.from,
      )
      .await?
    {
      let Some(data) = secret.data else { continue };
      let data = crate::encryption::rotate_encryption_key(
        &self.from.0,
        data,
        &secret.id.0,
        &self.to.0,
      )
      .await?;
      query::secret::update_secret_data(
        secret.id,
        self.to.clone(),
        data,
      )
      .await?;
      secrets += 1;
    }

    let mut checkpoints = 0u32;
    for checkpoint in
      query::encryption_key::list_checkpoint_records_by_encryption_key(
        &self.from,
      )
      .await?
    {
      let data = crate::encryption::rotate_encryption_key(
        &self.from.0,
        checkpoint.data,
        checkpoint.target.associated_data(),
        &self.to.0,
      )
      .await?;
      query::checkpoint::update_checkpoint_data(
        checkpoint.id,
        self.to.clone(),
        data,
      )
      .await?;
      checkpoints += 1;
    }

    let mut secret_providers = 0u32;
    for provider in
      query::encryption_key::list_secret_providers_by_encryption_key(
        &self.from,
      )
      .await?
    {
      let Some(data) =
        query::secret_provider::get_secret_provider_credential(
          &provider.id,
        )
        .await?
      else {
        continue;
      };
      let data = crate::encryption::rotate_encryption_key(
        &self.from.0,
        data,
        &provider.id.0,
        &self.to.0,
      )
      .await?;
      query::secret_provider::update_secret_provider_credential(
        &provider.id,
        &self.to,
        data,
      )
      .await?;
      secret_providers += 1;
    }

    let mut moved_encryption_keys = 0u32;
    for dependent in dependent_keys {
      let Some(data) =
        query::encryption_key::get_encryption_key_credential(
          &dependent.id,
        )
        .await?
      else {
        continue;
      };
      let data = crate::encryption::rotate_encryption_key(
        &self.from.0,
        data,
        &dependent.id.0,
        &self.to.0,
      )
      .await?;
      query::encryption_key::update_encryption_key_credential(
        &dependent.id,
        &self.to,
        data,
      )
      .await?;
      moved_encryption_keys += 1;
    }

    let mut moved_filesystem_providers = 0u32;
    for provider in
      query::filesystem_provider::list_filesystem_providers_by_encryption_key(
        &self.from,
      )
      .await?
    {
      let Some(data) =
        query::filesystem_provider::get_filesystem_provider_credential(
          &provider.id,
        )
        .await?
      else {
        continue;
      };
      let data = crate::encryption::rotate_encryption_key(
        &self.from.0,
        data,
        &provider.id.0,
        &self.to.0,
      )
      .await?;
      query::filesystem_provider::update_filesystem_provider_credential(
        &provider.id,
        &self.to,
        data,
      )
      .await?;
      moved_filesystem_providers += 1;
    }

    // Re-point rows that reference the key without holding data:
    // filesystem default keys and empty nodes / secrets /
    // provider credentials.
    let (
      filesystems,
      nodes_repointed,
      secrets_repointed,
      providers_repointed,
      fs_providers_repointed,
    ) = query::encryption_key::repoint_encryption_key(
      &self.from, &self.to,
    )
    .await?;

    Ok(RotateEncryptionKeyResponse {
      filesystems: filesystems as u32,
      nodes: nodes + nodes_repointed as u32,
      secrets: secrets + secrets_repointed as u32,
      checkpoints,
      secret_providers: secret_providers + providers_repointed as u32,
      filesystem_providers: moved_filesystem_providers
        + fs_providers_repointed as u32,
      encryption_keys: moved_encryption_keys,
    })
  }
}

//

impl Resolve<WriteArgs> for DeleteEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    ensure_not_in_use(&self.id).await?;
    let deleted =
      query::encryption_key::delete_encryption_key(self.id.0).await?;
    // Drop any cached key material along with the archive / purge.
    encryption_keys().remove(&deleted.id.0);
    Ok(convert_encryption_key(deleted))
  }
}

/// An active encryption key can only be archived while nothing
/// references it (an archived key guards no data, so it can be
/// skipped on startup). Purging an archived key needs no check
/// here: the database restricts the delete while referenced.
async fn ensure_not_in_use(
  id: &cicada_client::entities::encryption_key::EncryptionKeyId,
) -> mogh_error::Result<()> {
  let encryption_key =
    query::encryption_key::get_encryption_key(&id.0).await?;
  if encryption_key.archived.is_none()
    && query::encryption_key::encryption_key_in_use(id).await?
  {
    return Err(
      anyhow!(
        "Encryption key '{}' is still in use. Move everything off of it before archiving.",
        encryption_key.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

//

impl Resolve<WriteArgs> for BatchDeleteEncryptionKeys {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    for id in &self.ids {
      ensure_not_in_use(id).await?;
    }
    let deleted =
      query::encryption_key::batch_delete_encryption_keys(self.ids)
        .await?
        .into_iter()
        .map(|key| {
          // Drop any cached key material along with the archive / purge.
          encryption_keys().remove(&key.id.0);
          convert_encryption_key(key)
        })
        .collect();
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let restored =
      query::encryption_key::restore_encryption_key(self.id).await?;
    // Nothing references a restored key yet, so no use would
    // trigger the lazy load; initialize it right away instead
    // (Memory kinds can't be). Failure does not block the
    // restore: the key retries on first use, or can be manually
    // initialized with the backed up key.
    if !matches!(restored.kind, EncryptionKeyKind::Memory)
      && let Err(e) =
        encryption_keys().get_or_insert(&restored.id.0).await
    {
      warn!(
        "Failed to initialize restored encryption key '{}' (kind: {}) | {:#}",
        restored.name, restored.kind, e.error
      );
    }
    Ok(convert_encryption_key(restored))
  }
}
