use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    encryption_key::{EncryptionKeyKind, EncryptionKeyRecord},
    key_provider::{KeyProviderId, KeyProviderRecord},
  },
};
use mogh_encryption::{BASE64URL, xchacha20poly1305};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, trimmed},
  db::query::{self, encryption_key::CreateEncryptionKeyQuery},
  encryption::{
    base64url_to_array, convert_encryption_key, encryption_keys,
    key_provider::{
      ensure_bootstrap_kind, resolve_provider_credential,
    },
  },
};

/// The active key provider a remote key of `kind` is created on
/// (or moved to): it must exist, be active, and be of the kind's
/// provider kind.
async fn key_provider_for_kind(
  kind: EncryptionKeyKind,
  provider: Option<KeyProviderId>,
) -> mogh_error::Result<Option<KeyProviderRecord>> {
  let Some(provider_kind) = kind.provider_kind() else {
    if provider.is_some() {
      return Err(
        anyhow!(
          "'provider' only applies to remote KMS kind keys (OvhKms / Barbican / Vault)"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    return Ok(None);
  };
  let id = provider
    .with_context(|| {
      format!(
        "{kind} kind requires 'provider': the {provider_kind} key provider holding the KMS connection and credential"
      )
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  let provider = query::key_provider::get_key_provider(&id.0).await?;
  if provider.archived.is_some() {
    return Err(
      anyhow!(
        "Key provider '{}' is archived. Restore it before use.",
        provider.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if provider.kind != provider_kind {
    return Err(
      anyhow!(
        "Key provider '{}' has kind '{}'; {kind} keys need a '{provider_kind}' kind provider",
        provider.name,
        provider.kind
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(Some(provider))
}

impl Resolve<WriteArgs> for CreateEncryptionKey {
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    // Parse or generate key
    let provided_key = trimmed(self.key.take());
    let (mut key, mut encoded_key) = if let Some(key) = &provided_key
    {
      (base64url_to_array::<32>(key.as_bytes())?, key.clone())
    } else {
      let key = rand::random::<[u8; 32]>();
      (key, BASE64URL.encode(&key))
    };

    let mut path = trimmed(self.path.take());
    let mut key_id = trimmed(self.key_id.take());
    let provider =
      key_provider_for_kind(self.kind, self.provider.take()).await?;
    if key_id.is_some()
      && !matches!(self.kind, EncryptionKeyKind::OvhKms)
    {
      return Err(
        anyhow!("'key_id' only applies to 'OvhKms' kind keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // Fix the stored data
    match self.kind {
      EncryptionKeyKind::Memory => {
        path = None;
      }

      EncryptionKeyKind::Database => {
        path = None;
        self.key = Some(encoded_key.clone());
      }

      EncryptionKeyKind::OvhKms => {
        path = None;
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
        let provider = provider.as_ref().context("unreachable")?;
        key_id = Some(
          key_id
            .context(
              "OvhKms kind requires 'key_id' (the service key id wrapping the master key)",
            )
            .status_code(StatusCode::BAD_REQUEST)?,
        );
        let credential =
          resolve_provider_credential(provider).await?;
        let okms = crate::clients::okms::Okms::from_provider(
          provider,
          key_id.clone(),
          credential,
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
        let provider = provider.as_ref().context("unreachable")?;
        let credential =
          resolve_provider_credential(provider).await?;
        let barbican =
          crate::clients::barbican::Barbican::from_key_provider(
            provider, credential,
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
        let provider = provider.as_ref().context("unreachable")?;
        let location = path
          .take()
          .context(
            "Vault kind requires 'path' (KV v2 location, `mount/sub/path`)",
          )
          .status_code(StatusCode::BAD_REQUEST)?;
        let credential =
          resolve_provider_credential(provider).await?;
        let vault = crate::clients::vault::Vault::from_key_provider(
          provider, &location, credential,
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
    let mut encryption_key =
      query::encryption_key::create_encryption_key(
        CreateEncryptionKeyQuery {
          name: self.name,
          kind: self.kind,
          key: self.key,
          path,
          provider: provider
            .as_ref()
            .map(|p| crate::db::sql::id_uuid(&p.id))
            .transpose()?,
          key_id,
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
    WriteArgs { client, .. }: &WriteArgs,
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
    self.path = trimmed(self.path);
    if self.path.is_some()
      && !matches!(encryption_key.kind, EncryptionKeyKind::Disk)
    {
      return Err(
        anyhow!("'path' can only be updated on 'Disk' kind keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if self.provider.is_some() {
      if !encryption_key.kind.is_remote() {
        return Err(
          anyhow!(
            "'provider' can only be updated on remote KMS kind keys (OvhKms / Barbican / Vault)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      // Vets existence, active status and the kind match.
      key_provider_for_kind(
        encryption_key.kind,
        self.provider.clone(),
      )
      .await?;
    }
    query::encryption_key::update_encryption_key(self).await
  }
}

//

impl Resolve<WriteArgs> for InitializeEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
    WriteArgs { client, .. }: &WriteArgs,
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
    WriteArgs { client, .. }: &WriteArgs,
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

    // Inline credentials of key providers bootstrapped by `from`
    // can only move onto another local bootstrap key; check
    // before any rows move.
    let dependent_providers =
      query::key_provider::list_key_providers_by_encryption_key(
        &self.from,
      )
      .await?;
    if !dependent_providers.is_empty() {
      let to_key =
        query::encryption_key::get_encryption_key(&self.to.0).await?;
      ensure_bootstrap_kind(&to_key).map_err(|e| {
        e.error.context(format!(
          "Key '{}' bootstraps the credentials of {} key provider(s)",
          self.from.0,
          dependent_providers.len()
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

    let mut moved_key_providers = 0u32;
    for provider in dependent_providers {
      let Some(data) =
        query::key_provider::get_key_provider_credential(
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
      query::key_provider::update_key_provider_credential(
        &provider.id,
        &self.to,
        data,
      )
      .await?;
      moved_key_providers += 1;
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
    // filesystem / environment default keys and empty nodes /
    // secrets / provider credentials.
    let repointed = query::encryption_key::repoint_encryption_key(
      &self.from, &self.to,
    )
    .await?;

    Ok(RotateEncryptionKeyResponse {
      filesystems: repointed.filesystems as u32,
      environments: repointed.environments as u32,
      nodes: nodes + repointed.nodes as u32,
      secrets: secrets + repointed.secrets as u32,
      checkpoints,
      secret_providers: secret_providers
        + repointed.secret_providers as u32,
      filesystem_providers: moved_filesystem_providers
        + repointed.filesystem_providers as u32,
      key_providers: moved_key_providers
        + repointed.key_providers as u32,
    })
  }
}

//

impl Resolve<WriteArgs> for DeleteEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
  let encryption_key: EncryptionKeyRecord =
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
    WriteArgs { client, .. }: &WriteArgs,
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
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // A remote key loads through its provider: restoring it while
    // the provider sits in the archive would only yield an
    // unloadable key.
    let key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    if let Some(provider) = &key.provider {
      let provider =
        query::key_provider::get_key_provider(&provider.0).await?;
      if provider.archived.is_some() {
        return Err(
          anyhow!(
            "Key provider '{}' is archived. Restore it before restoring the key.",
            provider.name
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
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
