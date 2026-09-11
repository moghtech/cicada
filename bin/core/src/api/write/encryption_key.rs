use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    encryption_key::{
      EncryptionKeyId, EncryptionKeyKind, EncryptionKeyRecord,
    },
    key_provider::{
      KeyProviderId, KeyProviderKind, KeyProviderRecord,
    },
  },
};
use mogh_encryption::{BASE64URL, Key, Zeroizing, aead};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, restore_all_in_tx, trimmed},
  db::query::{self, encryption_key::CreateEncryptionKeyQuery},
  encryption::{
    convert_encryption_key, encryption_keys, into_plain,
    key_provider::{
      active_key_provider, ensure_bootstrap_kind,
      resolve_provider_credential,
    },
  },
};

/// The active key provider an External key is created on: exactly
/// External keys carry one (400 otherwise), and it must exist and
/// be active. Its kind decides which KMS the key lives in.
async fn external_key_provider(
  kind: EncryptionKeyKind,
  provider: Option<KeyProviderId>,
) -> mogh_error::Result<Option<KeyProviderRecord>> {
  if !kind.is_external() {
    if provider.is_some() {
      return Err(
        anyhow!("'provider' only applies to External kind keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    return Ok(None);
  }
  let id = provider
    .context(
      "External kind requires 'provider': the key provider holding the KMS connection and credential the key lives on",
    )
    .status_code(StatusCode::BAD_REQUEST)?;
  active_key_provider(&id).await.map(Some)
}

/// An existing remote key is the source of truth, mirroring Disk
/// key files: decode it (400 when `what` does not hold a key) and
/// refuse a provided key that differs (400). Returns the key with
/// its encoding, as stored remotely.
fn adopt_existing_key(
  what: &str,
  existing: &str,
  provided: Option<&Key>,
) -> mogh_error::Result<(Key, Zeroizing<String>)> {
  let encoded = Zeroizing::new(existing.trim().to_string());
  let existing = Key::from_base64url(encoded.as_bytes())
    .with_context(|| {
      format!("{what} does not hold a base64url encoded key")
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  if provided.is_some_and(|provided| *provided != existing) {
    return Err(
      anyhow!(
        "{what} already holds a key that does not match the provided key"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok((existing, encoded))
}

/// The note stored next to a key held in a remote secret store.
fn key_note(name: &str) -> String {
  format!("Cicada encryption key '{name}'. Do not edit or delete.")
}

const PATH_REQUIRED_VAULT: &str = "Keys on a Vault provider require 'path' (KV v2 location, `mount/sub/path`)";
const PATH_REQUIRED_BITWARDEN: &str = "Keys on a Bitwarden provider require 'path' (the vault item to hold the key: its name, or `id:<uuid>` for an existing item)";
const KEY_ID_REQUIRED_OKMS: &str = "Keys on an OvhKms provider require 'key_id' (the service key id wrapping the master key)";
const NO_PROVIDED_KEY_OKMS: &str = "OvhKms keys are generated inside the KMS and cannot use a pre-existing key. \
  Create the key fresh and migrate existing data with key rotation.";

/// Put an External key on its provider's KMS: generate it there
/// (OvhKms), store the generated / provided key (Barbican, or a
/// Vault / Bitwarden location holding nothing
/// yet), or adopt the key an existing location already holds
/// (refusing a provided key that differs). Also proves the
/// provider's config and credential work before anything is
/// encrypted under the key. Returns the key to verify against
/// (adopted or KMS-generated keys replace the passed one), its
/// encoding, and the location kept in the row's `key` column.
async fn create_external_key(
  provider: &KeyProviderRecord,
  name: &str,
  path: Option<String>,
  key_id: Option<&str>,
  provided: bool,
  key: Key,
  encoded_key: Zeroizing<String>,
) -> mogh_error::Result<(Key, Zeroizing<String>, String)> {
  use KeyProviderKind::*;
  // The request is vetted before the provider's credential (and
  // the bootstrap key wrapping it) is touched.
  let location = match provider.kind {
    OvhKms => {
      if provided {
        return Err(
          anyhow!(NO_PROVIDED_KEY_OKMS)
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
      key_id
        .context(KEY_ID_REQUIRED_OKMS)
        .status_code(StatusCode::BAD_REQUEST)?;
      None
    }
    Barbican => None,
    Vault => Some(path.context(PATH_REQUIRED_VAULT)),
    Bitwarden => Some(path.context(PATH_REQUIRED_BITWARDEN)),
  }
  .transpose()
  .status_code(StatusCode::BAD_REQUEST)?;
  let credential = resolve_provider_credential(provider).await?;
  let adopt = |what: &str, existing: &str, key: &Key| {
    adopt_existing_key(what, existing, provided.then_some(key))
  };
  Ok(match provider.kind {
    OvhKms => {
      let okms = crate::clients::okms::Okms::from_provider(
        provider,
        key_id.map(String::from),
        credential,
      )
      .status_code(StatusCode::BAD_REQUEST)?;
      // Only the wrapped blob is stored on the row.
      let (kms_key, wrapped) = okms
        .generate_datakey(name)
        .await
        .context("Failed to generate data key with OVH KMS")?;
      let kms_key = Zeroizing::new(kms_key);
      let key = Key::from_slice(&kms_key)
        .context("OVH KMS returned invalid key length")?;
      let encoded_key = key.to_base64url();
      (key, encoded_key, wrapped)
    }
    Barbican => {
      let barbican =
        crate::clients::barbican::Barbican::from_key_provider(
          provider, credential,
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      let secret_ref = barbican
        .store_secret(name, &encoded_key)
        .await
        .context("Failed to store key in Barbican")?;
      (key, encoded_key, secret_ref)
    }
    Vault => {
      let location = location.context("unreachable")?;
      let vault = crate::clients::vault::Vault::from_key_provider(
        provider, &location, credential,
      )
      .status_code(StatusCode::BAD_REQUEST)?;
      let (key, encoded_key) = match vault
        .fetch_key()
        .await
        .context("Failed to read Vault key location")?
      {
        Some(existing) => {
          adopt("The Vault secret at path", &existing, &key)?
        }
        None => {
          vault
            .store_key(&encoded_key)
            .await
            .context("Failed to store key in Vault")?;
          (key, encoded_key)
        }
      };
      (key, encoded_key, vault.kv_location())
    }
    Bitwarden => {
      let location = location.context("unreachable")?;
      let bitwarden =
        crate::clients::bitwarden::Bitwarden::from_key_provider(
          provider, credential,
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      match bitwarden
        .find_item(&location)
        .await
        .context("Failed to look up the Bitwarden key item")?
      {
        Some(item) => {
          let material = item
            .key_material_or_err()
            .status_code(StatusCode::BAD_REQUEST)?;
          let (key, encoded_key) = adopt(
            &format!("Bitwarden item '{}'", item.name),
            material,
            &key,
          )?;
          (key, encoded_key, item.id.clone())
        }
        None => {
          let id = bitwarden
            .create_login_item(
              &location,
              &encoded_key,
              &key_note(name),
            )
            .await
            .context("Failed to create the Bitwarden key item")?;
          (key, encoded_key, id)
        }
      }
    }
  })
}

impl Resolve<WriteArgs> for CreateEncryptionKey {
  #[instrument(
    "CreateEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = self.name,
      kind = ?self.kind,
      path = self.path,
      provider = super::span::id(&self.provider),
      key_id = self.key_id,
      is_default = self.default,
      cipher = ?self.cipher,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    // Parse or generate key
    let provided_key = trimmed(self.key.take());
    let cipher = self.cipher.unwrap_or_default();
    let mut key = match &provided_key {
      Some(key) => Key::from_base64url(key.as_bytes())
        .status_code(StatusCode::BAD_REQUEST)?,
      None => Key::generate(),
    };
    let mut encoded_key = key.to_base64url();

    let mut path = trimmed(self.path.take());
    let key_id = trimmed(self.key_id.take());
    let provider =
      external_key_provider(self.kind, self.provider.take()).await?;
    if key_id.is_some()
      && provider.as_ref().map(|provider| provider.kind)
        != Some(KeyProviderKind::OvhKms)
    {
      return Err(
        anyhow!(
          "'key_id' only applies to External keys on an 'OvhKms' kind key provider"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // `path` names the key file (Disk) or the location on a KMS
    // that has one (Vault / Bitwarden); anywhere
    // else it would be silently dropped, which a client (Terraform
    // keeps it in state, replacing the key on a later edit) cannot
    // tell from it being honoured.
    let path_applies = match self.kind {
      EncryptionKeyKind::Disk => true,
      EncryptionKeyKind::External => matches!(
        provider.as_ref().map(|provider| provider.kind),
        Some(KeyProviderKind::Vault | KeyProviderKind::Bitwarden)
      ),
      EncryptionKeyKind::Memory | EncryptionKeyKind::Database => {
        false
      }
    };
    if path.is_some() && !path_applies {
      return Err(
        anyhow!(
          "'path' only applies to Disk keys and External keys on a Vault / Bitwarden provider"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // Fix the stored data
    match self.kind {
      EncryptionKeyKind::Memory => {}

      EncryptionKeyKind::Database => {
        self.key = Some(encoded_key.to_string());
      }

      EncryptionKeyKind::External => {
        let provider = provider.as_ref().context("unreachable")?;
        let location;
        (key, encoded_key, location) = create_external_key(
          provider,
          &self.name,
          path.take(),
          key_id.as_deref(),
          provided_key.is_some(),
          key,
          encoded_key,
        )
        .await?;
        self.key = Some(location);
      }

      EncryptionKeyKind::Disk => {
        let path = path
          .as_deref()
          .context("Disk kind requires 'path' to a key file on the Core host")
          .status_code(StatusCode::BAD_REQUEST)?;
        match tokio::fs::read_to_string(path).await {
          Ok(contents) => {
            // An existing key file is the source of truth.
            let contents = Zeroizing::new(contents);
            (key, encoded_key) = adopt_existing_key(
              "The key file at path",
              &contents,
              provided_key.is_some().then_some(&key),
            )?;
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
    } = aead::encrypt(
      &verification,
      &key,
      &(),
      crate::encryption::cipher_of(cipher),
    )?;
    let mut encryption_key =
      query::encryption_key::create_encryption_key(
        CreateEncryptionKeyQuery {
          name: self.name,
          kind: self.kind,
          cipher,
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
    encryption_keys().insert(
      encryption_key.id.0.clone(),
      key,
      cipher,
    );
    // This response always includes the encoded key,
    // if in memory key then this is only time it is made available to user.
    encryption_key.key = Some(into_plain(encoded_key));
    Ok(encryption_key)
  }
}

/// Whether the Disk key file at `path` holds the key's material.
/// It must parse, and the record's verification blob must decrypt
/// with it. The check [CreateEncryptionKey] runs against an
/// existing key file, reused when a key is pointed at another one.
async fn verify_key_file(
  path: &str,
  encryption_key: &EncryptionKeyRecord,
) -> mogh_error::Result<()> {
  let contents = Zeroizing::new(
    tokio::fs::read_to_string(path)
      .await
      .context("Failed to read key file at path")
      .status_code(StatusCode::BAD_REQUEST)?,
  );
  let key = Key::from_base64url(contents.trim().as_bytes())
    .status_code(StatusCode::BAD_REQUEST)?;
  crate::encryption::verify_master_key(
    &encryption_key.verification,
    encryption_key.verification_encrypted.clone(),
    encryption_key.verification_nonce.clone(),
    &key,
  )
  .context(
    "Key file at path does not hold this encryption key's material",
  )
  .status_code(StatusCode::BAD_REQUEST)?;
  Ok(())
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
  #[instrument(
    "UpdateEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = self.id.0,
      name = self.name,
      path = self.path,
      provider = super::span::id(&self.provider),
      is_default = self.default,
      cipher = ?self.cipher,
    )
  )]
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
    if let Some(path) = self.path.as_deref() {
      if !matches!(encryption_key.kind, EncryptionKeyKind::Disk) {
        return Err(
          anyhow!("'path' can only be updated on 'Disk' kind keys")
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
      // The loaded key keeps serving from memory, so a typo here
      // would only surface at the next restart (or
      // UninitializeEncryptionKey), as a key that no longer
      // loads and data that reads as uninitialized. Verify the
      // new file the way create verifies an existing one.
      verify_key_file(path, &encryption_key).await?;
    }
    if let Some(target) = &self.provider {
      let current = encryption_key
        .provider
        .as_ref()
        .filter(|_| encryption_key.kind.is_external())
        .context(
          "'provider' can only be updated on External kind keys",
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      // The stored location (`key`, `key_id`) only means something
      // on the same kind of KMS, so a key moves between providers
      // of its current provider's kind (the current one may be
      // archived along with an archived key: only its kind is
      // needed here). Re-sending the current provider is a no-op.
      let (current, target) = if target.0 == current.0 {
        (None, None)
      } else {
        tokio::try_join!(
          query::key_provider::get_key_provider(&current.0),
          active_key_provider(target)
        )
        .map(|(current, target)| (Some(current), Some(target)))?
      };
      if let (Some(current), Some(target)) = (current, target)
        && target.kind != current.kind
      {
        return Err(
          anyhow!(
            "Key provider '{}' has kind '{}'; the key lives on the '{}' kind provider '{}' and can only move to another '{}' provider",
            target.name,
            target.kind,
            current.kind,
            current.name,
            current.kind
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    let cipher = self.cipher;
    // The record carries the key material of Database kind keys:
    // only the create response (the one chance to back it up)
    // returns it, updates answer with the entity like reads do.
    let key =
      query::encryption_key::update_encryption_key(self).await?;
    // A loaded key follows the change at once: new data under it
    // uses the new cipher, existing data decrypts by its marker.
    if let Some(cipher) = cipher {
      encryption_keys().set_cipher(&key.id.0, cipher);
    }
    Ok(convert_encryption_key(key))
  }
}

//

impl Resolve<WriteArgs> for InitializeEncryptionKey {
  #[instrument(
    "InitializeEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = self.id.0,
    )
  )]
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

    // For External keys this is a manual override: the backed
    // up key from the create response can be submitted when the
    // KMS is unreachable or gone.
    if !encryption_key.kind.tracks_initialization() {
      return Err(
        anyhow!("Key kind does not support initialization")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // Get the decoded master key
    let key = Key::from_base64url(self.key.as_bytes())
      .status_code(StatusCode::BAD_REQUEST)?;

    // Test verification decrypt
    crate::encryption::verify_master_key(
      &encryption_key.verification,
      encryption_key.verification_encrypted,
      encryption_key.verification_nonce,
      &key,
    )
    .status_code(StatusCode::BAD_REQUEST)?;

    // After verified, insert the key for active use.
    encryption_keys().insert(
      encryption_key.id.0,
      key,
      encryption_key.cipher,
    );

    info!(
      "Encryption key '{}' (kind: {}) has been initialized",
      encryption_key.name, encryption_key.kind
    );

    Ok(InitializeEncryptionKeyResponse {})
  }
}

//

impl Resolve<WriteArgs> for UninitializeEncryptionKey {
  #[instrument(
    "UninitializeEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = self.id.0,
    )
  )]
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
  #[instrument(
    "RotateEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      from = self.from.0,
      to = self.to.0,
    )
  )]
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

    // Envelope-rotate every row holding data under the old key
    // (the domain driver continues past per-row failures and
    // errors with the remainder — re-running moves the rest).
    let moved = crate::encryption::rotate_key_contents(
      &self.from,
      &self.to,
      dependent_providers,
    )
    .await?;

    // Re-point rows that reference the key without holding data:
    // filesystem / environment default keys and empty nodes /
    // secrets / provider credentials. Only after every envelope
    // moved, so a partial rotation keeps the references (and the
    // re-run) on the old key.
    let repointed = query::encryption_key::repoint_encryption_key(
      &self.from, &self.to,
    )
    .await?;

    Ok(RotateEncryptionKeyResponse {
      filesystems: repointed.filesystems as u32,
      environments: repointed.environments as u32,
      nodes: moved.nodes + repointed.nodes as u32,
      secrets: moved.secrets + repointed.secrets as u32,
      checkpoints: moved.checkpoints,
      secret_providers: moved.secret_providers
        + repointed.secret_providers as u32,
      filesystem_providers: moved.filesystem_providers
        + repointed.filesystem_providers as u32,
      key_providers: moved.key_providers
        + repointed.key_providers as u32,
    })
  }
}

//

/// An active encryption key can only be archived while nothing
/// references it (an archived key guards no data, so it can be
/// skipped on startup). The check and the archive share one
/// transaction with the key row locked, so a write pinning the key
/// cannot slip between them — see
/// [query::encryption_key::batch_delete_encryption_keys_checked].
/// Purging an archived key needs no check, the database restricts
/// the delete while referenced.
impl Resolve<WriteArgs> for DeleteEncryptionKey {
  #[instrument(
    "DeleteEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let deleted =
      query::encryption_key::batch_delete_encryption_keys_checked(
        vec![self.id],
      )
      .await?
      .pop()
      .context("No EncryptionKey matching given ID")
      .status_code(StatusCode::NOT_FOUND)?;
    // Drop any cached key material along with the archive / purge.
    encryption_keys().remove(&deleted.id.0);
    Ok(convert_encryption_key(deleted))
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteEncryptionKeys {
  #[instrument(
    "BatchDeleteEncryptionKeys",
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
      query::encryption_key::batch_delete_encryption_keys_checked(
        self.ids,
      )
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
  #[instrument(
    "RestoreEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    ensure_key_provider_active(&self.id).await?;
    let restored =
      query::encryption_key::restore_encryption_key(self.id).await?;
    initialize_restored_key(&restored).await;
    Ok(convert_encryption_key(restored))
  }
}

/// The provider-must-be-active rule of [RestoreEncryptionKey]: a
/// remote key loads through its provider, so restoring it while
/// the provider sits in the archive would only yield an
/// unloadable key. Shared with the batch restore.
async fn ensure_key_provider_active(
  id: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  let key = query::encryption_key::get_encryption_key(&id.0).await?;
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
  Ok(())
}

/// The best-effort initialization of a restored key, once the
/// restore committed. Nothing references a restored key yet, so
/// no use would trigger the lazy load; initialize it right away
/// instead (Memory kinds can't be). Failure does not block the
/// restore: the key retries on first use, or can be manually
/// initialized with the backed up key.
async fn initialize_restored_key(restored: &EncryptionKeyRecord) {
  if !matches!(restored.kind, EncryptionKeyKind::Memory)
    && let Err(e) =
      encryption_keys().get_or_insert(&restored.id.0).await
  {
    warn!(
      "Failed to initialize restored encryption key '{}' (kind: {}) | {:#}",
      restored.name, restored.kind, e.error
    );
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreEncryptionKeys {
  #[instrument(
    "BatchRestoreEncryptionKeys",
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
      Box::pin(async move {
        ensure_key_provider_active(&id).await?;
        query::encryption_key::restore_encryption_key_on(tx, id).await
      })
    })
    .await?;
    // Initialization only once the batch committed: a key
    // initialized for a restore that then rolls back would sit
    // loaded for an archived row.
    for key in &restored {
      initialize_restored_key(key).await;
    }
    Ok(restored.into_iter().map(convert_encryption_key).collect())
  }
}
