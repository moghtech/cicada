use std::sync::OnceLock;

use cicada_client::entities::{
  EncryptedData, InterpolationMode,
  checkpoint::{CheckpointEntity, CheckpointRecord},
  encryption_key::{
    EncryptionKeyEntity, EncryptionKeyId, EncryptionKeyKind,
    EncryptionKeyRecord,
  },
  environment::EnvironmentId,
  node::{NodeEntity, NodeRecord},
  secret::{SecretEntity, SecretRecord},
};
use dashmap::DashMap;
use futures_util::{StreamExt as _, stream::FuturesOrdered};
use mogh_encryption::{
  AssociatedData, BASE64URL, EnvelopeEncryptedData, xchacha20poly1305,
};
use mogh_error::anyhow::{Context as _, anyhow};

use crate::clients::KeyCredential;
use crate::db::{query, sql::Page};

/// Convert an [EncryptionKeyRecord] to the non-sensitive
/// [EncryptionKeyEntity], with `initialized` status from the
/// loaded key map.
pub fn convert_encryption_key(
  key: EncryptionKeyRecord,
) -> EncryptionKeyEntity {
  // Remote KMS kinds load themselves on first use, so
  // uninitialized means not-yet-loaded rather than unusable.
  let initialized = if key.kind.tracks_initialization() {
    encryption_keys().contains(&key.id.0)
  } else {
    true
  };
  EncryptionKeyEntity {
    id: key.id,
    name: key.name,
    kind: key.kind,
    path: key.path,
    endpoint: key.endpoint,
    auth_endpoint: key.auth_endpoint,
    kms_id: key.kms_id,
    key_id: key.key_id,
    token_path: key.token_path,
    certificate_path: key.certificate_path,
    certificate_key_path: key.certificate_key_path,
    credential_set: key.credential_set,
    credential_encryption_key: key.credential_encryption_key,
    default: key.default,
    archived: key.archived,
    created_at: key.created_at,
    updated_at: key.updated_at,
    initialized: Some(initialized),
  }
}

/// The uninitialized-key message. [decrypt_data] matches it to
/// distinguish a key awaiting initialization (its data reads as
/// absent, as before every initialization) from a failed remote
/// key load, which is an error.
pub const KEY_NOT_INITIALIZED: &str =
  "Encryption key not initialized";

/// Resolve a remote key's inline credential: fetch the envelope,
/// load the bootstrap key, decrypt and parse. None when the key
/// uses credential files on the Core host.
///
/// Returns an explicitly boxed `Send` future to break the
/// `get_or_insert` -> `resolve_key_credential` -> `get_or_insert`
/// future cycle (both its size and its auto-trait computation).
/// The hierarchy is two levels by construction: bootstrap keys
/// are local kinds, which never resolve a credential themselves.
pub fn resolve_key_credential<'a>(
  record: &'a EncryptionKeyRecord,
) -> std::pin::Pin<
  Box<
    dyn Future<Output = mogh_error::Result<Option<KeyCredential>>>
      + Send
      + 'a,
  >,
> {
  Box::pin(async move {
    if !record.credential_set {
      return Ok(None);
    }
    let bootstrap =
      record.credential_encryption_key.as_ref().context(
        "Encryption key has an inline credential but no bootstrap key",
      )?;
    let data = query::encryption_key::get_encryption_key_credential(
      &record.id,
    )
    .await?
    .context(
      "Encryption key inline credential missing from database",
    )?;
    let master = encryption_keys()
      .get_or_insert(&bootstrap.0)
      .await
      .map_err(|e| {
        e.error.context(
          "Failed to load the bootstrap key holding the KMS credential",
        )
      })?;
    let data = EnvelopeEncryptedData {
      key: mogh_encryption::EncryptedData {
        data: data.key,
        nonce: data.key_nonce,
      },
      data: mogh_encryption::EncryptedData {
        data: data.data,
        nonce: data.data_nonce,
      },
    };
    let bytes = xchacha20poly1305::envelope_decrypt(
      &data,
      master,
      &record.id.0,
    )
    .context("Failed to decrypt encryption key credential")?;
    serde_json::from_slice(&bytes)
      .context("Invalid encryption key credential payload")
      .map(Some)
      .map_err(Into::into)
  })
}

#[derive(Default)]
pub struct EncryptionKeys(DashMap<String, Option<[u8; 32]>>);

impl EncryptionKeys {
  pub async fn get_or_insert(
    &self,
    id: &str,
  ) -> mogh_error::Result<[u8; 32]> {
    if let Some(master_key) = self.0.get(id) {
      // Early exit without db query if already known
      // such query wouldn't be able to get the key.
      let value = master_key.value().context(KEY_NOT_INITIALIZED)?;
      return Ok(value);
    }

    let encryption_key =
      query::encryption_key::get_encryption_key(id)
        .await
        .map_err(|e| e.error)?;

    // Nothing should reference an archived key, but never load
    // one defensively; restore it to bring it back into use.
    if encryption_key.archived.is_some() {
      return Err(anyhow!("Encryption key is archived").into());
    }

    // Each kind fetches its master key bytes; verification,
    // insertion and logging share one tail below.
    let key: [u8; 32] = match encryption_key.kind {
      EncryptionKeyKind::Memory => {
        // Insert None on the map if key is known to be in memory.
        // It needs to be initialized via API call after every app startup.
        self.0.insert(id.to_string(), None);
        return Err(anyhow!(KEY_NOT_INITIALIZED).into());
      }
      EncryptionKeyKind::Disk => {
        let path = encryption_key
          .path
          .as_deref()
          .context("Disk encryption key missing key file path")?;
        let contents = tokio::fs::read_to_string(path)
          .await
          .context("Failed to read Disk encryption key file")?;
        base64url_to_array(contents.trim().as_bytes())?
      }
      EncryptionKeyKind::Database => {
        let key = encryption_key
          .key
          .as_deref()
          .context("Database encryption key missing stored key")?;
        base64url_to_array(key.as_bytes())?
      }
      EncryptionKeyKind::OvhKms => {
        let credential =
          resolve_key_credential(&encryption_key).await?;
        let okms = crate::clients::okms::Okms::from_record(
          &encryption_key,
          credential,
        )?;
        let wrapped = encryption_key
          .key
          .as_deref()
          .context("OvhKms encryption key missing wrapped key")?;
        let key = okms
          .decrypt_datakey(wrapped)
          .await
          .context("Failed to unwrap OvhKms encryption key")?;
        key.try_into().map_err(|_| {
          anyhow!("OVH KMS returned invalid master key length")
        })?
      }
      EncryptionKeyKind::Barbican => {
        let credential =
          resolve_key_credential(&encryption_key).await?;
        let barbican =
          crate::clients::barbican::Barbican::from_record(
            &encryption_key,
            credential,
          )?;
        let secret_ref = encryption_key.key.as_deref().context(
          "Barbican encryption key missing stored secret ref",
        )?;
        let contents = barbican
          .fetch_secret(secret_ref)
          .await
          .context("Failed to fetch Barbican encryption key")?;
        base64url_to_array(contents.trim().as_bytes())?
      }
      EncryptionKeyKind::Vault => {
        let credential =
          resolve_key_credential(&encryption_key).await?;
        let vault =
          crate::clients::vault::Vault::from_encryption_key(
            &encryption_key,
            credential,
          )?;
        let contents = vault
          .fetch_key()
          .await
          .context("Failed to fetch Vault encryption key")?
          .context(
            "Vault holds no key secret at the stored KV location",
          )?;
        base64url_to_array(contents.trim().as_bytes())?
      }
    };

    // The key material can change out from under the record (a
    // rewritten key file, a replaced remote secret), so verify
    // before using the key to encrypt anything.
    verify_master_key(
      &encryption_key.verification,
      encryption_key.verification_encrypted,
      encryption_key.verification_nonce,
      key,
    )
    .with_context(|| {
      format!(
        "{} encryption key failed verification",
        encryption_key.kind
      )
    })?;

    self.0.insert(id.to_string(), Some(key));

    info!(
      "Encryption key '{}' (kind: {}) has been initialized",
      encryption_key.name, encryption_key.kind
    );

    Ok(key)
  }

  pub fn contains(&self, encryption_key_id: &str) -> bool {
    // The key must exist in map and be non null
    self
      .0
      .get(encryption_key_id)
      .map(|e| e.value().is_some())
      .unwrap_or_default()
  }

  pub fn insert(&self, id: String, key: [u8; 32]) {
    self.0.insert(id, Some(key));
  }

  /// Returns true if key exists
  pub fn remove(&self, id: &str) -> bool {
    self.0.remove(id).is_some()
  }
}

pub fn encryption_keys() -> &'static EncryptionKeys {
  static ENCRYPTION_KEYS: OnceLock<EncryptionKeys> = OnceLock::new();
  ENCRYPTION_KEYS.get_or_init(Default::default)
}

/// Loads every self-loading encryption key (all kinds except
/// Memory), so keys are ready up front and failures (unreachable
/// KMS, bad key file) surface in the startup logs rather than on
/// first use. Failures do not block startup, and failed keys
/// retry on first use.
pub async fn initialize_encryption_keys() {
  let keys = match query::encryption_key::list_all_encryption_keys(
    &[],
    Page::ALL,
  )
  .await
  {
    Ok(keys) => keys,
    Err(e) => {
      warn!(
        "Failed to list encryption keys for startup initialization | {:#}",
        e.error
      );
      return;
    }
  };
  // Local kinds load first: remote kinds with an inline
  // credential decrypt it under a local bootstrap key. A remote
  // key bootstrapped by a Memory key stays unloadable (and warns)
  // until the Memory key is initialized; it retries on use.
  let (local, remote): (Vec<_>, Vec<_>) = keys
    .into_iter()
    .filter(|key| !matches!(key.kind, EncryptionKeyKind::Memory))
    .partition(|key| {
      matches!(
        key.kind,
        EncryptionKeyKind::Disk | EncryptionKeyKind::Database
      )
    });
  for keys in [local, remote] {
    let initialize = keys.into_iter().map(|key| async move {
      if let Err(e) = encryption_keys().get_or_insert(&key.id.0).await
      {
        warn!(
          "Failed to initialize encryption key '{}' (kind: {}) | {:#}",
          key.name, key.kind, e.error
        );
      }
    });
    futures_util::future::join_all(initialize).await;
  }
}

/// Verify candidate master key material by decrypting the stored
/// verification blob and comparing to the stored verification bytes.
pub fn verify_master_key(
  verification: &str,
  verification_encrypted: String,
  verification_nonce: String,
  key: [u8; 32],
) -> mogh_error::anyhow::Result<()> {
  let decrypted = xchacha20poly1305::decrypt(
    &mogh_encryption::EncryptedData {
      data: verification_encrypted,
      nonce: verification_nonce,
    },
    key,
    &(),
  )
  .context("Encryption key failed verification")?;
  if BASE64URL.encode(&decrypted) != verification {
    return Err(anyhow!("Encryption key failed verification"));
  }
  Ok(())
}

pub async fn encrypt_data<A: AssociatedData>(
  encryption_key_id: &str,
  data: &[u8],
  associated_data: &A,
) -> mogh_error::Result<EncryptedData> {
  let master_key =
    encryption_keys().get_or_insert(encryption_key_id).await?;
  let EnvelopeEncryptedData { key, data } =
    xchacha20poly1305::EncryptionProvider::default()
      .envelope_encrypt(data, master_key, associated_data)?;
  Ok(EncryptedData {
    key: key.data,
    key_nonce: key.nonce,
    data: data.data,
    data_nonce: data.nonce,
  })
}

/// If Err, the key failed to load or decryption failed.
/// If None, the encryption key awaits initialization.
pub async fn decrypt_data<A: AssociatedData, T: TryFrom<Vec<u8>>>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<Option<T>>
where
  T::Error: Send + Sync + std::error::Error + 'static,
{
  let master_key =
    match encryption_keys().get_or_insert(encryption_key_id).await {
      Ok(master_key) => master_key,
      // A key awaiting initialization (Memory kind, or a remote key
      // whose Memory bootstrap awaits initialization) reads as
      // absent data. Any other load failure (unreachable KMS, bad
      // key file) is a real error: silently empty data would look
      // like data loss.
      Err(e)
        if e
          .error
          .chain()
          .any(|cause| cause.to_string() == KEY_NOT_INITIALIZED) =>
      {
        return Ok(None);
      }
      Err(e) => {
        return Err(
          e.error.context("Failed to load encryption key").into(),
        );
      }
    };
  let data = EnvelopeEncryptedData {
    key: mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    data: mogh_encryption::EncryptedData {
      data: data.data,
      nonce: data.data_nonce,
    },
  };
  let data = xchacha20poly1305::envelope_decrypt(
    &data,
    master_key,
    associated_data,
  )?;
  let data = data
    .try_into()
    .context("Failed to convert data from bytes")?;
  Ok(Some(data))
}

/// Re-encrypts the envelope keys using new master. Does not re-encrypt the data itself, so its cheap.
pub async fn rotate_encryption_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
  new_encryption_key_id: &str,
) -> mogh_error::Result<EncryptedData> {
  let old_master_key =
    encryption_keys().get_or_insert(encryption_key_id).await?;
  let new_master_key = encryption_keys()
    .get_or_insert(new_encryption_key_id)
    .await?;
  // Decrypt just the envelope keys using old master
  let key = xchacha20poly1305::decrypt(
    &mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    old_master_key,
    associated_data,
  )?;
  let mogh_encryption::EncryptedData {
    data: key,
    nonce: key_nonce,
  } = xchacha20poly1305::EncryptionProvider::default().encrypt(
    &key,
    new_master_key,
    associated_data,
  )?;
  Ok(EncryptedData {
    key,
    key_nonce,
    data: data.data,
    data_nonce: data.data_nonce,
  })
}

/// Decrypts data, regenerates envelope key, re-encrypts
pub async fn rotate_envelope_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<EncryptedData> {
  let data = decrypt_data::<A, Vec<u8>>(
    encryption_key_id,
    data,
    associated_data,
  )
  .await?
  .context("Cannot rotate envelope key without master key")?;
  encrypt_data(encryption_key_id, &data, associated_data).await
}

/// Whether (and with which secret environments) to interpolate
/// secrets into decrypted file contents.
/// Construct via [crate::permission::client_interpolation]
/// so the requested environment names are permission checked and
/// resolved to active environment ids.
#[derive(Debug, Clone, Default)]
pub enum Interpolation {
  #[default]
  Disabled,
  Enabled {
    /// Applied in order, later environments win on name collisions.
    environments: Vec<EnvironmentId>,
  },
}

pub async fn decrypt_node(
  mut node: NodeRecord,
  interpolation: &Interpolation,
) -> mogh_error::Result<NodeEntity> {
  let data = if let Some(data) = node.data {
    let encryption_key = node
      .encryption_key
      .as_ref()
      .context("Node with data missing encryption key")?;
    if let Some(data) =
      decrypt_data(&encryption_key.0, data, &node.id.0).await?
    {
      if let Interpolation::Enabled { environments } = interpolation {
        let mode =
          if let InterpolationMode::Inherit = node.interpolation {
            let filesystem = query::filesystem::get_filesystem(
              node.filesystem.0.clone(),
            )
            .await?;
            filesystem.interpolation
          } else {
            node.interpolation
          };
        let data = crate::interpolate::interpolate_secrets(
          data,
          mode,
          environments,
        )
        .await?;
        Some(data)
      } else {
        Some(data)
      }
    } else {
      None
    }
  } else {
    None
  };
  // node.data has been moved, need to assign something back so compiler doesn't complain.
  node.data = None;
  Ok(node.into_entity(data))
}

pub async fn decrypt_nodes(
  nodes: Vec<NodeRecord>,
  interpolation: &Interpolation,
) -> Vec<NodeEntity> {
  // TODO: improve error handling
  nodes
    .into_iter()
    .map(|node| decrypt_node(node, interpolation))
    .collect::<FuturesOrdered<_>>()
    .collect::<Vec<_>>()
    .await
    .into_iter()
    .filter_map(|node| {
      node
        .inspect_err(|e| {
          warn!("Failed to decrypt node in list | {:#}", e.error)
        })
        .ok()
    })
    .collect()
}

pub async fn decrypt_checkpoint(
  checkpoint: CheckpointRecord,
) -> mogh_error::Result<CheckpointEntity> {
  let data = decrypt_data(
    &checkpoint.encryption_key.0,
    checkpoint.data,
    checkpoint.target.associated_data(),
  )
  .await?;
  Ok(CheckpointEntity {
    id: checkpoint.id,
    target: checkpoint.target,
    name: checkpoint.name,
    description: checkpoint.description,
    created_at: checkpoint.created_at,
    updated_at: checkpoint.updated_at,
    encryption_key: checkpoint.encryption_key,
    data,
  })
}

pub async fn decrypt_checkpoints(
  checkpoints: Vec<CheckpointRecord>,
) -> Vec<CheckpointEntity> {
  // TODO: improve error handling
  checkpoints
    .into_iter()
    .map(decrypt_checkpoint)
    .collect::<FuturesOrdered<_>>()
    .collect::<Vec<_>>()
    .await
    .into_iter()
    .filter_map(|checkpoint| {
      checkpoint
        .inspect_err(|e| {
          warn!(
            "Failed to decrypt checkpoint in list | {:#}",
            e.error
          )
        })
        .ok()
    })
    .collect()
}

pub async fn decrypt_secret(
  mut secret: SecretRecord,
) -> mogh_error::Result<SecretEntity> {
  let data = if let Some(data) = secret.data.take() {
    let encryption_key = secret
      .encryption_key
      .as_ref()
      .context("Secret with data missing encryption key")?;
    decrypt_data(&encryption_key.0, data, &secret.id.0).await?
  } else {
    None
  };
  Ok(secret.into_entity(data))
}

pub async fn decrypt_secrets(
  secrets: Vec<SecretRecord>,
) -> Vec<SecretEntity> {
  // TODO: improve error handling
  secrets
    .into_iter()
    .map(decrypt_secret)
    .collect::<FuturesOrdered<_>>()
    .collect::<Vec<_>>()
    .await
    .into_iter()
    .filter_map(|secret| {
      secret
        .inspect_err(|e| {
          warn!("Failed to decrypt secret in list | {:#}", e.error)
        })
        .ok()
    })
    .collect()
}

pub fn base64url_to_array<const LENGTH: usize>(
  base64url: &[u8],
) -> mogh_error::Result<[u8; LENGTH]> {
  let vec = BASE64URL
    .decode(base64url)
    .context("Invalid base64url encoding")?;
  vec.try_into().map_err(|_| {
    anyhow!("Invalid decoded base64url bytes length").into()
  })
}

/// Rotate every node of the filesystem (archived included) onto
/// `new_key`, the filesystem-wide encryption key. See
/// [rotate_all_onto_key] for the failure posture; the remainder is
/// surfaced by the filesystem record's `unrotated_nodes` count.
/// Returns the number of nodes rotated.
pub async fn rotate_filesystem_encryption_key(
  filesystem: &cicada_client::entities::filesystem::FilesystemId,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  let nodes =
    crate::db::query::node::list_unrotated_nodes(filesystem, new_key)
      .await?
      .into_iter()
      .map(RotationEntity::Node)
      .collect();
  rotate_all_onto_key(nodes, new_key, "node", "filesystem").await
}

/// Rotate every secret of the environment (archived included) onto
/// `new_key`, the environment-wide encryption key. See
/// [rotate_all_onto_key] for the failure posture; the remainder is
/// surfaced by the environment record's `unrotated_secrets` count.
/// Returns the number of secrets rotated.
pub async fn rotate_environment_encryption_key(
  environment: &EnvironmentId,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  let secrets = crate::db::query::secret::list_unrotated_secrets(
    environment,
    new_key,
  )
  .await?
  .into_iter()
  .map(RotationEntity::Secret)
  .collect();
  rotate_all_onto_key(secrets, new_key, "secret", "environment").await
}

/// One secret of an environment-wide key rotation (also used when a
/// secret moves between environments).
pub async fn rotate_secret_onto_key(
  secret: SecretRecord,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  RotationEntity::Secret(secret)
    .rotate_onto_key(new_key)
    .await
}

/// One entity of a filesystem / environment wide key rotation.
enum RotationEntity {
  Node(cicada_client::entities::node::NodeRecord),
  Secret(SecretRecord),
}

impl RotationEntity {
  fn name(&self) -> &str {
    match self {
      Self::Node(node) => &node.name,
      Self::Secret(secret) => &secret.name,
    }
  }

  /// Checkpoints move first, the entity row last, so the entity's
  /// differing key keeps it in the rotation set until everything
  /// under it has moved.
  async fn rotate_onto_key(
    self,
    new_key: &EncryptionKeyId,
  ) -> mogh_error::Result<()> {
    use cicada_client::entities::checkpoint::CheckpointTarget;
    match self {
      Self::Node(node) => {
        let Some(data) = node.data else {
          return Ok(());
        };
        let old_key = node
          .encryption_key
          .context("Node has data but no encryption key")?;
        rotate_checkpoint_encryption_keys(
          CheckpointTarget::Node(node.id.clone()),
          &node.id.0,
          new_key,
        )
        .await?;
        let data = rotate_encryption_key(
          &old_key.0, data, &node.id.0, &new_key.0,
        )
        .await?;
        crate::db::query::node::update_node_data(
          node.id,
          new_key.clone(),
          data,
        )
        .await?;
      }
      Self::Secret(secret) => {
        let Some(data) = secret.data else {
          return Ok(());
        };
        let old_key = secret
          .encryption_key
          .context("Secret has data but no encryption key")?;
        rotate_checkpoint_encryption_keys(
          CheckpointTarget::Secret(secret.id.clone()),
          &secret.id.0,
          new_key,
        )
        .await?;
        let data = rotate_encryption_key(
          &old_key.0,
          data,
          &secret.id.0,
          &new_key.0,
        )
        .await?;
        crate::db::query::secret::update_secret_data(
          secret.id,
          new_key.clone(),
          data,
        )
        .await?;
      }
    }
    Ok(())
  }
}

/// Shared driver for the filesystem / environment wide rotations:
/// each entity's checkpoints move first, then its data envelope,
/// so an interruption leaves it still marked (by its differing
/// key) for the next run. Entities that fail keep their previous
/// key (the successfully rotated ones stay rotated) and the error
/// reports the remainder, finished by saving the `container`'s key
/// again. Returns the number of entities rotated.
async fn rotate_all_onto_key(
  entities: Vec<RotationEntity>,
  new_key: &EncryptionKeyId,
  noun: &str,
  container: &str,
) -> mogh_error::Result<u32> {
  // The target key must be usable before touching any rows.
  encryption_keys()
    .get_or_insert(&new_key.0)
    .await
    .map_err(|e| e.error.context("Encryption key is not usable"))?;
  let total = entities.len() as u32;
  let mut rotated = 0u32;
  let mut first_error: Option<mogh_error::Error> = None;
  for entity in entities {
    let name = entity.name().to_string();
    match entity.rotate_onto_key(new_key).await {
      Ok(()) => rotated += 1,
      Err(e) => {
        warn!(
          "Failed to rotate {noun} '{name}' onto key '{}' | {:#}",
          new_key.0, e.error
        );
        if first_error.is_none() {
          first_error = Some(
            e.error
              .context(format!("Failed to rotate {noun} '{name}'"))
              .into(),
          );
        }
      }
    }
  }
  if let Some(e) = first_error {
    return Err(
      e.error
        .context(format!(
          "Rotated {rotated} of {total} {noun}s; the rest keep \
          their previous key. Fix the cause and save the \
          {container}'s encryption key again to rotate the remainder"
        ))
        .into(),
    );
  }
  Ok(rotated)
}

/// Re-encrypts the envelope keys of every checkpoint of `target`
/// with the new master key, so rotating an entity off an
/// encryption key does not leave its checkpoints pinning (and
/// unrestorable without) the old key.
pub async fn rotate_checkpoint_encryption_keys(
  target: cicada_client::entities::checkpoint::CheckpointTarget,
  associated_data: &str,
  new_encryption_key_id: &cicada_client::entities::encryption_key::EncryptionKeyId,
) -> mogh_error::Result<()> {
  let checkpoints =
    crate::db::query::checkpoint::list_checkpoint_records(target)
      .await?;
  for checkpoint in checkpoints {
    if checkpoint.encryption_key.0 == new_encryption_key_id.0 {
      continue;
    }
    let data = rotate_encryption_key(
      &checkpoint.encryption_key.0,
      checkpoint.data,
      &associated_data,
      &new_encryption_key_id.0,
    )
    .await?;
    crate::db::query::checkpoint::update_checkpoint_data(
      checkpoint.id,
      new_encryption_key_id.clone(),
      data,
    )
    .await?;
  }
  Ok(())
}
