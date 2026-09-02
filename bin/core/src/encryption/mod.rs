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

use crate::db::{query, sql::Page};

pub mod key_provider;

use key_provider::{key_provider_for, resolve_provider_credential};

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
    provider: key.provider,
    key_id: key.key_id,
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
        let provider = key_provider_for(&encryption_key).await?;
        let credential =
          resolve_provider_credential(&provider).await?;
        let okms = crate::clients::okms::Okms::from_provider(
          &provider,
          encryption_key.key_id.clone(),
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
        let provider = key_provider_for(&encryption_key).await?;
        let credential =
          resolve_provider_credential(&provider).await?;
        let barbican =
          crate::clients::barbican::Barbican::from_key_provider(
            &provider, credential,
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
        let provider = key_provider_for(&encryption_key).await?;
        let credential =
          resolve_provider_credential(&provider).await?;
        let location = encryption_key.key.as_deref().context(
          "Vault encryption key missing stored KV location",
        )?;
        let vault = crate::clients::vault::Vault::from_key_provider(
          &provider, location, credential,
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
    None,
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
  // Local kinds load first: remote kinds reach their KMS through
  // a key provider whose inline credential decrypts under a local
  // bootstrap key. A remote key whose provider is bootstrapped by
  // a Memory key stays unloadable (and warns) until the Memory
  // key is initialized; it retries on use.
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

/// Lossy list decryption: items that fail to decrypt are dropped
/// from the result with a warning. Only for surfaces where a
/// partial list is acceptable (delete / restore responses, where
/// the mutation already happened) — anything serving secret
/// material to consumers must decrypt strictly instead, like the
/// env file export and the Vault kv reads.
async fn decrypt_lossy<R, E, F, Fut>(
  records: Vec<R>,
  what: &'static str,
  decrypt: F,
) -> Vec<E>
where
  F: Fn(R) -> Fut,
  Fut: Future<Output = mogh_error::Result<E>>,
{
  records
    .into_iter()
    .map(decrypt)
    .collect::<FuturesOrdered<_>>()
    .collect::<Vec<_>>()
    .await
    .into_iter()
    .filter_map(|item| {
      item
        .inspect_err(|e| {
          warn!("Failed to decrypt {what} in list | {:#}", e.error)
        })
        .ok()
    })
    .collect()
}

/// See [decrypt_lossy].
pub async fn decrypt_nodes_lossy(
  nodes: Vec<NodeRecord>,
  interpolation: &Interpolation,
) -> Vec<NodeEntity> {
  decrypt_lossy(nodes, "node", |node| {
    decrypt_node(node, interpolation)
  })
  .await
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

/// See [decrypt_lossy].
pub async fn decrypt_checkpoints_lossy(
  checkpoints: Vec<CheckpointRecord>,
) -> Vec<CheckpointEntity> {
  decrypt_lossy(checkpoints, "checkpoint", decrypt_checkpoint).await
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

/// See [decrypt_lossy].
pub async fn decrypt_secrets_lossy(
  secrets: Vec<SecretRecord>,
) -> Vec<SecretEntity> {
  decrypt_lossy(secrets, "secret", decrypt_secret).await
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

/// The envelope-holding rows moved by a key-wide rotation
/// ([RotateEncryptionKey](cicada_client::api::write::RotateEncryptionKey));
/// reference-only rows (no data under the key) are re-pointed
/// separately by the resolver.
#[derive(Default)]
pub struct KeyContentsMoved {
  pub nodes: u32,
  pub secrets: u32,
  pub checkpoints: u32,
  pub secret_providers: u32,
  pub key_providers: u32,
  pub filesystem_providers: u32,
}

/// Shared failure posture for the key-wide rotation sets, like
/// [rotate_all_onto_key]: a row that fails to move keeps its
/// previous key and does not stop the run (moved rows stay moved);
/// the first error surfaces after every set has been attempted,
/// and re-running the rotation moves the remainder.
#[derive(Default)]
struct RotationTally {
  failed: u32,
  first_error: Option<mogh_error::Error>,
}

impl RotationTally {
  fn record(
    &mut self,
    noun: &'static str,
    name: &str,
    result: mogh_error::Result<()>,
    moved: &mut u32,
  ) {
    match result {
      Ok(()) => *moved += 1,
      Err(e) => {
        warn!(
          "Failed to rotate {noun} '{name}' | {:#}",
          e.error
        );
        self.failed += 1;
        if self.first_error.is_none() {
          self.first_error = Some(
            e.error
              .context(format!("Failed to rotate {noun} '{name}'"))
              .into(),
          );
        }
      }
    }
  }

  fn finish(
    self,
    moved: KeyContentsMoved,
  ) -> mogh_error::Result<KeyContentsMoved> {
    match self.first_error {
      None => Ok(moved),
      Some(e) => Err(
        e.error
          .context(format!(
            "{} row(s) failed to rotate and keep their previous \
            key (each failure is logged); fix the cause and run \
            the rotation again to move the remainder",
            self.failed
          ))
          .into(),
      ),
    }
  }
}

/// Move every row holding data under `from` onto `to`: nodes,
/// secrets, checkpoints, and the three provider credential kinds.
/// `dependent_key_providers` is the (already validated) list of
/// key providers bootstrapped by `from`. Both keys must already be
/// loaded and usable. See [RotationTally] for the failure posture.
///
/// Unlike the filesystem / environment wide rotations this moves
/// checkpoints by their own key, not per owning entity: a
/// key-wide rotation must touch exactly the rows under `from`,
/// never a checkpoint already resting under a third key.
pub async fn rotate_key_contents(
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
  dependent_key_providers: Vec<
    cicada_client::entities::key_provider::KeyProviderRecord,
  >,
) -> mogh_error::Result<KeyContentsMoved> {
  let mut moved = KeyContentsMoved::default();
  let mut tally = RotationTally::default();

  for node in
    query::encryption_key::list_node_records_by_encryption_key(from)
      .await?
  {
    let Some(data) = node.data else { continue };
    let result = async {
      let data =
        rotate_encryption_key(&from.0, data, &node.id.0, &to.0)
          .await?;
      query::node::update_node_data(node.id.clone(), to.clone(), data)
        .await
        .map(|_| ())
    }
    .await;
    tally.record("node", &node.name, result, &mut moved.nodes);
  }

  for secret in
    query::encryption_key::list_secret_records_by_encryption_key(
      from,
    )
    .await?
  {
    let Some(data) = secret.data else { continue };
    let result = async {
      let data =
        rotate_encryption_key(&from.0, data, &secret.id.0, &to.0)
          .await?;
      query::secret::update_secret_data(
        secret.id.clone(),
        to.clone(),
        data,
      )
      .await
      .map(|_| ())
    }
    .await;
    tally.record("secret", &secret.name, result, &mut moved.secrets);
  }

  for checkpoint in
    query::encryption_key::list_checkpoint_records_by_encryption_key(
      from,
    )
    .await?
  {
    let result = async {
      let data = rotate_encryption_key(
        &from.0,
        checkpoint.data,
        checkpoint.target.associated_data(),
        &to.0,
      )
      .await?;
      query::checkpoint::update_checkpoint_data(
        checkpoint.id.clone(),
        to.clone(),
        data,
      )
      .await
      .map(|_| ())
    }
    .await;
    tally.record(
      "checkpoint",
      &checkpoint.name,
      result,
      &mut moved.checkpoints,
    );
  }

  for provider in
    query::encryption_key::list_secret_providers_by_encryption_key(
      from,
    )
    .await?
  {
    let result = async {
      let Some(data) =
        query::secret_provider::get_secret_provider_credential(
          &provider.id,
        )
        .await?
      else {
        return Ok(false);
      };
      let data =
        rotate_encryption_key(&from.0, data, &provider.id.0, &to.0)
          .await?;
      query::secret_provider::update_secret_provider_credential(
        &provider.id,
        to,
        data,
      )
      .await?;
      Ok(true)
    }
    .await;
    record_credential(
      &mut tally,
      "secret provider credential",
      &provider.name,
      result,
      &mut moved.secret_providers,
    );
  }

  for provider in dependent_key_providers {
    let result = async {
      let Some(data) =
        query::key_provider::get_key_provider_credential(
          &provider.id,
        )
        .await?
      else {
        return Ok(false);
      };
      let data =
        rotate_encryption_key(&from.0, data, &provider.id.0, &to.0)
          .await?;
      query::key_provider::update_key_provider_credential(
        &provider.id,
        to,
        data,
      )
      .await?;
      Ok(true)
    }
    .await;
    record_credential(
      &mut tally,
      "key provider credential",
      &provider.name,
      result,
      &mut moved.key_providers,
    );
  }

  for provider in
    query::filesystem_provider::list_filesystem_providers_by_encryption_key(
      from,
    )
    .await?
  {
    let result = async {
      let Some(data) =
        query::filesystem_provider::get_filesystem_provider_credential(
          &provider.id,
        )
        .await?
      else {
        return Ok(false);
      };
      let data =
        rotate_encryption_key(&from.0, data, &provider.id.0, &to.0)
          .await?;
      query::filesystem_provider::update_filesystem_provider_credential(
        &provider.id,
        to,
        data,
      )
      .await?;
      Ok(true)
    }
    .await;
    record_credential(
      &mut tally,
      "filesystem provider credential",
      &provider.name,
      result,
      &mut moved.filesystem_providers,
    );
  }

  tally.finish(moved)
}

/// [RotationTally::record] for the credential sets, whose bodies
/// return Ok(false) when the provider holds no inline credential
/// (nothing to move, nothing to count).
fn record_credential(
  tally: &mut RotationTally,
  noun: &'static str,
  name: &str,
  result: mogh_error::Result<bool>,
  moved: &mut u32,
) {
  match result {
    Ok(false) => {}
    Ok(true) => *moved += 1,
    Err(e) => tally.record(noun, name, Err(e), moved),
  }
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
