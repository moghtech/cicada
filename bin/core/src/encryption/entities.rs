//! Decrypting the envelope-holding entities (nodes, checkpoints,
//! secrets) into their api entities, strictly or lossily, and
//! encrypting new checkpoints.

use std::collections::HashMap;

use cicada_client::entities::{
  InterpolationMode,
  checkpoint::{CheckpointEntity, CheckpointId, CheckpointTarget},
  encryption_key::EncryptionKeyId,
  environment::EnvironmentId,
  node::NodeEntity,
  secret::SecretEntity,
  typeid::ResourceId as _,
};
use futures_util::{StreamExt as _, stream::FuturesOrdered};
use mogh_encryption::Zeroizing;
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::{
  query::{self, checkpoint::CreateCheckpointQuery},
  records::{CheckpointRecord, NodeRecord, SecretRecord},
  sql::new_id,
};

use super::{
  envelope::{decrypt_string, encrypt_data, into_plain},
  keys::KEY_NOT_INITIALIZED,
};

/// Whether (and with which secret environments) to interpolate
/// secrets into decrypted file contents.
/// Construct via [crate::permission::client_interpolation_with]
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

/// Whether decrypting the node needs its filesystem's
/// interpolation mode: only a node holding data, under an enabled
/// interpolation, whose own mode inherits the filesystem's.
fn inherits_filesystem_mode(
  node: &NodeRecord,
  interpolation: &Interpolation,
) -> bool {
  node.data.is_some()
    && matches!(interpolation, Interpolation::Enabled { .. })
    && matches!(node.interpolation, InterpolationMode::Inherit)
}

/// How a node or secret decrypt serves a file or secret whose own
/// encryption key awaits initialization.
#[derive(Clone, Copy)]
enum AwaitingKey {
  /// Without its contents (`data: None`): the answers of writes
  /// (the write committed, its answer must not fail over the
  /// contents) and the lossy lists.
  NoData,
  /// A 409 naming the key and the file or secret
  /// ([awaiting_key_conflict]): the reads serving the contents, see
  /// [read_node] and [read_secret].
  Conflict,
}

/// The node as its api entity, its data decrypted (and
/// interpolated): `data: None` for a file whose key awaits
/// initialization. For the answers of writes; a read serving the
/// contents takes [read_node].
pub async fn decrypt_node(
  node: NodeRecord,
  interpolation: &Interpolation,
) -> mogh_error::Result<NodeEntity> {
  decrypt_node_as(node, interpolation, AwaitingKey::NoData).await
}

/// [decrypt_node] for the reads serving a file's contents (GetNode,
/// FindNode, FindNodeWithPath): a file whose own key awaits
/// initialization is a 409 naming the key and the file, its cause
/// [KEY_NOT_INITIALIZED] (decision D28), as the secret exports and
/// GetFilesystemFiles refuse it. A 200 with `data: null` could be
/// taken for an empty file by a client which does not look at the
/// key. A folder or a file holding no data is served as it is.
pub async fn read_node(
  node: NodeRecord,
  interpolation: &Interpolation,
) -> mogh_error::Result<NodeEntity> {
  decrypt_node_as(node, interpolation, AwaitingKey::Conflict).await
}

async fn decrypt_node_as(
  node: NodeRecord,
  interpolation: &Interpolation,
  awaiting: AwaitingKey,
) -> mogh_error::Result<NodeEntity> {
  let filesystem_mode =
    if inherits_filesystem_mode(&node, interpolation) {
      let filesystem =
        query::filesystem::get_filesystem(node.filesystem.0.clone())
          .await?;
      Some(filesystem.interpolation)
    } else {
      None
    };
  decrypt_node_with(node, interpolation, filesystem_mode, awaiting)
    .await
}

/// The 409 of a file or secret read while its encryption key awaits
/// initialization: the key named (not just its id: the admin's to
/// initialize), then `what` cannot be read (`the contents of file
/// '<name>'`, `the value of secret '<name>'`), the cause
/// [KEY_NOT_INITIALIZED] so `is_not_initialized` sees it.
async fn awaiting_key_conflict(
  encryption_key: &EncryptionKeyId,
  what: &str,
) -> mogh_error::Error {
  let name =
    query::encryption_key::get_encryption_key(&encryption_key.0)
      .await
      .map(|key| key.name)
      .unwrap_or_else(|_| encryption_key.0.clone());
  anyhow!(KEY_NOT_INITIALIZED)
    .context(format!(
      "Encryption key '{name}' awaits initialization: {what} \
      cannot be read until it is initialized"
    ))
    .status_code(StatusCode::CONFLICT)
}

/// [decrypt_node] with the filesystem's interpolation mode already
/// resolved (`filesystem_mode`, needed when
/// [inherits_filesystem_mode]): the batch decrypt resolves it once
/// per filesystem rather than once per node.
async fn decrypt_node_with(
  mut node: NodeRecord,
  interpolation: &Interpolation,
  filesystem_mode: Option<InterpolationMode>,
  awaiting: AwaitingKey,
) -> mogh_error::Result<NodeEntity> {
  let data = if let Some(data) = node.data.take() {
    let encryption_key = node
      .encryption_key
      .as_ref()
      .context("Node with data missing encryption key")?;
    match decrypt_string(&encryption_key.0, data, &node.id.0).await? {
      Some(data) => {
        if let Interpolation::Enabled { environments } = interpolation
        {
          let mode = match node.interpolation {
            InterpolationMode::Inherit => filesystem_mode.context(
              "Node inherits its interpolation mode but the \
              filesystem's was not resolved",
            )?,
            mode => mode,
          };
          Some(
            crate::interpolate::interpolate_secrets(
              data,
              mode,
              environments,
            )
            .await?,
          )
        } else {
          Some(into_plain(data))
        }
      }
      None => match awaiting {
        AwaitingKey::NoData => None,
        AwaitingKey::Conflict => {
          return Err(
            awaiting_key_conflict(
              encryption_key,
              &format!("the contents of file '{}'", node.name),
            )
            .await,
          );
        }
      },
    }
  } else {
    None
  };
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

/// See [decrypt_lossy]. The filesystems' interpolation modes are
/// resolved once per filesystem (a node whose filesystem cannot
/// be resolved fails, and is dropped, like any other decrypt
/// failure).
pub async fn decrypt_nodes_lossy(
  nodes: Vec<NodeRecord>,
  interpolation: &Interpolation,
) -> Vec<NodeEntity> {
  let mut modes: HashMap<String, Result<InterpolationMode, String>> =
    HashMap::new();
  for node in nodes
    .iter()
    .filter(|node| inherits_filesystem_mode(node, interpolation))
  {
    if modes.contains_key(&node.filesystem.0) {
      continue;
    }
    let mode =
      query::filesystem::get_filesystem(node.filesystem.0.clone())
        .await
        .map(|filesystem| filesystem.interpolation)
        .map_err(|e| format!("{:#}", e.error));
    modes.insert(node.filesystem.0.clone(), mode);
  }
  decrypt_lossy(nodes, "node", |node| {
    let filesystem_mode = match modes.get(&node.filesystem.0) {
      Some(Ok(mode)) => Ok(Some(*mode)),
      Some(Err(e)) => Err(anyhow!("{e}").context(
        "Failed to resolve the filesystem's interpolation mode",
      )),
      None => Ok(None),
    };
    async move {
      decrypt_node_with(
        node,
        interpolation,
        filesystem_mode?,
        AwaitingKey::NoData,
      )
      .await
    }
  })
  .await
}

/// A new checkpoint of `target` recording `plaintext`, encrypted
/// on its own under `encryption_key`: the checkpoint's id is
/// generated here, up front, as the envelope's associated data. Its
/// ciphertext is bound to the checkpoint itself, never to its
/// target, so neither can be copied over the other: a database
/// writer putting an old checkpoint's envelope into its file or
/// secret (a silent rollback), or one checkpoint's into another,
/// leaves a decryption failure, not the old value. Callers encrypt
/// the target's own envelope apart, with the target's id.
pub async fn encrypt_checkpoint(
  target: CheckpointTarget,
  name: Option<String>,
  description: Option<String>,
  encryption_key: EncryptionKeyId,
  plaintext: &[u8],
) -> mogh_error::Result<CreateCheckpointQuery> {
  let id = CheckpointId::from_u128(new_id().as_u128());
  let data =
    encrypt_data(&encryption_key.0, plaintext, &id.0).await?;
  Ok(CreateCheckpointQuery {
    id,
    target,
    name,
    description,
    encryption_key,
    data,
  })
}

/// Decrypts a checkpoint, its envelope bound to its own id (see
/// [encrypt_checkpoint]).
pub async fn decrypt_checkpoint(
  checkpoint: CheckpointRecord,
) -> mogh_error::Result<CheckpointEntity> {
  let data = decrypt_string(
    &checkpoint.encryption_key.0,
    checkpoint.data,
    &checkpoint.id.0,
  )
  .await?
  .map(into_plain);
  Ok(CheckpointEntity {
    id: checkpoint.id,
    target: checkpoint.target,
    name: checkpoint.name,
    description: checkpoint.description,
    created_at: checkpoint.created_at,
    updated_at: checkpoint.updated_at,
    encryption_key: checkpoint.encryption_key,
    encryption_key_name: checkpoint.encryption_key_name,
    data,
  })
}

/// See [decrypt_lossy].
pub async fn decrypt_checkpoints_lossy(
  checkpoints: Vec<CheckpointRecord>,
) -> Vec<CheckpointEntity> {
  decrypt_lossy(checkpoints, "checkpoint", decrypt_checkpoint).await
}

/// The secret's decrypted value, wiped on drop, for consumers
/// that are not api responses (interpolation): None when the
/// secret holds no data or its key awaits initialization.
pub async fn decrypt_secret_value(
  secret: &mut SecretRecord,
) -> mogh_error::Result<Option<Zeroizing<String>>> {
  let Some(data) = secret.data.take() else {
    return Ok(None);
  };
  let encryption_key = secret
    .encryption_key
    .as_ref()
    .context("Secret with data missing encryption key")?;
  decrypt_string(&encryption_key.0, data, &secret.id.0).await
}

/// The secret as its api entity, its value decrypted: `data: None`
/// for a secret whose key awaits initialization. For the answers of
/// writes and the lossy lists; a read serving the value takes
/// [read_secret].
pub async fn decrypt_secret(
  secret: SecretRecord,
) -> mogh_error::Result<SecretEntity> {
  decrypt_secret_as(secret, AwaitingKey::NoData).await
}

/// [decrypt_secret] for the reads serving a secret's value
/// (GetSecret, FindSecret): a secret whose key awaits
/// initialization is a 409 naming the key and the secret, its cause
/// [KEY_NOT_INITIALIZED] (decision D-C6), as [read_node] answers a
/// file (D28) and the exports and the Vault API answer a secret
/// ([strict_secret_value]). A 200 with `data: null` could be taken
/// for an empty secret by a client which does not look at the key.
/// A secret holding no data is served as it is.
pub async fn read_secret(
  secret: SecretRecord,
) -> mogh_error::Result<SecretEntity> {
  decrypt_secret_as(secret, AwaitingKey::Conflict).await
}

async fn decrypt_secret_as(
  mut secret: SecretRecord,
  awaiting: AwaitingKey,
) -> mogh_error::Result<SecretEntity> {
  let holds_data = secret.data.is_some();
  let data = decrypt_secret_value(&mut secret).await?;
  if holds_data
    && data.is_none()
    && matches!(awaiting, AwaitingKey::Conflict)
  {
    let encryption_key = secret
      .encryption_key
      .as_ref()
      .context("Secret with data missing encryption key")?;
    return Err(
      awaiting_key_conflict(
        encryption_key,
        &format!("the value of secret '{}'", secret.name),
      )
      .await,
    );
  }
  Ok(secret.into_entity(data.map(into_plain)))
}

/// The value of a decrypted secret (or of one of its checkpoints),
/// strictly: no data, ie. an encryption key awaiting
/// initialization, is a 409 naming the secret, never a blank. For
/// the reads a blank would corrupt: the env file export (empty
/// values in mounted env files, a broken import round trip), the
/// env file import's diff (a hidden old value diffing as ""), and
/// the Vault API reads (a 200 with "" propagates downstream, eg.
/// into External Secrets Operator, as an empty value).
pub fn strict_secret_value(
  data: Option<String>,
  name: &str,
  environment: &str,
) -> mogh_error::Result<String> {
  data
    .with_context(|| {
      format!(
        "Encryption key not initialized for secret '{name}' in environment '{environment}'"
      )
    })
    .status_code(StatusCode::CONFLICT)
}

/// See [decrypt_lossy].
pub async fn decrypt_secrets_lossy(
  secrets: Vec<SecretRecord>,
) -> Vec<SecretEntity> {
  decrypt_lossy(secrets, "secret", decrypt_secret).await
}
