use cicada_client::api::write::{
  BatchDeleteCheckpoints, DeleteCheckpoint,
  RotateCheckpointEnvelopeKey, UpdateCheckpoint,
  UpdateCheckpointEncryptionKey,
};
use cicada_client::entities::{
  capability::Capability,
  checkpoint::{
    CheckpointEntity, CheckpointId, CheckpointTarget,
    MAX_CHECKPOINT_RETENTION,
  },
  typeid::ResourceId as _,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, ensure_may_attach_key, in_request_order},
  db::query,
  encryption::{
    decrypt_checkpoint, decrypt_checkpoints_lossy,
    rotate_encryption_key, rotate_envelope_key,
  },
  names::refuse_nul_in,
  permission::Access,
};

/// A create request's `checkpoint_retention` (secrets,
/// environments, nodes, filesystems), checked: at most
/// [MAX_CHECKPOINT_RETENTION] (400). None inherits.
pub(crate) fn checked_retention(
  value: Option<u32>,
) -> mogh_error::Result<Option<u32>> {
  match value {
    Some(value) if value > MAX_CHECKPOINT_RETENTION => Err(
      anyhow!(
        "'checkpoint_retention' is at most \
        {MAX_CHECKPOINT_RETENTION} (0 keeps every checkpoint)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
    value => Ok(value),
  }
}

/// An update request's `checkpoint_retention` and
/// `clear_checkpoint_retention`, checked: the value as
/// [checked_retention], and not the two at once (400). Whether the
/// request changes the setting (the capability that changes the
/// other settings of the resource covers it).
pub(crate) fn checked_retention_update(
  value: Option<u32>,
  clear: Option<bool>,
) -> mogh_error::Result<bool> {
  checked_retention(value)?;
  if value.is_some() && clear == Some(true) {
    return Err(
      anyhow!(
        "'checkpoint_retention' and 'clear_checkpoint_retention' \
        cannot be combined"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(value.is_some() || clear == Some(true))
}

/// Whether a retention change can remove checkpoints (decision on
/// C-B-4): it puts a finite retention in force on its target (a
/// value other than 0 the target does not hold yet), or hands the
/// target over to the one it inherits (a clear of a value it holds),
/// which may be lower. The target's next write then removes its
/// unnamed checkpoints past the value, as DeleteCheckpoint removes
/// one, so such a change also takes `checkpoint:delete` where that
/// delete is checked ([retention_refused]). 0 keeps every checkpoint,
/// and the value the target holds already changes nothing: both
/// stay with the update capability. `current` is the target's own
/// value, `value` / `clear` the request's.
pub(crate) fn retention_removes(
  current: Option<u32>,
  value: Option<u32>,
  clear: Option<bool>,
) -> bool {
  match (value, clear) {
    (Some(value), _) => value != 0 && Some(value) != current,
    (None, Some(true)) => current.is_some(),
    _ => false,
  }
}

/// [retention_removes] for a create: a value other than 0. Whatever
/// is created or moved below the new folder or environment then
/// keeps no more than it, so it takes `checkpoint:delete` where the
/// new target lands.
pub(crate) fn created_retention_removes(value: Option<u32>) -> bool {
  value.is_some_and(|value| value != 0)
}

/// The 403 of a retention change [retention_removes] (or
/// [created_retention_removes]) refuses: the client lacks
/// `checkpoint:delete` on `place`, where the checkpoints it would
/// remove are deleted.
pub(crate) fn retention_refused(place: &str) -> mogh_error::Error {
  anyhow!(
    "Permission denied: a checkpoint retention other than 0, or \
    clearing one, removes checkpoints at the next write, so it needs \
    'checkpoint:delete' on {place}. Setting 0 (keep every \
    checkpoint) needs the update capability alone."
  )
  .status_code(StatusCode::FORBIDDEN)
}

/// The checkpoint writes' gate: `capability` (`checkpoint:update`,
/// `checkpoint:delete`) on the checkpoint's target: the file's path
/// in its filesystem, or the secret's environment (403). An
/// archived target's checkpoints are the archive's, like its reads:
/// a non-admin gets the reads' 404, and an admin's write is refused
/// like one on the target itself (400, restore it first). Returns
/// whether the client reads the target's contents there
/// (`file:read` / `secret:read`): the answer carries them only then.
pub(crate) async fn ensure_on_container(
  client: &crate::auth::middleware::Client,
  access: &Access,
  target: &CheckpointTarget,
  capability: Capability,
) -> mogh_error::Result<bool> {
  match target {
    CheckpointTarget::Node(id) => {
      let node = query::node::get_node_list_item(id.clone()).await?;
      // On the node's path: a path entry of the filesystem scope
      // reaches the checkpoints of what it covers.
      let path =
        query::node::node_path(&node.filesystem, node.inode).await?;
      access.ensure_path(capability, &node.filesystem, &path)?;
      crate::permission::hide_archived_node(
        client,
        node.archived.is_some(),
        &node.filesystem,
        "No checkpoint found with given ID",
      )
      .await?;
      query::node::ensure_writable(
        &node.name,
        node.archived.is_some(),
        &node.filesystem,
      )
      .await?;
      Ok(access.allows_path(
        Capability::FileRead,
        &node.filesystem,
        &path,
      ))
    }
    CheckpointTarget::Secret(id) => {
      let secret = query::secret::get_secret_list_item(&id.0).await?;
      access.ensure(capability, &secret.environment)?;
      crate::permission::hide_archived_in_environment(
        client,
        secret.archived.is_some(),
        &secret.environment,
        "No checkpoint found with given ID",
      )
      .await?;
      query::secret::ensure_writable(
        &secret.name,
        secret.archived.is_some(),
        &secret.environment,
      )
      .await?;
      Ok(access.allows(Capability::SecretRead, &secret.environment))
    }
  }
}

/// A checkpoint as a write answers with it: its contents only to a
/// client reading them (see [ensure_on_container]).
fn written(
  mut checkpoint: CheckpointEntity,
  reads: bool,
) -> CheckpointEntity {
  if !reads {
    checkpoint.data = None;
  }
  checkpoint
}

//

impl Resolve<WriteArgs> for UpdateCheckpoint {
  #[instrument(
    "UpdateCheckpoint",
    skip_all,
    fields(
      operator = %client,
      checkpoint = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      description = super::span::opt_text(&self.description),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::CheckpointUpdate)?;
    refuse_nul_in("name", self.name.as_deref())?;
    refuse_nul_in("description", self.description.as_deref())?;
    let target =
      query::checkpoint::get_checkpoint(&self.id.0).await?.target;
    let reads = ensure_on_container(
      client,
      &access,
      &target,
      Capability::CheckpointUpdate,
    )
    .await?;
    let checkpoint =
      query::checkpoint::update_checkpoint(self).await?;
    decrypt_checkpoint(checkpoint)
      .await
      .map(|checkpoint| written(checkpoint, reads))
  }
}

//

impl Resolve<WriteArgs> for UpdateCheckpointEncryptionKey {
  #[instrument(
    "UpdateCheckpointEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      checkpoint = super::span::id(&self.id),
      encryption_key = super::span::id(&self.encryption_key),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::CheckpointUpdate)?;
    let checkpoint =
      query::checkpoint::get_checkpoint(&self.id.0).await?;
    let reads = ensure_on_container(
      client,
      &access,
      &checkpoint.target,
      Capability::CheckpointUpdate,
    )
    .await?;
    ensure_may_attach_key(
      &access,
      &self.encryption_key,
      Some(&checkpoint.encryption_key),
    )?;
    // Re encrypt the envelope keys with new master key, written
    // back guarded on the envelope read (409 on a write between).
    let expected_key = checkpoint.data.key.clone();
    let data = rotate_encryption_key(
      &checkpoint.encryption_key.0,
      checkpoint.data,
      &checkpoint.id.0,
      &self.encryption_key.0,
    )
    .await?;
    let checkpoint = query::checkpoint::update_checkpoint_data(
      self.id,
      self.encryption_key,
      data,
      &expected_key,
    )
    .await?;
    decrypt_checkpoint(checkpoint)
      .await
      .map(|checkpoint| written(checkpoint, reads))
  }
}

//

impl Resolve<WriteArgs> for RotateCheckpointEnvelopeKey {
  #[instrument(
    "RotateCheckpointEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      checkpoint = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::CheckpointUpdate)?;
    let checkpoint =
      query::checkpoint::get_checkpoint(&self.id.0).await?;
    let reads = ensure_on_container(
      client,
      &access,
      &checkpoint.target,
      Capability::CheckpointUpdate,
    )
    .await?;
    // Re encrypt data with new envelope key, written back guarded
    // on the envelope read (409 on a write between).
    let expected_key = checkpoint.data.key.clone();
    let data = rotate_envelope_key(
      &checkpoint.encryption_key.0,
      checkpoint.data,
      &checkpoint.id.0,
    )
    .await?;
    let checkpoint = query::checkpoint::update_checkpoint_data(
      self.id,
      checkpoint.encryption_key,
      data,
      &expected_key,
    )
    .await?;
    decrypt_checkpoint(checkpoint)
      .await
      .map(|checkpoint| written(checkpoint, reads))
  }
}

//

impl Resolve<WriteArgs> for DeleteCheckpoint {
  #[instrument(
    "DeleteCheckpoint",
    skip_all,
    fields(
      operator = %client,
      checkpoint = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::CheckpointDelete)?;
    let target =
      query::checkpoint::get_checkpoint(&self.id.0).await?.target;
    let reads = ensure_on_container(
      client,
      &access,
      &target,
      Capability::CheckpointDelete,
    )
    .await?;
    let deleted =
      query::checkpoint::delete_checkpoint(self.id.0).await?;
    decrypt_checkpoint(deleted)
      .await
      .map(|checkpoint| written(checkpoint, reads))
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteCheckpoints {
  #[instrument(
    "BatchDeleteCheckpoints",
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
    let access = Access::of(client).await?;
    access.require(Capability::CheckpointDelete)?;
    // Per row, exactly the single delete's gate (path entries and
    // the archived rules included): what it refuses is left out
    // (the batch rule), and so are ids matching no checkpoint,
    // which the delete would pass over. The targets come in one
    // statement.
    let targets =
      query::checkpoint::checkpoint_targets(&self.ids).await?;
    let mut ids = Vec::with_capacity(self.ids.len());
    let mut reads = std::collections::HashMap::new();
    for id in self.ids {
      let canonical = CheckpointId::from_u128(
        crate::db::sql::id_uuid(&id)?.as_u128(),
      );
      let Some(target) = targets.get(&canonical.0) else {
        continue;
      };
      let Ok(read) = ensure_on_container(
        client,
        &access,
        target,
        Capability::CheckpointDelete,
      )
      .await
      else {
        // The batch leaves it out: its record says why.
        crate::audit::refused_in_batch(&canonical);
        continue;
      };
      reads.insert(id.0.clone(), read);
      ids.push(id);
    }
    let deleted =
      query::checkpoint::batch_delete_checkpoints(ids.clone())
        .await?;
    let mut deleted = decrypt_checkpoints_lossy(deleted)
      .await
      .into_iter()
      .map(|checkpoint| {
        let read = reads.get(&checkpoint.id.0).copied();
        written(checkpoint, read.unwrap_or_default())
      })
      .collect::<Vec<_>>();
    in_request_order(&mut deleted, &ids, |checkpoint| &checkpoint.id);
    Ok(deleted)
  }
}
