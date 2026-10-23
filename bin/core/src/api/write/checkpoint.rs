use cicada_client::api::write::{
  BatchDeleteCheckpoints, DeleteCheckpoint,
  RotateCheckpointEnvelopeKey, UpdateCheckpoint,
  UpdateCheckpointEncryptionKey,
};
use cicada_client::entities::{
  capability::Capability,
  checkpoint::{CheckpointEntity, CheckpointId, CheckpointTarget},
  typeid::ResourceId as _,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, ensure_may_attach_key, in_request_order},
  db::query,
  encryption::{
    decrypt_checkpoint, decrypt_checkpoints_lossy,
    rotate_encryption_key, rotate_envelope_key,
  },
  permission::Access,
};

/// The checkpoint writes' gate: `capability` (`checkpoint:update`,
/// `checkpoint:delete`) on the checkpoint's target: the file's path
/// in its filesystem, or the secret's environment (403). Returns
/// whether the client reads the target's contents there
/// (`file:read` / `secret:read`): the answer carries them only then.
async fn ensure_on_container(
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
      Ok(access.allows_path(
        Capability::FileRead,
        &node.filesystem,
        &path,
      ))
    }
    CheckpointTarget::Secret(id) => {
      let secret = query::secret::get_secret_list_item(&id.0).await?;
      access.ensure(capability, &secret.environment)?;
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
      checkpoint = self.id.0,
      name = self.name,
      description = self.description,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::CheckpointUpdate)?;
    let target =
      query::checkpoint::get_checkpoint(&self.id.0).await?.target;
    let reads = ensure_on_container(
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
      checkpoint = self.id.0,
      encryption_key = self.encryption_key.0,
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
      checkpoint = self.id.0,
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
      checkpoint = self.id.0,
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
    // The checkpoints on the containers the client deletes them in:
    // the others are left out (the batch rule), and so are ids
    // matching no checkpoint, which the delete would pass over. The
    // containers come in one statement.
    let containers =
      query::checkpoint::checkpoint_containers(&self.ids).await?;
    let mut ids = Vec::with_capacity(self.ids.len());
    let mut reads = std::collections::HashMap::new();
    for id in self.ids {
      use query::checkpoint::CheckpointContainer::*;
      let canonical = CheckpointId::from_u128(
        crate::db::sql::id_uuid(&id)?.as_u128(),
      );
      let delete = Capability::CheckpointDelete;
      let read = match containers.get(&canonical.0) {
        Some(Filesystem(filesystem))
          if access.allows(delete, filesystem) =>
        {
          access.allows(Capability::FileRead, filesystem)
        }
        Some(Environment(environment))
          if access.allows(delete, environment) =>
        {
          access.allows(Capability::SecretRead, environment)
        }
        _ => continue,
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
