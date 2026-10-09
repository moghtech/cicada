use cicada_client::api::write::{
  BatchDeleteCheckpoints, DeleteCheckpoint,
  RotateCheckpointEnvelopeKey, UpdateCheckpoint,
  UpdateCheckpointEncryptionKey,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order},
  db::query,
  encryption::{
    decrypt_checkpoint, decrypt_checkpoints_lossy,
    rotate_encryption_key, rotate_envelope_key,
  },
};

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
    client.admin_only()?;
    let checkpoint =
      query::checkpoint::update_checkpoint(self).await?;
    decrypt_checkpoint(checkpoint).await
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
    client.admin_only()?;
    let checkpoint =
      query::checkpoint::get_checkpoint(&self.id.0).await?;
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
    decrypt_checkpoint(checkpoint).await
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
    client.admin_only()?;
    let checkpoint =
      query::checkpoint::get_checkpoint(&self.id.0).await?;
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
    decrypt_checkpoint(checkpoint).await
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
    client.admin_only()?;
    let deleted =
      query::checkpoint::delete_checkpoint(self.id.0).await?;
    decrypt_checkpoint(deleted).await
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
    client.admin_only()?;
    let deleted =
      query::checkpoint::batch_delete_checkpoints(self.ids.clone())
        .await?;
    let mut deleted = decrypt_checkpoints_lossy(deleted).await;
    in_request_order(&mut deleted, &self.ids, |checkpoint| {
      &checkpoint.id
    });
    Ok(deleted)
  }
}
