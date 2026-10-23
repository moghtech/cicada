use cicada_client::{
  api::read::{GetCheckpoint, GetCheckpointInfo, ListCheckpoints},
  entities::checkpoint::CheckpointTarget,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
  encryption::decrypt_checkpoint,
  permission::ensure_client_checkpoint_target_permission,
};

impl Resolve<ReadArgs> for ListCheckpoints {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Checkpoint history is for users: devices read the current
    // contents (rendered), never the history behind them.
    client.users_only()?;
    ensure_client_checkpoint_target_permission(
      client,
      &self.target,
      false,
      match &self.target {
        CheckpointTarget::Node(_) => "No node found with given ID",
        CheckpointTarget::Secret(_) => {
          "No secret found with given ID"
        }
      },
    )
    .await?;
    query::checkpoint::list_checkpoints(
      self.target,
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetCheckpointInfo {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Users only, like ListCheckpoints.
    client.users_only()?;
    let checkpoint =
      query::checkpoint::get_checkpoint_list_item(&self.id.0).await?;
    ensure_client_checkpoint_target_permission(
      client,
      &checkpoint.target,
      false,
      "No checkpoint found with given ID",
    )
    .await?;
    Ok(checkpoint)
  }
}

impl Resolve<ReadArgs> for GetCheckpoint {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Users only, like ListCheckpoints.
    client.users_only()?;
    let checkpoint =
      query::checkpoint::get_checkpoint(&self.id.0).await?;
    ensure_client_checkpoint_target_permission(
      client,
      &checkpoint.target,
      true,
      "No checkpoint found with given ID",
    )
    .await?;
    decrypt_checkpoint(checkpoint).await
  }
}
