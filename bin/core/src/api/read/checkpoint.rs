use cicada_client::api::read::{
  GetCheckpoint, GetCheckpointInfo, ListCheckpoints,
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
    ensure_client_checkpoint_target_permission(client, &self.target)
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
    let checkpoint =
      query::checkpoint::get_checkpoint_list_item(&self.id.0).await?;
    ensure_client_checkpoint_target_permission(
      client,
      &checkpoint.target,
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
    let checkpoint =
      query::checkpoint::get_checkpoint(&self.id.0).await?;
    ensure_client_checkpoint_target_permission(
      client,
      &checkpoint.target,
    )
    .await?;
    decrypt_checkpoint(checkpoint).await
  }
}
