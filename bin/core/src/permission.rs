use std::collections::HashSet;

use axum::http::StatusCode;
use cicada_client::entities::{
  checkpoint::CheckpointTarget,
  filesystem::{FilesystemId, FilesystemRecord},
};
use mogh_error::{AddStatusCodeError as _, anyhow::Context as _};

use crate::{
  auth::middleware::Client,
  db::{
    pool,
    query::{
      filesystem::list_all_filesystems,
      policy::list_policies_for_client,
    },
    row::filesystem_record,
  },
};

pub async fn list_filesystems_for_client(
  client: &Client,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  if let Client::User(user) = client
    && user.admin
  {
    return list_all_filesystems().await;
  }

  let filesystem_ids = list_policies_for_client(client)
    .await?
    .into_iter()
    .flat_map(|p| p.filesystems)
    .map(|id| crate::db::sql::id_uuid(&id))
    .collect::<mogh_error::Result<HashSet<_>>>()?;

  sqlx::query(
    "SELECT * FROM filesystems WHERE id = ANY($1) ORDER BY LOWER(name), name",
  )
  .bind(filesystem_ids.into_iter().collect::<Vec<_>>())
  .fetch_all(pool())
  .await
  .context("Failed to query database for filesystems")?
  .iter()
  .map(filesystem_record)
  .collect()
}

pub async fn ensure_client_filesystem_permission(
  client: &Client,
  filesystem: FilesystemId,
  write_required: bool,
) -> mogh_error::Result<()> {
  if let Client::User(user) = client
    && user.admin
  {
    return Ok(());
  }

  let policies = list_policies_for_client(client).await?;

  // Check if any policy grants access to the whole filesystem
  if policies.iter().any(|policy| {
    let fs_access =
      policy.filesystems.iter().any(|fs| fs.0 == filesystem.0);
    if write_required {
      fs_access && policy.filesystem_write
    } else {
      fs_access
    }
  }) {
    return Ok(());
  }

  Err(
    mogh_error::anyhow::anyhow!("Permission denied")
      .status_code(StatusCode::FORBIDDEN),
  )
}

pub async fn ensure_client_checkpoint_target_permission(
  client: &Client,
  target: &CheckpointTarget,
) -> mogh_error::Result<()> {
  match target {
    CheckpointTarget::Node(id) => {
      let node = crate::db::query::node::get_node(&id.0).await?;
      // Don't know filesystem id for perm check until node query.
      ensure_client_filesystem_permission(
        client,
        node.filesystem.clone(),
        false,
      )
      .await
    }
    // All users can list secret checkpoints, this does not get data
    CheckpointTarget::Secret(_) => Ok(()),
  }
}
