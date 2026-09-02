use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::checkpoint::{
    CheckpointEntity, CheckpointId, CheckpointListItem,
    CheckpointSortBy, CheckpointTarget,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListCheckpoints",
  description = "List available checkpoints for a file",
  request_body(content = ListCheckpoints),
  responses(
    (status = 200, description = "List of checkpoints", body = ListCheckpointsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_checkpoints() {}

/// List checkpoints. Response: [ListCheckpointsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListCheckpointsResponse)]
#[error(mogh_error::Error)]
pub struct ListCheckpoints {
  /// Get checkpoints for this node (file) or secret
  pub target: CheckpointTarget,
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [CheckpointSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: CheckpointSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [CheckpointSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListCheckpoints].
#[typeshare]
pub type ListCheckpointsResponse = Vec<CheckpointListItem>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetCheckpoint",
  description = "Get a specific checkpoint by id",
  request_body(content = GetCheckpoint),
  responses(
    (status = 200, description = "The requested checkpoint", body = GetCheckpointResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_checkpoint() {}

/// Get a specific checkpoint by id. Response: [GetCheckpointResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetCheckpointResponse)]
#[error(mogh_error::Error)]
pub struct GetCheckpoint {
  /// Checkpoint id
  pub id: CheckpointId,
}

/// Response for [GetCheckpoint].
#[typeshare]
pub type GetCheckpointResponse = CheckpointEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetCheckpointInfo",
  description = "Get a checkpoint's list info by id, without its data",
  request_body(content = GetCheckpointInfo),
  responses(
    (status = 200, description = "The checkpoint info", body = GetCheckpointInfoResponse),
    (status = 404, description = "Failed to find checkpoint with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_checkpoint_info() {}

/// Get a checkpoint's list info (name, target, timestamps) by id,
/// without fetching or decrypting its data, for rendering
/// references cheaply. Response: [GetCheckpointInfoResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetCheckpointInfoResponse)]
#[error(mogh_error::Error)]
pub struct GetCheckpointInfo {
  /// Checkpoint id
  pub id: CheckpointId,
}

/// Response for [GetCheckpointInfo].
#[typeshare]
pub type GetCheckpointInfoResponse = CheckpointListItem;
