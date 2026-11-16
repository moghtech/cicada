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
  description = "List the checkpoints of a file or secret",
  request_body(content = ListCheckpoints),
  responses(
    (status = 200, description = "List of checkpoints", body = [CheckpointListItem]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Not a user client, or the target's filesystem / environment is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find the target (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_checkpoints() {}

/// List the checkpoints of a file or secret.
/// Response: [ListCheckpointsResponse].
///
/// Checkpoint history is for users: devices are refused
/// (FORBIDDEN). A user needs `file:list` on a file's filesystem, or
/// `secret:list` on a secret's environment (FORBIDDEN otherwise).
/// The history of an archived target (a file on an archived
/// filesystem and a secret in an archived environment included) is
/// served to admins only: to anyone else the target is the 404 of
/// a missing one. Managing checkpoints needs `checkpoint:update` /
/// `checkpoint:delete` on the target's filesystem or environment.
///
/// A version destroyed through the Vault API keeps only a
/// tombstone for the KV metadata: it is not listed here, and the
/// checkpoint reads and writes by id answer 404 for it.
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
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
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
  description = "Get a specific checkpoint by id, with its data",
  request_body(content = GetCheckpoint),
  responses(
    (status = 200, description = "The requested checkpoint", body = GetCheckpointResponse),
    (status = 403, description = "Not a user client, or the target's filesystem / environment is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find checkpoint with given id (or its target is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_checkpoint() {}

/// Get a specific checkpoint by id, with its decrypted data.
/// Response: [GetCheckpointResponse].
///
/// Users only, with `file:read` on the target's filesystem or
/// `secret:read` on its environment (FORBIDDEN otherwise; a
/// checkpoint of an archived target is admins only, a 404 to anyone
/// else).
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
    (status = 403, description = "Not a user client, or the target's filesystem / environment is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find checkpoint with given id (or its target is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_checkpoint_info() {}

/// Get a checkpoint's list info (name, target, timestamps) by id,
/// without fetching or decrypting its data, for rendering
/// references cheaply. Users only, with the list of the
/// checkpoint's target, like [ListCheckpoints] (FORBIDDEN
/// otherwise; a checkpoint of an archived target is admins only,
/// a 404 to anyone else). Response: [GetCheckpointInfoResponse].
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
