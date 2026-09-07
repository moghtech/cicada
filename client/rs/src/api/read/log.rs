use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::log::{
    LogOperation, LogRecord, LogSortBy, LogTargetKind,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListLogs",
  description = "List audit logs. Admin only.",
  request_body(content = ListLogs),
  responses(
    (status = 200, description = "List of audit logs", body = ListLogsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_logs() {}

/// List audit logs, most recent first. Admin only.
/// Response: [ListLogsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListLogsResponse)]
#[error(mogh_error::Error)]
pub struct ListLogs {
  /// Only list logs for these operations (Read / Create /
  /// Update / Archive / Delete). Empty: all operations.
  #[serde(default)]
  pub operations: Vec<LogOperation>,
  /// Only list logs from these actors, as user / device /
  /// onboarding key ids. Empty: all actors.
  #[serde(default)]
  pub actors: Vec<String>,
  /// Only list logs targeting these resources, as ids of any
  /// resource type. A filesystem id also matches the records of
  /// its nodes (via the target's owning filesystem), and an
  /// environment id also matches the file reads interpolated
  /// with it (via the target's environments).
  /// Empty: all targets.
  #[serde(default)]
  pub targets: Vec<String>,
  /// Only list logs targeting these kinds of resources.
  /// Empty: all target kinds.
  #[serde(default)]
  pub target_kinds: Vec<LogTargetKind>,
  /// Only list entries whose method, actor name or target name
  /// contains every term as a case insensitive substring.
  /// Empty: no term filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [LogSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: LogSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [LogSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListLogs].
#[typeshare]
pub type ListLogsResponse = Vec<LogRecord>;
