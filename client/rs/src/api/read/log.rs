use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    ClientType, U64,
    log::{LogOperation, LogRecord, LogSortBy, LogTargetKind},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListLogs",
  description = "List audit logs, at most 1000 per page. Needs log:read.",
  request_body(content = ListLogs),
  responses(
    (status = 200, description = "List of audit logs", body = [LogRecord]),
    (status = 400, description = "An invalid filter, or too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Needs log:read", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_logs() {}

/// List audit logs, most recent first, at most 1000 per page (see
/// `limit`). Needs `log:read`. An admin lists every record, another
/// client the records of what its other capabilities list, its own,
/// and those without a target of the principals it reaches.
/// Response: [ListLogsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListLogsResponse)]
#[error(mogh_error::Error)]
pub struct ListLogs {
  /// Only list logs for these operations (Read / Create /
  /// Update / Archive / Delete / Login). Empty: all operations.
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
  /// Only list logs involving these resources, as their actor or
  /// as their target (matched like `targets`): a device's own
  /// requests together with the requests that changed it, or
  /// handed it a recovery key. Empty: no filter.
  #[serde(default)]
  pub involving: Vec<String>,
  /// Only list logs targeting these kinds of resources.
  /// Empty: all target kinds.
  #[serde(default)]
  pub target_kinds: Vec<LogTargetKind>,
  /// Only list logs whose target has one of these names, exactly.
  /// For the resources recorded by name because they have no id:
  /// the login providers and trusted issuers from the Core config
  /// (a login through one targets it by name). Combine with
  /// `target_kinds`, since names are only unique within a kind.
  /// A name over 1024 bytes is recorded cut, marked with `…` plus
  /// a short hash, so only that recorded form matches.
  /// Empty: all names.
  #[serde(default)]
  pub target_names: Vec<String>,
  /// Only list logs whose client ip lies within one of these CIDR
  /// ranges (`10.0.0.0/8`, `2001:db8::/32`) or equals one of these
  /// bare ips. IPv4-mapped IPv6 entries match as their IPv4 form,
  /// like the recorded ips. Blank entries are ignored, an invalid
  /// one is a 400. Empty: all ips.
  #[serde(default)]
  pub ips: Vec<String>,
  /// Only list requests of these methods (`GetNode`,
  /// `CreateSecret`), exactly: what the dashboard's method ranking
  /// links with. Blank entries are ignored. Empty: all methods.
  #[serde(default)]
  pub methods: Vec<String>,
  /// Only list failed requests (`true`: the ones recorded with an
  /// error message, what the dashboard counts as errors) or
  /// successful ones (`false`). Unset: both.
  pub failed: Option<bool>,
  /// Only list entries whose method, actor name, target name,
  /// client ip or error message contains every term as a case
  /// insensitive substring.
  /// Empty: no term filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// At most `1000`: unlike the other listings, an explicit `0`
  /// does not return everything but pages of 1000, as does any
  /// larger limit. Page through the rest.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  /// A page past the end of the list comes back empty.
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

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetActivity",
  description = "Summarize recent activity from the audit logs. Needs log:read.",
  request_body(content = GetActivity),
  responses(
    (status = 200, description = "The activity summary", body = GetActivityResponse),
    (status = 403, description = "Needs log:read", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_activity() {}

/// Summarize the audit logs of the last `days` days for
/// dashboards: a per-day time series, the busiest actors, methods,
/// filesystems and environments, and the operation mix. Every
/// figure counts audit records: a deduped read record counts as
/// its `count`, and a request addressing several resources (a
/// batch delete, a secret create recorded against the secret and
/// its environment) counts once per resource. Failed requests are
/// counted separately as errors. Needs `log:read`, and counts the
/// records [ListLogs] shows the client.
/// Response: [GetActivityResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetActivityResponse)]
#[error(mogh_error::Error)]
pub struct GetActivity {
  /// The window: today and the `days - 1` days before it.
  /// Default: `7`. Clamped to `1..=90`.
  pub days: Option<u32>,
  /// The IANA time zone (`Europe/Berlin`) the days are cut in,
  /// so the buckets line up with the viewer's calendar. Every day
  /// of the window is one local calendar day in this zone, days
  /// the zone's clocks skip over midnight included.
  /// Surrounding whitespace is trimmed, and a blank value means
  /// unset. Default: `UTC`. An unknown zone (or an offset outside
  /// the valid range) is a bad request.
  pub timezone: Option<String>,
  /// How many entries the ranked lists (actors, methods,
  /// filesystems, environments) carry. Default: `10`.
  /// Clamped to `1..=100`.
  pub top: Option<u32>,
}

/// Response for [GetActivity].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetActivityResponse {
  /// The window the summary covers, in days.
  pub days: u32,
  /// The time zone the days were cut in.
  pub timezone: String,
  /// One bucket per day of the window, oldest first; days without
  /// activity are present with zero counts.
  pub buckets: Vec<ActivityBucket>,
  /// The request totals of the window per operation class.
  /// Operations with no requests are omitted.
  pub operations: Vec<OperationActivity>,
  /// The busiest api methods of the window, most requests first.
  pub methods: Vec<MethodActivity>,
  /// The busiest clients of the window, most requests first.
  pub actors: Vec<ActorActivity>,
  /// The most accessed filesystems of the window (requests
  /// addressing the filesystem or any of its nodes), most requests
  /// first.
  pub filesystems: Vec<ResourceActivity>,
  /// The most accessed environments of the window (requests
  /// addressing the environment, plus the file reads interpolated
  /// with it), most requests first.
  pub environments: Vec<ResourceActivity>,
}

/// One day of [GetActivityResponse::buckets].
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ActivityBucket {
  /// The day as `YYYY-MM-DD` in the response time zone.
  pub date: String,
  /// Successful content reads (see [LogRecord] for which reads
  /// are audited).
  pub reads: U64,
  /// Successful writes (creates, updates, archives, deletes).
  pub writes: U64,
  /// Failed requests of any operation.
  pub errors: U64,
}

/// The request total of one operation class, see
/// [GetActivityResponse::operations].
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OperationActivity {
  /// The operation class.
  pub operation: LogOperation,
  /// Requests of the class in the window, failed ones included.
  pub requests: U64,
}

/// The request total of one api method, see
/// [GetActivityResponse::methods].
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct MethodActivity {
  /// The api method, eg. `GetNode`.
  pub method: String,
  /// Requests in the window, failed ones included.
  pub requests: U64,
  /// The failed requests among them.
  pub errors: U64,
}

/// The request total of one client, see
/// [GetActivityResponse::actors].
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ActorActivity {
  /// The kind of client: User / Device / OnboardingKey.
  pub kind: ClientType,
  /// The client id (a user / device / onboarding key id).
  pub id: String,
  /// The client's name as of its latest request.
  pub name: String,
  /// Requests in the window, failed ones included.
  pub requests: U64,
  /// The failed requests among them.
  pub errors: U64,
}

/// The request total of one filesystem / environment, see
/// [GetActivityResponse::filesystems] and
/// [GetActivityResponse::environments].
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ResourceActivity {
  /// The resource id.
  pub id: String,
  /// The resource's current name; null when it has since been
  /// permanently deleted.
  pub name: Option<String>,
  /// Whether the resource is currently archived.
  pub archived: bool,
  /// Successful content reads addressing it.
  pub reads: U64,
  /// Successful writes addressing it.
  pub writes: U64,
  /// Failed requests addressing it.
  pub errors: U64,
}
