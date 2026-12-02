use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, U64, device::DeviceId};

/// One run of a device's change hook: a periphery reports each
/// attempt to Core right after it finishes
/// ([crate::api::write::ReportHookRun]), and the device page lists
/// them ([crate::api::read::ListHookRuns]). An application loader
/// sends a report for each change before the signal or exit of
/// `CICADA_EXIT_ON_CHANGE`. The record carries what the device's own
/// log line says about the run: the hook (its spec with credentials
/// redacted), the action, the change it ran for, how long it took,
/// what it reported while it ran, and what it failed with. Rows are
/// deleted with their device, and pruned to the Core config's
/// `device_log_retention_cap` / `device_log_retention_days`.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct HookRunRecord {
  /// The unique hook run id
  pub id: HookRunId,
  /// The device the hook ran on.
  pub device: DeviceId,
  /// The hook, as the device's config spells it with credentials
  /// redacted (the spec `mounts|action=target|...`). For a loader,
  /// the hook is the setting, for example
  /// `CICADA_EXIT_ON_CHANGE=SIGHUP`.
  pub hook: String,
  /// What the action did, one line, eg. `container restart app`.
  pub action: String,
  /// What reported the change the hook ran for.
  pub trigger: HookTrigger,
  /// The changed mounts' names. For a loader, the names are the
  /// `cicada://` paths of the changed entries, without the scheme.
  pub mounts: Vec<String>,
  /// The changed mounts' mountpoints, parallel to `mounts`.
  pub mountpoints: Vec<String>,
  /// The environments of the changed mounts, in order, deduped.
  pub environments: Vec<String>,
  /// Which attempt at this change the run was, counting from 1:
  /// a failed run is retried with backoff until `max_attempts`.
  pub attempt: u32,
  /// The most attempts the change gets (the hook's retries plus
  /// the first run).
  pub max_attempts: u32,
  /// How long the run took, in milliseconds.
  pub duration_ms: U64,
  /// What the run failed with; null when it succeeded.
  pub error: Option<String>,
  /// What the action reported while it ran (an exec's output, an
  /// http response, the containers acted on), bounded; null when
  /// it reported nothing.
  pub output: Option<String>,
  /// When Core recorded the run (the device reports right after
  /// the run finishes), as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
}

/// The maximum length of `hook` and of `action` in a stored hook
/// run, in bytes. Cicada cuts a longer value and keeps its start.
/// Cicada does not reject a report because it is too long.
pub const MAX_HOOK_RUN_TEXT_BYTES: usize = 2048;

/// The maximum length of `error` in a stored hook run, in bytes.
/// This is the same limit as for an error in the audit log.
pub const MAX_HOOK_RUN_ERROR_BYTES: usize = 4096;

/// The maximum length of `output` in a stored hook run, in bytes.
/// Periphery keeps the output of a run in this limit.
pub const MAX_HOOK_RUN_OUTPUT_BYTES: usize = 8192;

/// The maximum number of entries in each of `mounts`, `mountpoints`
/// and `environments` of a stored hook run. Cicada keeps the first
/// entries.
pub const MAX_HOOK_RUN_MOUNTS: usize = 64;

/// The maximum length of one entry in `mounts`, `mountpoints` and
/// `environments`, in bytes.
pub const MAX_HOOK_RUN_MOUNT_BYTES: usize = 1024;

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct HookRunId(pub String);

crate::resource_id!(HookRunId, "hookrun");

/// What reported the change a hook ran for.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum HookTrigger {
  /// A sync pass found different contents. A periphery writes them
  /// to the target of the mount. A loader keeps them for its
  /// application.
  Sync,
  /// Core pushed a change event for a FUSE mount, which serves its
  /// contents live and writes nothing.
  Event,
}

/// The sortable [crate::api::read::ListHookRuns] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum HookRunSortBy {
  /// Sort by run time, most recent first. Default.
  #[default]
  CreatedAt,
  /// Sort by hook label (case insensitive), A to Z.
  Hook,
  /// Sort by run duration, longest first.
  Duration,
}
