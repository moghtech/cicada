//! Records the audit trail (the `logs` table): who made the
//! request and from which ip, the method, and the resource(s) it
//! addressed. Every write request is recorded; reads only when
//! they can return sensitive content (see
//! `ReadRequest::audit_targets`). Repeated successful reads of the
//! same resource by the same client from the same ip within a
//! window collapse into one record with an incremented count
//! (see `db::query::log::create_log`). Recording runs on a spawned
//! task and never fails the request: a failure to record is logged
//! and dropped.

use std::{
  collections::{HashMap, HashSet},
  net::IpAddr,
};

use cicada_client::{
  api::read::{FindNode, FindNodeWithPath},
  entities::{
    ClientType, Iso8601Timestamp,
    checkpoint::CheckpointId,
    environment::{EnvironmentId, EnvironmentRecord},
    log::{LogOperation, LogTargetKind},
    node::NodeKind,
    role::RoleId,
    typeid::ResourceId,
    user::UserId,
  },
};
use uuid::Uuid;

use crate::{
  auth::middleware::Client,
  config::core_config,
  db::query::{
    environment::{
      expand_with_ancestors, normalize_path, resolve_environment_refs,
    },
    log::{
      AuditEnvironment, CreateLogQuery, create_log, node_audit_info,
      node_audit_infos, prune_logs_before, secret_audit_info,
      secret_audit_infos, target_name, target_names,
      targets_archived,
    },
    node as node_query,
  },
};

/// An error with its causes, as `{:#}` renders them, for a message
/// a caller or the audit log reads. A failure the auth rate limiter
/// counted ([mogh_rate_limit::FailedAttempt]) ends at the limiter's
/// note, which already repeats the causes below it:
/// `Invalid api key | You have 4 attempts remaining`, not that
/// followed by `: Invalid api key` again.
pub(crate) fn error_text(
  error: &mogh_error::anyhow::Error,
) -> String {
  let failed_attempt = error
    .downcast_ref::<mogh_rate_limit::FailedAttempt>()
    .map(ToString::to_string);
  let mut parts = Vec::new();
  for cause in error.chain() {
    let text = cause.to_string();
    let last = failed_attempt.as_deref() == Some(text.as_str());
    parts.push(text);
    if last {
      break;
    }
  }
  parts.join(": ")
}

/// How often the retention pass runs after the one at startup.
/// Hourly: rows cross the day-granular cutoff slowly, and a pass
/// on an already pruned table is one cheap index probe.
const PRUNE_INTERVAL: std::time::Duration =
  std::time::Duration::from_secs(60 * 60);

/// Rows deleted per statement by the retention pass. Small enough
/// that each delete is brief (never a long lock on the table every
/// request writes to), large enough that a backlog clears in a
/// handful of statements.
const PRUNE_BATCH: i64 = 10_000;

/// The retention loop: prunes the audit logs and the devices' hook
/// run logs, once at startup and then every [PRUNE_INTERVAL].
/// Audit records older than `audit_days` and hook runs older than
/// `device_days` go in batches of [PRUNE_BATCH]; each device's hook
/// run log is then cut to its `device_cap` newest rows — the
/// backstop behind the insert's own prune, for a cap lowered in the
/// config. A zero setting skips its prune (kept forever / no cap),
/// and so does a number of days reaching back past the calendar
/// (see [retention_days]); the loop is spawned once at Core startup
/// when any is non-zero. Failures are logged and retried on the
/// next pass.
pub async fn prune_loop(
  audit_days: u32,
  device_days: u32,
  device_cap: u32,
) {
  use crate::db::query::hook_run::{
    prune_hook_runs_before, prune_hook_runs_over_cap,
  };
  let audit_days =
    retention_days("audit_log_retention_days", audit_days);
  let device_days =
    retention_days("device_log_retention_days", device_days);
  loop {
    if let Some(cutoff) =
      retention_cutoff(chrono::Utc::now(), audit_days)
    {
      let mut pruned = 0;
      loop {
        match prune_logs_before(cutoff, PRUNE_BATCH).await {
          Ok(0) => break,
          Ok(count) => pruned += count,
          Err(e) => {
            warn!(
              "Failed to prune audit logs older than {cutoff} | {:#}",
              e.error
            );
            break;
          }
        }
      }
      if pruned > 0 {
        info!(
          "Pruned {pruned} audit log record(s) older than {cutoff} \
          ({audit_days} day retention)"
        );
      }
    }
    if let Some(cutoff) =
      retention_cutoff(chrono::Utc::now(), device_days)
    {
      let mut pruned = 0;
      loop {
        match prune_hook_runs_before(cutoff, PRUNE_BATCH).await {
          Ok(0) => break,
          Ok(count) => pruned += count,
          Err(e) => {
            warn!(
              "Failed to prune hook runs older than {cutoff} | {:#}",
              e.error
            );
            break;
          }
        }
      }
      if pruned > 0 {
        info!(
          "Pruned {pruned} hook run record(s) older than {cutoff} \
          ({device_days} day retention)"
        );
      }
    }
    if device_cap > 0 {
      match prune_hook_runs_over_cap(i64::from(device_cap)).await {
        Ok(0) => {}
        Ok(pruned) => info!(
          "Pruned {pruned} hook run record(s) past their device's \
          {device_cap} newest"
        ),
        Err(e) => warn!(
          "Failed to prune hook runs over the device cap | {:#}",
          e.error
        ),
      }
    }
    tokio::time::sleep(PRUNE_INTERVAL).await;
  }
}

/// A retention setting as the retention loop applies it: `days`,
/// or 0 (keep everything, warned about once) when that many days
/// before now is before the earliest date chrono represents (the
/// year -262143, past ~95 million days). An operator setting a
/// huge number for "keep forever" gets that, where the cutoff's
/// subtraction used to panic and end the loop, the hook run cap
/// prune with it.
fn retention_days(setting: &str, days: u32) -> u32 {
  if days > 0 && retention_cutoff(chrono::Utc::now(), days).is_none()
  {
    warn!(
      "{setting} = {days} reaches back past the calendar: \
      keeping every record, as 0 does"
    );
    return 0;
  }
  days
}

/// The records older than this go: `days` before `now`. None for 0
/// (keep everything), and for a number of days reaching back past
/// the calendar.
fn retention_cutoff(
  now: chrono::DateTime<chrono::Utc>,
  days: u32,
) -> Option<chrono::DateTime<chrono::Utc>> {
  if days == 0 {
    return None;
  }
  now
    .checked_sub_signed(chrono::TimeDelta::try_days(i64::from(days))?)
}

/// A node referenced indirectly by a read request, carrying the
/// request's own lookup parameters. The record targets the
/// individual node rather than just its filesystem: the node the
/// read found ([FoundNode]), or, when it found none (a failed read),
/// the node the audit task looks up by these parameters.
pub enum NodeLocator {
  /// FindNode: filesystem + inode / parent + name.
  Find(FindNode),
  /// FindNodeWithPath: filesystem + path.
  Path(FindNodeWithPath),
}

/// The node a read found by its [NodeLocator], handed from the read
/// resolver to the read's record (`ReadArgs::found_node`), which
/// targets it as found instead of looking the node up again: its
/// row holds the file's contents, and a path is one query per
/// component.
#[derive(Debug, Clone)]
pub struct FoundNode {
  id: Option<Uuid>,
  name: String,
  filesystem: Option<Uuid>,
  folder: bool,
}

impl FoundNode {
  pub fn of(node: &crate::db::records::NodeRecord) -> FoundNode {
    FoundNode {
      id: node.id.to_u128().ok().map(Uuid::from_u128),
      name: node.name.clone(),
      filesystem: node.filesystem.to_u128().ok().map(Uuid::from_u128),
      folder: node.kind == NodeKind::Folder,
    }
  }

  #[cfg(test)]
  pub(crate) fn new(
    id: Uuid,
    name: &str,
    filesystem: Uuid,
    folder: bool,
  ) -> FoundNode {
    FoundNode {
      id: Some(id),
      name: name.to_string(),
      filesystem: Some(filesystem),
      folder,
    }
  }
}

/// A read's targets with the node it found ([FoundNode]) in place of
/// its locator: nothing for the record to look up. `None` (no
/// record) for a folder: folder reads carry no file contents, and
/// are not recorded.
pub fn with_found_node(
  targets: Vec<AuditTarget>,
  found: &FoundNode,
) -> Option<Vec<AuditTarget>> {
  let mut targets = targets;
  for target in &mut targets {
    if target.locator.take().is_none() {
      continue;
    }
    if found.folder {
      return None;
    }
    target.id = found.id;
    target.name = Some(found.name.clone());
    target.filesystem = found.filesystem;
  }
  Some(targets)
}

/// A resource a request addresses, extracted from the request
/// before it resolves.
pub struct AuditTarget {
  kind: LogTargetKind,
  pub(crate) id: Option<Uuid>,
  name: Option<String>,
  /// Overrides the request's operation class on this target's
  /// record: set to Archive when a delete turned out to archive.
  operation: Option<LogOperation>,
  /// Set for node targets referenced indirectly, see
  /// [NodeLocator].
  locator: Option<NodeLocator>,
  /// The owning filesystem, recorded on node targeted rows so the
  /// filesystem target filter surfaces them. Filled by enrichment
  /// for id referenced nodes (before the resolve for deletes, see
  /// [snapshot_names]).
  filesystem: Option<Uuid>,
  /// The environments an interpolated file read applied, by
  /// reference (id or path) as the request gave them (in order).
  /// Resolved to ids and paths by enrichment; see
  /// [AuditTarget::interpolating].
  environments: Vec<String>,
  /// The environment a secret target belongs to, by id, when the
  /// request names it (see [AuditTarget::in_environment]);
  /// resolved to a name by enrichment. Secret targets referenced by
  /// id learn theirs from the row instead (a delete before it
  /// resolves, see [snapshot_names]).
  environment: Option<Uuid>,
  /// [environments](Self::environments) / [environment](Self::environment)
  /// resolved, set by enrichment.
  resolved_environments: Vec<AuditEnvironment>,
  /// The read served what the environments it references inherit
  /// (see [AuditTarget::inheriting]): enrichment records their
  /// ancestors too.
  inherits: bool,
  /// An Environment target referenced by path (see
  /// [AuditTarget::environment_ref]), or a Role target by a built-in
  /// role's name ([AuditTarget::role_ref]): enrichment resolves it
  /// to the id.
  resolves: bool,
}

impl AuditTarget {
  /// A target referenced by typed id. A malformed id yields no
  /// target (the request fails with BAD_REQUEST anyway).
  pub fn id<T: ResourceId>(
    kind: LogTargetKind,
    id: &T,
  ) -> Option<AuditTarget> {
    Some(AuditTarget {
      kind,
      id: Some(Uuid::from_u128(id.to_u128().ok()?)),
      name: None,
      operation: None,
      locator: None,
      filesystem: None,
      environments: Vec::new(),
      environment: None,
      resolved_environments: Vec::new(),
      inherits: false,
      resolves: false,
    })
  }

  /// With the name snapshot known up front. A hard delete takes
  /// the row, and with it the name the record would otherwise look
  /// up once written, so callers deleting a row they hold name it
  /// here.
  pub fn named(mut self, name: impl Into<String>) -> AuditTarget {
    self.name = Some(name.into());
    self
  }

  /// An Environment target referenced by id or path, as the
  /// requests taking either give it (UpdateEnvironmentEnvFile): a
  /// path resolves to the environment's id in enrichment, so the
  /// environment's own trail (filtered by id) finds the request.
  /// One no active environment has keeps the path alone.
  pub fn environment_ref(reference: &str) -> Option<AuditTarget> {
    AuditTarget::id(
      LogTargetKind::Environment,
      &EnvironmentId(reference.to_string()),
    )
    .or_else(|| {
      let mut target =
        AuditTarget::name(LogTargetKind::Environment, reference)?;
      target.resolves = true;
      Some(target)
    })
  }

  /// A Role target referenced by id, or a built-in role by its name
  /// (UpdateRole, ResetRole): a name resolves to the role's id in
  /// enrichment, so the role's own trail (filtered by id) finds the
  /// request.
  pub fn role_ref(reference: &str) -> Option<AuditTarget> {
    AuditTarget::id(
      LogTargetKind::Role,
      &RoleId(reference.to_string()),
    )
    .or_else(|| {
      let mut target =
        AuditTarget::name(LogTargetKind::Role, reference)?;
      target.resolves = true;
      Some(target)
    })
  }

  /// A user referenced by id or username (as `AssignUserGroups`
  /// takes it): by id when the reference is one, else by name,
  /// resolved like [role_ref](Self::role_ref).
  pub fn user_ref(reference: &str) -> Option<AuditTarget> {
    AuditTarget::id(
      LogTargetKind::User,
      &UserId(reference.to_string()),
    )
    .or_else(|| {
      let mut target =
        AuditTarget::name(LogTargetKind::User, reference)?;
      target.resolves = true;
      Some(target)
    })
  }

  /// The targets for a batch request's typed ids, one per resource:
  /// a repeated id (in any spelling, ids decode case-insensitively)
  /// is the first one's target, so a batch naming one id many times
  /// records it once.
  pub fn ids<T: ResourceId>(
    kind: LogTargetKind,
    ids: &[T],
  ) -> Vec<AuditTarget> {
    let mut seen =
      std::collections::HashSet::with_capacity(ids.len());
    ids
      .iter()
      .filter_map(|id| Self::id(kind, id))
      .filter(|target| seen.insert(target.id))
      .collect()
  }

  /// A target referenced by name.
  pub fn name(
    kind: LogTargetKind,
    name: impl Into<String>,
  ) -> Option<AuditTarget> {
    Some(AuditTarget {
      kind,
      id: None,
      name: Some(name.into()),
      operation: None,
      locator: None,
      filesystem: None,
      environments: Vec::new(),
      environment: None,
      resolved_environments: Vec::new(),
      inherits: false,
      resolves: false,
    })
  }

  /// A node target referenced by name (creates), carrying the
  /// owning filesystem for the filesystem target filter.
  pub fn node_name<T: ResourceId>(
    name: impl Into<String>,
    filesystem: &T,
  ) -> Option<AuditTarget> {
    Some(AuditTarget {
      kind: LogTargetKind::Node,
      id: None,
      name: Some(name.into()),
      operation: None,
      locator: None,
      filesystem: filesystem.to_u128().ok().map(Uuid::from_u128),
      environments: Vec::new(),
      environment: None,
      resolved_environments: Vec::new(),
      inherits: false,
      resolves: false,
    })
  }

  /// A node target referenced indirectly (FindNode /
  /// FindNodeWithPath), resolved to the node row when the record
  /// is written.
  pub fn node(locator: NodeLocator) -> Option<AuditTarget> {
    let (interpolated, environments) = match &locator {
      NodeLocator::Find(r) => {
        (r.interpolated, r.environments.clone())
      }
      NodeLocator::Path(r) => {
        (r.interpolated, r.environments.clone())
      }
    };
    Some(
      AuditTarget {
        kind: LogTargetKind::Node,
        id: None,
        name: None,
        operation: None,
        locator: Some(locator),
        filesystem: None,
        environments: Vec::new(),
        environment: None,
        resolved_environments: Vec::new(),
        inherits: false,
        resolves: false,
      }
      .interpolating(interpolated, &environments),
    )
  }

  /// Records the environments a file read interpolates into the
  /// contents (the node reads' `interpolated` + `environments`
  /// parameters), so the trail shows whose secrets a read
  /// revealed: the requested ones and, since interpolation expands
  /// each to its ancestor chain, the ancestors they inherit (see
  /// [AuditTarget::inheriting]). Without `interpolated` the server
  /// ignores the list, and so does the record.
  pub fn interpolating(
    mut self,
    interpolated: bool,
    environments: &[String],
  ) -> AuditTarget {
    if interpolated {
      self.environments = environments.to_vec();
      self.inherits = true;
    }
    self
  }

  /// Marks a read serving what the environments it references
  /// inherit from their ancestors: an environment export without
  /// `local_only` or a Vault map read (on an Environment target,
  /// referenced by id or path), and an interpolated file read (see
  /// [AuditTarget::interpolating]). Enrichment then records the
  /// ancestors among the record's environments, root first ahead
  /// of the environment inheriting them, so filtering by a parent
  /// surfaces its descendants' reads of what it holds. An
  /// Environment target keeps itself as the target (resolving a
  /// path reference to its id) and records only its ancestors.
  pub fn inheriting(mut self, inherits: bool) -> AuditTarget {
    self.inherits = inherits;
    self
  }

  /// The environment a secret target belongs to when the request
  /// itself names it (a CreateSecret's `environment`). The record
  /// carries it, so the environment's trail shows the secret's
  /// requests, including the ones that failed before a row
  /// existed. Secret targets referenced by id learn theirs from the
  /// row in enrichment, so only name-referenced ones need this.
  pub fn in_environment(
    mut self,
    environment: &EnvironmentId,
  ) -> AuditTarget {
    self.environment =
      environment.to_u128().ok().map(Uuid::from_u128);
    self
  }

  /// [Self::in_environment] for a request referencing the
  /// environment by id or name (FindSecret's `environment`). An id
  /// resolves to its name, a name to its id, in enrichment.
  pub fn in_environment_ref(
    mut self,
    environment: &str,
  ) -> AuditTarget {
    match EnvironmentId(environment.to_string()).to_u128() {
      Ok(id) => self.environment = Some(Uuid::from_u128(id)),
      Err(_) => self.environments.push(environment.to_string()),
    }
    self
  }
}

/// Attaches a created resource's id — lifted out of the create
/// response by the write dispatch — to the created target: the
/// first id-less target. Skips targets that already carry an id
/// (a CopyNode's source), so the record links the created
/// resource.
pub fn attach_created_id(targets: &mut [AuditTarget], id: Uuid) {
  let created = targets
    .iter_mut()
    .find(|target| target.id.is_none() && target.locator.is_none());
  if let Some(target) = created {
    target.id = Some(id);
  }
}

/// What [snapshot_names] takes from a target's row: its name, and
/// for a node its filesystem, for a secret its environment.
struct Snapshot {
  name: String,
  filesystem: Option<Uuid>,
  environment: Option<Uuid>,
}

/// Names the id targets of a delete which have no name yet, from
/// their rows while they are there: a removed row is gone by the
/// time the record is written, and its name with it. That is a
/// hard deleted kind (a user, a login provider) and the second
/// delete of an archiving kind alike, which purges what the first
/// archived (and only the record learns which one happened). Node
/// targets keep their filesystem and secret targets their
/// environment the same way, which the enrichment would otherwise
/// look up; it leaves what it finds here in place.
///
/// One query per kind of target, however many ids a batch names:
/// the snapshot is taken before the request resolves, so before
/// its gate, for a caller the gate may refuse. A query per id let
/// any caller queue as many lookups on the pool as its body had
/// ids.
pub async fn snapshot_names(targets: &mut [AuditTarget]) {
  let mut wanted = HashMap::<LogTargetKind, Vec<Uuid>>::new();
  for target in targets.iter() {
    if let (Some(id), None) = (target.id, &target.name) {
      wanted.entry(target.kind).or_default().push(id);
    }
  }
  let mut snapshots =
    HashMap::<(LogTargetKind, Uuid), Snapshot>::new();
  for (kind, ids) in wanted {
    let found = match kind {
      LogTargetKind::Node => {
        node_audit_infos(&ids).await.map(|found| {
          found
            .into_iter()
            .map(|(id, (name, filesystem, _))| {
              let snapshot = Snapshot {
                name,
                filesystem: Some(filesystem),
                environment: None,
              };
              (id, snapshot)
            })
            .collect::<Vec<_>>()
        })
      }
      LogTargetKind::Secret => {
        secret_audit_infos(&ids).await.map(|found| {
          found
            .into_iter()
            .map(|(id, (name, environment, _))| {
              let snapshot = Snapshot {
                name,
                filesystem: None,
                environment: Some(environment),
              };
              (id, snapshot)
            })
            .collect()
        })
      }
      kind => target_names(kind, &ids).await.map(|found| {
        found
          .into_iter()
          .map(|(id, name)| {
            let snapshot = Snapshot {
              name,
              filesystem: None,
              environment: None,
            };
            (id, snapshot)
          })
          .collect()
      }),
    };
    match found {
      Ok(found) => snapshots.extend(
        found
          .into_iter()
          .map(|(id, snapshot)| ((kind, id), snapshot)),
      ),
      Err(e) => error!(
        "Failed to snapshot the audit log target names: {:#}",
        e.error
      ),
    }
  }
  for target in targets.iter_mut() {
    let snapshot = match (target.id, &target.name) {
      (Some(id), None) => snapshots.get(&(target.kind, id)),
      _ => None,
    };
    let Some(snapshot) = snapshot else {
      continue;
    };
    target.name = Some(snapshot.name.clone());
    if snapshot.filesystem.is_some() {
      target.filesystem = snapshot.filesystem;
    }
    if snapshot.environment.is_some() {
      target.environment = snapshot.environment;
    }
  }
}

/// The authenticated client an audited request came from.
pub struct AuditActor {
  pub kind: ClientType,
  pub id: Uuid,
  /// The name at request time. `None` when the caller only knows
  /// the id (the auth surface's hooks): looked up when the record
  /// is written, the id standing in for a user gone since.
  pub name: Option<String>,
}

impl AuditActor {
  /// Core itself, for its own work outside any request (the
  /// startup sync of the workload users): the nil id and the name
  /// `Core`.
  pub fn system() -> AuditActor {
    AuditActor {
      kind: ClientType::System,
      id: Uuid::nil(),
      name: Some(String::from("Core")),
    }
  }
}

/// Records one audit log per target (one target-less log for
/// requests that address no particular resource), on a spawned
/// task so the response is never delayed. `ip` is the client ip
/// the request came from (see `mogh_auth_server::request_ip`).
pub fn record(
  operation: LogOperation,
  method: impl std::fmt::Display,
  client: &Client,
  ip: IpAddr,
  targets: Vec<AuditTarget>,
  error: Option<&mogh_error::Error>,
) {
  let Some(actor) = client_actor(client, &method) else {
    return;
  };
  record_actor(operation, method, actor, ip, targets, error, None)
}

/// [record] for a batch request refused before it changed anything
/// (see `api::write::dispatch`): the `targets` given (none, the
/// batch's only id, or the device a recovery key recovers) instead
/// of one record per id, their error prefixed with how many ids the
/// batch named. A caller the gate refuses could otherwise make Core
/// write a row for every id its body carries.
pub fn record_refused_batch(
  operation: LogOperation,
  method: impl std::fmt::Display,
  client: &Client,
  ip: IpAddr,
  targets: Vec<AuditTarget>,
  ids: usize,
  error: &mogh_error::Error,
) {
  let Some(actor) = client_actor(client, &method) else {
    return;
  };
  let noun = if ids == 1 { "id" } else { "ids" };
  let error =
    format!("Batch of {ids} {noun}: {}", error_text(&error.error));
  record_text(
    operation,
    method,
    actor,
    ip,
    targets,
    Some(error),
    None,
  )
}

tokio::task_local! {
  /// The resources (decoded ids) the batch write being resolved
  /// left out because the client may not act on them, see
  /// [refused_in_batch].
  static BATCH_REFUSED: std::cell::RefCell<HashSet<Uuid>>;
}

/// Runs `request`, and hands back with its output the resources it
/// noted with [refused_in_batch]: what the dispatcher's record of a
/// batch's left out ids names as refused ([record_left_out]).
pub async fn collect_batch_refusals<F: std::future::Future>(
  request: F,
) -> (F::Output, HashSet<Uuid>) {
  BATCH_REFUSED
    .scope(std::cell::RefCell::new(HashSet::new()), async move {
      let output = request.await;
      let refused = BATCH_REFUSED.with(|refused| refused.take());
      (output, refused)
    })
    .await
}

/// Notes that the batch write being resolved leaves the resource
/// `id` out because the client may not act on it (a capability it
/// lacks there): the batch rule leaves such ids out and answers with
/// the rest, and the record of what the batch left out says so
/// ([record_left_out]). Called where a batch drops an id for that
/// reason; any other id the batch's answer does not carry was left
/// out for another one (no such resource, nothing to do). Outside a
/// write dispatch (a read, the tests calling a resolver) it does
/// nothing.
pub fn refused_in_batch<Id: ResourceId>(id: &Id) {
  if let Ok(id) = id.to_u128() {
    refused_uuid_in_batch(Uuid::from_u128(id));
  }
}

/// [refused_in_batch] by the decoded id.
pub fn refused_uuid_in_batch(id: Uuid) {
  let _ = BATCH_REFUSED.try_with(|refused| {
    refused.borrow_mut().insert(id);
  });
}

/// The record of the ids a batch write that ran left out (the ids
/// its answer does not carry, `left_out` of the `named` distinct
/// resources it names, `ids` named in all): ONE record, refused,
/// whatever their number, so the trail never shows a write that did
/// not happen and a client cannot make Core write a row per id it
/// sends. `refused` says how many of them the client may not act on
/// (see [refused_in_batch]); the others name no such resource, or
/// had nothing to be done. The record keeps the target when one
/// resource was left out, as [record_refused_batch] does for a
/// batch naming one.
#[allow(clippy::too_many_arguments)]
pub fn record_left_out(
  operation: LogOperation,
  method: impl std::fmt::Display,
  client: &Client,
  ip: IpAddr,
  mut left_out: Vec<AuditTarget>,
  refused: usize,
  named: usize,
  ids: usize,
) {
  let count = left_out.len();
  if count == 0 {
    return;
  }
  // Every filter that drops an id for a capability the client
  // lacks there notes it; a few batches leave ids out in the
  // statement itself (outside the client's managed groups), which
  // the general reason covers.
  let refused = refused.min(count);
  let why = if refused == count {
    String::from("the client may not act on them")
  } else if refused == 0 {
    String::from(
      "out of the client's reach, of no such resource, or with \
      nothing to be done (eg. not archived)",
    )
  } else {
    format!(
      "{refused} the client may not act on, the others out of its \
      reach, of no such resource, or with nothing to be done"
    )
  };
  let error = mogh_error::Error::from(mogh_error::anyhow::anyhow!(
    "{count} of the {named} resources it names left out unchanged: \
    {why}"
  ));
  if count > 1 {
    left_out.clear();
  }
  record_refused_batch(
    operation, method, client, ip, left_out, ids, &error,
  );
}

/// The actor of a request's records: the client, named as it was
/// named at request time. None (logged) for an id that does not
/// decode, which an authenticated client never carries.
fn client_actor(
  client: &Client,
  method: &impl std::fmt::Display,
) -> Option<AuditActor> {
  let (kind, actor_id, name) = match client {
    Client::User(user) => {
      (ClientType::User, user.id.to_u128(), user.username.clone())
    }
    Client::Device(device) => {
      (ClientType::Device, device.id.to_u128(), device.name.clone())
    }
    Client::OnboardingKey(key) => (
      ClientType::OnboardingKey,
      key.id.to_u128(),
      key.name.clone(),
    ),
    // Named after the device it recovers (recovery keys have no
    // name of their own).
    Client::RecoveryKey(key, device) => (
      ClientType::RecoveryKey,
      key.id.to_u128(),
      device.name.clone(),
    ),
  };
  match actor_id {
    Ok(id) => Some(AuditActor {
      kind,
      id: Uuid::from_u128(id),
      name: Some(name),
    }),
    // Authenticated clients always carry well formed ids.
    Err(e) => {
      error!(
        "Invalid actor id recording audit log for {method}: {e}"
      );
      None
    }
  }
}

/// The per-resource records of a request applying a diff (an env
/// file import, a folder sync): one Create / Update / Delete record
/// per resource it actually changed, beside the request-level
/// record the write dispatch adds. Deletes are refined to Archive
/// at record time like everywhere else. An empty list records
/// nothing.
pub fn record_changes(
  method: impl std::fmt::Display + Copy,
  client: &Client,
  ip: IpAddr,
  created: Vec<AuditTarget>,
  updated: Vec<AuditTarget>,
  deleted: Vec<AuditTarget>,
) {
  for (operation, targets) in [
    (LogOperation::Create, created),
    (LogOperation::Update, updated),
    (LogOperation::Delete, deleted),
  ] {
    if !targets.is_empty() {
      record(operation, method, client, ip, targets, None);
    }
  }
}

/// The records of the checkpoints a write's retention removed
/// (`db::query::checkpoint::collect_pruned`): one Delete record per
/// checkpoint, under the write's method, beside the write's own
/// record, so the count of them is the number of checkpoints the
/// write removed. The ids are of rows a transaction removed, which
/// may have rolled back after (a failed request, a part of a batch
/// that did not commit): only those gone from the table when the
/// record is written are recorded. None, nothing recorded.
pub fn record_pruned_checkpoints(
  method: impl std::fmt::Display + Send + 'static,
  client: &Client,
  ip: IpAddr,
  pruned: Vec<CheckpointId>,
) {
  if pruned.is_empty() {
    return;
  }
  let client = client.clone();
  crate::tasks::spawn(async move {
    let ids = pruned
      .iter()
      .filter_map(|id| id.to_u128().ok().map(Uuid::from_u128))
      .collect::<Vec<_>>();
    let remaining =
      match crate::db::query::checkpoint::existing_ids(&ids).await {
        Ok(remaining) => remaining,
        Err(e) => {
          error!(
            "Failed to read the checkpoints a write's retention \
          removed: {:#}",
            e.error
          );
          return;
        }
      };
    let targets = pruned
      .iter()
      .filter(|id| {
        id.to_u128()
          .is_ok_and(|id| !remaining.contains(&Uuid::from_u128(id)))
      })
      .filter_map(|id| AuditTarget::id(LogTargetKind::Checkpoint, id))
      .collect::<Vec<_>>();
    if !targets.is_empty() {
      record(
        LogOperation::Delete,
        method,
        &client,
        ip,
        targets,
        None,
      );
    }
  });
}

/// [record] for a caller holding the actor rather than the request
/// client (the auth surface, see `auth::audit`).
pub fn record_actor(
  operation: LogOperation,
  method: impl std::fmt::Display,
  actor: AuditActor,
  ip: IpAddr,
  targets: Vec<AuditTarget>,
  error: Option<&mogh_error::Error>,
  // When the credential a Login record issued expires; only ever
  // Some for [LogOperation::Login] (the logs_login_expires CHECK
  // refuses it elsewhere).
  login_expires_at: Option<Iso8601Timestamp>,
) {
  let error = error.map(|e| error_text(&e.error));
  record_text(
    operation,
    method,
    actor,
    ip,
    targets,
    error,
    login_expires_at,
  )
}

/// [record_actor] with the error already rendered as the record
/// stores it.
fn record_text(
  operation: LogOperation,
  method: impl std::fmt::Display,
  actor: AuditActor,
  ip: IpAddr,
  targets: Vec<AuditTarget>,
  error: Option<String>,
  login_expires_at: Option<Iso8601Timestamp>,
) {
  let AuditActor {
    kind: actor_type,
    id: actor_id,
    name: actor_name,
  } = actor;
  let method = method.to_string();

  // Tracked: the record of a request answered as Core stops is
  // still written (crate::tasks).
  crate::tasks::spawn(async move {
    let actor_name = match actor_name {
      Some(name) => name,
      None => actor_name_of(actor_type, actor_id).await,
    };
    // Deletes of archivable kinds archive on the first pass and
    // only remove permanently when already archived, so which one
    // happened is only known now: a target still present in
    // archived state was archived by this request. One query per
    // kind of target, however many ids a batch names.
    let mut targets = targets;
    if operation == LogOperation::Delete && error.is_none() {
      let mut ids = HashMap::<LogTargetKind, Vec<Uuid>>::new();
      for target in &targets {
        if let Some(id) = target.id {
          ids.entry(target.kind).or_default().push(id);
        }
      }
      let mut archived = HashSet::new();
      for (kind, ids) in ids {
        match targets_archived(kind, &ids).await {
          Ok(found) => {
            archived.extend(found.into_iter().map(|id| (kind, id)))
          }
          Err(e) => error!(
            "Failed to refine audit delete operation: {:#}",
            e.error
          ),
        }
      }
      for target in &mut targets {
        if target
          .id
          .is_some_and(|id| archived.contains(&(target.kind, id)))
        {
          target.operation = Some(LogOperation::Archive);
        }
      }
    }
    // Folder reads carry no file contents and are not recorded.
    let Some(targets) = enrich(operation, targets).await else {
      return;
    };
    // A request addressing no particular resource still gets one
    // (target-less) record.
    let targets = if targets.is_empty() {
      vec![(operation, None, None, None, None, Vec::new())]
    } else {
      targets
        .into_iter()
        .map(|target| {
          (
            target.operation.unwrap_or(operation),
            Some(target.kind),
            target.id,
            target.name,
            target.filesystem,
            target.resolved_environments,
          )
        })
        .collect()
    };
    for (
      operation,
      target_type,
      target_id,
      target_name,
      target_filesystem,
      target_environments,
    ) in targets
    {
      let create = CreateLogQuery {
        operation,
        method: method.clone(),
        actor_type,
        actor_id,
        actor_name: actor_name.clone(),
        ip,
        target_type,
        target_id,
        target_name,
        target_filesystem,
        target_environments,
        error: error.clone(),
        login_expires_at,
        read_dedupe_disabled: core_config()
          .audit_read_dedupe_disabled,
      };
      if let Err(e) = create_log(create).await {
        error!(
          "Failed to record audit log for {method}: {:#}",
          e.error
        );
      }
    }
  });
}

/// The actor's current name, for records whose caller only had
/// the id. A user gone since (or a kind the auth surface never
/// acts as) is named by its id, so the record still says who.
async fn actor_name_of(kind: ClientType, id: Uuid) -> String {
  let name = match kind {
    ClientType::User => crate::db::query::user::get_user(
      &cicada_client::entities::user::UserId::from_u128(id.as_u128())
        .0,
    )
    .await
    .ok()
    .map(|user| user.username),
    _ => None,
  };
  name.unwrap_or_else(|| {
    cicada_client::entities::user::UserId::from_u128(id.as_u128()).0
  })
}

/// Targets referenced by id alone get a name snapshot, so records
/// stay readable (and term searchable) after the resource is gone.
/// Node locators (FindNode / FindNodeWithPath) resolve to the node
/// row the request addressed, so the record carries the individual
/// node rather than just the filesystem. Node targets get their
/// owning filesystem filled in (`target_filesystem`) — even when
/// the request already named them, like the copy a CopyNode
/// creates — which the ListLogs target filter matches. So filtering
/// by a filesystem surfaces the operations on its nodes without
/// extra rows. The environments which an interpolated read applied
/// resolve from the request's references (ids or paths) to ids
/// (the same active-only lookup the read itself used), their
/// paths kept as name snapshots, and expand to the ancestors the
/// read inherited through, like the read itself (see
/// [AuditTarget::inheriting]; an inheriting environment export
/// records its environment's ancestors the same way). A reference
/// which no active environment has stays name-only, named as the
/// request gave it.
///
/// Returns None when the request read a folder. Folder reads carry
/// no file contents and are not recorded at all.
///
/// pub(crate) for `crate::db::tests`' audit_enrich_suite, which
/// exercises the suppression paths directly.
pub(crate) async fn enrich(
  operation: LogOperation,
  mut targets: Vec<AuditTarget>,
) -> Option<Vec<AuditTarget>> {
  for target in &mut targets {
    let Some(locator) = target.locator.take() else {
      continue;
    };
    let (fallback_name, filesystem) = match &locator {
      NodeLocator::Find(r) => (r.name.clone(), r.filesystem.clone()),
      NodeLocator::Path(r) => {
        (Some(r.path.display().to_string()), r.filesystem.clone())
      }
    };
    // Without the contents: a read that found its node hands it
    // over instead ([with_found_node]), so this lookup only runs
    // for one that failed (a refused one included, whose node may
    // well exist), and needs the node's id, name, filesystem and
    // kind, never its data.
    let found = match locator {
      NodeLocator::Find(r) => {
        node_query::find_node_list_item(r).await
      }
      NodeLocator::Path(r) => {
        node_query::find_node_list_item_with_path(r).await
      }
    };
    match found {
      Ok(node) => {
        if node.kind == NodeKind::Folder
          && operation == LogOperation::Read
        {
          return None;
        }
        target.id = node.id.to_u128().ok().map(Uuid::from_u128);
        target.name = Some(node.name);
        target.filesystem =
          node.filesystem.to_u128().ok().map(Uuid::from_u128);
      }
      // Expected when the request itself failed: no node matches
      // the parameters. Keep what the request carried — the name
      // / path and the filesystem — so the attempt stays visible;
      // with not even a name to fall back on, target the
      // filesystem itself.
      Err(_) => {
        let filesystem =
          filesystem.to_u128().ok().map(Uuid::from_u128);
        match fallback_name {
          Some(name) => {
            target.name = Some(name);
            target.filesystem = filesystem;
          }
          None => {
            target.kind = LogTargetKind::Filesystem;
            target.id = filesystem;
          }
        }
      }
    }
  }
  // A locator that resolved to nothing on a malformed filesystem
  // id has nothing to record.
  targets.retain(|t| t.id.is_some() || t.name.is_some());
  for target in &mut targets {
    let Some(id) = target.id else {
      continue;
    };
    if target.kind == LogTargetKind::Node {
      // A node target needs both its name and its owning
      // filesystem: a create names the resource up front (a
      // CopyNode's copy) but only learns its filesystem here.
      if target.name.is_some() && target.filesystem.is_some() {
        continue;
      }
      match node_audit_info(id).await {
        Ok(Some((name, filesystem, folder))) => {
          if folder && operation == LogOperation::Read {
            return None;
          }
          target.name.get_or_insert(name);
          target.filesystem = Some(filesystem);
        }
        // The node may legitimately be gone already.
        Ok(None) => {}
        Err(e) => {
          error!(
            "Failed to enrich audit log node target: {:#}",
            e.error
          );
        }
      }
      continue;
    }
    if target.kind == LogTargetKind::Secret {
      // A secret target also carries its environment, so the
      // environment's trail shows its secrets' requests: name and
      // environment come from the row in one lookup, unless the
      // request already named both (a create).
      if target.name.is_some() && target.environment.is_some() {
        continue;
      }
      match secret_audit_info(id).await {
        Ok(Some((name, environment, environment_name))) => {
          target.name.get_or_insert(name);
          if target.environment.is_none() {
            target.resolved_environments.push(AuditEnvironment {
              id: Some(environment),
              name: environment_name,
            });
          }
        }
        // Purged already: keep what the request carried.
        Ok(None) => {}
        Err(e) => {
          error!(
            "Failed to enrich audit log secret target: {:#}",
            e.error
          );
        }
      }
      continue;
    }
    // Other kinds only need the name snapshot.
    if target.name.is_some() {
      continue;
    }
    match target_name(target.kind, id).await {
      Ok(name) => target.name = name,
      Err(e) => {
        error!(
          "Failed to enrich audit log target name: {:#}",
          e.error
        );
      }
    }
  }
  for target in &mut targets {
    if target.environments.is_empty() {
      continue;
    }
    // Resolved the way the request itself resolved them (by id or
    // path), and named by the path each resolved to (so one
    // referenced by id still reads by path once purged), else as
    // the request gave it, normalized like the lookup (surrounding
    // `/` dropped).
    let references = std::mem::take(&mut target.environments);
    let resolved = match resolve_environment_refs(&references).await {
      Ok(resolved) => resolved,
      // Still worth the record: the names alone say which
      // environments the read applied.
      Err(e) => {
        error!(
          "Failed to enrich audit log target environments: {:#}",
          e.error
        );
        vec![None; references.len()]
      }
    };
    target.resolved_environments = if target.inherits {
      with_ancestors(&references, resolved).await
    } else {
      as_given(&references, resolved)
    };
  }
  // An environment export (or Vault map read) serving what the
  // environment inherits records the ancestors it read through
  // beside the environment itself, which stays the target: by id,
  // a path reference resolved to it (so the environment's own
  // trail, filtered by id, finds the read). A path referenced
  // write (see [AuditTarget::environment_ref]) resolves the same
  // way, without ancestors. One no active environment has keeps
  // the reference alone (the request failed on it anyway).
  for target in &mut targets {
    if target.kind != LogTargetKind::Environment
      || !(target.inherits || target.resolves)
    {
      continue;
    }
    let reference = match (target.id, &target.name) {
      (Some(id), _) => EnvironmentId::from_u128(id.as_u128()).0,
      (None, Some(path)) => path.clone(),
      (None, None) => continue,
    };
    let environment = match resolve_environment_refs(
      std::slice::from_ref(&reference),
    )
    .await
    {
      Ok(mut resolved) => resolved.pop().flatten(),
      Err(e) => {
        error!(
          "Failed to resolve audit log target environment: {:#}",
          e.error
        );
        None
      }
    };
    let Some(environment) = environment else {
      continue;
    };
    if target.id.is_none() {
      target.id = environment.id.to_u128().ok().map(Uuid::from_u128);
      target.name = Some(environment.path.clone());
    }
    if !target.inherits {
      continue;
    }
    match expand_with_ancestors(std::slice::from_ref(&environment.id))
      .await
    {
      Ok(chain) => target.resolved_environments.extend(
        chain
          .iter()
          .filter(|ancestor| ancestor.id != environment.id)
          .map(audit_environment),
      ),
      Err(e) => error!(
        "Failed to enrich audit log target ancestors: {:#}",
        e.error
      ),
    }
  }
  // A built-in role referenced by name (see [AuditTarget::role_ref])
  // resolves to its id the same way. Built-in roles keep their
  // names, so whether this runs before or after the write does not
  // matter.
  for target in &mut targets {
    if target.kind != LogTargetKind::Role
      || !target.resolves
      || target.id.is_some()
    {
      continue;
    }
    let Some(name) = &target.name else {
      continue;
    };
    match crate::db::query::role::builtin_role_id(name).await {
      Ok(id) => target.id = id,
      Err(e) => error!(
        "Failed to resolve audit log target role: {:#}",
        e.error
      ),
    }
  }
  // An environment the request named by id (a secret create, or a
  // FindSecret by id), or the snapshot took from a deleted secret's
  // row, gets its name snapshot: one query for all of them, however
  // many secrets a batch names. One that does not exist leaves the
  // record without an environment: nothing to snapshot, and the
  // request failed on it anyway.
  let mut environments = targets
    .iter()
    .filter_map(|target| target.environment)
    .collect::<Vec<_>>();
  environments.sort_unstable();
  environments.dedup();
  let names =
    match target_names(LogTargetKind::Environment, &environments)
      .await
    {
      Ok(names) => names,
      Err(e) => {
        error!(
          "Failed to enrich audit log target environment: {:#}",
          e.error
        );
        HashMap::new()
      }
    };
  for target in &mut targets {
    let Some(environment) = target.environment.take() else {
      continue;
    };
    if let Some(name) = names.get(&environment) {
      target.resolved_environments.push(AuditEnvironment {
        id: Some(environment),
        name: name.clone(),
      });
    }
  }
  Some(targets)
}

/// A resolved environment as recorded: its id and its path as the
/// name snapshot.
fn audit_environment(
  environment: &EnvironmentRecord,
) -> AuditEnvironment {
  AuditEnvironment {
    id: environment.id.to_u128().ok().map(Uuid::from_u128),
    name: environment.path.clone(),
  }
}

/// The references as the request gave them, one entry each: the
/// resolved ones by id and path, the others name-only, normalized
/// like the lookup (surrounding `/` dropped).
fn as_given(
  references: &[String],
  resolved: Vec<Option<EnvironmentRecord>>,
) -> Vec<AuditEnvironment> {
  references
    .iter()
    .zip(resolved)
    .map(|(reference, environment)| match environment {
      Some(environment) => audit_environment(&environment),
      None => unresolved_environment(reference),
    })
    .collect()
}

/// A reference no active environment has: name-only, as the
/// request gave it, normalized like the lookup (surrounding `/`
/// dropped).
fn unresolved_environment(reference: &str) -> AuditEnvironment {
  AuditEnvironment {
    id: None,
    name: normalize_path(reference).to_string(),
  }
}

/// The environments an interpolated read applied, expanded the
/// way the read expanded them (see
/// [expand_with_ancestors]): walking the request in order, each
/// resolved environment's ancestors not yet recorded (root first),
/// then the environment itself unless already recorded. A
/// reference no active environment has stays name-only in its
/// place. `app/prod, nope` records `app, app/prod, nope`. Falls
/// back to the references alone when the expansion fails.
async fn with_ancestors(
  references: &[String],
  resolved: Vec<Option<EnvironmentRecord>>,
) -> Vec<AuditEnvironment> {
  let requested = resolved
    .iter()
    .flatten()
    .map(|environment| environment.id.clone())
    .collect::<Vec<_>>();
  let expanded = match expand_with_ancestors(&requested).await {
    Ok(expanded) => expanded,
    Err(e) => {
      error!(
        "Failed to enrich audit log target ancestors: {:#}",
        e.error
      );
      return as_given(references, resolved);
    }
  };
  let position = expanded
    .iter()
    .enumerate()
    .map(|(at, environment)| (environment.id.0.as_str(), at))
    .collect::<HashMap<_, _>>();
  // The expansion lists each requested environment's new
  // ancestors right before it, so the slice up to it is exactly
  // what it adds (empty once recorded already).
  let mut next = 0;
  let mut recorded = Vec::with_capacity(expanded.len());
  for (reference, environment) in references.iter().zip(&resolved) {
    match environment {
      Some(environment) => {
        if let Some(&at) = position.get(environment.id.0.as_str())
          && at >= next
        {
          recorded.extend(
            expanded[next..=at].iter().map(audit_environment),
          );
          next = at + 1;
        }
      }
      None => recorded.push(unresolved_environment(reference)),
    }
  }
  recorded
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::device::DeviceId;

  use super::*;

  /// The cutoff is `days` before now; 0 and a number of days
  /// reaching back past the calendar keep everything (no cutoff)
  /// instead of panicking the retention loop.
  #[test]
  fn retention_cutoffs_stay_in_the_calendar() {
    let now = chrono::Utc::now();
    assert_eq!(retention_cutoff(now, 0), None);
    assert_eq!(
      retention_cutoff(now, 90),
      Some(now - chrono::TimeDelta::days(90))
    );
    // About 2,700 years back: still a date.
    assert!(retention_cutoff(now, 1_000_000).is_some());
    for days in [100_000_000, 999_999_999, u32::MAX] {
      assert_eq!(retention_cutoff(now, days), None, "{days}");
      assert_eq!(retention_days("test_retention_days", days), 0);
    }
    assert_eq!(retention_days("test_retention_days", 90), 90);
    assert_eq!(retention_days("test_retention_days", 0), 0);
  }

  /// A batch's targets are one per resource, in request order: a
  /// repeat, in any spelling, is the first one's target, and a
  /// malformed id none.
  #[test]
  fn batch_targets_are_one_per_resource() {
    let a =
      DeviceId::from_u128(0x0190_1234_5678_7abc_9def_0123_4567_89ab);
    let b = DeviceId::from_u128(7);
    let recased =
      DeviceId(format!("dev_{}", a.0["dev_".len()..].to_uppercase()));
    assert_ne!(a.0, recased.0);
    let targets = AuditTarget::ids(
      LogTargetKind::Device,
      &[
        b.clone(),
        a.clone(),
        DeviceId(String::from("dev_not-an-id")),
        recased,
        b.clone(),
        a.clone(),
      ],
    );
    let ids = targets
      .iter()
      .map(|target| (target.kind, target.id))
      .collect::<Vec<_>>();
    assert_eq!(
      ids,
      [
        (LogTargetKind::Device, Some(Uuid::from_u128(7))),
        (
          LogTargetKind::Device,
          Some(Uuid::from_u128(a.to_u128().unwrap()))
        ),
      ]
    );
  }
}
