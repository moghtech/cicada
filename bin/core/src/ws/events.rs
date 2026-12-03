//! The in-process change-event bus: writes (and Core's own
//! reconciliation) publish [ChangeEvent]s, fanned out to connected
//! devices whose declared interest matches. Writes changing access
//! (policy writes, and the environment / filesystem writes moving a
//! group's implied access), which change the interest itself, queue
//! theirs for the devices they change instead ([AccessChange]).
//! Events carry no content — a device reacts by running its
//! (change-gated) sync over its socket — and delivery is
//! best-effort: devices bound staleness with a periodic reconcile,
//! so a dropped or coalesced event is never a correctness problem.
//!
//! If multi-core ever happens, [publish] is the seam where a
//! cross-instance channel (eg. Postgres LISTEN/NOTIFY) slots in.

use std::{
  collections::HashSet,
  sync::{Arc, LazyLock},
};

use cicada_client::{
  api::ws::{ChangeEvent, MountInfo},
  entities::{
    environment::EnvironmentId,
    filesystem::FilesystemId,
    policy::{PolicyId, SCOPE_ALL},
    typeid::ResourceId as _,
  },
};
use futures_util::{StreamExt as _, stream};

use crate::auth::middleware::Client;
use crate::db::query;
use crate::permission::implied_group_access;
use crate::ws::{
  registry::{self, DeviceConnection, Interest, ServedChange},
  resolve_interest_checked,
};

/// Fans one event out to every matching connection.
pub fn publish(event: ChangeEvent) {
  for conn in registry::connections() {
    if conn.is_cancelled() {
      continue;
    }
    let matches = registry::lock(&conn.interest).matches(&event);
    if matches {
      registry::lock(&conn.pending_events).push(&event);
      conn.event_notify.notify_one();
    }
  }
}

pub fn publish_many(events: Vec<ChangeEvent>) {
  for event in events {
    publish(event);
  }
}

/// How many connections an access change resolves the interest of
/// at once: a third of the database pool (3 of the default 10), at
/// least one and at most 8, so the resolutions never hold the pool
/// the requests need. Each takes a few queries
/// ([resolve_interest_checked]).
fn access_resolve_concurrency() -> usize {
  let pool = crate::db::pool().options().get_max_connections();
  (pool as usize / 3).clamp(1, 8)
}

/// The publish passes of the access changes, spawned off the
/// request of their write ([AccessChange::publish]).
static PUBLISHING: LazyLock<tokio_util::task::TaskTracker> =
  LazyLock::new(tokio_util::task::TaskTracker::new);

/// What a write changing access changes for the connected devices:
/// a policy write, or an environment / filesystem write moving
/// which group reads what by name ([ImpliedGrants]). The catch-all
/// [ChangeEvent::AllChanged] goes only to the devices whose mounts
/// the write grants or revokes something for: sent to every device,
/// it would resync every mount and fire every FUSE mount's change
/// hooks on each policy save.
///
/// Taken [before](AccessChange::before) the write, it resolves the
/// interest of every connected device the write can affect (a
/// policy grants nothing to a device outside its groups, a name
/// implies nothing to a device without a group of that name).
/// [Published](AccessChange::publish) once the write succeeded, it
/// resolves them again and compares what their mounts are served
/// ([Interest::served_change]). A write which only moves how far a
/// device reads into filesystems it stays subscribed to (a path
/// entry granted, moved or revoked) sends each such filesystem's
/// own [ChangeEvent::FilesystemChanged] instead of the catch-all
/// event. A device that connected, or declared
/// other mounts, after the first resolution is compared with the
/// interest it stores instead, which was resolved when it connected
/// (or declared them) and, like the sync it ran then, can predate
/// the write. So is a device only found at the publish, by a name
/// the write moved access to ([AccessChange::publish_with]). A
/// resolution failing either time cannot tell, so that device gets
/// the event anyway. The new interest also replaces the
/// connection's, so the write narrows or widens the device's events
/// right away instead of at its next periodic recheck.
///
/// [ImpliedGrants]: crate::db::query::group::ImpliedGrants
pub struct AccessChange {
  /// The devices the write can affect, `None` for every device.
  affected: Option<Affected>,
  /// The connections the write can affect, each with the mounts
  /// its interest was resolved from and that interest (`None` when
  /// the resolution failed).
  before:
    Vec<(Arc<DeviceConnection>, Vec<MountInfo>, Option<Interest>)>,
}

/// The devices an [AccessChange] concerns: those with one of
/// `groups` (the groups of a policy), or with a group at or under
/// one of `paths` (the environment paths / filesystem names whose
/// implied access the write moves, see [at_or_under]).
#[derive(Default)]
struct Affected {
  groups: HashSet<String>,
  paths: Vec<String>,
}

impl Affected {
  /// Whether a device of `groups` is concerned: one of them is
  /// affected, or at or under an affected path, or a policy for
  /// everyone (`groups = ["*"]`) is, which every device holds.
  fn concerns(&self, groups: &[String]) -> bool {
    self.groups.contains(SCOPE_ALL)
      || groups.iter().any(|group| {
        self.groups.contains(group)
          || self.paths.iter().any(|path| at_or_under(group, path))
      })
  }
}

/// Whether `group` is `path` or a path below it (`app/prod` is
/// under `app`, `app2` is not): moving an environment moves its
/// subtree, and with it the implied access of the groups named
/// like any environment in it. For a filesystem name, which holds
/// no `/`, the groups below it match as well: their devices only
/// get resolved again for nothing.
fn at_or_under(group: &str, path: &str) -> bool {
  group
    .strip_prefix(path)
    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl AccessChange {
  /// Resolves, before a policy write, the interest of the
  /// connections it can affect: the devices sharing a group with
  /// `groups` (the groups the write sets) or with the current
  /// groups of `policies` (the policies it updates or deletes).
  pub async fn before(
    policies: &[PolicyId],
    groups: &[String],
  ) -> AccessChange {
    // Nothing to resolve, nor to look the groups up for: a device
    // connecting during the write is compared at the publish,
    // whatever its groups.
    if registry::is_empty() {
      return AccessChange::everyone();
    }
    let affected =
      affected_groups(policies, groups).await.map(|groups| {
        Affected {
          groups,
          paths: Vec::new(),
        }
      });
    AccessChange::resolve(affected).await
  }

  /// Resolves, before an environment rename or reparent, the
  /// interest of the devices with a group at or under its current
  /// path ([at_or_under]): the write moves their implied access
  /// away. The path it moves to goes to
  /// [publish_with](AccessChange::publish_with). Nothing to do
  /// when implied access is off.
  pub async fn before_environment(
    id: &EnvironmentId,
  ) -> AccessChange {
    if !implied_group_access().devices {
      return AccessChange::nobody();
    }
    if registry::is_empty() {
      return AccessChange::everyone();
    }
    match query::environment::fetch_any(id).await {
      Ok(environment) => {
        AccessChange::before_paths(vec![environment.path]).await
      }
      // An unknown or malformed id fails the write itself.
      Err(e) if e.status.is_client_error() => AccessChange::nobody(),
      Err(e) => {
        warn!(
          "Failed to look up the environment a write moves the implied access of, resolving every connected device | {:#}",
          e.error
        );
        AccessChange::resolve(None).await
      }
    }
  }

  /// [before_environment](AccessChange::before_environment) for a
  /// filesystem rename: the devices with a group of its current
  /// name.
  pub async fn before_filesystem(id: &FilesystemId) -> AccessChange {
    if !implied_group_access().devices {
      return AccessChange::nobody();
    }
    if registry::is_empty() {
      return AccessChange::everyone();
    }
    match query::filesystem::fetch_any(id).await {
      Ok(filesystem) => {
        AccessChange::before_paths(vec![filesystem.name]).await
      }
      Err(e) if e.status.is_client_error() => AccessChange::nobody(),
      Err(e) => {
        warn!(
          "Failed to look up the filesystem a write moves the implied access of, resolving every connected device | {:#}",
          e.error
        );
        AccessChange::resolve(None).await
      }
    }
  }

  async fn before_paths(paths: Vec<String>) -> AccessChange {
    AccessChange::resolve(Some(Affected {
      groups: HashSet::new(),
      paths,
    }))
    .await
  }

  /// After a write creating or restoring environments /
  /// filesystems: refreshes the devices with a group at or under
  /// their `paths` (environment paths, filesystem names), which it
  /// gave implied access to. Like a device connecting during a
  /// write, each compares its new interest with the one it stores.
  /// Spawned, see [publish](AccessChange::publish).
  pub fn implied_moved(paths: Vec<String>) {
    AccessChange::nobody().publish_with(paths)
  }

  /// After a write placing environments below others (a create, a
  /// move, a restore): refreshes the devices of the policies holding
  /// a subtree entry (`<id>/*`) at one of `environments` or above
  /// it, whose access the write gave or took. Like
  /// [implied_moved](AccessChange::implied_moved), each compares its
  /// new interest with the one it stores. Spawned.
  pub fn subtrees_moved(environments: Vec<EnvironmentId>) {
    if environments.is_empty() || registry::is_empty() {
      return;
    }
    PUBLISHING.spawn(async move {
      // Undecodable ids failed the write itself.
      let ids = environments
        .iter()
        .filter_map(|id| id.to_u128().ok())
        .map(uuid::Uuid::from_u128)
        .collect::<Vec<_>>();
      let affected =
        match query::policy::subtree_policy_groups(&ids).await {
          Ok(groups) if groups.is_empty() => return,
          Ok(groups) => Some(Affected {
            groups,
            paths: Vec::new(),
          }),
          Err(e) => {
            warn!(
              "Failed to look up the subtrees a write places environments in, resolving every connected device | {:#}",
              e.error
            );
            None
          }
        };
      AccessChange {
        affected,
        before: Vec::new(),
      }
      .refresh(Vec::new())
      .await
    });
  }

  /// No device affected (yet): see
  /// [publish_with](AccessChange::publish_with).
  fn nobody() -> AccessChange {
    AccessChange {
      affected: Some(Affected::default()),
      before: Vec::new(),
    }
  }

  /// No connection to resolve before the write: every device that
  /// connects during it is compared at the publish.
  fn everyone() -> AccessChange {
    AccessChange {
      affected: None,
      before: Vec::new(),
    }
  }

  /// Resolves the interest of the connections `affected` concerns
  /// (every connection with `None`).
  async fn resolve(affected: Option<Affected>) -> AccessChange {
    let conns = registry::connections()
      .into_iter()
      .filter(|conn| {
        !conn.is_cancelled() && can_affect(affected.as_ref(), conn)
      })
      .collect::<Vec<_>>();
    let before = stream::iter(conns)
      .map(|conn| async move {
        let mounts = registry::lock(&conn.mounts).clone();
        let (interest, exact) = resolve_interest_checked(
          &Client::Device(conn.device.clone()),
          &mounts,
        )
        .await;
        (conn, mounts, exact.then_some(interest))
      })
      .buffer_unordered(access_resolve_concurrency())
      .collect()
      .await;
    AccessChange { affected, before }
  }

  /// After the write succeeded: resolves again the interest of the
  /// connections it can affect (those resolved before it, and
  /// those that connected meanwhile), stores it, and queues
  /// [ChangeEvent::AllChanged] for the connections whose mounts are
  /// served something else now. Spawned: the write answers without
  /// waiting for every affected device to be resolved again (only
  /// the resolution [before](AccessChange::before) it must precede
  /// it), and events are best effort.
  pub fn publish(self) {
    self.publish_with(Vec::new())
  }

  /// [publish](AccessChange::publish), the devices with a group at
  /// or under one of `paths` affected too: the environment paths /
  /// filesystem names the write moved implied access to, known only
  /// once it ran (ignored when implied access is off).
  pub fn publish_with(self, paths: Vec<String>) {
    PUBLISHING.spawn(self.refresh(paths));
  }

  /// The pass [publish_with](AccessChange::publish_with) spawns.
  async fn refresh(self, paths: Vec<String>) {
    let AccessChange {
      mut affected,
      before,
    } = self;
    if let Some(affected) = &mut affected
      && implied_group_access().devices
    {
      affected.paths.extend(paths);
    }
    // The connections registered since (a device connecting or
    // reconnecting during the write), or only found now, which
    // [AccessChange::before] did not resolve.
    let joined = {
      let resolved = before
        .iter()
        .map(|(conn, ..)| Arc::as_ptr(conn))
        .collect::<HashSet<_>>();
      registry::connections()
        .into_iter()
        .filter(|conn| {
          !conn.is_cancelled()
            && can_affect(affected.as_ref(), conn)
            && !resolved.contains(&Arc::as_ptr(conn))
        })
        .map(|conn| (conn, None))
        .collect::<Vec<_>>()
    };
    let conns = before
      .into_iter()
      .map(|(conn, mounts, interest)| {
        (conn, Some((mounts, interest)))
      })
      .chain(joined);
    stream::iter(conns)
      .for_each_concurrent(
        access_resolve_concurrency(),
        |(conn, before)| refresh_interest(conn, before),
      )
      .await;
  }
}

/// Waits for the publish passes spawned so far
/// ([AccessChange::publish]): a test's write has queued its events
/// once this returns.
#[cfg(test)]
pub(crate) async fn published() {
  PUBLISHING.close();
  PUBLISHING.wait().await;
  PUBLISHING.reopen();
}

/// Whether a write affecting the `affected` devices (`None`: every
/// device) can change what the connection's device is permitted.
fn can_affect(
  affected: Option<&Affected>,
  conn: &DeviceConnection,
) -> bool {
  affected
    .is_none_or(|affected| affected.concerns(&conn.device.groups))
}

/// Resolves a connection's interest after an access change, stores
/// it, and queues [ChangeEvent::AllChanged] when its mounts are
/// served other filesystems or environments than before the write,
/// or when that cannot be told. When only how far it reads into
/// some filesystems moved ([ServedChange::Reach]), it queues a
/// [ChangeEvent::FilesystemChanged] for each of these instead: the
/// mounts of the other filesystems serve the same, and the
/// catch-all event would make the device run the change hooks of
/// every FUSE mount it has.
///
/// `before` holds the mounts [AccessChange::before] resolved the
/// interest from, and that interest. Without it (the connection
/// registered since, or only found at the publish), or when the
/// connection declared other mounts since (a repeat Hello), the
/// baseline is the interest the connection stores: resolved from
/// its current declaration when it was made, possibly before the
/// write.
async fn refresh_interest(
  conn: Arc<DeviceConnection>,
  before: Option<(Vec<MountInfo>, Option<Interest>)>,
) {
  if conn.is_cancelled() {
    return;
  }
  let (mounts, before) = {
    let current = registry::lock(&conn.mounts);
    match before {
      Some((mounts, before)) if *current == mounts => {
        (mounts, Some(before))
      }
      _ => (current.clone(), None),
    }
  };
  let (after, exact) = resolve_interest_checked(
    &Client::Device(conn.device.clone()),
    &mounts,
  )
  .await;
  // The mounts stay locked across the comparison and the store, as
  // a repeat Hello replaces the mounts before the interest.
  let change = {
    let current = registry::lock(&conn.mounts);
    let declared = *current == mounts;
    let mut stored = registry::lock(&conn.interest);
    let change = match (&before, exact) {
      (Some(Some(before)), true) => {
        Some(before.served_change(&after))
      }
      // Unless yet another declaration replaced the one the stored
      // interest was resolved from meanwhile.
      (None, true) if declared => Some(stored.served_change(&after)),
      _ => None,
    };
    // Only an exact resolution, and only while the declaration it
    // was resolved from still stands: a repeat Hello meanwhile
    // stores its own.
    if exact && declared {
      *stored = after;
    }
    change
  };
  let change = change.unwrap_or_else(|| {
    warn!(
      "DEVICE WS | {} | could not resolve whether an access change altered what the device's mounts are served, sending it the catch-all event",
      super::DeviceLabel(&conn.device)
    );
    ServedChange::Subscription
  });
  match change {
    ServedChange::Same => {}
    // The filesystem's own event, as for a write to it: only its
    // mounts look again, a `remote=` FUSE mount at its listing
    // first, and a tmpfs mount's sync pass still finds a revoked
    // `remote=` folder and clears it.
    ServedChange::Reach(filesystems) => {
      for id in filesystems {
        registry::queue_event(
          &conn,
          &ChangeEvent::FilesystemChanged {
            id: FilesystemId(id),
          },
        );
      }
    }
    ServedChange::Subscription => {
      registry::queue_event(&conn, &ChangeEvent::AllChanged);
    }
  }
}

/// The groups whose devices a policy write can change the access
/// of: `groups` plus the current groups of `policies`. `None` when
/// those could not be read: every device counts then.
async fn affected_groups(
  policies: &[PolicyId],
  groups: &[String],
) -> Option<HashSet<String>> {
  let mut affected = groups.iter().cloned().collect::<HashSet<_>>();
  // Undecodable ids fail the write itself.
  let ids = policies
    .iter()
    .filter_map(|id| id.to_u128().ok())
    .map(uuid::Uuid::from_u128)
    .collect::<Vec<_>>();
  if ids.is_empty() {
    return Some(affected);
  }
  match query::policy::groups_of(&ids).await {
    Ok(current) => {
      affected
        .extend(current.into_iter().flat_map(|(_, groups)| groups));
      Some(affected)
    }
    Err(e) => {
      warn!(
        "Failed to look up the groups of the policies a write changes, resolving every connected device | {:#}",
        e.error
      );
      None
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A path concerns the groups naming it or a path below it, never
  /// one merely sharing its prefix; exact groups match themselves
  /// alone.
  #[test]
  fn affected_matches_groups_at_or_under_its_paths() {
    let groups = |groups: &[&str]| {
      groups.iter().map(|g| g.to_string()).collect::<Vec<_>>()
    };
    let paths = Affected {
      groups: HashSet::new(),
      paths: vec![String::from("app")],
    };
    assert!(paths.concerns(&groups(&["app"])));
    assert!(paths.concerns(&groups(&["other", "app/prod"])));
    assert!(paths.concerns(&groups(&["app/prod/eu"])));
    assert!(!paths.concerns(&groups(&["app2", "ap", "App"])));
    assert!(!paths.concerns(&groups(&["/app", "prod/app"])));
    assert!(!paths.concerns(&[]));

    let exact = Affected {
      groups: [String::from("app")].into(),
      paths: Vec::new(),
    };
    assert!(exact.concerns(&groups(&["app"])));
    assert!(!exact.concerns(&groups(&["app/prod"])));
    assert!(!Affected::default().concerns(&groups(&["app"])));

    // A policy for everyone concerns every device, one of no group
    // included.
    let everyone = Affected {
      groups: [String::from(SCOPE_ALL)].into(),
      paths: Vec::new(),
    };
    assert!(everyone.concerns(&groups(&["app"])));
    assert!(everyone.concerns(&[]));
  }
}
