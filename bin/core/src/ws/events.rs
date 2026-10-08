//! The in-process change-event bus: writes (and Core's own
//! reconciliation) publish [ChangeEvent]s, fanned out to connected
//! devices whose declared interest matches. Policy writes, which
//! change the interest itself, queue theirs for the devices they
//! change instead ([PolicyChange]). Events carry no
//! content — a device reacts by running its (change-gated) sync
//! over its socket — and delivery is best-effort: devices bound
//! staleness with a periodic reconcile, so a dropped or coalesced
//! event is never a correctness problem.
//!
//! If multi-core ever happens, [publish] is the seam where a
//! cross-instance channel (eg. Postgres LISTEN/NOTIFY) slots in.

use std::{collections::HashSet, sync::Arc};

use cicada_client::{
  api::ws::{ChangeEvent, MountInfo},
  entities::{policy::PolicyId, typeid::ResourceId as _},
};
use futures_util::{StreamExt as _, stream};

use crate::auth::middleware::Client;
use crate::db::query;
use crate::ws::{
  registry::{self, DeviceConnection, Interest},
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

/// How many connections a policy write resolves the interest of
/// at once.
const POLICY_RESOLVE_CONCURRENCY: usize = 8;

/// What a policy write changes for the connected devices. The
/// catch-all [ChangeEvent::AllChanged] goes only to the devices
/// whose mounts the write grants or revokes something for: sent to
/// every device, it would resync every mount and fire every FUSE
/// mount's change hooks on each policy save.
///
/// Taken [before](PolicyChange::before) the write, it resolves the
/// interest of every connected device sharing a group with the
/// policies (a policy grants nothing to any other device).
/// [Published](PolicyChange::publish) once the write succeeded, it
/// resolves them again and compares what their mounts are served
/// ([Interest::serves_same]). A device that connected, or declared
/// other mounts, after the first resolution is compared with the
/// interest it stores instead, which was resolved when it connected
/// (or declared them) and, like the sync it ran then, can predate
/// the write. A resolution failing either time
/// cannot tell, so that device gets the event anyway. The new
/// interest also replaces the connection's, so the write narrows
/// or widens the device's events right away instead of at its next
/// periodic recheck.
pub struct PolicyChange {
  /// The groups whose devices the write can affect, `None` for
  /// every device.
  affected: Option<HashSet<String>>,
  /// The connections the write can affect, each with the mounts
  /// its interest was resolved from and that interest (`None` when
  /// the resolution failed).
  before:
    Vec<(Arc<DeviceConnection>, Vec<MountInfo>, Option<Interest>)>,
}

impl PolicyChange {
  /// Resolves, before the write, the interest of the connections
  /// it can affect: the devices sharing a group with `groups` (the
  /// groups the write sets) or with the current groups of
  /// `policies` (the policies it updates or deletes).
  pub async fn before(
    policies: &[PolicyId],
    groups: &[String],
  ) -> PolicyChange {
    // Nothing to resolve, nor to look the groups up for: a device
    // connecting during the write is compared at the publish,
    // whatever its groups.
    if registry::is_empty() {
      return PolicyChange {
        affected: None,
        before: Vec::new(),
      };
    }
    let affected = affected_groups(policies, groups).await;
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
      .buffer_unordered(POLICY_RESOLVE_CONCURRENCY)
      .collect()
      .await;
    PolicyChange { affected, before }
  }

  /// After the write succeeded: resolves again the interest of the
  /// connections it can affect (those resolved before it, and
  /// those that connected meanwhile), stores it, and queues
  /// [ChangeEvent::AllChanged] for the connections whose mounts are
  /// served something else now.
  pub async fn publish(self) {
    let PolicyChange { affected, before } = self;
    // The connections registered since (a device connecting or
    // reconnecting during the write), which [PolicyChange::before]
    // did not resolve.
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
        POLICY_RESOLVE_CONCURRENCY,
        |(conn, before)| refresh_interest(conn, before),
      )
      .await;
  }
}

/// Whether a policy write affecting the devices of the `affected`
/// groups (`None`: every device) can change what the connection's
/// device is permitted.
fn can_affect(
  affected: Option<&HashSet<String>>,
  conn: &DeviceConnection,
) -> bool {
  affected.is_none_or(|affected| {
    conn.device.groups.iter().any(|g| affected.contains(g))
  })
}

/// Resolves a connection's interest after a policy write, stores
/// it, and queues [ChangeEvent::AllChanged] when its mounts are
/// served something else than before the write, or when that
/// cannot be told.
///
/// `before` holds the mounts [PolicyChange::before] resolved the
/// interest from, and that interest. Without it (the connection
/// registered since), or when the connection declared other mounts
/// since (a repeat Hello), the baseline is the interest the
/// connection stores: resolved from its current declaration when
/// it was made, possibly before the write.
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
  let changed = {
    let current = registry::lock(&conn.mounts);
    let declared = *current == mounts;
    let mut stored = registry::lock(&conn.interest);
    let changed = match (&before, exact) {
      (Some(Some(before)), true) => Some(!before.serves_same(&after)),
      // Unless yet another declaration replaced the one the stored
      // interest was resolved from meanwhile.
      (None, true) if declared => Some(!stored.serves_same(&after)),
      _ => None,
    };
    // Only an exact resolution, and only while the declaration it
    // was resolved from still stands: a repeat Hello meanwhile
    // stores its own.
    if exact && declared {
      *stored = after;
    }
    changed
  };
  let changed = changed.unwrap_or_else(|| {
    warn!(
      "DEVICE WS | {} ({}) | could not resolve whether a policy write changed what the device's mounts are served, sending it the catch-all event",
      conn.device.name, conn.device.id.0
    );
    true
  });
  if changed {
    registry::queue_event(&conn, &ChangeEvent::AllChanged);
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
      affected.extend(current.into_iter().flatten());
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
