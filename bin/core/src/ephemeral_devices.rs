//! Ephemeral devices: the pods of a cluster onboard with a new key
//! each, and nothing ever comes back for one that is gone. A device
//! with a `delete_after_disconnect_secs` (its onboarding key's, or
//! an admin's) is deleted once it has been gone that long: no
//! websocket, no signed request, counted from its last sign of life
//! (`last_seen_at`, its creation before any) or this Core's start,
//! whichever is later, so the devices reconnecting after an outage
//! of Core's own get their whole window again. A disabled device is
//! an admin's hold: kept however long it is gone, so a disabled
//! workload never comes back as a fresh device through its onboarding
//! credential (disable the onboarding key, or its rule, to be rid of
//! it). Each deletion is a `Delete` record of Core's own actor in
//! the audit log. The device's keys go with it: one that does come
//! back onboards anew.

use std::{
  net::{IpAddr, Ipv6Addr},
  sync::LazyLock,
  time::Duration,
};

use chrono::{DateTime, Utc};
use cicada_client::entities::log::{LogOperation, LogTargetKind};
use tracing::{info, warn};

use crate::{
  audit::{self, AuditActor, AuditTarget},
  db::query,
  ws::registry,
};

/// How often the devices due are looked for.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// When this Core started counting: its first look at the clock.
static STARTED_AT: LazyLock<DateTime<Utc>> = LazyLock::new(Utc::now);

/// Runs [sweep] every [SWEEP_INTERVAL], for the process lifetime.
pub async fn sweep_loop() {
  let started_at = *STARTED_AT;
  loop {
    tokio::time::sleep(SWEEP_INTERVAL).await;
    if let Err(e) = sweep(started_at).await {
      warn!("Failed to sweep the ephemeral devices | {:#}", e.error);
    }
  }
}

/// One pass: deletes every device due as of `started_at` (see
/// [query::device::devices_due_for_deletion]) which is not
/// connected, each a Delete record of the System actor. Returns how
/// many were deleted.
pub async fn sweep(
  started_at: DateTime<Utc>,
) -> mogh_error::Result<usize> {
  let due =
    query::device::devices_due_for_deletion(started_at).await?;
  let mut deleted = 0;
  for device in due {
    // Connected right now: its last_seen_at is only flushed every
    // so often.
    if registry::get(&device.id.0).is_some() {
      continue;
    }
    // Checked again in the delete itself: a device connected since
    // the listing wrote its last_seen_at at connect, and stays.
    match query::device::delete_device_if_due(&device.id, started_at)
      .await
    {
      Ok(None) => {}
      Ok(Some(record)) => {
        // Connected in the instant since: it onboards again, its
        // key gone with the device.
        registry::kick(&record.id.0, "device deleted");
        // The name goes with the record: the row is gone by the
        // time the record is written, so nothing could look it up.
        audit::record_actor(
          LogOperation::Delete,
          "DeleteEphemeralDevice",
          AuditActor::system(),
          IpAddr::V6(Ipv6Addr::UNSPECIFIED),
          AuditTarget::id(LogTargetKind::Device, &record.id)
            .map(|target| target.named(record.name.clone()))
            .into_iter()
            .collect(),
          None,
          None,
        );
        info!(
          device = %record.name,
          "Deleted the ephemeral device: gone since {}, over its {}s",
          device.absent_since,
          record.delete_after_disconnect_secs
        );
        deleted += 1;
      }
      Err(e) => warn!(
        device = %device.name,
        "Failed to delete the ephemeral device | {:#}",
        e.error
      ),
    }
  }
  Ok(deleted)
}
