use std::{
  sync::atomic::Ordering,
  time::{Duration, Instant},
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};

use crate::config::filesystem_mount_options;

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A mount that stays up at least this long is considered healthy,
/// so the next failure starts back at INITIAL_BACKOFF.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(15);

pub async fn filesystems() -> anyhow::Result<()> {
  // Each task resolves to whether it gave up on its filesystem.
  let mut handles =
    FuturesUnordered::<tokio::task::JoinHandle<bool>>::new();

  let all_options =
    tokio::task::spawn_blocking(filesystem_mount_options).await?;

  for (i, options) in all_options.iter().enumerate() {
    if let Some(other) =
      all_options.iter().enumerate().find(|(other_i, other)| {
        *other_i != i
          && options.mountpoint.starts_with(&other.mountpoint)
          && (options.mountpoint != other.mountpoint || *other_i < i)
      })
    {
      error!(
        "Refusing to mount filesystem {} at {:?} | It is nested inside (or duplicates) the mountpoint {:?} of filesystem {}",
        options.name,
        options.mountpoint,
        other.1.mountpoint,
        other.1.name
      );
      continue;
    }

    handles.push(tokio::task::spawn_blocking(move || {
      let mut backoff = INITIAL_BACKOFF;
      loop {
        let mounted_at = Instant::now();

        if let Err(e) = crate::filesystem::mount(options.clone()) {
          if e
            .downcast_ref::<crate::filesystem::Unrecoverable>()
            .is_some()
          {
            error!("Giving up on filesystem {} | {e:#}", options.name);
            return true;
          }
          error!(
            "Failed to mount filesystem {} | {e:#}",
            options.name
          )
        } else if !crate::SHOULD_SHUTDOWN.load(Ordering::SeqCst) {
          warn!(
            "Filesystem {} mount has finished unexpectedly",
            options.name
          )
        }

        if crate::SHOULD_SHUTDOWN.load(Ordering::SeqCst) {
          return false;
        }

        // A mount that survived for a while *was* healthy, so its next
        // failure gets a fresh backoff instead of the escalated one.
        if mounted_at.elapsed() >= BACKOFF_RESET_AFTER {
          backoff = INITIAL_BACKOFF;
        }

        info!(
          "Remounting filesystem {} in {}s",
          options.name,
          backoff.as_secs()
        );

        if crate::sleep_unless_shutdown(backoff) {
          return false;
        }

        backoff = (backoff * 2).min(MAX_BACKOFF);
      }
    }));
  }

  // Poll sync tasks for early exit
  let mut given_up = 0;
  while let Some(res) = handles.next().await {
    match res {
      Ok(true) => given_up += 1,
      Ok(false) => {}
      Err(e) => error!("Task failure: {e:?}"),
    }
  }

  if crate::should_shutdown() {
    info!("All filesystem tasks have stopped");
    Ok(())
  } else if given_up > 0 {
    Err(anyhow::anyhow!(
      "{given_up} filesystem(s) could not be mounted, exiting"
    ))
  } else {
    info!("No mounts are active, exiting...");
    Ok(())
  }
}
