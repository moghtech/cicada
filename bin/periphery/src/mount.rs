use std::{
  path::Path,
  sync::atomic::Ordering,
  time::{Duration, Instant},
};

use anyhow::Context as _;
use futures_util::{StreamExt as _, stream::FuturesUnordered};

use crate::{
  config::{filesystem_mount_options, periphery_config},
  filesystem::CicadaFs,
};

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A mount that stays up at least this long is considered healthy,
/// so the next failure starts back at INITIAL_BACKOFF.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(15);

pub async fn filesystems() -> anyhow::Result<()> {
  let mut handles =
    FuturesUnordered::<tokio::task::JoinHandle<()>>::new();

  let config = periphery_config();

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

        if let Err(e) = ensure_mountpoint_dir(&options.mountpoint)
          .and_then(|()| {
            CicadaFs::mount(options.clone(), &config.allow_uids)
          })
        {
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
          return;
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

        // Sleep in short increments so shutdown
        // is not delayed by a long backoff.
        let deadline = Instant::now() + backoff;
        while Instant::now() < deadline {
          if crate::SHOULD_SHUTDOWN.load(Ordering::SeqCst) {
            return;
          }
          std::thread::sleep(Duration::from_millis(250));
        }

        backoff = (backoff * 2).min(MAX_BACKOFF);
      }
    }));
  }

  // Poll sync tasks for early exit
  while let Some(res) = handles.next().await {
    if let Err(e) = res {
      error!("Task failure: {e:?}");
    }
  }

  info!("No mounts are active, exiting...");

  Ok(())
}

/// FUSE will happily mount over a regular file, producing a broken
/// filesystem, so the mountpoint must be a directory before mounting.
fn ensure_mountpoint_dir(mountpoint: &Path) -> anyhow::Result<()> {
  let metadata = match mountpoint.metadata() {
    Ok(metadata) => Ok(metadata),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return std::fs::create_dir_all(mountpoint).with_context(
        || {
          format!(
            "Failed to create mountpoint directory {mountpoint:?}"
          )
        },
      );
    }
    Err(_) => {
      // A dead FUSE mount left by an unclean exit makes metadata fail
      // (ENOTCONN). Detach it the same way CicadaFs::mount cleans up
      // stale mounts, then check again.
      match crate::unmount::unmount(mountpoint, false, true) {
        Ok(status) if status.success() => {}
        _ => {
          crate::unmount::unmount(mountpoint, true, true).ok();
        }
      }
      mountpoint.metadata().with_context(|| {
        format!(
          "Failed to read metadata of mountpoint {mountpoint:?}"
        )
      })
    }
  }?;
  if metadata.is_dir() {
    Ok(())
  } else {
    Err(anyhow::anyhow!(
      "Mountpoint {mountpoint:?} exists but is not a directory"
    ))
  }
}
