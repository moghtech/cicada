//! Environment file mounts: the merged secrets of one or more
//! environments, kept written to a file in `.env` syntax (see the
//! `environments` field of the periphery config).
//!
//! Core does the merging (GetEnvironmentEnvFile): the environments
//! apply in order, later ones winning on secret name collisions,
//! secret-mapping entries included with local secrets taking
//! priority, and secret descriptions become `#` comments above
//! their entries.

use std::path::Path;

use anyhow::Context as _;
use cicada_client::api::read::GetEnvironmentEnvFile;

use crate::{
  config::periphery_config, options::EnvironmentMountOptions,
};

/// The env file as last fetched, with the fingerprint it was
/// fetched under. The fetch (GetEnvironmentEnvFile) returns every
/// secret value of every environment — mapping-resolved entries
/// included — and Core audits it as a content read, so it only
/// runs when Core's environments fingerprint moved (see
/// [crate::secrets::fingerprint]). Local drift (the file edited
/// or truncated underneath the mount) is repaired from the copy
/// held here, without a fetch. In memory only: the first sync of
/// a process fetches.
#[derive(Default)]
struct Cache {
  /// None until the first fetch — and with a volatile
  /// fingerprint, which fetches every sync.
  fingerprint: Option<String>,
  env_file: String,
  /// Whether the last sync saw a volatile fingerprint, to log
  /// the fallback once.
  volatile: bool,
}

/// Keeps the file at the mountpoint holding the environments'
/// merged env file. Blocks until shutdown, re-fetching every
/// `sync_interval`. On shutdown the file is truncated, unless
/// `clear=false` keeps its contents across restarts.
pub fn mount(
  options: &EnvironmentMountOptions,
  ready: &crate::ready::Token,
) -> anyhow::Result<()> {
  let uid = options.uid.unwrap_or_else(|| unsafe { libc::getuid() });
  let gid = options.gid.unwrap_or_else(|| unsafe { libc::getgid() });

  info!(
    "[ENV] Mounting environment file {} to {:?} as {uid}:{gid} with sync={}s, clear_on_shutdown={}",
    options.name,
    options.local_mountpoint,
    options.sync_interval.as_secs(),
    options.clear_on_shutdown
  );

  ensure_target(&options.local_mountpoint)?;

  // Event-driven syncing: pushed change events (and reconnects)
  // wake the trigger; `sync_interval` is the reconcile bound when
  // no event arrives.
  let trigger = crate::ws::register_trigger(None, true);

  let mut cache = Cache::default();
  let mut synced = false;
  loop {
    if crate::should_shutdown() {
      break;
    }

    // A failure while connected retries soon rather than leaving
    // the file stale for the full reconcile interval; a
    // disconnection instead waits for the reconnect wake.
    let mut retry_soon = false;
    if let Err(e) = sync(options, uid, gid, &mut cache) {
      // Until the first successful sync the file may be missing or
      // empty, so fail out to the caller's backoff loop instead of
      // exposing it for a full sync interval.
      if !synced {
        return Err(e);
      }
      if crate::api::core_unreachable(&e) {
        // Not a mount failure: the file keeps serving the last
        // synced contents; the reconnect wakes the trigger.
        debug!(
          "[ENV] Core is unreachable, environment file {} serves the last synced contents",
          options.name
        );
        // No reconnect wake will come over http: poll again soon.
        retry_soon =
          options.transport == crate::options::Transport::Http;
      } else {
        error!(
          "[ENV] Failed to sync environment file {} | {e:#}",
          options.name
        );
        retry_soon = true;
      }
    } else {
      synced = true;
      ready.ready();
    }

    let max_wait = if retry_soon {
      crate::ws::SYNC_ERROR_RETRY.min(options.sync_interval)
    } else {
      options.sync_interval
    };
    match trigger.wait(max_wait) {
      crate::ws::WakeReason::Shutdown => break,
      crate::ws::WakeReason::Triggered => {
        crate::sleep_unless_shutdown(crate::ws::sync_debounce());
        trigger.clear();
      }
      crate::ws::WakeReason::Timeout => {}
    }
  }

  if options.clear_on_shutdown {
    info!(
      "[ENV] Clearing contents of {:?}",
      options.local_mountpoint
    );
    // Truncate rather than remove: the file may be bind mounted
    // into containers, so the inode stays in place, like tmpfs
    // filesystem mounts.
    if let Err(e) = std::fs::write(&options.local_mountpoint, "") {
      warn!(
        "[ENV] Failed to clear {:?} | {e}",
        options.local_mountpoint
      );
    }
  } else {
    info!(
      "[ENV] Leaving contents of {:?} in place (clear=false)",
      options.local_mountpoint
    );
  }

  Ok(())
}

/// Ensures the target file's parent directory exists, clearing
/// stale entries of a wrong kind left inside the mount root by an
/// earlier configuration. Unlike single file filesystem targets, a
/// parent outside a tmpfs is allowed (the file may deliberately be
/// placed on disk), but it is flagged: secrets are then written to
/// persistent storage.
fn ensure_target(mountpoint: &Path) -> anyhow::Result<()> {
  let root = &periphery_config().default_mount_root;
  crate::filesystem::tmpfs::clear_conflicts(mountpoint, false, root)?;
  let parent = mountpoint
    .parent()
    .filter(|parent| !parent.as_os_str().is_empty())
    .with_context(|| {
      format!("File target {mountpoint:?} has no parent directory")
    })?;
  std::fs::create_dir_all(parent).with_context(|| {
    format!("Failed to create directory {parent:?}")
  })?;
  match crate::filesystem::tmpfs::is_on_tmpfs(parent) {
    Ok(true) => {}
    Ok(false) => warn!(
      "[ENV] {parent:?} is not on a tmpfs | the secrets in {mountpoint:?} are written to persistent storage"
    ),
    Err(e) => warn!(
      "[ENV] Failed to check whether {parent:?} is on a tmpfs | {e:#}"
    ),
  }
  Ok(())
}

/// One fetch + write pass: fetches only when the fingerprint
/// moved, and skips the write when the contents are already
/// current, so an unchanged file keeps its mtime.
fn sync(
  options: &EnvironmentMountOptions,
  uid: u32,
  gid: u32,
  cache: &mut Cache,
) -> anyhow::Result<()> {
  // Read before any fetch, so a secret changing in between shows
  // up as a changed fingerprint next sync.
  let (fingerprint, volatile) = crate::secrets::fingerprint(
    options.transport,
    &options.environments,
  )?;
  if volatile && !cache.volatile {
    info!(
      "[ENV] Environment file {}: secret material cannot be fingerprinted (a mapping's remote state is unavailable), re-fetching every sync",
      options.name
    );
  }
  cache.volatile = volatile;

  if volatile || cache.fingerprint.as_ref() != Some(&fingerprint) {
    cache.env_file = crate::api(options.transport)
      .read(GetEnvironmentEnvFile {
        environments: options.environments.clone(),
        // Mapping-resolved entries belong in the mounted file.
        local_only: false,
      })
      .with_context(|| {
        format!(
          "Failed to fetch env file for environments {}",
          options.name
        )
      })?
      .env_file;
    cache.fingerprint = (!volatile).then_some(fingerprint);
  }
  let env_file = &cache.env_file;

  let mountpoint = &options.local_mountpoint;
  if std::fs::read_to_string(mountpoint)
    .is_ok_and(|current| current == *env_file)
  {
    return Ok(());
  }

  // Write to a temporary file alongside and rename it into place,
  // so readers never observe a partially written file. Ownership
  // and mode are set before the rename makes it visible.
  use std::os::unix::fs::PermissionsExt as _;
  let file_name = mountpoint
    .file_name()
    .with_context(|| format!("{mountpoint:?} has no file name"))?
    .to_string_lossy();
  let tmp =
    mountpoint.with_file_name(format!(".{file_name}.cicada-tmp"));
  std::fs::write(&tmp, env_file)
    .with_context(|| format!("Failed to write {tmp:?}"))?;
  std::os::unix::fs::chown(&tmp, Some(uid), Some(gid)).with_context(
    || format!("Failed to set owner {uid}:{gid} on {tmp:?}"),
  )?;
  std::fs::set_permissions(
    &tmp,
    std::fs::Permissions::from_mode(0o600),
  )
  .with_context(|| format!("Failed to set permissions on {tmp:?}"))?;
  std::fs::rename(&tmp, mountpoint).with_context(|| {
    format!("Failed to rename {tmp:?} to {mountpoint:?}")
  })?;

  info!(
    "[ENV] Wrote environment file {} to {mountpoint:?} ({} bytes)",
    options.name,
    env_file.len()
  );

  Ok(())
}
