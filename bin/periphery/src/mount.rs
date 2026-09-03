use std::{
  os::unix::ffi::OsStrExt as _,
  path::Path,
  sync::atomic::Ordering,
  time::{Duration, Instant},
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};

use anyhow::Context as _;

use crate::{
  config::{
    environment_mount_options, filesystem_mount_options,
    periphery_config,
  },
  options::{EnvironmentMountOptions, FilesystemMountOptions},
};

/// One configured mount of either kind, as loaded into the static
/// option slices: filesystems (tmpfs / fuse) and environment files.
#[derive(Clone, Copy)]
enum Mount {
  Filesystem(&'static FilesystemMountOptions),
  Environment(&'static EnvironmentMountOptions),
}

impl Mount {
  /// Display label for logs, eg. `filesystem app1`.
  fn label(&self) -> String {
    match self {
      Mount::Filesystem(options) => {
        format!("filesystem {}", options.name)
      }
      Mount::Environment(options) => {
        format!("environment file {}", options.name)
      }
    }
  }

  fn mountpoint(&self) -> &'static Path {
    match self {
      Mount::Filesystem(options) => &options.local_mountpoint,
      Mount::Environment(options) => &options.local_mountpoint,
    }
  }

  /// Mounts and blocks until unmounted (fuse) or shutdown
  /// (tmpfs, environment files). The token is marked ready on the
  /// first successful sync (tmpfs, environment files) or once the
  /// fuse session is being served.
  fn run(
    &self,
    ready: &'static crate::ready::Token,
  ) -> anyhow::Result<()> {
    match self {
      Mount::Filesystem(options) => {
        crate::filesystem::mount((*options).clone(), ready)
      }
      Mount::Environment(options) => {
        crate::environment::mount(options, ready)
      }
    }
  }
}

/// Drives one mount's sync loop until shutdown: sync, then sleep
/// until a pushed change event (debounced into one sync) or the
/// reconcile interval. Shared by tmpfs filesystem mounts and
/// environment file mounts; `desc` labels their logs (eg.
/// `[TMPFS] Filesystem app`). `on_synced` runs after every
/// successful sync, the first of which also reports ready.
///
/// Fails out only while the FIRST sync has not succeeded: until
/// then the target may be missing or empty, so the caller's
/// backoff loop handles the error instead of exposing the target
/// for a full sync interval.
pub fn run_sync_loop(
  desc: &str,
  transport: crate::options::Transport,
  sync_interval: Duration,
  trigger: &crate::ws::MountTrigger,
  ready: &crate::ready::Token,
  mut sync: impl FnMut() -> anyhow::Result<()>,
  mut on_synced: impl FnMut(),
) -> anyhow::Result<()> {
  let mut synced = false;
  loop {
    if crate::should_shutdown() {
      break;
    }

    // A failure while connected retries soon rather than leaving
    // the target stale for the full reconcile interval; a
    // disconnection instead waits for the reconnect wake.
    let mut retry_soon = false;
    if let Err(e) = sync() {
      if !synced {
        return Err(e);
      }
      if crate::api::core_unreachable(&e) {
        // Not a mount failure: the target keeps serving the last
        // synced contents; the reconnect wakes the trigger.
        debug!(
          "{desc}: Core is unreachable, serving the last synced contents"
        );
        // No reconnect wake will come over http: poll again soon.
        retry_soon = transport == crate::options::Transport::Http;
      } else {
        error!("{desc}: Failed to sync | {e:#}");
        retry_soon = true;
      }
    } else {
      synced = true;
      ready.ready();
      on_synced();
    }

    let max_wait = if retry_soon {
      crate::ws::SYNC_ERROR_RETRY.min(sync_interval)
    } else {
      sync_interval
    };
    match trigger.wait(max_wait) {
      crate::ws::WakeReason::Shutdown => break,
      crate::ws::WakeReason::Triggered => {
        // Let a burst of events settle, then collapse it into
        // this one sync.
        crate::sleep_unless_shutdown(crate::ws::sync_debounce());
        trigger.clear();
      }
      crate::ws::WakeReason::Timeout => {}
    }
  }
  Ok(())
}

/// Creates the default mount root if missing and applies the
/// configured permissions to it.
fn ensure_mount_root(
  all_options: &[FilesystemMountOptions],
  environment_options: &[EnvironmentMountOptions],
) -> anyhow::Result<()> {
  use std::os::unix::fs::PermissionsExt as _;

  let config = periphery_config();
  let root = &config.default_mount_root;

  // Mounts which grant other uids access need them to be able to
  // traverse the root. Configuring a uid means the user intends
  // exactly that, so without an explicit perm the root opens up
  // just enough (execute only, no listing) when any mount needs it.
  let own_uid = unsafe { libc::getuid() };
  let needs_traversal =
    all_options.iter().any(|options| {
      let other_uid = options.uid.is_some_and(|uid| uid != own_uid);
      (other_uid || !options.allow.is_empty())
        && options.local_mountpoint.starts_with(root)
    }) || environment_options.iter().any(|options| {
      options.uid.is_some_and(|uid| uid != own_uid)
        && options.local_mountpoint.starts_with(root)
    });

  let perm = match config.default_mount_root_perm.trim() {
    "" if needs_traversal => 0o711,
    "" => 0o700,
    configured => u32::from_str_radix(
      configured.trim_start_matches("0o"),
      8,
    )
    .with_context(|| {
      format!(
        "Invalid default_mount_root_perm {configured:?}, expected an octal mode like 0700"
      )
    })?,
  };

  let user = resolve_user(&config.default_mount_root_user)?;
  let gid = match config.default_mount_root_group.trim() {
    "" => user.map(|(_, primary_gid)| primary_gid),
    group => Some(resolve_group(group)?),
  };
  let uid = user.map(|(uid, _)| uid);

  std::fs::create_dir_all(root).with_context(|| {
    format!("Failed to create mount root {root:?}")
  })?;
  if uid.is_some() || gid.is_some() {
    std::os::unix::fs::chown(root, uid, gid).with_context(|| {
      format!(
        "Failed to set owner {}:{} on mount root {root:?} | changing ownership requires root",
        uid.map(|uid| uid.to_string()).unwrap_or_else(|| "-".into()),
        gid.map(|gid| gid.to_string()).unwrap_or_else(|| "-".into()),
      )
    })?;
  }
  // After chown, which clears setuid / setgid bits.
  std::fs::set_permissions(
    root,
    std::fs::Permissions::from_mode(perm),
  )
  .with_context(|| {
    format!(
      "Failed to set permissions {perm:o} on mount root {root:?}"
    )
  })?;
  info!(
    "Ensured mount root {root:?} with permissions {perm:04o}{}",
    match (uid, gid) {
      (None, None) => String::new(),
      (uid, gid) => format!(
        " and owner {}:{}",
        uid.map(|uid| uid.to_string()).unwrap_or_else(|| "-".into()),
        gid.map(|gid| gid.to_string()).unwrap_or_else(|| "-".into()),
      ),
    }
  );

  // An explicitly configured perm is respected, but flag it when it
  // locks out uids that mounts were configured for.
  if needs_traversal && perm & 0o011 == 0 {
    warn!(
      "Some filesystems grant access to other uids, but default_mount_root_perm {perm:04o} does not let them traverse {root:?} | consider 0711"
    );
  }

  Ok(())
}

/// Manifest of the top level entries periphery has created under
/// the default mount root, so entries left behind by an earlier
/// configuration (eg. after moving a filesystem to a custom mount
/// path, or removing it) can be cleaned up. Only entries recorded
/// here are ever removed: the root may be shared with other things.
///
/// The file is keyed by this periphery's key fingerprint
/// (`.cicada-mounts.<fingerprint>`): several peripheries may share
/// one root (containers bind mounting the host's), and each must
/// only ever prune what it created itself.
const MOUNTS_MANIFEST: &str = ".cicada-mounts";

fn manifest_name(fingerprint: &str) -> String {
  format!("{MOUNTS_MANIFEST}.{fingerprint}")
}

/// The top level entry under `root` that `path` lives in, if any.
fn root_entry(
  root: &Path,
  path: &Path,
) -> Option<std::ffi::OsString> {
  path
    .strip_prefix(root)
    .ok()?
    .components()
    .next()
    .map(|c| c.as_os_str().to_os_string())
}

/// Removes entries under the mount root which this periphery
/// created for an earlier configuration and which no configured
/// filesystem uses any more, then records the current set.
/// Failures are logged and retried on the next start, they never
/// block mounting.
fn prune_stale_mounts(
  root: &Path,
  fingerprint: &str,
  mounts: &[Mount],
) {
  // The unkeyed manifest of earlier versions is dropped rather
  // than honored: on a shared root it recorded whichever instance
  // wrote last, so acting on it could remove another instance's
  // live mounts. The cost is a one-time leak of entries this
  // instance stopped using right across the upgrade.
  let legacy = root.join(MOUNTS_MANIFEST);
  match std::fs::remove_file(&legacy) {
    Ok(()) => info!(
      "Removed pre-fingerprint mounts manifest {legacy:?} | entries it recorded are not cleaned up"
    ),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => warn!("Failed to remove {legacy:?} | {e}"),
  }

  let manifest = root.join(manifest_name(fingerprint));
  let previous = match std::fs::read_to_string(&manifest) {
    Ok(contents) => contents
      .lines()
      .filter(|line| !line.is_empty())
      .map(std::ffi::OsString::from)
      .collect::<std::collections::BTreeSet<_>>(),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      Default::default()
    }
    Err(e) => {
      warn!(
        "Failed to read {manifest:?}, not cleaning up stale mounts | {e}"
      );
      return;
    }
  };

  let mut current = mounts
    .iter()
    .filter_map(|mount| root_entry(root, mount.mountpoint()))
    .collect::<std::collections::BTreeSet<_>>();

  warn_shared_entries(root, fingerprint, &current);

  let stale =
    previous.difference(&current).cloned().collect::<Vec<_>>();
  for entry in stale {
    let path = root.join(&entry);
    // Only a true NotFound skips: metadata on a dead FUSE
    // mountpoint errors (ENOTCONN), which `exists()` reports as
    // absent — such entries must still reach [remove_stale_mount]
    // to be detached.
    if matches!(
      std::fs::symlink_metadata(&path),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
      continue;
    }
    info!(
      "Removing stale mount {path:?} left by an earlier configuration"
    );
    if let Err(e) = remove_stale_mount(root, &path) {
      warn!(
        "Failed to remove stale mount {path:?}, will retry next start | {e:#}"
      );
      // Keep it recorded so it is retried.
      current.insert(entry);
    }
  }

  let contents = current
    .iter()
    .map(|entry| entry.to_string_lossy().into_owned() + "\n")
    .collect::<String>();
  if let Err(e) = std::fs::write(&manifest, contents) {
    warn!("Failed to write {manifest:?} | {e}");
  }
}

/// Flags entries also recorded by another periphery's manifest
/// under the same root: two instances syncing into one mountpoint
/// fight over it. Only a warning, the other instance may be long
/// gone, and its manifest is never touched.
fn warn_shared_entries(
  root: &Path,
  fingerprint: &str,
  current: &std::collections::BTreeSet<std::ffi::OsString>,
) {
  let Ok(entries) = std::fs::read_dir(root) else {
    return;
  };
  let prefix = manifest_name("");
  let own = manifest_name(fingerprint);
  for entry in entries.flatten() {
    let name = entry.file_name();
    let Some(name) = name.to_str() else { continue };
    if !name.starts_with(&prefix) || name == own {
      continue;
    }
    let Ok(contents) = std::fs::read_to_string(entry.path()) else {
      continue;
    };
    for line in contents.lines().filter(|line| !line.is_empty()) {
      if current.contains(std::ffi::OsStr::new(line)) {
        warn!(
          "Mount entry {line:?} under {root:?} is also recorded by another periphery ({name}) | two instances sharing a mountpoint overwrite each other, give each its own"
        );
      }
    }
  }
}

fn remove_stale_mount(
  root: &Path,
  path: &Path,
) -> anyhow::Result<()> {
  use std::os::unix::fs::MetadataExt as _;

  // A leftover mount (FUSE, or a tmpfs mounted by an earlier run)
  // must be detached before its directory can go. Lazy detach, so
  // anything still holding files inside keeps working until closed.
  let is_mount = match (path.metadata(), root.metadata()) {
    (Ok(m), Ok(r)) => m.dev() != r.dev(),
    // Metadata failing (ENOTCONN) is what a dead FUSE mount looks like.
    (Err(_), _) => true,
    _ => false,
  };
  if is_mount {
    let target = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) }
      != 0
    {
      // Not privileged for umount2: FUSE mounts can go via fusermount.
      match crate::filesystem::fuse::unmount::unmount(
        path, true, true,
      ) {
        Ok(status) if status.success() => {}
        _ => anyhow::bail!("Failed to detach mount at {path:?}"),
      }
    }
  }

  let metadata = path.symlink_metadata().with_context(|| {
    format!("Failed to read metadata of {path:?}")
  })?;
  if metadata.is_dir() {
    std::fs::remove_dir_all(path)
  } else {
    std::fs::remove_file(path)
  }
  .with_context(|| format!("Failed to remove {path:?}"))
}

/// Resolves a user name or numeric uid to `(uid, primary gid)`.
/// Empty input resolves to None.
fn resolve_user(user: &str) -> anyhow::Result<Option<(u32, u32)>> {
  let user = user.trim();
  if user.is_empty() {
    return Ok(None);
  }
  let cuser = std::ffi::CString::new(user)
    .context("default_mount_root_user contains a null byte")?;
  // getpwnam also resolves numeric strings on glibc, but not
  // everywhere, so handle those first. A numeric uid with no passwd
  // entry has no known primary group, so the gid falls back to it.
  let pw = unsafe { libc::getpwnam(cuser.as_ptr()) };
  if !pw.is_null() {
    let pw = unsafe { &*pw };
    return Ok(Some((pw.pw_uid, pw.pw_gid)));
  }
  if let Ok(uid) = user.parse::<u32>() {
    let pw = unsafe { libc::getpwuid(uid) };
    let gid = if pw.is_null() {
      uid
    } else {
      unsafe { (*pw).pw_gid }
    };
    return Ok(Some((uid, gid)));
  }
  Err(anyhow::anyhow!(
    "Unknown default_mount_root_user {user:?}, expected a user name or numeric uid"
  ))
}

/// Resolves a group name or numeric gid.
fn resolve_group(group: &str) -> anyhow::Result<u32> {
  let cgroup = std::ffi::CString::new(group)
    .context("default_mount_root_group contains a null byte")?;
  let gr = unsafe { libc::getgrnam(cgroup.as_ptr()) };
  if !gr.is_null() {
    return Ok(unsafe { (*gr).gr_gid });
  }
  group.parse::<u32>().map_err(|_| {
    anyhow::anyhow!(
      "Unknown default_mount_root_group {group:?}, expected a group name or numeric gid"
    )
  })
}

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A mount that stays up at least this long is considered healthy,
/// so the next failure starts back at INITIAL_BACKOFF.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(15);

pub async fn mounts() -> anyhow::Result<()> {
  // Each task resolves to whether it gave up on its mount.
  let mut handles =
    FuturesUnordered::<tokio::task::JoinHandle<bool>>::new();

  let all_options =
    tokio::task::spawn_blocking(filesystem_mount_options).await?;
  let environment_options = environment_mount_options();

  let mounts = all_options
    .iter()
    .map(Mount::Filesystem)
    .chain(environment_options.iter().map(Mount::Environment))
    .collect::<Vec<_>>();

  // Replace the preliminary Hello declaration with the resolved
  // mounts (Core re-resolves the event subscriptions from it).
  crate::ws::set_mounts(
    all_options
      .iter()
      .map(FilesystemMountOptions::mount_info)
      .chain(
        environment_options
          .iter()
          .map(EnvironmentMountOptions::mount_info),
      )
      .collect(),
  );

  {
    let mounts = mounts.clone();
    tokio::task::spawn_blocking(move || {
      ensure_mount_root(all_options, environment_options)?;
      prune_stale_mounts(
        &periphery_config().default_mount_root,
        crate::config::key_fingerprint(),
        &mounts,
      );
      anyhow::Ok(())
    })
    .await??;
  }

  // Readiness counts the configured specs, not the parsed mounts:
  // a spec that failed to parse (or is refused below) means files a
  // consumer expects will never appear, so the ready marker must be
  // withheld.
  let config = periphery_config();
  crate::ready::init(
    config.filesystems.len() + config.environments.len(),
  );

  for (i, mount) in mounts.iter().enumerate() {
    if let Some((_, other)) =
      mounts.iter().enumerate().find(|(other_i, other)| {
        *other_i != i
          && mount.mountpoint().starts_with(other.mountpoint())
          && (mount.mountpoint() != other.mountpoint()
            || *other_i < i)
      })
    {
      error!(
        "Refusing to mount {} at {:?} | It is nested inside (or duplicates) the mountpoint {:?} of {}",
        mount.label(),
        mount.mountpoint(),
        other.mountpoint(),
        other.label()
      );
      continue;
    }

    let mount = *mount;
    let ready = crate::ready::Token::new(mount.label());
    handles.push(tokio::task::spawn_blocking(move || {
      let label = mount.label();
      let mut backoff = INITIAL_BACKOFF;
      loop {
        let mounted_at = Instant::now();

        if let Err(e) = mount.run(ready) {
          if e
            .downcast_ref::<crate::filesystem::Unrecoverable>()
            .is_some()
          {
            error!("Giving up on {label} | {e:#}");
            crate::ready::given_up();
            return true;
          }
          error!("Failed to mount {label} | {e:#}")
        } else if !crate::SHOULD_SHUTDOWN.load(Ordering::SeqCst) {
          warn!("Mount of {label} has finished unexpectedly")
        }

        if crate::SHOULD_SHUTDOWN.load(Ordering::SeqCst) {
          return false;
        }

        // A mount that survived for a while *was* healthy, so its next
        // failure gets a fresh backoff instead of the escalated one.
        if mounted_at.elapsed() >= BACKOFF_RESET_AFTER {
          backoff = INITIAL_BACKOFF;
        }

        info!("Remounting {label} in {}s", backoff.as_secs());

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
    info!("All mount tasks have stopped");
    Ok(())
  } else if given_up > 0 {
    Err(anyhow::anyhow!(
      "{given_up} mount(s) could not be set up, exiting"
    ))
  } else {
    info!("No mounts are active, exiting...");
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;

  use cicada_client::entities::filesystem::FilesystemId;

  use super::*;

  fn options(mountpoint: PathBuf) -> FilesystemMountOptions {
    FilesystemMountOptions {
      name: "app".into(),
      filesystem: FilesystemId("fs_x".into()),
      remote_path: None,
      local_mountpoint: mountpoint,
      kind: crate::options::MountKind::Tmpfs,
      rw: false,
      interpolated: true,
      uid: None,
      gid: None,
      allow: Vec::new(),
      environments: Vec::new(),
      sync_interval: Duration::from_secs(60),
      clear_on_shutdown: true,
      transport: crate::options::Transport::Ws,
    }
  }

  /// Leaks the options into [Mount]s: prune_stale_mounts takes the
  /// static mounts list at runtime.
  fn mounts(options: Vec<FilesystemMountOptions>) -> Vec<Mount> {
    Box::leak(options.into_boxed_slice())
      .iter()
      .map(Mount::Filesystem)
      .collect()
  }

  #[test]
  fn prunes_only_previously_recorded_mounts() {
    let root = std::env::temp_dir()
      .join(format!("cicada-mount-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // First start: app1 and app2 configured.
    let first = mounts(vec![
      options(root.join("app1")),
      options(root.join("app2/sub/config.yaml")),
    ]);
    std::fs::create_dir_all(root.join("app1")).unwrap();
    std::fs::create_dir_all(root.join("app2/sub")).unwrap();
    // Something periphery did not create.
    std::fs::create_dir_all(root.join("unrelated")).unwrap();
    prune_stale_mounts(&root, "aaaa", &first);
    assert!(root.join("app1").is_dir());
    assert!(root.join("unrelated").is_dir());
    assert_eq!(
      std::fs::read_to_string(root.join(manifest_name("aaaa")))
        .unwrap(),
      "app1\napp2\n"
    );

    // Second start: app1 moved to a custom path, app2 dropped.
    let second = mounts(vec![options(PathBuf::from("/custom/app1"))]);
    prune_stale_mounts(&root, "aaaa", &second);
    assert!(!root.join("app1").exists());
    assert!(!root.join("app2").exists());
    // Never touched, it was not in the manifest.
    assert!(root.join("unrelated").is_dir());
    assert_eq!(
      std::fs::read_to_string(root.join(manifest_name("aaaa")))
        .unwrap(),
      ""
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn never_prunes_another_instances_entries() {
    let root = std::env::temp_dir().join(format!(
      "cicada-mount-root-shared-{}",
      std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // Instance A owns app1, and a pre-fingerprint manifest lists
    // an entry as well.
    std::fs::create_dir_all(root.join("app1")).unwrap();
    std::fs::create_dir_all(root.join("old")).unwrap();
    std::fs::write(root.join(manifest_name("aaaa")), "app1\n")
      .unwrap();
    std::fs::write(root.join(MOUNTS_MANIFEST), "old\n").unwrap();

    // Instance B starts with only app2: A's app1 and the legacy
    // entry survive, and the legacy manifest is dropped.
    std::fs::create_dir_all(root.join("app2")).unwrap();
    let b = mounts(vec![options(root.join("app2"))]);
    prune_stale_mounts(&root, "bbbb", &b);
    assert!(root.join("app1").is_dir());
    assert!(root.join("old").is_dir());
    assert!(!root.join(MOUNTS_MANIFEST).exists());
    assert_eq!(
      std::fs::read_to_string(root.join(manifest_name("aaaa")))
        .unwrap(),
      "app1\n"
    );
    assert_eq!(
      std::fs::read_to_string(root.join(manifest_name("bbbb")))
        .unwrap(),
      "app2\n"
    );

    // B drops app2: only B's own entry goes.
    prune_stale_mounts(&root, "bbbb", &mounts(vec![]));
    assert!(!root.join("app2").exists());
    assert!(root.join("app1").is_dir());

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn resolves_users_and_groups_by_name_or_id() {
    assert_eq!(resolve_user("").unwrap(), None);
    assert_eq!(resolve_user("root").unwrap(), Some((0, 0)));
    assert_eq!(resolve_user("0").unwrap(), Some((0, 0)));
    // Numeric uid without a passwd entry: gid falls back to the uid.
    assert_eq!(
      resolve_user("4000000000").unwrap(),
      Some((4000000000, 4000000000))
    );
    assert!(resolve_user("no-such-user-cicada").is_err());

    assert_eq!(resolve_group("root").unwrap(), 0);
    assert_eq!(resolve_group("12345").unwrap(), 12345);
    assert!(resolve_group("no-such-group-cicada").is_err());
  }
}
