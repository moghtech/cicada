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
/// option slices: filesystems (tmpfs / fuse) and environment mounts
/// (env file / secret directory).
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
        format!("{} {}", options.format.label(), options.name)
      }
    }
  }

  fn mountpoint(&self) -> &'static Path {
    match self {
      Mount::Filesystem(options) => &options.local_mountpoint,
      Mount::Environment(options) => &options.local_mountpoint,
    }
  }

  fn transport(&self) -> crate::options::Transport {
    match self {
      Mount::Filesystem(options) => options.transport,
      Mount::Environment(options) => options.transport,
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
/// configured owner and permissions to it.
fn ensure_mount_root(
  all_options: &[FilesystemMountOptions],
  environment_options: &[EnvironmentMountOptions],
) -> anyhow::Result<()> {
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
    "" => RootPerm::Default { needs_traversal },
    configured => RootPerm::Explicit(
      u32::from_str_radix(configured.trim_start_matches("0o"), 8)
        .with_context(|| {
          format!(
            "Invalid default_mount_root_perm {configured:?}, expected an octal mode like 0700"
          )
        })?,
    ),
  };

  let user = resolve_user(&config.default_mount_root_user)?;
  let gid = match config.default_mount_root_group.trim() {
    "" => user.map(|(_, primary_gid)| primary_gid),
    group => Some(resolve_group(group)?),
  };
  let uid = user.map(|(uid, _)| uid);

  let mode = apply_mount_root(root, perm, uid, gid, own_uid)?;

  // An explicitly configured perm is respected, but flag it when it
  // locks out uids that mounts were configured for.
  if needs_traversal && mode & 0o011 == 0 {
    warn!(
      "Some filesystems grant access to other uids, but mode {mode:04o} does not let them traverse {root:?} | consider default_mount_root_perm = \"0711\""
    );
  }

  Ok(())
}

/// How the mount root's permissions are decided.
#[derive(Clone, Copy)]
enum RootPerm {
  /// No `default_mount_root_perm`: lock the root down, best effort.
  Default { needs_traversal: bool },
  /// An explicit `default_mount_root_perm`, which must be applied.
  Explicit(u32),
}

/// The default mode for the root. A fresh root gets `0700`, or
/// `0711` when a mount needs other uids to traverse it. An existing
/// root keeps any group / other execute bits it already has, and
/// only loses read and write for them: another periphery sharing
/// the root (or the operator) may have opened traversal on purpose,
/// and clamping it back would lock their consumers out on every
/// restart of this one. Setuid / setgid / sticky bits are kept as
/// well (a setgid root makes entries inherit its group, which an
/// operator sets on purpose). Listing or writing by others is never
/// wanted by default, so those bits always go.
fn default_root_mode(
  existing: Option<u32>,
  needs_traversal: bool,
) -> u32 {
  let base = if needs_traversal { 0o711 } else { 0o700 };
  base | existing.map_or(0, |mode| mode & 0o7011)
}

/// Creates `root` (and parents) if missing, locked down from the
/// start. Returns whether this call created it: two instances
/// starting on a fresh shared root race here, and the loser must
/// treat the root as pre-existing.
fn create_root(root: &Path) -> std::io::Result<bool> {
  use std::os::unix::fs::DirBuilderExt as _;
  let mut builder = std::fs::DirBuilder::new();
  builder.mode(0o700);
  match builder.create(root) {
    Ok(()) => return Ok(true),
    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
      return Ok(false);
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => return Err(e),
  }
  if let Some(parent) = root.parent() {
    std::fs::create_dir_all(parent)?;
  }
  match builder.create(root) {
    Ok(()) => Ok(true),
    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
      Ok(false)
    }
    Err(e) => Err(e),
  }
}

/// Creates `root` if missing, then ensures its owner and mode.
/// Returns the mode the root ends up with.
///
/// Owner and mode are only changed when they differ, so a restart
/// is a no-op on a root that is already right. A configured owner
/// or an explicit perm that cannot be applied is an error; the
/// default perm is best effort when this process does not own the
/// root (another periphery, or the operator, created it), in which
/// case the root must at least be writable by this process.
fn apply_mount_root(
  root: &Path,
  perm: RootPerm,
  uid: Option<u32>,
  gid: Option<u32>,
  own_uid: u32,
) -> anyhow::Result<u32> {
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  let created = create_root(root).with_context(|| {
    format!("Failed to create mount root {root:?}")
  })?;
  let metadata = std::fs::metadata(root).with_context(|| {
    format!("Failed to read metadata of mount root {root:?}")
  })?;

  let want_uid = uid.filter(|uid| *uid != metadata.uid());
  let want_gid = gid.filter(|gid| *gid != metadata.gid());
  let chowned = want_uid.is_some() || want_gid.is_some();
  if chowned {
    std::os::unix::fs::chown(root, want_uid, want_gid).with_context(|| {
      format!(
        "Failed to set owner {}:{} on mount root {root:?} (owned by {}:{}) | changing ownership requires root",
        uid.map(|uid| uid.to_string()).unwrap_or_else(|| "-".into()),
        gid.map(|gid| gid.to_string()).unwrap_or_else(|| "-".into()),
        metadata.uid(),
        metadata.gid(),
      )
    })?;
  }

  let is_owner = own_uid == 0
    || metadata.uid() == own_uid
    || want_uid == Some(own_uid);
  let current = metadata.mode() & 0o7777;
  let target = match perm {
    RootPerm::Explicit(mode) => mode,
    RootPerm::Default { needs_traversal } => default_root_mode(
      (!created).then_some(current),
      needs_traversal,
    ),
  };

  // Chown clears setuid / setgid bits, so re-apply after one.
  let mode = if is_owner {
    if created || chowned || current != target {
      std::fs::set_permissions(
        root,
        std::fs::Permissions::from_mode(target),
      )
      .with_context(|| {
        format!(
          "Failed to set permissions {target:04o} on mount root {root:?}"
        )
      })?;
    }
    target
  } else {
    if let RootPerm::Explicit(_) = perm {
      anyhow::bail!(
        "Cannot apply default_mount_root_perm {target:04o} to mount root {root:?} | it is owned by uid {} and this periphery runs as uid {own_uid} | run as the owner or root, set default_mount_root_user, or use another default_mount_root",
        metadata.uid()
      );
    }
    // Best effort default: report what the root has, and refuse
    // to continue only if it is unusable.
    let path = std::ffi::CString::new(root.as_os_str().as_bytes())
      .context("default_mount_root contains a null byte")?;
    if unsafe { libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) }
      != 0
    {
      anyhow::bail!(
        "Mount root {root:?} is owned by uid {} with mode {current:04o} and is not writable by this periphery (uid {own_uid}) | provision it for this user, or use another default_mount_root",
        metadata.uid()
      );
    }
    if current & 0o066 != 0 {
      warn!(
        "Mount root {root:?} is owned by uid {} with mode {current:04o}, which lets other users read or write it | this periphery cannot tighten it, consider chmod {target:04o}",
        metadata.uid()
      );
    } else {
      info!(
        "Mount root {root:?} is owned by uid {}, leaving mode {current:04o} as is",
        metadata.uid()
      );
    }
    current
  };

  info!(
    "Ensured mount root {root:?} with permissions {mode:04o}{}",
    match (uid, gid) {
      (None, None) => String::new(),
      (uid, gid) => format!(
        " and owner {}:{}",
        uid.map(|uid| uid.to_string()).unwrap_or_else(|| "-".into()),
        gid.map(|gid| gid.to_string()).unwrap_or_else(|| "-".into()),
      ),
    }
  );

  Ok(mode)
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

/// A manifest line is a single top level entry name under the
/// root. Anything else (`..`, `a/b`, an absolute path, `.`) is
/// not something [prune_stale_mounts] ever writes, so a line like
/// that is a tampered or corrupted manifest: it is dropped rather
/// than joined to the root, where it could name a path outside it.
fn manifest_entry(line: &str) -> Option<std::ffi::OsString> {
  let mut components = Path::new(line).components();
  match (components.next(), components.next()) {
    (Some(std::path::Component::Normal(name)), None) => {
      Some(name.to_os_string())
    }
    _ => None,
  }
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
      .filter_map(|line| {
        let entry = manifest_entry(line);
        if entry.is_none() {
          warn!(
            "Ignoring manifest line {line:?} in {manifest:?} | not a top level entry name"
          );
        }
        entry
      })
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

  let others = other_manifest_entries(root, fingerprint);
  for (entry, manifests) in &others {
    if current.contains(entry) {
      warn!(
        "Mount entry {entry:?} under {root:?} is also recorded by another periphery ({}), or a previous key of this device | two instances sharing a mountpoint overwrite each other, give each its own",
        manifests.join(", ")
      );
    }
  }

  let stale =
    previous.difference(&current).cloned().collect::<Vec<_>>();
  for entry in stale {
    let path = root.join(&entry);
    // Handed off: another periphery now records the entry, so it
    // is its to keep. Just forget it here.
    if let Some(manifests) = others.get(&entry) {
      info!(
        "Not removing {path:?}, it is now recorded by another periphery ({})",
        manifests.join(", ")
      );
      continue;
    }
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

/// Entries recorded by other peripheries' manifests under the same
/// root, with the manifests recording each. Those entries are
/// theirs: never removed here, and flagged when this instance uses
/// them too. The other instance may be long gone (or be a previous
/// key of this device), so this is advisory; its manifest is never
/// touched.
fn other_manifest_entries(
  root: &Path,
  fingerprint: &str,
) -> std::collections::BTreeMap<std::ffi::OsString, Vec<String>> {
  let mut others =
    std::collections::BTreeMap::<_, Vec<String>>::new();
  let Ok(entries) = std::fs::read_dir(root) else {
    return others;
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
    for entry in contents
      .lines()
      .filter(|line| !line.is_empty())
      .filter_map(manifest_entry)
    {
      others.entry(entry).or_default().push(name.to_string());
    }
  }
  others
}

fn remove_stale_mount(
  root: &Path,
  path: &Path,
) -> anyhow::Result<()> {
  use std::os::unix::fs::MetadataExt as _;

  // Never follow a symlink: the entry itself is what was recorded,
  // and a link (placed there since, or by something else sharing
  // the root) could point anywhere. A symlink is never a mount,
  // so the link itself is unlinked and its target left alone.
  // Metadata failing (ENOTCONN) is what a dead FUSE mount looks like.
  let metadata = path.symlink_metadata().ok();
  if metadata.as_ref().is_some_and(|m| m.is_symlink()) {
    warn!(
      "Stale mount entry {path:?} is a symlink, removing the link only"
    );
    return std::fs::remove_file(path)
      .with_context(|| format!("Failed to remove symlink {path:?}"));
  }

  // A leftover mount (FUSE, or a tmpfs mounted by an earlier run)
  // must be detached before its directory can go. Lazy detach, so
  // anything still holding files inside keeps working until closed.
  let is_mount = match (&metadata, root.metadata()) {
    (Some(m), Ok(r)) => m.dev() != r.dev(),
    (None, _) => true,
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

/// [crate::sleep_unless_shutdown] that also ends early (with
/// `false`) once the websocket link is connected, so a mount whose
/// setup failed on a disconnected link retries on the reconnect
/// instead of sitting out a backoff of up to [MAX_BACKOFF]. Only
/// for websocket transport mounts: with http, a connected link
/// says nothing about the failure, and the plain backoff applies.
fn sleep_unless_shutdown_or_connected(duration: Duration) -> bool {
  let deadline = Instant::now() + duration;
  // Only a false -> true transition cuts the wait short: the link
  // flag can still read connected for a moment after the
  // connection that just failed the mount went away, and
  // returning on that would skip the backoff entirely.
  let mut was_connected = crate::ws::is_connected();
  while Instant::now() < deadline {
    if crate::should_shutdown() {
      return true;
    }
    let connected = crate::ws::is_connected();
    if connected && !was_connected {
      return false;
    }
    was_connected = connected;
    std::thread::sleep(Duration::from_millis(250));
  }
  crate::should_shutdown()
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

        // A mount that failed because Core was unreachable over the
        // websocket (before its first sync: afterwards the sync loop
        // rides out disconnections itself) is retried as soon as the
        // supervisor reconnects, not after the full backoff.
        let mut wait_for_link = false;
        if let Err(e) = mount.run(ready) {
          if e
            .downcast_ref::<crate::filesystem::Unrecoverable>()
            .is_some()
          {
            error!("Giving up on {label} | {e:#}");
            crate::ready::given_up();
            return true;
          }
          if crate::api::core_unreachable(&e) {
            warn!("Core is unreachable, cannot mount {label} | {e:#}");
            wait_for_link =
              mount.transport() == crate::options::Transport::Ws;
          } else {
            error!("Failed to mount {label} | {e:#}")
          }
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

        if wait_for_link {
          info!(
            "Remounting {label} once Core is reachable again (or in {}s)",
            backoff.as_secs()
          );
          if sleep_unless_shutdown_or_connected(backoff) {
            return false;
          }
        } else {
          info!("Remounting {label} in {}s", backoff.as_secs());
          if crate::sleep_unless_shutdown(backoff) {
            return false;
          }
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
  fn manifest_lines_must_be_single_entry_names() {
    assert_eq!(
      manifest_entry("app1"),
      Some(std::ffi::OsString::from("app1"))
    );
    assert_eq!(
      manifest_entry("app.env"),
      Some(std::ffi::OsString::from("app.env"))
    );
    for line in ["..", ".", "/", "/etc", "a/b", "../x", "./app1"] {
      assert_eq!(manifest_entry(line), None, "line {line:?}");
    }
  }

  #[test]
  fn tampered_manifest_lines_never_escape_the_root() {
    let root = std::env::temp_dir().join(format!(
      "cicada-mount-root-tampered-{}",
      std::process::id()
    ));
    let outside = std::env::temp_dir().join(format!(
      "cicada-mount-root-outside-{}",
      std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(outside.join("victim")).unwrap();

    // Lines pointing outside the root, plus a symlink inside it
    // pointing outside: neither may reach the target directory.
    let outside_name = outside.file_name().unwrap().to_str().unwrap();
    std::fs::write(
      root.join(manifest_name("aaaa")),
      format!("../{outside_name}\n../{outside_name}/victim\nlink\n"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

    prune_stale_mounts(&root, "aaaa", &mounts(vec![]));
    assert!(outside.join("victim").is_dir());
    // The link itself is stale and goes, its target stays.
    assert!(root.join("link").symlink_metadata().is_err());
    assert_eq!(
      std::fs::read_to_string(root.join(manifest_name("aaaa")))
        .unwrap(),
      ""
    );

    std::fs::remove_dir_all(&root).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
  }

  #[test]
  fn hands_off_entries_another_instance_took_over() {
    let root = std::env::temp_dir().join(format!(
      "cicada-mount-root-handoff-{}",
      std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // A served app1, then app1 moved to B, which now records it.
    std::fs::create_dir_all(root.join("app1")).unwrap();
    std::fs::write(root.join("app1/config.yaml"), "live").unwrap();
    std::fs::write(root.join(manifest_name("aaaa")), "app1\n")
      .unwrap();
    std::fs::write(root.join(manifest_name("bbbb")), "app1\n")
      .unwrap();

    // A restarts without app1: B's live files must survive, and
    // A forgets the entry.
    prune_stale_mounts(&root, "aaaa", &mounts(vec![]));
    assert_eq!(
      std::fs::read_to_string(root.join("app1/config.yaml")).unwrap(),
      "live"
    );
    assert_eq!(
      std::fs::read_to_string(root.join(manifest_name("aaaa")))
        .unwrap(),
      ""
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn default_mode_keeps_existing_traversal_bits_only() {
    assert_eq!(default_root_mode(None, false), 0o700);
    assert_eq!(default_root_mode(None, true), 0o711);
    // World readable root loses listing, keeps traversal.
    assert_eq!(default_root_mode(Some(0o755), false), 0o711);
    assert_eq!(default_root_mode(Some(0o755), true), 0o711);
    // Locked down root opens up when a mount needs it.
    assert_eq!(default_root_mode(Some(0o700), true), 0o711);
    // Group traversal set by someone else survives.
    assert_eq!(default_root_mode(Some(0o770), false), 0o710);
    // Special bits are the operator's, they stay.
    assert_eq!(default_root_mode(Some(0o2775), false), 0o2711);
    assert_eq!(default_root_mode(Some(0o1700), true), 0o1711);
  }

  #[test]
  fn applies_root_perm_as_owner() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let own_uid = unsafe { libc::getuid() };
    let dir = std::env::temp_dir()
      .join(format!("cicada-root-perm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mode =
      |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o7777;

    // Fresh root: plain default.
    let root = dir.join("fresh");
    let got = apply_mount_root(
      &root,
      RootPerm::Default {
        needs_traversal: false,
      },
      None,
      None,
      own_uid,
    )
    .unwrap();
    assert_eq!((got, mode(&root)), (0o700, 0o700));

    // Existing world readable root: tightened, traversal kept.
    let root = dir.join("existing");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(
      &root,
      std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let got = apply_mount_root(
      &root,
      RootPerm::Default {
        needs_traversal: false,
      },
      None,
      None,
      own_uid,
    )
    .unwrap();
    assert_eq!((got, mode(&root)), (0o711, 0o711));

    // Explicit perm applies exactly.
    let got = apply_mount_root(
      &root,
      RootPerm::Explicit(0o750),
      None,
      None,
      own_uid,
    )
    .unwrap();
    assert_eq!((got, mode(&root)), (0o750, 0o750));

    // Owner already matching: the chown is skipped, so it works
    // without root.
    let gid = std::fs::metadata(&root).unwrap().gid();
    let got = apply_mount_root(
      &root,
      RootPerm::Explicit(0o750),
      Some(own_uid),
      Some(gid),
      own_uid,
    )
    .unwrap();
    assert_eq!(got, 0o750);

    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// Needs a root owned by another uid: only meaningful as root.
  #[test]
  #[ignore]
  fn tolerates_root_owned_by_another_uid() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir()
      .join(format!("cicada-root-other-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Owned by nobody (65534), traversable and writable by others.
    std::os::unix::fs::chown(&dir, Some(65534), Some(65534)).unwrap();
    std::fs::set_permissions(
      &dir,
      std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();

    // Pretend to be uid 1000: default perm is best effort.
    let got = apply_mount_root(
      &dir,
      RootPerm::Default {
        needs_traversal: false,
      },
      None,
      None,
      1000,
    )
    .unwrap();
    assert_eq!(got, 0o777);
    // An explicit perm cannot be applied.
    assert!(
      apply_mount_root(
        &dir,
        RootPerm::Explicit(0o700),
        None,
        None,
        1000
      )
      .is_err()
    );

    std::fs::remove_dir_all(&dir).unwrap();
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
