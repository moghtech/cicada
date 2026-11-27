use std::{
  collections::BTreeSet,
  os::unix::ffi::OsStrExt as _,
  path::{Path, PathBuf},
  sync::{Mutex, OnceLock},
  time::{Duration, Instant},
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};

use anyhow::Context as _;

use crate::{
  config::{
    environment_mount_options, filesystem_mount_options,
    periphery_config,
  },
  hooks::{MountRef, SyncChanges},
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

  /// The Kubernetes object the mount writes, for one that does.
  fn object_kind(&self) -> Option<crate::kubernetes::ObjectKind> {
    match self {
      Mount::Filesystem(options) => {
        options.kubernetes.as_ref().map(|target| target.kind)
      }
      Mount::Environment(options) => {
        options.kubernetes.as_ref().map(|target| target.kind)
      }
    }
  }

  /// Clears the mount's contents (see [clear_all]), for a mount
  /// configured to clear on shutdown.
  fn clear(&self) {
    match self {
      Mount::Filesystem(options) => {
        if matches!(options.kind, crate::options::MountKind::Tmpfs) {
          crate::filesystem::tmpfs::clear::clear(
            &options.local_mountpoint,
          );
        }
      }
      Mount::Environment(options) => {
        crate::environment::clear(options);
      }
    }
  }

  fn clear_on_shutdown(&self) -> bool {
    match self {
      Mount::Filesystem(options) => options.clear_on_shutdown,
      Mount::Environment(options) => options.clear_on_shutdown,
    }
  }

  /// Mounts and blocks until unmounted (fuse) or shutdown
  /// (tmpfs, environment files). The token is marked ready on the
  /// first successful sync (tmpfs, environment files) or once the
  /// fuse session is being served. `pending`: see [run_sync_loop].
  fn run(
    &self,
    ready: &'static crate::ready::Token,
    pending: &mut SyncChanges,
  ) -> anyhow::Result<()> {
    match self {
      Mount::Filesystem(options) => {
        crate::filesystem::mount((*options).clone(), ready, pending)
      }
      Mount::Environment(options) => {
        crate::environment::mount(options, ready, pending)
      }
    }
  }
}

/// How a sync loop names itself: `desc` prefixes its logs (eg.
/// `[TMPFS] Filesystem app`), `kind` and `name` field the span of
/// each pass, and `mount` is what the change hooks are told about
/// when a pass changed the contents.
pub struct SyncLabel<'a> {
  pub desc: &'a str,
  pub kind: &'static str,
  pub name: &'a str,
  pub mount: &'a MountRef,
}

/// What a mount does when Core no longer serves what it delivers,
/// see [run_sync_loop].
pub struct Revocation<P, C, F> {
  /// Asks Core again for the mount's own subject (its filesystem
  /// and its `remote=` path in it, its environments): an `Err` Core
  /// refuses it with ([crate::api::refused]) confirms the
  /// revocation. A pass also fails with a `404` when a file goes
  /// while it reads the tree, which says nothing of the mount.
  pub probe: P,
  /// Records the clear where a restart finds it ([Self::cleared]),
  /// then empties the target the way the shutdown does
  /// ([Mount::clear]: files truncated in place; a Kubernetes object,
  /// which the shutdown leaves, written empty), forgets what the
  /// mount holds of it in memory, and records what it emptied: a
  /// file which held contents, a key of an object. A target with
  /// nothing to empty (a mount refused from its start, a target
  /// cleared before) is as it was, and the clear records nothing.
  /// An `Err` (the object could not be written) leaves the clear to
  /// the next refused pass. A record that cannot be written is
  /// logged, and the clear goes on: it only decides the hooks of a
  /// refill after a restart.
  pub clear: C,
  /// Whether a revocation clear emptied the target and no pass
  /// synced it since, in this process or one before it: the record
  /// [Self::clear] leaves (a file beside the target, see
  /// [crate::filesystem::revoked]; an annotation on a Kubernetes
  /// object), read before the loop starts. The refill is then a
  /// change the apps must hear of, though it is this process's
  /// first sync: they were restarted into the emptied target. The
  /// shutdown clear leaves no record, so the refill after it runs
  /// no hook (see [SyncChanges::fires]).
  pub cleared: bool,
  /// Removes that record: once a pass synced the target, and after
  /// a clear which emptied nothing where none was before it (the
  /// record of a file target is written ahead of the clear). An
  /// `Err` is logged. After a pass it is tried again after the next
  /// one that syncs.
  pub forget: F,
}

/// Drives one mount's sync loop until shutdown: sync, then sleep
/// until a pushed change event (debounced into one sync) or the
/// reconcile interval. Shared by tmpfs filesystem mounts and
/// environment file mounts, see [SyncLabel]. `sync` records what it
/// changed on disk into the changes it is given, as it goes;
/// whether the change hooks are notified is decided once a pass
/// succeeds (see [after_pass]). `on_synced` runs after every
/// successful sync, the first of which also reports ready.
///
/// `pending` holds the changes not reported yet: a failed pass
/// keeps what it did there, for the next successful one to report.
/// The caller keeps it across remount attempts, so a first sync
/// that fails part way hands its writes to the retry.
///
/// Fails out only while the FIRST sync has not succeeded: until
/// then the target may be missing or empty, so the caller's
/// backoff loop handles the error instead of exposing the target
/// for a full sync interval.
///
/// A pass Core refuses for what the mount delivers (403 not
/// granted, 404 gone: a revoked grant, a deleted environment or
/// filesystem, a `remote=` path which is not granted any more or
/// went from the filesystem; see [revoked_by_core]) clears the
/// target ([Revocation]) instead of serving the old secrets on: the
/// application loader drops such an entry the same way. A clear
/// which emptied the target is a change, so the change hooks run
/// (restarting the apps into the empty target), once per refusal;
/// the loop then waits for the grant to come back (a change event,
/// or the reconcile interval), whose sync fills the target again
/// and runs the hooks again, also after a restart in between
/// ([Revocation::cleared]). A refused device, an expired key, an
/// unreachable Core and every other failure keep the last synced
/// contents, as before.
///
/// A clear with nothing to empty changes nothing: a mount Core
/// refuses from its start (its target fresh, or cleared by the
/// shutdown before) runs no hook for it and keeps no record, and
/// the pass which fills it later is its first sync, judged as one
/// (see [SyncChanges::fires]). The apps waiting for the mount were
/// not started on it, and a hook would start them: a container the
/// deploy left created is started by its restart.
#[allow(clippy::too_many_arguments)]
pub fn run_sync_loop(
  label: SyncLabel<'_>,
  transport: crate::options::Transport,
  sync_interval: Duration,
  trigger: &crate::ws::MountTrigger,
  ready: &crate::ready::Token,
  pending: &mut SyncChanges,
  sync: impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
  on_synced: impl FnMut(),
  revocation: Revocation<
    impl FnMut() -> anyhow::Result<()>,
    impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
    impl FnMut() -> anyhow::Result<()>,
  >,
) -> anyhow::Result<()> {
  let mount = label.mount;
  sync_loop(
    label,
    transport,
    sync_interval,
    trigger,
    ready,
    pending,
    sync,
    on_synced,
    revocation,
    || crate::hooks::changed(mount),
    crate::should_shutdown,
  )
}

/// [run_sync_loop], with what it does outside the mount given:
/// `notify` tells the change hooks the mount changed, and the loop
/// ends once `stop` holds (the shutdown). The tests count the hook
/// runs, and end the loop once their passes ran.
#[allow(clippy::too_many_arguments)]
fn sync_loop(
  SyncLabel {
    desc, kind, name, ..
  }: SyncLabel<'_>,
  transport: crate::options::Transport,
  sync_interval: Duration,
  trigger: &crate::ws::MountTrigger,
  ready: &crate::ready::Token,
  pending: &mut SyncChanges,
  mut sync: impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
  mut on_synced: impl FnMut(),
  Revocation {
    mut probe,
    mut clear,
    cleared,
    mut forget,
  }: Revocation<
    impl FnMut() -> anyhow::Result<()>,
    impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
    impl FnMut() -> anyhow::Result<()>,
  >,
  mut notify: impl FnMut(),
  stop: impl Fn() -> bool,
) -> anyhow::Result<()> {
  let mut synced = false;
  // Whether a refusal was answered before any pass synced: the loop
  // then goes on as after a first sync, though none happened yet
  // (see after_pass).
  let mut answered = false;
  // Whether the target was cleared for a refusal since the last
  // successful pass: one clear (and one hook run) per refusal.
  let mut revoked = false;
  // Whether the record of a revocation clear is there (see
  // Revocation::cleared): the refill is a change for the hooks even
  // as the first sync, and the record goes once a pass synced.
  let mut recorded = cleared;
  if recorded {
    info!(
      "{desc}: a revocation emptied the target before this start | its refill runs the change hooks"
    );
  }
  // Why the pass runs: the first at startup, then the trigger's
  // wake (a change event, the reconcile interval), or the short
  // wait after a failure.
  let mut wake = "startup";
  loop {
    if stop() {
      break;
    }

    // One span per sync pass, the unit of work worth tracing on a
    // device: how long a mount takes to sync, how often and why,
    // whether it failed. The phases (fetch, plan, push, apply,
    // write) nest under it, and the Core requests the pass makes
    // carry its trace context, so Core's own spans join it. Scoped
    // to the pass: the wait below must not count into it.
    let result = {
      let span = info_span!(
        "MountSync",
        kind,
        mount = name,
        transport = ?transport,
        wake,
        changed = tracing::field::Empty,
        otel.status_code = tracing::field::Empty,
        otel.status_description = tracing::field::Empty,
      );
      let before = pending.changed();
      let result = span.in_scope(|| sync(pending));
      // What this pass changed, failed or not.
      span.record("changed", pending.changed() - before);
      if let Err(e) = &result {
        // The exporter maps these onto the span status. The
        // description last: it carries the error status too, and
        // recording the code afterwards would blank it again.
        span.record("otel.status_code", "ERROR");
        span.record(
          "otel.status_description",
          format!("{e:#}").as_str(),
        );
      }
      result
    };

    let revoked_now = match &result {
      Err(error) => {
        // Told before the target is emptied, and again below (the
        // same words, told once): who reads the mount's state gives
        // nothing of it from the moment Core's refusal stands, not
        // from the end of the clear. A Swarm secret driver asked
        // for a file in between would hand it out.
        let refusal = format!(
          "{desc}: Core refuses what the mount delivers (not granted, or gone) | {error:#}"
        );
        revocation(
          error,
          &mut revoked,
          &mut probe,
          |changes: &mut SyncChanges| {
            ready.refused(&refusal);
            clear(changes)
          },
        )
      }
      Ok(()) => Revoked::No,
    };
    if !matches!(revoked_now, Revoked::No) {
      let error = result.as_ref().err().map(|e| format!("{e:#}"));
      let error = error.unwrap_or_default();
      let changed = match revoked_now {
        Revoked::Cleared(changed) => {
          warn!(
            "{desc}: Core no longer serves what the mount delivers (not granted, or gone), cleared the target | {error}"
          );
          Some(changed)
        }
        Revoked::ClearFailed(changed, e) => {
          error!(
            "{desc}: Core no longer serves what the mount delivers (not granted, or gone), and clearing the target failed, trying again on the next pass | {error} | {e:#}"
          );
          Some(changed)
        }
        _ => {
          debug!("{desc}: still refused, the target stays cleared");
          None
        }
      };
      // Waiting does not bring a grant back: who waits for the
      // mounts is told (the refused marker), until a pass syncs.
      ready.refused(&format!(
        "{desc}: Core refuses what the mount delivers (not granted, or gone) | {error}"
      ));
      match changed {
        // What the clear emptied, also part way. Its record stands
        // (written first, also when emptying the target failed
        // after it) until a pass syncs: the refill is a change, in
        // this process or the next. The hooks run by the rule of a
        // sync's changes: once the mount synced the apps restart
        // into the emptied target, before that only when it held
        // contents (left by an earlier run), never for a key
        // without a value.
        Some(changed) if changed.changed() > 0 => {
          recorded = true;
          if changed.fires(!synced) && !crate::should_shutdown() {
            notify();
          }
        }
        // Nothing to empty: the target is as it was, and no app saw
        // a change. The record a file target's clear wrote ahead
        // says nothing then, and would run the hooks at the refill
        // after a restart: it goes, unless an earlier clear left it
        // (a restart while the refusal lasts). Left behind, the
        // hooks run once too often.
        Some(_) if !recorded => {
          if let Err(e) = forget() {
            warn!(
              "{desc}: Failed to remove the record of a clear which emptied nothing | should Periphery restart before the access comes back, the first sync will run the change hooks | {e:#}"
            );
          }
        }
        _ => {}
      }
      // The target holds the answer now, an empty one, rather than
      // stale contents to hide behind the caller's backoff: the
      // loop goes on. Whether the refill is news to the apps is
      // the record's to say (a clear which emptied the target),
      // else it is judged as the pass it is: a first sync when no
      // pass synced before. It waits for the grant to come back: a
      // change event, or the reconcile interval.
      answered = true;
      wake = match trigger.wait(sync_interval) {
        crate::ws::WakeReason::Shutdown => break,
        crate::ws::WakeReason::Triggered => {
          crate::sleep_unless_shutdown(crate::ws::sync_debounce());
          trigger.clear();
          "triggered"
        }
        crate::ws::WakeReason::Timeout => "timeout",
      };
      continue;
    }

    // A failure while connected retries soon rather than leaving
    // the target stale for the full reconcile interval; a
    // disconnection instead waits for the reconnect wake.
    let retry_soon = match after_pass(
      &mut synced,
      answered,
      pending,
      result,
      transport,
      crate::should_shutdown(),
      recorded,
    )? {
      Pass::Failed {
        unreachable: true,
        retry_soon,
        ..
      } => {
        // Not a mount failure: the target keeps serving the last
        // synced contents; the reconnect wakes the trigger (or, over
        // http, the retry polls again soon).
        debug!(
          "{desc}: Core is unreachable, serving the last synced contents"
        );
        retry_soon
      }
      Pass::Failed {
        error, retry_soon, ..
      } => {
        error!("{desc}: Failed to sync | {error:#}");
        retry_soon
      }
      Pass::Synced {
        changes,
        first,
        notify: notifies,
      } => {
        revoked = false;
        ready.ready();
        // Outside the pass's span on purpose: a hook run is
        // coalesced over several mounts and has no single parent.
        if notifies {
          debug!(
            "{desc}: contents changed ({changes}), notifying the change hooks"
          );
          notify();
        } else if first
          && changes.changed() > 0
          && !crate::should_shutdown()
        {
          debug!(
            "{desc}: first sync changed a cleared or fresh target ({changes}), not notifying the change hooks"
          );
        }
        // After the hooks were told: a crash in between leaves the
        // record, and the next start's refill (changing nothing by
        // then) runs no hook either way.
        if recorded {
          match forget() {
            Ok(()) => recorded = false,
            Err(e) => warn!(
              "{desc}: Failed to remove the record of the revocation clear, trying again after the next sync | {e:#}"
            ),
          }
        }
        on_synced();
        false
      }
    };

    let max_wait = if retry_soon {
      crate::ws::SYNC_ERROR_RETRY.min(sync_interval)
    } else {
      sync_interval
    };
    wake = match trigger.wait(max_wait) {
      crate::ws::WakeReason::Shutdown => break,
      crate::ws::WakeReason::Triggered => {
        // Let a burst of events settle, then collapse it into
        // this one sync.
        crate::sleep_unless_shutdown(crate::ws::sync_debounce());
        trigger.clear();
        "triggered"
      }
      crate::ws::WakeReason::Timeout if retry_soon => "retry",
      crate::ws::WakeReason::Timeout => "timeout",
    };
  }
  Ok(())
}

/// Whether a failed pass's `error` is Core refusing what the mount
/// delivers ([crate::api::refused]: 403 not granted, 404 gone, the
/// device itself not refused), confirmed by `probe` (see
/// [Revocation::probe]): only then is the target cleared. Its
/// `remote=` path is among what it delivers: Core refuses the lookup
/// of one it does not serve the same way
/// ([NoRemotePath](crate::filesystem::NoRemotePath)).
fn revoked_by_core(
  error: &anyhow::Error,
  probe: impl FnOnce() -> anyhow::Result<()>,
) -> bool {
  crate::api::refused(error)
    && probe().is_err_and(|e| crate::api::refused(&e))
}

/// What a failed pass meant for the target, see [revocation].
#[derive(Debug)]
enum Revoked {
  /// No revocation ([revoked_by_core]): the failure is handled as
  /// any other.
  No,
  /// Revoked, and the target cleared now, with what that changed.
  Cleared(SyncChanges),
  /// Revoked, and the clear failed (what it changed before, and
  /// why): the next refused pass tries again.
  ClearFailed(SyncChanges, anyhow::Error),
  /// Revoked, the target cleared for this refusal already.
  AlreadyCleared,
}

/// A failed pass's `error`, as [run_sync_loop] first looks at it:
/// a revocation clears the target once ([Revocation]), `revoked`
/// remembering it until a pass succeeds.
fn revocation(
  error: &anyhow::Error,
  revoked: &mut bool,
  probe: impl FnOnce() -> anyhow::Result<()>,
  clear: impl FnOnce(&mut SyncChanges) -> anyhow::Result<()>,
) -> Revoked {
  if !revoked_by_core(error, probe) {
    return Revoked::No;
  }
  if *revoked {
    return Revoked::AlreadyCleared;
  }
  let mut cleared = SyncChanges::default();
  match clear(&mut cleared) {
    Ok(()) => {
      *revoked = true;
      Revoked::Cleared(cleared)
    }
    Err(e) => Revoked::ClearFailed(cleared, e),
  }
}

/// How a sync pass went, as [run_sync_loop] acts on it.
#[derive(Debug)]
enum Pass {
  /// Synced. `changes` are the ones reported by this pass (its own
  /// and those failed passes left pending), `first` whether it was
  /// the mount's first successful sync, `notify` whether the
  /// change hooks are told.
  Synced {
    changes: SyncChanges,
    first: bool,
    notify: bool,
  },
  /// Failed after the first success: the loop keeps going, the
  /// changes stay pending. `unreachable`: Core could not be
  /// reached. `retry_soon`: sync again after the short error wait,
  /// rather than the full interval.
  Failed {
    error: anyhow::Error,
    unreachable: bool,
    retry_soon: bool,
  },
}

/// Books a pass's result: `synced` becomes true on the first
/// success, `pending` is taken for the report on a success and kept
/// on a failure. An error before the first success is returned, for
/// the caller's backoff, unless a refusal was `answered` before it
/// (the target cleared, see [run_sync_loop]): the loop then stays,
/// as after a first sync. On a success, the hooks are notified when
/// [SyncChanges::fires] (the first-sync rule) and the process is
/// not shutting down. The first sync of a target a revocation
/// emptied (`revoked`, see [Revocation::cleared]) is held to the
/// rule of any later one: the apps were restarted into the empty
/// target, the refill is news to them. After a failure a retry
/// comes soon, except when Core is unreachable over the websocket,
/// whose reconnect wakes the loop instead.
fn after_pass(
  synced: &mut bool,
  answered: bool,
  pending: &mut SyncChanges,
  result: anyhow::Result<()>,
  transport: crate::options::Transport,
  shutting_down: bool,
  revoked: bool,
) -> anyhow::Result<Pass> {
  match result {
    Err(e) if !*synced && !answered => Err(e),
    Err(error) => {
      let unreachable = crate::api::core_unreachable(&error);
      Ok(Pass::Failed {
        retry_soon: !unreachable
          || transport == crate::options::Transport::Http,
        unreachable,
        error,
      })
    }
    Ok(()) => {
      let first = !*synced;
      *synced = true;
      let changes = std::mem::take(pending);
      let notify = changes.fires(first && !revoked) && !shutting_down;
      Ok(Pass::Synced {
        changes,
        first,
        notify,
      })
    }
  }
}

/// Refuses a `default_mount_root` that is not an absolute path (a
/// config file can set it empty, or relative). Every default
/// mountpoint is `<root>/<a name chosen in Cicada>`, handed as is
/// to the mount calls and to `fusermount3`: under such a root that
/// name would lead the path (a filesystem renamed `-z` reading as
/// an option), and the mounts would land relative to the working
/// directory.
fn check_mount_root(root: &Path) -> anyhow::Result<()> {
  if !root.is_absolute() {
    return Err(anyhow::anyhow!(
      "Invalid default_mount_root {root:?} | it must be an absolute path, such as the default /run/cicada"
    ));
  }
  Ok(())
}

/// Creates the default mount root if missing and applies the
/// configured owner and permissions to it, once [check_mount_root]
/// accepts it.
#[instrument("EnsureMountRoot", skip_all)]
fn ensure_mount_root(
  all_options: &[FilesystemMountOptions],
  environment_options: &[EnvironmentMountOptions],
) -> anyhow::Result<()> {
  let config = periphery_config();
  let root = &config.default_mount_root;
  check_mount_root(root)?;

  let own_uid = unsafe { libc::getuid() };
  let needs_traversal =
    needs_traversal(all_options, environment_options, root, own_uid);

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

/// Whether a mount below `root` grants a uid other than `own_uid`
/// access, which then needs to traverse the root. Configuring a uid
/// means the user intends exactly that, so without an explicit perm
/// the root opens up just enough (execute only, no listing) when any
/// mount needs it. A FUSE mount's `allow=` grants too; a tmpfs mount
/// ignores it (warned about), so it opens nothing.
fn needs_traversal(
  all_options: &[FilesystemMountOptions],
  environment_options: &[EnvironmentMountOptions],
  root: &Path,
  own_uid: u32,
) -> bool {
  let other =
    |uid: Option<u32>| uid.is_some_and(|uid| uid != own_uid);
  all_options.iter().any(|options| {
    let allows =
      matches!(options.kind, crate::options::MountKind::Fuse)
        && !options.allow.is_empty();
    (other(options.uid) || allows)
      && options.local_mountpoint.starts_with(root)
  }) || environment_options.iter().any(|options| {
    other(options.uid) && options.local_mountpoint.starts_with(root)
  })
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

/// Whether a mount at `mountpoint` sits inside (or exactly at) the
/// mountpoint `other` of another mount, which would put its files
/// under that mount's control: a tmpfs filesystem and a secret
/// directory both prune everything in their directory. The check
/// is component-wise, and the mountpoint of an env file mount is
/// the file itself, so the default files of an environment and its
/// child (`<root>/app/.env` and `<root>/app/prod/.env`) do not
/// nest, while a directory mount at `<root>/app` (a filesystem
/// named `app`, or `app|kind=dir`) does contain the child's file.
fn nests(mountpoint: &Path, other: &Path) -> bool {
  mountpoint.starts_with(other)
}

/// Whether `mount` would be refused next to `other`: its target
/// nests inside (or duplicates) the other's. A Secret and a
/// ConfigMap of one `<namespace>/<name>` are two objects however
/// alike the pseudo mountpoints naming them, while two mounts of
/// one object, or an object and a directory of the same path, do
/// collide.
fn collide(mount: &Mount, other: &Mount) -> bool {
  if let (Some(kind), Some(other_kind)) =
    (mount.object_kind(), other.object_kind())
    && kind != other_kind
  {
    return false;
  }
  nests(mount.mountpoint(), other.mountpoint())
}

/// Whether a mount failed because Core does not serve its `remote=`
/// path ([NoRemotePath](crate::filesystem::NoRemotePath)): not in
/// the filesystem, or not granted to the device.
fn not_served(e: &anyhow::Error) -> bool {
  e.downcast_ref::<crate::filesystem::NoRemotePath>()
    .is_some()
}

/// Logs the error `e` that stopped the mount `label`, and tells the
/// result to the token of the mount (`ready`). The error is not
/// [crate::filesystem::Unrecoverable]: Periphery tries the mount
/// again. The result is `true` if Periphery could not connect to
/// Core.
fn stopped(
  ready: &crate::ready::Token,
  label: &str,
  e: &anyhow::Error,
) -> bool {
  if crate::api::core_unreachable(e) {
    let unreachable =
      format!("Core is unreachable, cannot mount {label} | {e:#}");
    warn!("{unreachable}");
    // The mount has its first result, a failure: a Swarm secret
    // driver does not wait for it any more (see
    // crate::ready::Token::failed).
    ready.failed(&unreachable);
    return true;
  }
  let failed = format!("Failed to mount {label} | {e:#}");
  error!("{failed}");
  // A `remote=` path Core does not serve: who waits for the mounts
  // is told (the refused marker) until the mount is up, as waiting
  // brings neither the grant nor the path. A FUSE mount keeps
  // looking for it from here. The synced kinds tell it from their
  // sync loop, and wait there (see run_sync_loop).
  if not_served(e) {
    ready.refused(&failed);
  } else {
    ready.failed(&failed);
  }
  false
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

  tokio::task::spawn_blocking(move || {
    ensure_mount_root(all_options, environment_options)
  })
  .await??;

  // Readiness counts the configured specs, not the parsed mounts:
  // a spec that failed to parse (or is refused below) means files a
  // consumer expects will never appear, so the ready marker must be
  // withheld.
  let configured_specs = crate::config::filesystem_specs().count()
    + crate::config::environment_specs().count();
  crate::ready::init(configured_specs);

  // Mounts refused below are counted with the ones that give up
  // while running. The process must report them the same way.
  // A spec that failed to parse (a misspelled filesystem name, a
  // bad option) starts the count: its files will never appear
  // either, and exiting 0 for it would keep `restart: on-failure`
  // from ever retrying. The parse step already logged which spec,
  // and told the refused marker (a filesystem Core does not list is
  // a mount Core refuses for a Swarm secret driver, which is ready
  // without it: see crate::ready::rejected_at_start).
  let mut given_up = configured_specs.saturating_sub(mounts.len());
  let mut accepted = Vec::new();
  for (i, mount) in mounts.iter().enumerate() {
    if let Some((_, other)) =
      mounts.iter().enumerate().find(|(other_i, other)| {
        *other_i != i
          && collide(mount, other)
          && (mount.mountpoint() != other.mountpoint()
            || *other_i < i)
      })
    {
      let refusing = format!(
        "Refusing to mount {} at {:?} | It is nested inside (or duplicates) the mountpoint {:?} of {}",
        mount.label(),
        mount.mountpoint(),
        other.mountpoint(),
        other.label()
      );
      error!("{refusing}");
      // Nothing will ever appear at this mountpoint, so it counts
      // as a mount given up for good. The ready marker is dropped
      // (a consumer waiting on it must not be told it is ready,
      // and is told why by the refused marker) and the process
      // reports it when the others stop.
      crate::ready::given_up(
        &format!("{} at {:?}", mount.label(), mount.mountpoint()),
        &refusing,
      );
      given_up += 1;
      continue;
    }
    accepted.push(*mount);
  }

  // A filesystem Core did not list has no mount, and a Swarm secret
  // driver is ready without it. Its spec still says where its mount
  // goes once Core lists the filesystem: a place which collides
  // with another spec's is a mistake in the specs whatever Core
  // lists. It is told now, like the collision of two mounts, and
  // not at the restart which follows the grant. (Any other
  // periphery is told of the unlisted filesystem itself.)
  if crate::swarm::is_driver() {
    let unlisted = crate::config::unlisted_filesystem_mounts();
    for (what, refusing) in unlisted_collisions(&mounts, &unlisted) {
      error!("{refusing}");
      crate::ready::given_up(&what, &refusing);
    }
  }

  ACCEPTED.set(accepted.clone()).ok();

  // The change hooks learn which mounts exist (the refused ones
  // never sync) before any mount thread can report a change. Their
  // config is parsed off the runtime: it may read certificate files.
  tokio::task::spawn_blocking(crate::config::hook_options).await?;
  crate::hooks::init(
    accepted.iter().filter_map(|mount| match mount {
      Mount::Filesystem(options) => Some(*options),
      Mount::Environment(_) => None,
    }),
    accepted.iter().filter_map(|mount| match mount {
      Mount::Environment(options) => Some(*options),
      Mount::Filesystem(_) => None,
    }),
  );

  for mount in accepted {
    let ready = crate::ready::Token::new(mount.label());
    TOKENS
      .lock()
      .expect("mount tokens lock poisoned")
      .push((mount.mountpoint(), ready));
    handles.push(tokio::task::spawn_blocking(move || {
      let label = mount.label();
      let mut backoff = INITIAL_BACKOFF;
      // What failed attempts changed on disk, for the attempt that
      // syncs to report (see run_sync_loop).
      let mut pending = SyncChanges::default();
      loop {
        let mounted_at = Instant::now();

        // A mount that failed because Core was unreachable over the
        // websocket (before its first sync: afterwards the sync loop
        // rides out disconnections itself) is retried as soon as the
        // supervisor reconnects, not after the full backoff.
        let mut wait_for_link = false;
        if let Err(e) = mount.run(ready, &mut pending) {
          if e
            .downcast_ref::<crate::filesystem::Unrecoverable>()
            .is_some()
          {
            let giving_up = format!("Giving up on {label} | {e:#}");
            error!("{giving_up}");
            crate::ready::given_up(
              &format!("{label} at {:?}", mount.mountpoint()),
              &giving_up,
            );
            return true;
          }
          wait_for_link = stopped(ready, &label, &e)
            && mount.transport() == crate::options::Transport::Ws;
        } else if !crate::should_shutdown() {
          warn!("Mount of {label} has finished unexpectedly")
        }

        if crate::should_shutdown() {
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

  // A single purpose periphery (such as the token reviewer a
  // TokenReview issuer names with `review_device`) has nothing to
  // mount: stay connected and serve Core's requests until shutdown,
  // instead of exiting with nothing to do. Only with no mount specs
  // at all — a spec that failed to parse exits as before, with the
  // ready marker withheld. Zero specs wrote the marker already, so
  // the container healthcheck passes.
  if configured_specs == 0
    && crate::config::periphery_config().run_without_mounts
  {
    info!(
      "No mounts are configured | staying connected for Core requests (run_without_mounts)"
    );
    crate::device::SHUTDOWN.triggered().await;
    info!("Shutdown requested, exiting");
    return Ok(());
  }

  // Poll sync tasks for early exit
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

/// Finds the specs in `unlisted` with a mountpoint that is in the
/// mountpoint of a different spec, or that contains it. `unlisted`
/// has the filesystem mount specs with a filesystem that Core did
/// not list. Each spec comes with the options that it gives
/// ([crate::config::unlisted_filesystem_mounts]). `mounts` has the
/// mounts of the other specs.
///
/// The result has one entry for each such spec: the name of the
/// entry for the refused marker, and the message. Such a spec is
/// incorrect, also after Core lists its filesystem.
fn unlisted_collisions(
  mounts: &[Mount],
  unlisted: &[(String, &'static FilesystemMountOptions)],
) -> Vec<(String, String)> {
  unlisted
    .iter()
    .enumerate()
    .filter_map(|(i, (spec, options))| {
      let later = Mount::Filesystem(options);
      let other = mounts
        .iter()
        .copied()
        .chain(
          unlisted
            .iter()
            .enumerate()
            .filter(|(other_i, _)| *other_i != i)
            .map(|(_, (_, options))| Mount::Filesystem(options)),
        )
        .find(|other| {
          collide(&later, other) || collide(other, &later)
        })?;
      Some((
        format!("filesystem spec {spec} mountpoint"),
        format!(
          "Refusing the filesystem spec '{spec}' | Core does not list its filesystem, and its mountpoint {:?} is nested with (or duplicates) the mountpoint {:?} of {}",
          later.mountpoint(),
          other.mountpoint(),
          other.label()
        ),
      ))
    })
    .collect()
}

/// The mounts accepted at startup ([mounts]): the only ones that
/// run. Not the ones refused there, nested in (or duplicating)
/// another.
static ACCEPTED: OnceLock<Vec<Mount>> = OnceLock::new();

/// The mountpoints whose mount set up its target, see
/// [target_set_up].
static SET_UP: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Records that the mount at `mountpoint` set up its target (its
/// ensure step succeeded): from here on what is there is the
/// mount's own, which the shutdown-budget fallback ([clear_all])
/// may clear. Never called for a mount that refused its target (a
/// foreign directory, a path through someone else's directory) or
/// gave up before reaching it.
pub fn target_set_up(mountpoint: &Path) {
  SET_UP
    .lock()
    .expect("set up mounts lock poisoned")
    .insert(mountpoint.to_path_buf());
}

/// Best-effort clear of every mount configured to clear on
/// shutdown, for the one path that skips the mounts' own cleanup:
/// the shutdown budget running out (see main.rs). Leaving secrets
/// in a tmpfs that outlives this process is the worse outcome, so
/// the tiny risk of racing a mount thread still finishing its
/// final push is accepted here. The process exits immediately
/// after.
///
/// Only the mounts that run and set up their target are cleared
/// (see [target_set_up]): one refused at startup never owned what
/// is at its mountpoint, which is exactly what its refusal
/// protected (a `kind=dir|local=/etc/nginx` would otherwise be
/// emptied here after all).
#[instrument("ClearAllMounts")]
pub fn clear_all() {
  if let Some(accepted) = ACCEPTED.get() {
    clear_set_up(accepted);
  }
}

/// [clear_all] of `mounts`.
fn clear_set_up(mounts: &[Mount]) {
  let set_up =
    SET_UP.lock().expect("set up mounts lock poisoned").clone();
  for mount in mounts {
    if mount.clear_on_shutdown()
      && set_up.contains(mount.mountpoint())
    {
      mount.clear();
    }
  }
}

/// The result of [mount_of] for a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MountOf {
  /// The mounts did not start: Periphery does not know them at
  /// this time.
  NotStarted,
  /// No mount writes at this path.
  NoMount,
  /// The mount with this label contains the path, but it writes no
  /// files that Periphery can read. It is a FUSE mount, or a mount
  /// that writes a Kubernetes object.
  NoFiles(String),
  /// The mount with this label contains the path, but Core rejects
  /// the mount at this time. The value after the label is the cause
  /// that the mount gave ([crate::ready::Token::refusal]). The
  /// mount keeps no files while Core rejects it.
  Rejected(String, String),
  /// The mount with this label contains the path, but it did not
  /// complete a sync after this Periphery started. The files at its
  /// mountpoint are possibly not the files of the mount. The mount
  /// did not make its target, or a previous Periphery wrote the
  /// files. The value after the label is the error, if a sync of
  /// the mount stopped with one ([crate::ready::Token::failure]).
  NotSynced(String, Option<String>),
  /// The mount with this label writes its files at this
  /// mountpoint, and the path is the mountpoint or is below it.
  Files {
    label: String,
    mountpoint: &'static Path,
  },
}

/// The token of each mount that operates ([crate::ready::Token]),
/// with the mountpoint of the mount. The function [mount_of] uses
/// the tokens to tell if a mount completed a sync.
static TOKENS: Mutex<
  Vec<(&'static Path, &'static crate::ready::Token)>,
> = Mutex::new(Vec::new());

/// The state of the sync of a mount, for [mount_of_in].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Synced {
  /// The mount did not complete a sync after this Periphery
  /// started. The value is the error, if a sync of the mount
  /// stopped with one.
  No(Option<String>),
  /// Core rejects the mount at this time, with this cause.
  Rejected(String),
  /// The mount completed a sync, and Core does not reject it.
  Yes,
}

impl Synced {
  /// Gets the state of the mount of `token`. A mount that Core
  /// rejects is [Synced::Rejected], also after it completed a sync.
  fn of(token: &crate::ready::Token) -> Synced {
    match token.refusal() {
      Some(why) => Synced::Rejected(why),
      None if token.synced() => Synced::Yes,
      None => Synced::No(token.failure()),
    }
  }
}

/// Finds the mount that contains `path`, for the Swarm secret
/// driver (refer to [crate::swarm]). The function examines only
/// the mounts that started. A mount that Periphery rejected when it
/// started writes no files. A mount gives its files only after it
/// completed a sync, and not while Core rejects it.
pub(crate) fn mount_of(path: &Path) -> MountOf {
  mount_of_in(ACCEPTED.get().map(Vec::as_slice), path, |mountpoint| {
    TOKENS
      .lock()
      .expect("mount tokens lock poisoned")
      .iter()
      .find(|(of, _)| *of == mountpoint)
      .map_or(Synced::No(None), |(_, token)| Synced::of(token))
  })
}

/// [mount_of] for a list of mounts. `None` is the list before the
/// mounts start. `synced` gives the state of the sync of the mount
/// at a mountpoint.
fn mount_of_in(
  mounts: Option<&[Mount]>,
  path: &Path,
  synced: impl Fn(&Path) -> Synced,
) -> MountOf {
  let Some(mounts) = mounts else {
    return MountOf::NotStarted;
  };
  // Mounts do not nest (a nested one is refused at startup), so at
  // most one holds the path.
  let Some(mount) = mounts
    .iter()
    .find(|mount| path.starts_with(mount.mountpoint()))
  else {
    return MountOf::NoMount;
  };
  let files = match mount {
    Mount::Filesystem(options) => {
      matches!(options.kind, crate::options::MountKind::Tmpfs)
    }
    Mount::Environment(options) => options.kubernetes.is_none(),
  };
  if !files {
    return MountOf::NoFiles(mount.label());
  }
  match synced(mount.mountpoint()) {
    Synced::Rejected(why) => MountOf::Rejected(mount.label(), why),
    Synced::No(why) => MountOf::NotSynced(mount.label(), why),
    Synced::Yes => MountOf::Files {
      label: mount.label(),
      mountpoint: mount.mountpoint(),
    },
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;

  use crate::{filesystem::safe::WriteOutcome, options::Transport};

  /// The Swarm secret driver gets the files of a mount only from a
  /// mount that started, that writes files, and that completed a
  /// sync. A mount that Core rejects gives its cause, and not its
  /// files.
  #[test]
  fn a_path_is_in_a_mount_which_writes_files() {
    let environment =
      |spec: &str| -> &'static EnvironmentMountOptions {
        Box::leak(Box::new(
          EnvironmentMountOptions::parse(spec).unwrap(),
        ))
      };
    let filesystem =
      |mountpoint: &str, kind| -> &'static FilesystemMountOptions {
        Box::leak(Box::new(FilesystemMountOptions {
          kind,
          ..crate::tests::util::filesystem_options(PathBuf::from(
            mountpoint,
          ))
        }))
      };
    let mounts = [
      Mount::Environment(environment(
        "app/prod|kind=dir|mount=/mounts/app/prod",
      )),
      Mount::Environment(environment("db|mount=/mounts/db/.env")),
      Mount::Environment(environment(
        "api|kind=kubernetes|namespace=apps",
      )),
      Mount::Filesystem(filesystem(
        "/mounts/app-config",
        crate::options::MountKind::Tmpfs,
      )),
      Mount::Filesystem(filesystem(
        "/mounts/served",
        crate::options::MountKind::Fuse,
      )),
      // A mount which did not sync: given up before it made its
      // target (the directory of something else), or not yet there.
      Mount::Environment(environment(
        "web|kind=dir|mount=/etc/nginx",
      )),
      // A mount Core refuses: from its start, or after a sync.
      Mount::Environment(environment(
        "billing|kind=dir|mount=/mounts/billing",
      )),
      // A mount whose first sync failed, and is tried again.
      Mount::Environment(environment(
        "metrics|kind=dir|mount=/mounts/metrics",
      )),
    ];
    let of = |path: &str| {
      mount_of_in(Some(&mounts), Path::new(path), |mountpoint| {
        if mountpoint == Path::new("/etc/nginx") {
          Synced::No(None)
        } else if mountpoint == Path::new("/mounts/metrics") {
          Synced::No(Some("Core gave an error".to_string()))
        } else if mountpoint == Path::new("/mounts/billing") {
          Synced::Rejected("not granted".to_string())
        } else {
          Synced::Yes
        }
      })
    };
    let files =
      |label: &str, mountpoint: &'static str| MountOf::Files {
        label: label.to_string(),
        mountpoint: Path::new(mountpoint),
      };

    assert_eq!(
      of("/mounts/app/prod/DB_PASSWORD"),
      files("secret directory app/prod", "/mounts/app/prod")
    );
    // The file of an environment file mount is its mountpoint.
    assert_eq!(
      of("/mounts/db/.env"),
      files("environment file db", "/mounts/db/.env")
    );
    assert_eq!(
      of("/mounts/app-config/nested/config.yaml"),
      files("filesystem test", "/mounts/app-config")
    );
    assert_eq!(
      of("/mounts/served/config.yaml"),
      MountOf::NoFiles("filesystem test".to_string())
    );
    // The "mountpoint" of a Kubernetes mount names its object.
    assert_eq!(
      of("apps/api"),
      MountOf::NoFiles("kubernetes secret api".to_string())
    );
    // Whole components: `app-config2` is not in `app-config`.
    assert_eq!(
      of("/mounts/app-config2/config.yaml"),
      MountOf::NoMount
    );
    assert_eq!(of("/mounts/app"), MountOf::NoMount);
    assert_eq!(of("/etc/shadow"), MountOf::NoMount);
    assert_eq!(
      of("/etc/nginx/nginx.conf"),
      MountOf::NotSynced("secret directory web".to_string(), None)
    );
    assert_eq!(
      of("/mounts/metrics/TOKEN"),
      MountOf::NotSynced(
        "secret directory metrics".to_string(),
        Some("Core gave an error".to_string())
      )
    );
    assert_eq!(
      of("/mounts/billing/API_KEY"),
      MountOf::Rejected(
        "secret directory billing".to_string(),
        "not granted".to_string()
      )
    );
    assert_eq!(
      mount_of_in(
        None,
        Path::new("/mounts/app/prod/DB_PASSWORD"),
        |_| Synced::Yes
      ),
      MountOf::NotStarted
    );
  }

  /// The Swarm secret driver reads the state of a mount from its
  /// token. A mount gives its files after its first sync. A mount
  /// that Core rejects gives the cause, also after a sync, until it
  /// completes one more sync.
  #[test]
  fn the_token_gives_the_state_of_the_sync() {
    let token =
      crate::ready::Token::unreported("secret directory app");
    assert_eq!(Synced::of(token), Synced::No(None));
    // A sync that failed gives its cause, until the mount has a
    // different result.
    token.failed("Core gave an error");
    assert_eq!(
      Synced::of(token),
      Synced::No(Some("Core gave an error".to_string()))
    );
    token.refused("not granted");
    assert_eq!(
      Synced::of(token),
      Synced::Rejected("not granted".to_string())
    );
    token.ready();
    assert_eq!(Synced::of(token), Synced::Yes);
    token.refused("gone");
    assert_eq!(
      Synced::of(token),
      Synced::Rejected("gone".to_string())
    );
    token.ready();
    assert_eq!(Synced::of(token), Synced::Yes);
  }

  /// A filesystem that Core did not list has no mount, but its spec
  /// gives the mountpoint of the mount. A mountpoint that is in the
  /// mountpoint of a different spec, or that contains it, is an
  /// error of the specs.
  #[test]
  fn the_mountpoint_of_an_unlisted_filesystem_must_not_collide() {
    let environment =
      |spec: &str| -> &'static EnvironmentMountOptions {
        Box::leak(Box::new(
          EnvironmentMountOptions::parse(spec).unwrap(),
        ))
      };
    let filesystem =
      |mountpoint: &str| -> &'static FilesystemMountOptions {
        Box::leak(Box::new(crate::tests::util::filesystem_options(
          PathBuf::from(mountpoint),
        )))
      };
    let mounts = [
      Mount::Environment(environment(
        "app/prod|kind=dir|mount=/mounts/app/prod",
      )),
      Mount::Filesystem(filesystem("/mounts/app-config")),
    ];
    let unlisted = |entries: &[(&str, &str)]| {
      entries
        .iter()
        .map(|(spec, mountpoint)| {
          (spec.to_string(), filesystem(mountpoint))
        })
        .collect::<Vec<_>>()
    };
    let refused = |entries: &[(&str, &str)]| {
      unlisted_collisions(&mounts, &unlisted(entries))
        .into_iter()
        .map(|(what, _)| what)
        .collect::<Vec<_>>()
    };

    // A place of its own.
    assert!(refused(&[("billing", "/mounts/billing")]).is_empty());
    assert!(
      refused(&[
        ("billing", "/mounts/billing"),
        ("certs", "/mounts/certs")
      ])
      .is_empty()
    );
    // In the mountpoint of a mount, at it, or around it.
    for mountpoint in [
      "/mounts/app-config/billing",
      "/mounts/app-config",
      "/mounts",
    ] {
      assert_eq!(
        refused(&[("billing", mountpoint)]),
        ["filesystem spec billing mountpoint"],
        "{mountpoint}"
      );
    }
    assert_eq!(
      refused(&[("billing", "/mounts/app")]),
      ["filesystem spec billing mountpoint"]
    );
    // Two filesystems that Core did not list, at one place: each of
    // the two specs is told.
    assert_eq!(
      refused(&[
        ("billing", "/mounts/billing"),
        ("certs", "/mounts/billing/certs"),
        ("other", "/mounts/other")
      ]),
      [
        "filesystem spec billing mountpoint",
        "filesystem spec certs mountpoint"
      ]
    );
    let told = unlisted_collisions(
      &mounts,
      &unlisted(&[(
        "billing|local=/mounts/app-config/b",
        "/mounts/app-config/b",
      )]),
    );
    assert_eq!(told.len(), 1);
    assert!(
      told[0].1.contains("Refusing the filesystem spec 'billing|local=/mounts/app-config/b'")
        && told[0].1.contains("\"/mounts/app-config/b\"")
        && told[0].1.contains("the mountpoint \"/mounts/app-config\" of filesystem test"),
      "{}",
      told[0].1
    );
  }

  /// One pass of a scripted mount: what its sync does.
  pub(crate) type ScriptedPass<'a> =
    Box<dyn FnOnce(&mut SyncChanges) -> anyhow::Result<()> + 'a>;

  /// Runs the sync loop of a mount ([sync_loop]) over `passes`, one
  /// sync each, in order, as a mount's thread runs it, and ends it
  /// once they all ran: a run of Periphery, from its start to its
  /// stop. Returns how often the loop told the change hooks the
  /// mount changed. The waits between passes are a few
  /// milliseconds; nothing global is touched (readiness, hooks,
  /// shutdown).
  pub(crate) fn hook_runs<'a>(
    passes: Vec<ScriptedPass<'a>>,
    revocation: Revocation<
      impl FnMut() -> anyhow::Result<()>,
      impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
      impl FnMut() -> anyhow::Result<()>,
    >,
  ) -> anyhow::Result<usize> {
    hook_runs_of(
      crate::ready::Token::reported("scripted"),
      passes,
      revocation,
    )
  }

  /// [hook_runs] of the mount `ready` is the token of: what the
  /// loop tells it is read from it.
  fn hook_runs_of<'a>(
    ready: &crate::ready::Token,
    passes: Vec<ScriptedPass<'a>>,
    revocation: Revocation<
      impl FnMut() -> anyhow::Result<()>,
      impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
      impl FnMut() -> anyhow::Result<()>,
    >,
  ) -> anyhow::Result<usize> {
    let options = crate::tests::util::filesystem_options(
      PathBuf::from("/nonexistent/scripted"),
    );
    let mount = MountRef::filesystem(&options);
    let trigger = crate::ws::register_trigger(None, false);
    let total = passes.len();
    let mut passes = passes.into_iter();
    let ran = std::cell::Cell::new(0);
    let runs = std::cell::Cell::new(0);
    sync_loop(
      SyncLabel {
        desc: "[TEST] scripted",
        kind: "test",
        name: "scripted",
        mount: &mount,
      },
      Transport::Ws,
      Duration::from_millis(5),
      &trigger,
      ready,
      &mut SyncChanges::default(),
      |changes| {
        ran.set(ran.get() + 1);
        passes.next().expect("a pass more than scripted")(changes)
      },
      || {},
      revocation,
      || runs.set(runs.get() + 1),
      || ran.get() >= total,
    )?;
    Ok(runs.get())
  }

  /// Core's 403 for what a mount delivers, which the scripted
  /// probes answer too.
  pub(crate) fn not_granted() -> anyhow::Error {
    crate::api::tests::core_answer(
      cicada_client::reqwest::StatusCode::FORBIDDEN,
      "Permission denied: this needs the 'secret:read' capability",
    )
  }

  /// A refill of an emptied target: its file written again.
  fn refill(changes: &mut SyncChanges) -> anyhow::Result<()> {
    changes.record(
      Path::new(""),
      WriteOutcome::Replaced {
        previous_empty: true,
      },
      9,
    );
    Ok(())
  }

  /// The two hook runs of a revocation, in one run of Periphery:
  /// the clear (the apps restart into the emptied target), and the
  /// refill once the grant is back (they restart into the secrets).
  /// The record the clear writes is removed by the pass that synced,
  /// once, and a pass in between still refused clears nothing again.
  #[test]
  fn a_revocation_runs_the_hooks_at_the_clear_and_at_the_refill() {
    let records = std::cell::Cell::new(0);
    let forgotten = std::cell::Cell::new(0);
    let runs = hook_runs(
      vec![
        Box::new(|changes| {
          refill(changes)?;
          // The first sync of a fresh target: no hook.
          Ok(())
        }),
        Box::new(|_| Err(not_granted())),
        Box::new(|_| Err(not_granted())),
        Box::new(refill),
        Box::new(|_| Ok(())),
      ],
      Revocation {
        probe: || Err(not_granted()),
        clear: |changes: &mut SyncChanges| {
          records.set(records.get() + 1);
          changes.remove_entry(Path::new(""), true);
          Ok(())
        },
        cleared: false,
        forget: || {
          forgotten.set(forgotten.get() + 1);
          Ok(())
        },
      },
    )
    .unwrap();
    assert_eq!(runs, 2, "the clear and the refill");
    assert_eq!(records.get(), 1, "one clear per refusal");
    assert_eq!(forgotten.get(), 1, "the record goes once");
  }

  /// A mount Core refuses from its start holds nothing to clear, so
  /// the clear changes nothing: no hook runs for it, the record
  /// written ahead of it goes at once, and the pass which fills the
  /// mount once the grant is there is its first sync, with no hook
  /// either. The apps waiting for the mount were never started on
  /// it, and a hook would start them (the restart of a container
  /// the deploy left created starts it). The hooks run from the
  /// first change after the fill. The clear used to count as a
  /// change whatever it found: one hook run at the refused start,
  /// and one more at the fill.
  #[test]
  fn a_mount_refused_from_its_start_runs_no_hook() {
    use std::cell::Cell;
    let refused =
      || -> ScriptedPass<'_> { Box::new(|_| Err(not_granted())) };
    let change = |changes: &mut SyncChanges| {
      changes.record(
        Path::new(""),
        WriteOutcome::Replaced {
          previous_empty: false,
        },
        9,
      );
      Ok(())
    };
    let (clears, forgotten) = (Cell::new(0), Cell::new(0));
    // A target with nothing to empty: its clear records nothing.
    let nothing_to_empty = |cleared: bool| Revocation {
      probe: || Err(not_granted()),
      clear: |_: &mut SyncChanges| {
        clears.set(clears.get() + 1);
        Ok(())
      },
      cleared,
      forget: || {
        forgotten.set(forgotten.get() + 1);
        Ok(())
      },
    };

    // Refused, still refused, filled, unchanged, changed: one hook
    // run, for the change.
    let runs = hook_runs(
      vec![
        refused(),
        refused(),
        Box::new(refill),
        Box::new(|_| Ok(())),
        Box::new(change),
      ],
      nothing_to_empty(false),
    )
    .unwrap();
    assert_eq!(runs, 1, "the change, not the refusal nor the fill");
    assert_eq!(clears.get(), 1, "one clear per refusal");
    assert_eq!(forgotten.get(), 1, "the record goes with the clear");

    // The refusal answered, the loop stays through a pass failing
    // otherwise, as after a first sync: the grant's pass fills the
    // mount, as its first sync.
    let runs = hook_runs(
      vec![
        refused(),
        Box::new(|_| Err(anyhow::anyhow!("boom"))),
        Box::new(refill),
      ],
      nothing_to_empty(false),
    )
    .unwrap();
    assert_eq!(runs, 0);

    // Restarted while a refusal lasts which emptied the target in
    // the run before (its record is there): nothing more to empty,
    // so no hook for this start's clear, and the record stays for
    // the refill, which is news to the apps restarted into the
    // emptied target.
    forgotten.set(0);
    let runs =
      hook_runs(vec![refused(), refused()], nothing_to_empty(true))
        .unwrap();
    assert_eq!(runs, 0);
    assert_eq!(forgotten.get(), 0, "the record stays");
    let runs = hook_runs(
      vec![refused(), Box::new(refill)],
      nothing_to_empty(true),
    )
    .unwrap();
    assert_eq!(runs, 1, "the refill after the earlier run's clear");
    assert_eq!(forgotten.get(), 1, "once a pass synced");

    // Refused from the start over contents an earlier run left
    // (`clear=false`): the clear empties them, a change for the
    // apps reading them, and the refill is another.
    let emptied = |changes: &mut SyncChanges| {
      changes.remove_entry(Path::new(""), true);
      Ok(())
    };
    forgotten.set(0);
    let runs = hook_runs(
      vec![refused(), Box::new(refill)],
      Revocation {
        probe: || Err(not_granted()),
        clear: emptied,
        cleared: false,
        forget: || {
          forgotten.set(forgotten.get() + 1);
          Ok(())
        },
      },
    )
    .unwrap();
    assert_eq!(runs, 2, "the clear and the refill");
    assert_eq!(forgotten.get(), 1, "once a pass synced");

    // A key without a value taken from a Kubernetes object changes
    // the object, so the refill is news, yet no contents went: no
    // hook before the mount's first sync, one after it.
    let key_without_value = || Revocation {
      probe: || Err(not_granted()),
      clear: |changes: &mut SyncChanges| {
        changes.remove_entry(Path::new("KEY"), false);
        Ok(())
      },
      cleared: false,
      forget: || Ok(()),
    };
    let runs = hook_runs(
      vec![refused(), Box::new(refill)],
      key_without_value(),
    )
    .unwrap();
    assert_eq!(runs, 1, "the refill alone");
    let runs = hook_runs(
      vec![Box::new(refill), refused()],
      key_without_value(),
    )
    .unwrap();
    assert_eq!(runs, 1, "the clear, once the mount synced");

    // A record which cannot be removed after a clear with nothing
    // to empty never fails the mount.
    let runs = hook_runs(
      vec![refused(), Box::new(refill)],
      Revocation {
        probe: || Err(not_granted()),
        clear: |_: &mut SyncChanges| Ok(()),
        cleared: false,
        forget: || Err(anyhow::anyhow!("read-only file system")),
      },
    )
    .unwrap();
    assert_eq!(runs, 0);
  }

  /// A mount whose `remote=` path Core does not serve is told to who
  /// waits for the mounts, whatever the failure gathered on its way
  /// up, and names the path. Any other failure is waited out.
  #[test]
  fn a_remote_path_which_is_not_served_is_told() {
    let e = anyhow::anyhow!("Failed to find node at \"creds\"")
      .context(crate::filesystem::NoRemotePath("creds".into()))
      .context("Failed to fetch the remote tree");
    assert!(not_served(&e));
    assert!(
      format!("{e:#}").contains(
        "remote=\"creds\" is not in the filesystem, or not granted to this device"
      ),
      "{e:#}"
    );
    assert!(!not_served(&anyhow::anyhow!("boom")));
    assert!(!not_served(
      &anyhow::anyhow!("boom")
        .context(crate::filesystem::Unrecoverable)
    ));
  }

  /// A mount's `remote=` path Core no longer serves (the grant on it
  /// went, the folder was deleted or renamed) is a revocation like
  /// its filesystem's: the target is cleared, the hooks run, and who
  /// waits for the mounts is told with the path. Core refuses the
  /// lookup of the path (`404` not there, `403` not granted), which
  /// the probe's second look confirms. A path which is back by then,
  /// or a probe which fails otherwise, leaves the target as it is.
  #[test]
  fn a_remote_path_no_longer_served_clears_the_mount() {
    // As the lookup of the path makes it (crate::filesystem::
    // find_remote), under what a pass adds on its way up.
    let unlisted = || {
      cicada_client::answer_error(
        cicada_client::reqwest::StatusCode::NOT_FOUND,
        br#"{"error":"No node found at given path","trace":[]}"#,
      )
      .context("Failed to find node at \"certs\"")
      .context(crate::filesystem::NoRemotePath("certs".into()))
    };
    assert!(crate::api::refused(&unlisted()), "Core's own answer");
    assert!(not_served(&unlisted()));
    let clear = |changes: &mut SyncChanges| {
      changes.remove_entry(Path::new(""), true);
      Ok(())
    };
    let mut revoked = false;
    assert!(matches!(
      revocation(
        &unlisted(),
        &mut revoked,
        || Err(unlisted()),
        clear
      ),
      Revoked::Cleared(_)
    ));
    assert!(revoked);
    // A folder below the root refused as the pass listed it (the
    // grant went mid pass): the probe finds the root not served.
    revoked = false;
    assert!(matches!(
      revocation(
        &not_granted(),
        &mut revoked,
        || Err(unlisted()),
        clear
      ),
      Revoked::Cleared(_)
    ));
    // The path is back at the second look, or Core is not there to
    // ask: not a revocation.
    revoked = false;
    for probe in [(|| Ok(())) as fn() -> anyhow::Result<()>, || {
      Err(anyhow::anyhow!("Core is unreachable"))
    }] {
      assert!(matches!(
        revocation(&unlisted(), &mut revoked, probe, clear),
        Revoked::No
      ));
    }
    assert!(!revoked);

    // In the loop: synced, the path goes, and comes back.
    let ready = crate::ready::Token::reported("path");
    let clears = std::cell::Cell::new(0);
    let runs = hook_runs_of(
      ready,
      vec![
        Box::new(refill),
        Box::new(|_| Err(unlisted())),
        Box::new(|_| {
          let why = ready.refusal().expect("told of the path");
          assert!(
            why.contains("remote=\"certs\" is not in the filesystem"),
            "{why}"
          );
          Err(unlisted())
        }),
        Box::new(refill),
      ],
      Revocation {
        probe: || Err(unlisted()),
        clear: |changes: &mut SyncChanges| {
          clears.set(clears.get() + 1);
          clear(changes)
        },
        cleared: false,
        forget: || Ok(()),
      },
    )
    .unwrap();
    assert_eq!(runs, 2, "the clear and the refill");
    assert_eq!(clears.get(), 1, "one clear while the path is gone");
    assert_eq!(ready.refusal(), None);
  }

  /// A mount that stopped with an error tells its result to the
  /// token of the mount. If Periphery could not connect to Core, or
  /// if Core gave an error, the first sync of the mount stopped
  /// with an error. If Core does not have the `remote=` path, Core
  /// rejects the mount.
  #[test]
  fn a_run_that_stopped_tells_its_result() {
    let token = || crate::ready::Token::unreported("billing");
    let label = "filesystem billing";

    let down = token();
    assert!(stopped(
      down,
      label,
      &anyhow::Error::new(cicada_client::ws::WsDisconnected)
    ));
    assert_eq!(down.refusal(), None);
    assert_eq!(
      down.failure().as_deref(),
      Some(
        "Core is unreachable, cannot mount filesystem billing | The Core websocket connection is down"
      )
    );

    let error = token();
    assert!(!stopped(
      error,
      label,
      &anyhow::anyhow!("409 Conflict").context("Failed to read")
    ));
    assert_eq!(error.refusal(), None);
    assert_eq!(
      error.failure().as_deref(),
      Some(
        "Failed to mount filesystem billing | Failed to read: 409 Conflict"
      )
    );

    let no_path = token();
    assert!(!stopped(
      no_path,
      label,
      &not_granted().context(crate::filesystem::NoRemotePath(
        PathBuf::from("conf")
      ))
    ));
    assert_eq!(no_path.failure(), None);
    let why = no_path.refusal().expect("Core rejects the mount");
    assert!(
      why.starts_with(
        "Failed to mount filesystem billing | remote=\"conf\" is not in the filesystem"
      ),
      "{why}"
    );
  }

  /// The sync loop tells that Core rejects a mount before it clears
  /// the target of the mount. As a result, the Swarm secret driver
  /// gives no file of the mount while the clear operates.
  #[test]
  fn a_refused_mount_says_so_before_its_target_is_emptied() {
    let ready = crate::ready::Token::reported("early");
    let told_at_the_clear = std::cell::RefCell::new(None);
    hook_runs_of(
      ready,
      vec![Box::new(|_| {
        assert_eq!(ready.refusal(), None);
        Err(not_granted())
      })],
      Revocation {
        probe: || Err(not_granted()),
        clear: |_: &mut SyncChanges| {
          *told_at_the_clear.borrow_mut() = Some(ready.refusal());
          Ok(())
        },
        cleared: false,
        forget: || Ok(()),
      },
    )
    .unwrap();
    let told = told_at_the_clear
      .take()
      .expect("the clear did not operate")
      .expect("the mount was not told before the clear");
    assert!(
      told.starts_with("[TEST] scripted: Core refuses"),
      "{told}"
    );
    assert_eq!(ready.refusal(), Some(told));
  }

  /// A mount Core refuses says so to who waits for it (the refused
  /// marker) from the first refused pass, the first one of a start
  /// included, until a pass syncs. A pass which fails otherwise is
  /// no refusal: waiting may still get that mount ready.
  #[test]
  fn a_refused_mount_says_so_until_it_syncs() {
    let ready = crate::ready::Token::reported("refused");
    let revocation = |granted: bool| Revocation {
      probe: move || {
        if granted { Ok(()) } else { Err(not_granted()) }
      },
      clear: |_: &mut SyncChanges| Ok(()),
      cleared: false,
      forget: || Ok(()),
    };
    hook_runs_of(
      ready,
      vec![
        Box::new(|_| {
          assert_eq!(ready.refusal(), None);
          Err(not_granted())
        }),
        // Still refused: told once, with what Core said.
        Box::new(|_| {
          let why = ready.refusal().expect("told of the refusal");
          assert!(
            why.starts_with("[TEST] scripted: Core refuses"),
            "{why}"
          );
          assert!(why.contains("secret:read"), "{why}");
          Err(not_granted())
        }),
        // The grant is back.
        Box::new(|changes| {
          assert!(ready.refusal().is_some());
          refill(changes)
        }),
        Box::new(|_| {
          assert_eq!(ready.refusal(), None);
          Ok(())
        }),
      ],
      revocation(false),
    )
    .unwrap();
    assert_eq!(ready.refusal(), None);

    // A first pass which fails for anything else ends the loop for
    // the caller's backoff, and tells nobody: Core failing, and a
    // refusal the probe does not confirm (a file which went while
    // the pass read the tree).
    let ready = crate::ready::Token::reported("failing");
    let failed = hook_runs_of(
      ready,
      vec![Box::new(|_| Err(anyhow::anyhow!("boom")))],
      revocation(false),
    );
    assert!(failed.is_err());
    assert_eq!(ready.refusal(), None);
    let unconfirmed = hook_runs_of(
      ready,
      vec![Box::new(|_| Err(not_granted()))],
      revocation(true),
    );
    assert!(unconfirmed.is_err());
    assert_eq!(ready.refusal(), None);
  }

  /// A revocation clear's record outlives the process: the next
  /// start (a new loop) finds it, and the refill of the emptied
  /// target runs the hooks, though it is that start's first sync.
  /// After a plain shutdown clear there is no record: the refill
  /// runs none, as the e2e pins ("the refill after a clearing
  /// shutdown is not a change").
  #[test]
  fn the_refill_after_a_restart_runs_the_hooks_only_after_a_revocation()
   {
    let recorded = std::cell::Cell::new(false);
    let revocation = |cleared: bool| Revocation {
      probe: || Err(not_granted()),
      clear: |changes: &mut SyncChanges| {
        recorded.set(true);
        changes.remove_entry(Path::new(""), true);
        Ok(())
      },
      cleared,
      forget: || {
        recorded.set(false);
        Ok(())
      },
    };
    // A run which synced, then was refused: cleared, the hooks run.
    let runs = hook_runs(
      vec![Box::new(refill), Box::new(|_| Err(not_granted()))],
      revocation(recorded.get()),
    )
    .unwrap();
    assert_eq!(runs, 1);
    assert!(recorded.get());
    // Restarted, the grant back: the refill runs the hooks, and the
    // record goes.
    let runs =
      hook_runs(vec![Box::new(refill)], revocation(recorded.get()))
        .unwrap();
    assert_eq!(runs, 1, "the refill after a revocation clear");
    assert!(!recorded.get());
    // Restarted after the shutdown's clear: the refill runs none.
    let runs =
      hook_runs(vec![Box::new(refill)], revocation(recorded.get()))
        .unwrap();
    assert_eq!(runs, 0, "the refill after a shutdown clear");
    // Restarted with the record, nothing to refill (a run synced
    // the target, and stopped before it removed the record): no
    // hook, and the record goes.
    recorded.set(true);
    let runs =
      hook_runs(vec![Box::new(|_| Ok(()))], revocation(true))
        .unwrap();
    assert_eq!(runs, 0);
    assert!(!recorded.get());
    // A record that cannot be removed is tried again after the
    // next pass that synced, and never fails the mount.
    let attempts = std::cell::Cell::new(0);
    let runs = hook_runs(
      vec![Box::new(refill), Box::new(|_| Ok(()))],
      Revocation {
        probe: || Err(not_granted()),
        clear: |_: &mut SyncChanges| Ok(()),
        cleared: true,
        forget: || {
          attempts.set(attempts.get() + 1);
          Err(anyhow::anyhow!("read-only file system"))
        },
      },
    )
    .unwrap();
    assert_eq!(runs, 1);
    assert_eq!(attempts.get(), 2);
  }

  /// [after_pass] of `result`, expecting a pass the loop goes on
  /// from.
  fn pass(
    synced: &mut bool,
    pending: &mut SyncChanges,
    result: anyhow::Result<()>,
    transport: Transport,
    shutting_down: bool,
  ) -> Pass {
    after_pass(
      synced,
      false,
      pending,
      result,
      transport,
      shutting_down,
      false,
    )
    .unwrap()
  }

  fn created(pending: &mut SyncChanges, path: &str) {
    pending.record(Path::new(path), WriteOutcome::Created, 1);
  }

  #[test]
  fn the_first_sync_rule_decides_the_hooks() {
    let (mut synced, mut pending) = (false, SyncChanges::default());

    // Before the first success, an error goes to the caller's
    // backoff, and what the pass did stays pending for the retry.
    created(&mut pending, "a");
    let err = after_pass(
      &mut synced,
      false,
      &mut pending,
      Err(anyhow::anyhow!("boom")),
      Transport::Ws,
      false,
      false,
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "boom");
    assert!(!synced);
    assert_eq!(pending.written, 1);

    // The first success filled a fresh target: not a change the
    // applications missed.
    created(&mut pending, "b");
    let Pass::Synced {
      changes,
      first: true,
      notify: false,
    } = pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false)
    else {
      panic!("the first sync of a fresh target notified");
    };
    assert_eq!(changes.written, 2);
    assert!(synced);
    assert_eq!(pending, SyncChanges::default());

    // Later passes: a change notifies, nothing changed does not.
    pending.record(
      Path::new("a"),
      WriteOutcome::Replaced {
        previous_empty: false,
      },
      1,
    );
    assert!(matches!(
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false),
      Pass::Synced {
        first: false,
        notify: true,
        ..
      }
    ));
    assert!(matches!(
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false),
      Pass::Synced { notify: false, .. }
    ));

    // Never while shutting down.
    created(&mut pending, "c");
    assert!(matches!(
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, true),
      Pass::Synced { notify: false, .. }
    ));
  }

  /// A refusal answered before any pass synced keeps the loop going
  /// through a later failure, as a first sync does, and leaves the
  /// next success the mount's first sync.
  #[test]
  fn an_answered_refusal_keeps_the_loop_and_the_first_sync() {
    let (mut synced, mut pending) = (false, SyncChanges::default());
    let failed = after_pass(
      &mut synced,
      true,
      &mut pending,
      Err(anyhow::anyhow!("boom")),
      Transport::Ws,
      false,
      false,
    )
    .unwrap();
    assert!(matches!(
      failed,
      Pass::Failed {
        retry_soon: true,
        ..
      }
    ));
    assert!(!synced);
    created(&mut pending, "a");
    let filled = after_pass(
      &mut synced,
      true,
      &mut pending,
      Ok(()),
      Transport::Ws,
      false,
      false,
    )
    .unwrap();
    assert!(matches!(
      filled,
      Pass::Synced {
        first: true,
        notify: false,
        ..
      }
    ));
    assert!(synced);
  }

  #[test]
  fn a_first_sync_over_held_contents_notifies() {
    let (mut synced, mut pending) = (false, SyncChanges::default());
    // clear=false: the target kept contents, one file differs.
    pending.record(Path::new("kept"), WriteOutcome::Unchanged, 3);
    created(&mut pending, "new");
    assert!(matches!(
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false),
      Pass::Synced {
        first: true,
        notify: true,
        ..
      }
    ));
  }

  /// A pass that failed after changing the target (a rename done,
  /// then the prune failed) keeps its changes: the next pass,
  /// changing nothing itself, reports them.
  #[test]
  fn changes_of_a_failed_pass_are_reported_by_the_next() {
    let (mut synced, mut pending) = (false, SyncChanges::default());
    pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false);

    pending.moved(1);
    let Pass::Failed {
      unreachable: false,
      retry_soon: true,
      ..
    } = pass(
      &mut synced,
      &mut pending,
      Err(anyhow::anyhow!("prune failed")),
      Transport::Ws,
      false,
    )
    else {
      panic!("a failure after the first sync did not retry soon");
    };
    assert_eq!(pending.moved, 1);
    let Pass::Synced {
      changes,
      notify: true,
      ..
    } = pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false)
    else {
      panic!("the failed pass's rename was lost");
    };
    assert_eq!(changes.moved, 1);
  }

  /// Core unreachable after the first sync: the reconnect wakes a
  /// websocket mount, an http mount polls again soon.
  #[test]
  fn an_unreachable_core_waits_for_the_reconnect_over_ws() {
    let (mut synced, mut pending) = (false, SyncChanges::default());
    pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false);
    let disconnected =
      || Err(anyhow::Error::new(cicada_client::ws::WsDisconnected));
    assert!(matches!(
      pass(
        &mut synced,
        &mut pending,
        disconnected(),
        Transport::Ws,
        false
      ),
      Pass::Failed {
        unreachable: true,
        retry_soon: false,
        ..
      }
    ));
    assert!(matches!(
      pass(
        &mut synced,
        &mut pending,
        disconnected(),
        Transport::Http,
        false
      ),
      Pass::Failed {
        unreachable: true,
        retry_soon: true,
        ..
      }
    ));
  }

  /// Only a grant to another uid opens the root for traversal: a
  /// tmpfs mount's `allow=` grants nothing (the kind ignores it), and
  /// used to turn the root from 0700 to 0711 for no consumer.
  #[test]
  fn only_real_grants_open_the_root() {
    use crate::options::MountKind;
    let root = Path::new("/run/cicada");
    let own = 1000;
    let mount =
      |kind, uid, allow: Vec<(u32, bool)>| FilesystemMountOptions {
        kind,
        uid,
        allow,
        ..crate::tests::util::filesystem_options(root.join("app"))
      };
    let needs = |mounts: &[FilesystemMountOptions]| {
      needs_traversal(mounts, &[], root, own)
    };
    assert!(!needs(&[mount(MountKind::Tmpfs, None, vec![])]));
    assert!(!needs(&[mount(MountKind::Tmpfs, Some(own), vec![])]));
    assert!(!needs(&[mount(
      MountKind::Tmpfs,
      None,
      vec![(1001, false)]
    )]));
    assert!(needs(&[mount(
      MountKind::Fuse,
      None,
      vec![(1001, false)]
    )]));
    assert!(needs(&[mount(MountKind::Tmpfs, Some(1001), vec![])]));
    // Outside the root, nothing to traverse.
    let mut outside =
      mount(MountKind::Fuse, Some(1001), vec![(1, true)]);
    outside.local_mountpoint = "/srv/app".into();
    assert!(!needs(&[outside]));
    // An environment mount for another uid.
    let env = |uid| EnvironmentMountOptions {
      uid,
      ..EnvironmentMountOptions::parse(&format!(
        "app/prod|mount={}",
        root.join("app/.env").display()
      ))
      .unwrap()
    };
    assert!(needs_traversal(&[], &[env(Some(1001))], root, own));
    assert!(!needs_traversal(&[], &[env(None)], root, own));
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

  /// Only an absolute mount root is taken: under an empty or a
  /// relative one, a filesystem name from Cicada would lead every
  /// default mountpoint.
  #[test]
  fn the_mount_root_must_be_absolute() {
    check_mount_root(Path::new("/run/cicada")).unwrap();
    check_mount_root(Path::new("/")).unwrap();
    for root in ["", "run/cicada", "./mounts", "-z", "~/cicada"] {
      let e = check_mount_root(Path::new(root)).unwrap_err();
      assert!(
        format!("{e:#}").contains("absolute"),
        "{root:?}: {e:#}"
      );
    }
  }

  #[test]
  fn applies_root_perm_as_owner() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let own_uid = unsafe { libc::getuid() };
    let dir = crate::tests::util::temp_root("root-perm");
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

    let dir = crate::tests::util::temp_root("root-other");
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

  /// The default env file of an environment and of its child sit
  /// in nested directories, but the mountpoints are the files, so
  /// neither contains the other. A directory mount does contain
  /// what is written below it.
  #[test]
  fn sibling_env_file_defaults_do_not_nest() {
    let root = Path::new("/run/cicada");
    let parent_file = root.join("app1/.env");
    let child_file = root.join("app1/prod/.env");
    assert!(!nests(&parent_file, &child_file));
    assert!(!nests(&child_file, &parent_file));

    // A filesystem named app1, or app1|kind=dir.
    let parent_dir = root.join("app1");
    assert!(nests(&child_file, &parent_dir));
    assert!(nests(&parent_file, &parent_dir));
    assert!(!nests(&parent_dir, &child_file));

    // Duplicates nest too; the caller keeps the earlier one.
    assert!(nests(&child_file, &child_file));
    assert!(nests(&parent_dir, &parent_dir));

    // Component-wise, not a string prefix.
    assert!(!nests(&root.join("app10/.env"), &root.join("app1")));
  }

  /// Kubernetes mounts name their object as a pseudo mountpoint: a
  /// Secret and a ConfigMap of one name are two objects, two mounts
  /// of one Secret (an environment's and a filesystem's) one.
  #[test]
  fn objects_of_different_kinds_do_not_collide() {
    use crate::kubernetes::{ObjectKind, ObjectTarget};
    let object = |kind: ObjectKind| -> Mount {
      let mut options = crate::tests::util::filesystem_options(
        PathBuf::from("apps/app"),
      );
      options.kind = crate::options::MountKind::Kubernetes;
      options.kubernetes = Some(ObjectTarget {
        kind,
        namespace: "apps".into(),
        name: "app".into(),
        secret_type: "Opaque".into(),
        annotations: Vec::new(),
      });
      Mount::Filesystem(Box::leak(Box::new(options)))
    };
    let secret = object(ObjectKind::Secret);
    let configmap = object(ObjectKind::ConfigMap);
    let tmpfs = Mount::Filesystem(Box::leak(Box::new(
      crate::tests::util::filesystem_options(PathBuf::from(
        "apps/app",
      )),
    )));
    assert!(!collide(&secret, &configmap));
    assert!(!collide(&configmap, &secret));
    assert!(collide(&secret, &object(ObjectKind::Secret)));
    assert!(collide(&configmap, &object(ObjectKind::ConfigMap)));
    // A directory of the same relative path still collides: the
    // pseudo path is checked like any other.
    assert!(collide(&secret, &tmpfs));
    assert!(collide(&tmpfs, &configmap));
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

  /// Core refusing what a mount delivers (a revoked grant: 403 not
  /// granted; a deleted environment or filesystem: 404), confirmed
  /// by the probe, clears the target once per refusal, as the
  /// application loader drops such an entry. Everything else keeps
  /// the last synced contents: a refused device, an expired key, a
  /// stand-in's answer, a race the probe does not confirm (a file
  /// gone while the pass read the tree). A failed clear is tried
  /// again on the next refused pass.
  #[test]
  fn a_revoked_mount_is_cleared_once_per_refusal() {
    use cicada_client::{
      entities::device::{DEVICE_DISABLED, DEVICE_KEY_EXPIRED},
      reqwest::StatusCode,
    };
    let core = |status, message: &str| {
      crate::api::tests::core_answer(status, message)
    };
    let not_granted = || {
      core(
        StatusCode::FORBIDDEN,
        "Permission denied: this needs the 'secret:read' capability",
      )
    };
    let gone = || core(StatusCode::NOT_FOUND, "No environment found");
    let clears = std::cell::Cell::new(0);
    let clear = |changes: &mut SyncChanges| {
      clears.set(clears.get() + 1);
      changes.remove_entry(Path::new(""), true);
      Ok(())
    };
    let refused = || -> anyhow::Result<()> { Err(not_granted()) };
    let served = || -> anyhow::Result<()> { Ok(()) };

    let mut revoked = false;
    let Revoked::Cleared(cleared) =
      revocation(&not_granted(), &mut revoked, refused, clear)
    else {
      panic!("a revoked grant clears the target");
    };
    assert_eq!(cleared.changed(), 1);
    assert!(revoked);
    // Still refused: the target stays cleared, no second clear (nor
    // hook run).
    assert!(matches!(
      revocation(&not_granted(), &mut revoked, refused, clear),
      Revoked::AlreadyCleared
    ));
    assert_eq!(clears.get(), 1);
    // A pass synced in between (the grant back) ends the refusal: a
    // new one clears again. A deleted environment does too.
    revoked = false;
    let gone_probe = || -> anyhow::Result<()> { Err(gone()) };
    assert!(matches!(
      revocation(&gone(), &mut revoked, gone_probe, clear),
      Revoked::Cleared(_)
    ));
    assert_eq!(clears.get(), 2);

    // Not a revocation: the target keeps serving.
    revoked = false;
    let probed = std::cell::Cell::new(false);
    for error in [
      core(StatusCode::FORBIDDEN, DEVICE_DISABLED),
      core(StatusCode::FORBIDDEN, DEVICE_KEY_EXPIRED),
      core(StatusCode::INTERNAL_SERVER_ERROR, "Request failed"),
      cicada_client::answer_error(
        StatusCode::NOT_FOUND,
        b"404 page not found",
      ),
      anyhow::anyhow!("Core is unreachable"),
    ] {
      let probe = || {
        probed.set(true);
        refused()
      };
      assert!(
        matches!(
          revocation(&error, &mut revoked, probe, clear),
          Revoked::No
        ),
        "{error:#}"
      );
    }
    assert!(!probed.get(), "nothing to confirm");
    // A refusal the probe does not confirm: a file gone mid pass.
    assert!(matches!(
      revocation(&gone(), &mut revoked, served, clear),
      Revoked::No
    ));
    assert_eq!(clears.get(), 2);
    assert!(!revoked);

    // A failed clear (an object not written) is tried again.
    let failing = |_: &mut SyncChanges| -> anyhow::Result<()> {
      Err(anyhow::anyhow!("the API server is unreachable"))
    };
    assert!(matches!(
      revocation(&not_granted(), &mut revoked, refused, failing),
      Revoked::ClearFailed(..)
    ));
    assert!(!revoked);
    assert!(matches!(
      revocation(&not_granted(), &mut revoked, refused, clear),
      Revoked::Cleared(_)
    ));
  }

  /// The shutdown-budget fallback used to clear every configured
  /// mount, the ones refused at startup included: a secret
  /// directory refused for holding foreign entries (a misconfigured
  /// `local=/etc/nginx`) was emptied after all. Only the mounts
  /// that set up their target are cleared now.
  #[test]
  fn the_fallback_clear_leaves_refused_mounts_alone() {
    let root = crate::tests::util::temp_root("mount-clear-refused");
    let spec = |path: &Path| -> &'static EnvironmentMountOptions {
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|kind=dir|mount={}",
          path.display()
        ))
        .unwrap(),
      ))
    };
    let read = |path: &Path| std::fs::read_to_string(path).unwrap();

    // A foreign directory: its ensure refuses it, for good.
    let foreign = root.join("nginx");
    std::fs::create_dir_all(foreign.join("conf.d")).unwrap();
    std::fs::write(foreign.join("nginx.conf"), "keep").unwrap();
    std::fs::write(foreign.join("conf.d/site.conf"), "keep").unwrap();
    let refused = spec(&foreign);
    let err = crate::environment::ensure_target(refused).unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
    );

    // One accepted, but stopped before setting up its target.
    let idle = root.join("idle");
    std::fs::create_dir_all(&idle).unwrap();
    std::fs::write(idle.join("A"), "keep").unwrap();

    // The mount's own secret directory, set up.
    let own = root.join("secrets");
    let owned = spec(&own);
    crate::environment::ensure_target(owned).unwrap();
    std::fs::write(own.join("DB_PASSWORD"), "hunter2").unwrap();

    clear_set_up(&[
      Mount::Environment(refused),
      Mount::Environment(spec(&idle)),
      Mount::Environment(owned),
    ]);
    assert_eq!(read(&foreign.join("nginx.conf")), "keep");
    assert_eq!(read(&foreign.join("conf.d/site.conf")), "keep");
    assert_eq!(read(&idle.join("A")), "keep");
    assert_eq!(read(&own.join("DB_PASSWORD")), "");

    std::fs::remove_dir_all(&root).unwrap();
  }
}
