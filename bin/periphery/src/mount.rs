use std::{
  collections::BTreeSet,
  os::unix::ffi::OsStrExt as _,
  path::{Path, PathBuf},
  sync::{Mutex, OnceLock, TryLockError},
  time::{Duration, Instant, SystemTime},
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};

use anyhow::Context as _;

use crate::{
  config::{
    environment_mount_options, filesystem_mount_options,
    periphery_config,
  },
  hooks::{HookTrigger, MountRef, Refill, SyncChanges},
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
      Mount::Environment(options) => options.label(),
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
  /// configured to clear on shutdown. A clear that removed contents
  /// records its time in the same directory as the target, for the
  /// refill after the next start (refer to
  /// [crate::filesystem::cleared]).
  fn clear(&self) {
    crate::filesystem::cleared::clear_and_record(
      self.mountpoint(),
      || match self {
        Mount::Filesystem(options) => {
          matches!(options.kind, crate::options::MountKind::Tmpfs)
            && crate::filesystem::tmpfs::clear::clear(
              &options.local_mountpoint,
            )
        }
        Mount::Environment(options) => {
          crate::environment::clear(options)
        }
      },
    );
  }

  fn clear_on_shutdown(&self) -> bool {
    match self {
      Mount::Filesystem(options) => options.clear_on_shutdown,
      Mount::Environment(options) => options.clear_on_shutdown,
    }
  }

  /// Tells if a previous start of Periphery made the target of the
  /// mount, with files that a clear can change. Only a tmpfs
  /// filesystem mount and an environment mount on the device have
  /// such files.
  fn left_by_a_previous_start(&self) -> bool {
    match self {
      Mount::Filesystem(options) => {
        matches!(options.kind, crate::options::MountKind::Tmpfs)
          && crate::filesystem::tmpfs::clear::left_by_a_previous_start(
            &options.local_mountpoint,
          )
      }
      Mount::Environment(options) => {
        crate::environment::left_by_a_previous_start(options)
      }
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
/// when a pass changed the contents. The label also tells if the
/// shutdown clears the target ([Self::clear_on_shutdown]).
pub struct SyncLabel<'a> {
  pub desc: &'a str,
  pub kind: &'static str,
  pub name: &'a str,
  pub mount: &'a MountRef,
  /// `true` if the shutdown clears the target of the mount
  /// (`clear=true`, [Mount::clear]). The value is `false` for a
  /// Kubernetes object: the shutdown does not change the object.
  pub clear_on_shutdown: bool,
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
  /// the next refused pass. With [Kept], an `Err` tells that the
  /// clear changed nothing on purpose. The loop does not try the
  /// clear again for this refusal. A record that cannot be written is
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
  /// shutdown clear does not write this record. It records only its
  /// time ([crate::filesystem::cleared]). The refill after it is a
  /// change only for the containers that started while the target
  /// was empty ([HookTrigger::Refill]).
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
/// An environment mount with `keys=` gets the same clear if its
/// environments do not have a secret that `keys=` names
/// ([MissingSecrets](crate::environment::MissingSecrets)). The loop
/// then waits for a change of the environments.
///
/// A clear with nothing to empty changes nothing: a mount Core
/// refuses from its start (its target fresh, or cleared by the
/// shutdown before) runs no hook for it and keeps no record, and
/// the pass which fills it later is its first sync, judged as one
/// (see [SyncChanges::fires]). The apps waiting for the mount were
/// not started on it, and a hook would start them: a container the
/// deploy left created is started by its restart.
///
/// The first sync that fills a target on the device with no contents
/// is a refill ([HookTrigger::Refill]). The loop tells the hooks of
/// it, with the time in which the target was empty. This time starts
/// at the record of the shutdown clear before this start
/// ([crate::filesystem::cleared]). It stops at the end of the sync. A
/// `container=` hook then restarts the containers that started in
/// that time.
///
/// A container that does not run is not one of them: for example, a
/// container that the deploy made and did not start. The first sync
/// removes the record.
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
    |trigger| {
      // The change hooks of the configuration select its mounts. A
      // declared mount has its own restarts (see crate::declared).
      if !ready.declared() {
        crate::hooks::changed(mount, trigger)
      }
    },
    || ready.stopped(),
  )
}

/// [run_sync_loop], with what it does outside the mount given:
/// `notify` tells the change hooks the mount changed (with
/// [HookTrigger::Sync], or [HookTrigger::Refill] for a refill), and
/// the loop ends once `stop` holds (the shutdown). The tests count
/// the hook runs, and end the loop once their passes ran.
#[allow(clippy::too_many_arguments)]
fn sync_loop(
  SyncLabel {
    desc,
    kind,
    name,
    mount,
    clear_on_shutdown,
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
  mut notify: impl FnMut(HookTrigger),
  stop: impl Fn() -> bool,
) -> anyhow::Result<()> {
  let mut synced = false;
  // Whether a refusal was answered before any pass synced: the loop
  // then goes on as after a first sync, though none happened yet
  // (see after_pass).
  let mut answered = false;
  // Whether the target was cleared for a refusal since the last
  // successful pass: one clear (and one hook run) per refusal. A
  // pass that possibly wrote before its error ends this too (see
  // possibly_wrote): the refusal after it clears again.
  let mut revoked = false;
  // Whether the clear of that refusal left the target as it was on
  // purpose (see Kept), for the words of the passes that follow.
  let mut kept = false;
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
  let on_host = target_on_host(mount);
  // When the shutdown clear before this start emptied the target, for
  // the refill of the first sync (see crate::filesystem::cleared).
  let emptied = if on_host {
    crate::filesystem::cleared::read(&mount.mountpoint)
  } else {
    None
  };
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
    let changed_before = pending.changed();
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
    // For a refill, the target was empty until the end of this pass.
    let refill = on_host.then(|| Refill {
      since: emptied,
      until: SystemTime::now(),
    });

    // A pass that stopped with an error leaves the files with
    // contents it wrote on the host while the mount is tried again:
    // by this loop after a refusal it answered, else by
    // keep_mounted. It also leaves those it found and kept, which an
    // earlier start left (a crash, so no clear; or a start with
    // clear=false). For a mount with clear=true, the auto_shutdown
    // delay counts from here as from a mount that is ready, so these
    // files do not stay for as long as the process runs (Max,
    // 2026-12-04): the shutdown at its end clears them. A mount with
    // clear=false keeps its files at the shutdown anyway: it is tried
    // again until it is ready, and starts no delay here (Max,
    // 2026-12-05). The ready marker still waits.
    if result.is_err()
      && !synced
      && on_host
      && clear_on_shutdown
      && (pending.wrote_contents() || pending.found_contents())
    {
      ready.left_files();
    }

    let revoked_now = match &result {
      Err(error) => {
        // Told before the target is emptied, and again below (the
        // same words, told once): who reads the mount's state gives
        // nothing of it from the moment Core's refusal stands, not
        // from the end of the clear. A Swarm secret driver asked
        // for a file in between would hand it out.
        let refusal =
          format!("{desc}: {} | {error:#}", refusal_words(error).0);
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
      let (refuses, serves) = result
        .as_ref()
        .err()
        .map(refusal_words)
        .unwrap_or(CORE_REFUSES);
      let error = result.as_ref().err().map(|e| format!("{e:#}"));
      let error = error.unwrap_or_default();
      let changed = match revoked_now {
        Revoked::Cleared(changed) => {
          warn!("{desc}: {serves}, cleared the target | {error}");
          Some(changed)
        }
        Revoked::ClearFailed(changed, e) => {
          error!(
            "{desc}: {serves}, and clearing the target failed, trying again on the next pass | {error} | {e:#}"
          );
          Some(changed)
        }
        // The target is as it was: booked as a clear which emptied
        // nothing, and told once for this refusal.
        Revoked::Kept(e) => {
          warn!(
            "{desc}: {serves}, and the target is not cleared | {error} | {}",
            e.root_cause()
          );
          kept = true;
          Some(SyncChanges::default())
        }
        _ if kept => {
          debug!("{desc}: still refused, the target is not cleared");
          None
        }
        _ => {
          debug!("{desc}: still refused, the target stays cleared");
          None
        }
      };
      // Waiting does not bring a grant back: who waits for the
      // mounts is told (the refused marker), until a pass syncs.
      ready.refused(&format!("{desc}: {refuses} | {error}"));
      match changed {
        // What the clear emptied, also part way. Its record stands
        // (written first, also when emptying the target failed
        // after it) until a pass syncs: the refill is a change, in
        // this process or the next. The hooks run by the rule of a
        // sync's changes: once the mount synced the apps restart
        // into the emptied target, before that only when it held
        // contents (left by an earlier run, or by a pass of this
        // one that stopped with an error), never for a key without
        // a value.
        Some(changed) if changed.changed() > 0 => {
          recorded = true;
          if !crate::should_shutdown() {
            ready.changed(&changed, !synced);
          }
          if changed.fires(!synced) && !crate::should_shutdown() {
            notify(HookTrigger::Sync);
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
      wake = match trigger.wait_unless(sync_interval, &stop) {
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
      refill,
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
        // The mount keeps the contents of its last sync. The line
        // tells the cause if Core cannot read the request.
        if crate::api::not_understood(&error) {
          error!(
            "{desc}: Failed to sync | {CORE_CANNOT_READ} | {error:#}"
          );
        } else {
          error!("{desc}: Failed to sync | {error:#}");
        }
        tell_unrecoverable(ready, desc, &error);
        // The target is possibly not as the clear of a refusal left
        // it: a refusal after this pass clears it again.
        if possibly_wrote(&error, pending.changed() > changed_before)
        {
          revoked = false;
          kept = false;
        }
        retry_soon
      }
      Pass::Synced {
        changes,
        first,
        notify: notifies,
      } => {
        revoked = false;
        kept = false;
        ready.ready();
        // A declared mount has its own rule for what follows a
        // change (see crate::declared).
        if (changes.changed() > 0 || changes.made())
          && !crate::should_shutdown()
        {
          ready.changed(&changes, first);
        }
        // Outside the pass's span on purpose: a hook run is
        // coalesced over several mounts and has no single parent.
        match notifies {
          Some(trigger @ HookTrigger::Refill(_)) => {
            debug!(
              "{desc}: first sync filled a target with no contents ({changes}), notifying the change hooks of the refill"
            );
            notify(trigger);
          }
          Some(trigger) => {
            debug!(
              "{desc}: contents changed ({changes}), notifying the change hooks"
            );
            notify(trigger);
          }
          None
            if first
              && changes.changed() > 0
              && !crate::should_shutdown() =>
          {
            debug!(
              "{desc}: first sync changed a cleared or fresh target ({changes}), not notifying the change hooks"
            );
          }
          None => {}
        }
        // The target has the contents of Cicada: the time of the
        // clear before this start says nothing more. A record left
        // behind gives a subsequent refill an earlier start, and the
        // hook restarts more containers, not fewer.
        if first
          && on_host
          && let Err(e) =
            crate::filesystem::cleared::forget(&mount.mountpoint)
        {
          warn!(
            "{desc}: Failed to remove the record of the clear before this start | {e:#}"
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
    wake = match trigger.wait_unless(max_wait, &stop) {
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

/// Tells if the target of `mount` is on this host: a file, or a
/// directory. A Kubernetes object is in the cluster, and the shutdown
/// does not change it. A FUSE mount and an application loader write no
/// file, and have no sync loop.
fn target_on_host(mount: &MountRef) -> bool {
  use cicada_client::api::ws::MountKind;
  match mount.kind {
    MountKind::Tmpfs | MountKind::EnvFile | MountKind::SecretDir => {
      true
    }
    MountKind::KubernetesSecret
    | MountKind::KubernetesConfigMap
    | MountKind::Fuse
    | MountKind::Loader => false,
  }
}

/// The words for a refusal of Core ([refusal_words]). The first
/// text is for the token of the mount. The second text is for the
/// log line of the clear.
const CORE_REFUSES: (&str, &str) = (
  "Core refuses what the mount delivers (not granted, or gone)",
  "Core no longer serves what the mount delivers (not granted, or gone)",
);

/// The words for a mount with `keys=`, if its environments do not
/// have a secret that `keys=` names ([refusal_words]). The token of
/// such a mount has these words in its refusal.
pub(crate) const MISSING_SECRET: &str =
  "a secret that keys= names is missing";

/// The words for a request of a mount that Core cannot read
/// ([crate::api::not_understood]). The token of such a mount has
/// these words in its refusal, and the refused marker has them. A
/// new try does not help until Cicada or Periphery has a different
/// version.
pub(crate) const CORE_CANNOT_READ: &str = "Cicada cannot read a request of this Periphery (the two have different versions: upgrade Cicada, or use the Periphery of its version)";

/// Tells if the refusal `why` of a token is for a request that Core
/// cannot read ([CORE_CANNOT_READ]). Core refuses nothing in that
/// condition. Periphery makes the part of the refusal with these
/// words, and the answer of Core comes after it.
pub(crate) fn tells_cannot_read(why: &str) -> bool {
  why.split(" | ").any(|part| part == CORE_CANNOT_READ)
}

/// Tells if the refusal `why` of a token is for a secret that
/// `keys=` names and the environments do not have
/// ([MISSING_SECRET]).
///
/// The first part of the refusal, before the first ` | `, is the
/// description of the mount and the words of [refusal_words].
/// Periphery makes that part. The answer of Core comes after it.
pub(crate) fn tells_missing_secret(why: &str) -> bool {
  why.split(" | ").next().is_some_and(|first| {
    first.ends_with(&format!(": {MISSING_SECRET}"))
  })
}

/// Gets the words that tell the refusal `error` ([revoked_by_core]).
/// The first text is for the token of the mount and the refused
/// marker. The second text is for the log line of the clear.
///
/// Core refuses the mount, or the environments do not have a secret
/// that `keys=` of the mount names. In the second condition Core
/// refuses nothing, and the spec is possibly not correct.
fn refusal_words(
  error: &anyhow::Error,
) -> (&'static str, &'static str) {
  if crate::environment::lacks_secrets(error) {
    (MISSING_SECRET, MISSING_SECRET)
  } else {
    CORE_REFUSES
  }
}

/// Whether a failed pass's `error` is Core refusing what the mount
/// delivers ([crate::api::refused]: 403 not granted, 404 gone, the
/// device itself not refused), confirmed by `probe` (see
/// [Revocation::probe]): only then is the target cleared. Its
/// `remote=` path is among what it delivers: Core refuses the lookup
/// of one it does not serve the same way
/// ([NoRemotePath](crate::filesystem::NoRemotePath)).
///
/// For an environment mount with `keys=`, each secret that `keys=`
/// names is necessary. If the environments do not have one of them
/// ([MissingSecrets](crate::environment::MissingSecrets)), the
/// result is `true` with no call of `probe`: Core gave the full list
/// of the secrets for that error.
fn revoked_by_core(
  error: &anyhow::Error,
  probe: impl FnOnce() -> anyhow::Result<()>,
) -> bool {
  crate::environment::lacks_secrets(error)
    || (crate::api::refused(error)
      && probe().is_err_and(|e| crate::api::refused(&e)))
}

/// Context marker for the error of a clear ([Revocation::clear])
/// that changed nothing on purpose. The target is possibly not the
/// target of the mount (refer to [crate::filesystem::owned]). The
/// loop tells the cause one time for a refusal, as a warning. It
/// does not try the clear again for that refusal, until a pass
/// possibly wrote to the target ([possibly_wrote]).
#[derive(Debug)]
pub(crate) struct Kept;

impl std::fmt::Display for Kept {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("Not cleared")
  }
}

/// What a failed pass meant for the target, see [revocation].
#[derive(Debug)]
enum Revoked {
  /// No revocation ([revoked_by_core]): the failure is handled as
  /// any other.
  No,
  /// Revoked, and the target cleared now, with what that changed.
  Cleared(SyncChanges),
  /// Revoked, and the clear changed nothing on purpose ([Kept]),
  /// with its cause. The target is as it was.
  Kept(anyhow::Error),
  /// Revoked, and the clear failed (what it changed before, and
  /// why): the next refused pass tries again.
  ClearFailed(SyncChanges, anyhow::Error),
  /// Revoked, the target cleared for this refusal already.
  AlreadyCleared,
}

/// A failed pass's `error`, as [run_sync_loop] first looks at it:
/// a revocation clears the target once ([Revocation]), `revoked`
/// remembering it until a pass succeeds, or until a pass possibly
/// wrote to the target before its error ([possibly_wrote]).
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
    Err(e) if e.downcast_ref::<Kept>().is_some() => {
      *revoked = true;
      Revoked::Kept(e)
    }
    Err(e) => Revoked::ClearFailed(cleared, e),
  }
}

/// Gives the refused marker the cause of a pass that stopped with an
/// error that a new try does not correct
/// ([crate::filesystem::Unrecoverable]). The function does this only
/// if the marker has a refusal of Cicada for the mount.
///
/// Before the first sync, such an error stops the mount, and
/// [keep_mounted] tells the cause. After a refusal of Cicada, the
/// loop tries a pass with an error again, and the marker keeps the
/// refusal as its cause. From this error on, the error is the cause,
/// and the refusal is not. An example is a directory with the files
/// of a different application, which a mount examines in the first
/// sync after Cicada gives the access.
///
/// The cause has the words [TARGET_UNUSABLE]: Core refuses nothing in
/// this condition.
fn tell_unrecoverable(
  ready: &crate::ready::Token,
  desc: &str,
  error: &anyhow::Error,
) {
  if error
    .downcast_ref::<crate::filesystem::Unrecoverable>()
    .is_some()
    && ready.refusal().is_some()
  {
    ready.refused(&format!("{desc}: {TARGET_UNUSABLE} | {error:#}"));
  }
}

/// The words in the refusal of a token for a target that the mount
/// cannot use ([tell_unrecoverable]). Core gives the access, and the
/// error is at the target: on the device, or in the cluster for a
/// Kubernetes object.
pub(crate) const TARGET_UNUSABLE: &str =
  "the mount cannot use its target";

/// Tells if the refusal `why` of a token is for a target that the
/// mount cannot use ([TARGET_UNUSABLE]). Core refuses nothing in that
/// condition. The first part of the refusal, before the first ` | `,
/// has these words at its end.
pub(crate) fn tells_unusable_target(why: &str) -> bool {
  why.split(" | ").next().is_some_and(|first| {
    first.ends_with(&format!(": {TARGET_UNUSABLE}"))
  })
}

/// Tells if a pass with the error `error` possibly wrote to the
/// target before it stopped. `changed` is TRUE if the pass recorded
/// a change. An error that is not the answer to a request is
/// possibly the error of a write. For example, a write that cannot
/// set the owner of its file stops after it wrote the contents. Some
/// errors of this type come before a write, for example a response
/// that Periphery cannot read. The clear after such an error finds
/// nothing to remove.
fn possibly_wrote(error: &anyhow::Error, changed: bool) -> bool {
  changed
    || error
      .downcast_ref::<cicada_client::reqwest::StatusCode>()
      .is_none()
}

/// How a sync pass went, as [run_sync_loop] acts on it.
#[derive(Debug)]
enum Pass {
  /// Synced. `changes` are the ones reported by this pass (its own
  /// and those failed passes left pending), `first` whether it was
  /// the mount's first successful sync. `notify` is the report to the
  /// change hooks, if there is one: [HookTrigger::Sync] for a change,
  /// [HookTrigger::Refill] for a refill.
  Synced {
    changes: SyncChanges,
    first: bool,
    notify: Option<HookTrigger>,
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
///
/// A first sync that is not a change for the hooks is a refill, if it
/// wrote contents to a target with no contents. The hooks then get
/// `refill` ([HookTrigger::Refill]). It is `None` for a target that
/// is not on the device: the shutdown does not clear it.
#[allow(clippy::too_many_arguments)]
fn after_pass(
  synced: &mut bool,
  answered: bool,
  pending: &mut SyncChanges,
  result: anyhow::Result<()>,
  transport: crate::options::Transport,
  shutting_down: bool,
  revoked: bool,
  refill: Option<Refill>,
) -> anyhow::Result<Pass> {
  if result.is_err() {
    // The pods that waited for a new object get their help in the
    // pass that made the object, or not at all (see
    // crate::kubernetes::Kubernetes::start_waiting_pods).
    pending.forget_made();
  }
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
      let notify = if shutting_down {
        None
      } else if changes.fires(first && !revoked) {
        Some(HookTrigger::Sync)
      } else if first && !revoked && changes.wrote_contents() {
        refill.map(HookTrigger::Refill)
      } else {
        None
      };
      Ok(Pass::Synced {
        changes,
        first,
        notify,
      })
    }
  }
}

/// Makes sure that Periphery can read the settings of the mount root:
/// `default_mount_root`, `default_mount_root_perm`,
/// `default_mount_root_user`, and `default_mount_root_group`.
/// Periphery calls this function when it starts, before it sets up
/// its device. An error stops the start: Periphery does not connect
/// to Cicada with a mount root that it cannot set up.
pub fn check_config() -> anyhow::Result<()> {
  let config = periphery_config();
  check_root_settings(
    &config.default_mount_root,
    &config.default_mount_root_perm,
    &config.default_mount_root_user,
    &config.default_mount_root_group,
  )
}

/// [check_config], with the values of the settings.
fn check_root_settings(
  root: &Path,
  perm: &str,
  user: &str,
  group: &str,
) -> anyhow::Result<()> {
  check_mount_root(root)?;
  parse_root_perm(perm)?;
  root_owner(user, group)?;
  Ok(())
}

/// Reads `default_mount_root_perm` (`configured`). The result is
/// `None` for an empty value: Periphery then uses its default mode.
fn parse_root_perm(configured: &str) -> anyhow::Result<Option<u32>> {
  match configured.trim() {
    "" => Ok(None),
    configured => {
      u32::from_str_radix(configured.trim_start_matches("0o"), 8)
        .map(Some)
        .with_context(|| {
          format!(
            "Invalid default_mount_root_perm {configured:?}, expected an octal mode like 0700"
          )
        })
    }
  }
}

/// Gets the owner of the mount root that `default_mount_root_user`
/// (`user`) and `default_mount_root_group` (`group`) give: a uid and
/// a gid, each `None` for an empty value. With no group, the group is
/// the primary group of the user.
fn root_owner(
  user: &str,
  group: &str,
) -> anyhow::Result<(Option<u32>, Option<u32>)> {
  let user = resolve_user(user)?;
  let gid = match group.trim() {
    "" => user.map(|(_, primary_gid)| primary_gid),
    group => Some(resolve_group(group)?),
  };
  Ok((user.map(|(uid, _)| uid), gid))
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

  let perm = match parse_root_perm(&config.default_mount_root_perm)? {
    None => RootPerm::Default { needs_traversal },
    Some(mode) => RootPerm::Explicit(mode),
  };
  let (uid, gid) = root_owner(
    &config.default_mount_root_user,
    &config.default_mount_root_group,
  )?;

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
/// mount needs it. A FUSE mount's `allow=` grants too. A tmpfs mount
/// has no `allow=` (its parser refuses the parameter), and it opens
/// nothing.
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

/// Sleeps for `duration`, in short steps. The function ends before
/// that time, with the result `true`, when `stop` gives `true`. This
/// occurs in the shutdown, or when the one mount must stop (refer to
/// [crate::ready::Token::stopped]).
///
/// With `connected`, the function also ends before that time, with
/// the result `false`, when the websocket link connects. `connected`
/// tells if the link is connected. A mount that could not start
/// without the link then tries again immediately. It does not wait
/// for the full time (up to [MAX_BACKOFF]). Give `connected` only
/// for a mount with the websocket transport: with http, the link
/// tells nothing about the error.
///
/// The function also ends before that time, with the result `false`,
/// when `retry` gives `true`. A task then gets a secret of the mount
/// at this time (refer to [crate::ready::Token::retry_now]).
fn sleep_unless_stopped(
  duration: Duration,
  stop: &dyn Fn() -> bool,
  retry: &dyn Fn() -> bool,
  connected: Option<&dyn Fn() -> bool>,
) -> bool {
  let deadline = Instant::now() + duration;
  // Only a false -> true transition cuts the wait short: the link
  // flag can still read connected for a moment after the
  // connection that just failed the mount went away, and
  // returning on that would skip the backoff entirely. A mount
  // with a request that Core cannot read waits with the link
  // connected for the full time.
  let mut was_connected =
    connected.is_some_and(|connected| connected());
  loop {
    if stop() {
      return true;
    }
    let now = Instant::now();
    if now >= deadline || retry() {
      return false;
    }
    if let Some(connected) = connected {
      let connected = connected();
      if connected && !was_connected {
        return false;
      }
      was_connected = connected;
    }
    std::thread::sleep(
      (deadline - now).min(Duration::from_millis(250)),
    );
  }
}

/// Whether a mount at `mountpoint` sits inside (or exactly at) the
/// mountpoint `other` of another mount, which would put its files
/// under that mount's control: a tmpfs filesystem and a secret
/// directory both prune everything in their directory. The check
/// is component-wise, and the mountpoint of an env file mount is
/// the file itself, so the default files of an environment and its
/// child (`<root>/app/.env` and `<root>/app/prod/.env`, each with
/// `kind=file`) do not nest, while a directory mount at `<root>/app`
/// (a filesystem named `app`, or the secret directory of the
/// environment `app`) does contain the child's file, and the
/// child's default directory `<root>/app/prod`.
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

/// Gets the cause for which Periphery does not start the mount at
/// `index` of `mounts`. The cause is the message for the log and for
/// the refused marker. The result is `None` for a mount that
/// Periphery can start.
///
/// Periphery does not start a mount in the mountpoint of a different
/// mount ([collide]). That mount is the one to move: the directory of
/// the other mount stays, also after a change of its spec. A
/// relative `local=` of a filesystem mount is in the directory with
/// the name of the filesystem. Because of this, the cause tells the
/// operator to give a `local=` that is not in the mountpoint. Of two
/// mounts with the same mountpoint, the first one of `mounts` stays.
/// The filesystem mounts are before the environment mounts in
/// `mounts`, each in the sequence of the configuration.
fn refusal(index: usize, mounts: &[Mount]) -> Option<String> {
  let mount = &mounts[index];
  let (_, other) =
    mounts.iter().enumerate().find(|(other_index, other)| {
      *other_index != index
        && collide(mount, other)
        && (mount.mountpoint() != other.mountpoint()
          || *other_index < index)
    })?;
  Some(format!(
    "Refusing to mount {} at {:?} | It is nested inside (or duplicates) the mountpoint {:?} of {} | give this mount a local= outside that mountpoint (a different secret= or configmap= for a Kubernetes object)",
    mount.label(),
    mount.mountpoint(),
    other.mountpoint(),
    other.label()
  ))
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
/// again.
///
/// The result is `true` if a new connection to Core can correct the
/// error. This is so when Periphery could not connect to Core. It is
/// also so when Core could not read a request of the mount
/// ([crate::api::not_understood]). A Core with a different version
/// comes with a new connection.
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
    // driver gives this cause for a secret of the mount (see
    // crate::ready::Token::failed).
    ready.failed(&unreachable);
    return true;
  }
  // Core cannot read a request of the mount: a new try gets the
  // same answer. Who waits for the mounts is told with the cause
  // (the refused marker), until the mount is up.
  let cannot_read = crate::api::not_understood(e);
  let failed = if cannot_read {
    format!("Failed to mount {label} | {CORE_CANNOT_READ} | {e:#}")
  } else {
    format!("Failed to mount {label} | {e:#}")
  };
  error!("{failed}");
  // A `remote=` path Core does not serve: who waits for the mounts
  // is told (the refused marker) until the mount is up, as waiting
  // brings neither the grant nor the path. A FUSE mount keeps
  // looking for it from here. The synced kinds tell it from their
  // sync loop, and wait there (see run_sync_loop).
  if not_served(e) || cannot_read {
    ready.refused(&failed);
  } else {
    ready.failed(&failed);
  }
  cannot_read
}

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A mount that stays up at least this long is considered healthy,
/// so the next failure starts back at INITIAL_BACKOFF.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(15);

/// Keeps one mount in operation until it must stop
/// ([crate::ready::Token::stopped]). `run` starts the mount one time,
/// and ends only after the mount stopped. `pending` has the changes
/// that `run` made and that no sync reported (refer to
/// [run_sync_loop]). If `run` stops with an error, the function waits
/// and then calls `run` again. The wait increases each time.
///
/// The result is `true` if the function gave up on the mount: `run`
/// stopped with an error that a new start cannot correct
/// ([crate::filesystem::Unrecoverable]). `give_up` then gets the
/// message.
pub(crate) fn keep_mounted(
  label: &str,
  transport: crate::options::Transport,
  ready: &crate::ready::Token,
  run: impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
  give_up: impl FnOnce(&str),
) -> bool {
  keep_mounted_with(
    label,
    transport,
    ready,
    run,
    give_up,
    &crate::ws::is_connected,
  )
}

/// [keep_mounted] with the function that tells if the websocket link
/// is connected (`connected`). A test gives a link of its own.
fn keep_mounted_with(
  label: &str,
  transport: crate::options::Transport,
  ready: &crate::ready::Token,
  mut run: impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
  give_up: impl FnOnce(&str),
  connected: &dyn Fn() -> bool,
) -> bool {
  let stop = || ready.stopped();
  let mut backoff = INITIAL_BACKOFF;
  // What failed attempts changed on disk, for the attempt that
  // syncs to report (see run_sync_loop).
  let mut pending = SyncChanges::default();
  loop {
    let mounted_at = Instant::now();

    // A mount that failed because Core was unreachable over the
    // websocket (before its first sync: afterwards the sync loop
    // rides out disconnections itself) is retried as soon as the
    // supervisor reconnects, not after the full backoff. The same
    // for a mount with a request that Core cannot read: a Core with
    // a different version comes with a new connection (see stopped).
    let mut wait_for_link = false;
    if let Err(e) = run(&mut pending) {
      if e
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
      {
        let giving_up = format!("Giving up on {label} | {e:#}");
        error!("{giving_up}");
        give_up(&giving_up);
        return true;
      }
      wait_for_link = stopped(ready, label, &e)
        && transport == crate::options::Transport::Ws;
    } else if !stop() {
      warn!("Mount of {label} has finished unexpectedly")
    }

    if stop() {
      return false;
    }

    // A mount that survived for a while *was* healthy, so its next
    // failure gets a fresh backoff instead of the escalated one.
    if mounted_at.elapsed() >= BACKOFF_RESET_AFTER {
      backoff = INITIAL_BACKOFF;
    }

    if wait_for_link {
      info!(
        "Remounting {label} at the next connection to Core (or in {}s)",
        backoff.as_secs()
      );
    } else {
      info!("Remounting {label} in {}s", backoff.as_secs());
    }
    if sleep_unless_stopped(
      backoff,
      &stop,
      &|| ready.take_retry(),
      wait_for_link.then_some(connected),
    ) {
      return false;
    }

    backoff = (backoff * 2).min(MAX_BACKOFF);
  }
}

/// The warning for a mount whose target is not in the mount root
/// (`root`) and has a directory on the way that a user other than
/// root and this Periphery can change
/// ([crate::filesystem::target::changeable_by_others]). `None` for
/// a target in the mount root (the walk to it refuses such a
/// directory, see [crate::filesystem::target]), for a mount with
/// nothing on the device (a Kubernetes object), and for a path with
/// no such directory.
///
/// Such a path is the operator's choice, so it is told and not
/// refused. The rule is in the documentation of
/// `default_mount_root`: an absolute `local=` must sit in
/// directories that only root or the Periphery user can change.
fn open_target_warning(mount: &Mount, root: &Path) -> Option<String> {
  let mountpoint = mount.mountpoint();
  if mount.object_kind().is_some() || mountpoint.starts_with(root) {
    return None;
  }
  let open =
    crate::filesystem::target::changeable_by_others(mountpoint);
  if open.is_empty() {
    return None;
  }
  let open = open
    .iter()
    .map(|(dir, cause)| format!("{dir:?} ({cause})"))
    .collect::<Vec<_>>()
    .join(", ");
  Some(format!(
    "{}: the target {mountpoint:?} is not in the mount root, and a user other than root and this Periphery can change {open} on the way to it | that user can make the target or a directory on the way first, or put a symbolic link there, and get what Periphery writes | an absolute local= outside the mount root must sit in directories that only root or the Periphery user can change: move the target below default_mount_root {root:?}, or into directories of root with no group / other write permission",
    mount.label()
  ))
}

pub async fn mounts() -> anyhow::Result<()> {
  // Each task resolves to the name of its mount if it gave up on it.
  let mut handles = FuturesUnordered::<
    tokio::task::JoinHandle<Option<String>>,
  >::new();

  let all_options =
    tokio::task::spawn_blocking(filesystem_mount_options).await?;
  let environment_options = environment_mount_options();

  let mounts = all_options
    .iter()
    .map(Mount::Filesystem)
    .chain(environment_options.iter().map(Mount::Environment))
    .collect::<Vec<_>>();

  // Replace the preliminary Hello declaration with the resolved
  // mounts (Core re-resolves the event subscriptions from it). The
  // declared mounts, which start later, are added to these (see
  // crate::declared::redeclare).
  CONFIGURED
    .set(
      all_options
        .iter()
        .map(FilesystemMountOptions::mount_info)
        .chain(
          environment_options
            .iter()
            .map(EnvironmentMountOptions::mount_info),
        )
        .collect(),
    )
    .ok();
  crate::declared::redeclare();

  if let Err(e) = tokio::task::spawn_blocking(move || {
    ensure_mount_root(all_options, environment_options)
  })
  .await?
  {
    // The clear of the mounts that did not start examines no mount
    // after this error (see clear_not_started).
    MOUNT_ROOT_FAILED
      .store(true, std::sync::atomic::Ordering::SeqCst);
    return Err(e);
  }

  // The hooks of the configuration are read before the count of the
  // ready marker, off the runtime: a hook spec can name a certificate
  // file to read. A hook spec that Periphery cannot read holds the
  // marker back, as a mount spec does: without the hook, a change
  // does not get to the application.
  tokio::task::spawn_blocking(crate::config::hook_options).await?;
  let refused_hooks = crate::config::refused_hook_specs();

  // Readiness counts the configured specs, not the parsed mounts:
  // a spec that failed to parse (or is refused below) means files a
  // consumer expects will never appear, so the ready marker must be
  // withheld.
  let configured_specs = crate::config::filesystem_specs().count()
    + crate::config::environment_specs().count();
  crate::ready::init(configured_specs + refused_hooks);

  // The secrets of a Swarm secret driver give their sources in
  // their labels. A mount of its configuration gives no secret, and
  // the markers of the driver do not follow it (see crate::ready):
  // told at each start, for who expects a secret from such a mount.
  if configured_specs > 0 && crate::swarm::is_driver() {
    warn!(
      "This Periphery is a Swarm secret driver, and its configuration has {configured_specs} mount spec(s) | these mounts give no secrets: a secret gives its source in its labels ({}, {}), and the label {} restarts its services | the health of the driver does not follow these mounts: the ready marker does not wait for them | remove them if nothing else reads their files",
      crate::declared::swarm::ENVIRONMENT_LABEL,
      crate::declared::swarm::FILESYSTEM_LABEL,
      crate::declared::swarm::RESTART_LABEL
    );
  }

  // Mounts refused below are counted with the ones that give up
  // while running. The process must report them the same way.
  // A spec that failed to parse (a misspelled filesystem name, a
  // bad option) starts the count: its files will never appear
  // either, and exiting 0 for it would keep `restart: on-failure`
  // from ever retrying. The parse step already logged which spec,
  // and told the refused marker (see crate::ready::spec_refused).
  let mut given_up = configured_specs.saturating_sub(mounts.len());
  // The mounts of the configuration that could not be set up, by
  // name: a Periphery with declared mounts names them when none of
  // its configuration is in operation (see not_in_operation).
  let mut failed = crate::config::unread_mount_specs();
  let mut accepted = Vec::new();
  for (i, mount) in mounts.iter().enumerate() {
    if let Some(refusing) = refusal(i, &mounts) {
      error!("{refusing}");
      // Nothing will ever appear at this mountpoint, so it counts
      // as a mount given up for good. The ready marker is dropped
      // (a consumer waiting on it must not be told it is ready,
      // and is told why by the refused marker) and the process
      // reports it when the others stop.
      let name =
        format!("{} at {:?}", mount.label(), mount.mountpoint());
      crate::ready::mount_given_up(&name, &refusing);
      failed.push(name);
      given_up += 1;
      continue;
    }
    accepted.push(*mount);
  }

  // Told at each start, off the runtime (it reads the metadata of
  // each directory on the way): a target that a different user can
  // get to first (see open_target_warning).
  let checked = accepted.clone();
  tokio::task::spawn_blocking(move || {
    for mount in &checked {
      if let Some(warning) = open_target_warning(
        mount,
        &periphery_config().default_mount_root,
      ) {
        warn!("{warning}");
      }
    }
  })
  .await?;

  // Before a declared mount can start (see crate::declared::ensure).
  tokio::task::spawn_blocking(crate::declared::prepare).await?;

  ACCEPTED.set(accepted.clone()).ok();

  // The change hooks learn which mounts exist (the refused ones
  // never sync) before any mount thread can report a change. Their
  // config was parsed above, before the count of the ready marker.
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
    handles.push(tokio::task::spawn_blocking(move || {
      keep_configured(
        mount,
        ready,
        |pending| mount.run(ready, pending),
        crate::ready::mount_given_up,
      )
    }));
  }

  // The mounts that Swarm secrets and Kubernetes objects declare
  // start from here (see crate::declared).
  crate::declared::start();

  // A single purpose periphery (such as the token reviewer a
  // TokenReview issuer names with `review_device`) has nothing to
  // mount: stay connected and serve Core's requests until shutdown,
  // instead of exiting with nothing to do. Only with no mount specs
  // at all — a spec that failed to parse exits as before, with the
  // ready marker withheld. Zero specs wrote the marker already, so
  // the container healthcheck passes. A hook spec that Periphery
  // cannot read holds the marker back here too (see
  // crate::config::refused_hook_specs): the configuration has an
  // error, and the refused marker tells it.
  if configured_specs == 0
    && crate::config::periphery_config().run_without_mounts
  {
    info!(
      "No mounts are configured | staying connected for Core requests (run_without_mounts)"
    );
    crate::device::SHUTDOWN.triggered().await;
    crate::declared::shutdown().await;
    info!("Shutdown requested, exiting");
    return Ok(());
  }

  // A Swarm secret driver, or a Periphery that finds Kubernetes
  // objects, gets its mounts from the secrets and the objects: it
  // operates with no mount in its configuration.
  if configured_specs == 0 && crate::declared::enabled() {
    info!(
      "No mounts are configured | the mounts come from what declares them ({})",
      crate::declared::sources()
    );
    crate::device::SHUTDOWN.triggered().await;
    crate::declared::shutdown().await;
    info!("Shutdown requested, exiting");
    return Ok(());
  }

  // Poll sync tasks for early exit
  while let Some(res) = handles.next().await {
    match res {
      Ok(Some(name)) => {
        failed.push(name);
        given_up += 1;
      }
      Ok(None) => {}
      Err(e) => error!("Task failure: {e:?}"),
    }
  }

  // A Swarm secret driver gives its secrets, and a Periphery with
  // `kubernetes_discover` keeps the objects that the workloads
  // declare, until the shutdown starts: the mounts of its
  // configuration do not end the process. The ready marker stays
  // withheld for a mount that failed (see crate::ready).
  if !configured_mounts_end_the_process(
    crate::swarm::is_driver(),
    crate::declared::kubernetes::enabled(),
  ) && !crate::should_shutdown()
  {
    warn!(
      "{}",
      not_in_operation(crate::swarm::is_driver(), given_up, &failed)
    );
    crate::device::SHUTDOWN.triggered().await;
  }

  // Each thread of a mount of the configuration ended. A mount that
  // ended with no cleanup of its own completed no sync, or its
  // thread stopped with a panic (one that gave up was cleared by its
  // thread, see keep_configured). With clear=true, its target must
  // not keep the secrets of a previous start, or what a pass wrote
  // before its error.
  if let Err(e) = tokio::task::spawn_blocking(clear_unfinished).await
  {
    error!(
      "Task failure in the clear of the mounts that ended with no cleanup: {e:?}"
    );
  }

  if crate::should_shutdown() {
    crate::declared::shutdown().await;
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

/// Keeps one mount of the configuration in operation in its thread
/// ([keep_mounted]). `run` starts the mount one time. The result is
/// the name of the mount if Periphery gave up on it. `given_up` gets
/// this name, and the message with the cause.
///
/// Periphery clears the target of such a mount immediately, with the
/// conditions of [clear_unfinished]. A pass possibly wrote secrets
/// before its error, and the other mounts can continue for as long as
/// Periphery operates. A declared mount does the same in its thread
/// ([crate::declared]).
fn keep_configured(
  mount: Mount,
  ready: &crate::ready::Token,
  mut run: impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
  given_up: impl FnOnce(&str, &str),
) -> Option<String> {
  let label = mount.label();
  let name = format!("{label} at {:?}", mount.mountpoint());
  // Told when the thread ends, also with a panic: a mount that
  // ended with no cleanup of its own is cleared before the process
  // stops (see clear_unfinished).
  let unfinished = Unfinished::of(mount.mountpoint());
  let gave_up = keep_mounted(
    &label,
    mount.transport(),
    ready,
    |pending| unfinished.run(|| run(pending)),
    |giving_up| given_up(&name, giving_up),
  );
  if gave_up {
    unfinished.clear(mount);
  }
  gave_up.then_some(name)
}

/// Tells if the mounts of the configuration end the process when
/// none of them is in operation (refer to [mounts]). A Periphery
/// with declared mounts continues until the shutdown: a Swarm secret
/// driver (`driver`) gives the secrets of the services, and a
/// Periphery with `kubernetes_discover` (`discovers`) keeps the
/// Secrets and ConfigMaps of the workloads. A mount of its
/// configuration that failed must not stop these (Max, 2026-11-28
/// for the driver, and 2026-12-02 for `kubernetes_discover`).
fn configured_mounts_end_the_process(
  driver: bool,
  discovers: bool,
) -> bool {
  !driver && !discovers
}

/// The warning of a Periphery with declared mounts when no mount of
/// its configuration is in operation (refer to [mounts]): how many
/// could not be set up, what continues, and the names of these
/// mounts (`failed`). The first two parts are the same for a Swarm
/// secret driver as before the names came, for who reads them.
fn not_in_operation(
  driver: bool,
  given_up: usize,
  failed: &[String],
) -> String {
  let continues = if driver {
    "the Swarm secret driver continues to give its secrets"
  } else {
    "Periphery continues to keep the Secrets and ConfigMaps that the workloads declare"
  };
  let mut warning = format!(
    "No mount of the configuration is in operation ({given_up} could not be set up) | {continues}"
  );
  if !failed.is_empty() {
    warning.push_str(&format!(
      " | the mounts that could not be set up: {}",
      failed.join(", ")
    ));
  }
  warning
}

/// TRUE if an error stopped the setup of the mount root in [mounts].
/// Periphery read the specs, and an error of the configuration or of
/// the file system stopped the start. Refer to [not_started_scope].
static MOUNT_ROOT_FAILED: std::sync::atomic::AtomicBool =
  std::sync::atomic::AtomicBool::new(false);

/// The mounts accepted at startup ([mounts]): the only ones that
/// run. Not the ones refused there, nested in (or duplicating)
/// another.
static ACCEPTED: OnceLock<Vec<Mount>> = OnceLock::new();

/// The declaration of the mounts of the configuration, as Core gets
/// it ([mounts]).
static CONFIGURED: OnceLock<Vec<cicada_client::api::ws::MountInfo>> =
  OnceLock::new();

/// Gets the declaration of the mounts of the configuration. The
/// result is `None` before the mounts start.
pub(crate) fn configured_mount_infos()
-> Option<Vec<cicada_client::api::ws::MountInfo>> {
  CONFIGURED.get().cloned()
}

/// Tells if the mounts of the configuration started. A declared
/// mount starts only after them.
pub(crate) fn started() -> bool {
  ACCEPTED.get().is_some()
}

/// Finds the mount of the configuration that writes the Kubernetes
/// object `kind` `namespace`/`name`. The result is the label of the
/// mount.
pub(crate) fn configured_object(
  kind: crate::kubernetes::ObjectKind,
  namespace: &str,
  name: &str,
) -> Option<String> {
  let target = |mount: &Mount| match mount {
    Mount::Filesystem(options) => options.kubernetes.as_ref(),
    Mount::Environment(options) => options.kubernetes.as_ref(),
  };
  ACCEPTED.get()?.iter().find_map(|mount| {
    let target = target(mount)?;
    (target.kind == kind
      && target.namespace == namespace
      && target.name == name)
      .then(|| mount.label())
  })
}

/// Finds the mount of the configuration with a mountpoint that
/// contains `mountpoint`, or that is in it. The result is the label
/// of the mount.
pub(crate) fn configured_at(mountpoint: &Path) -> Option<String> {
  ACCEPTED.get()?.iter().find_map(|mount| {
    (mount.object_kind().is_none()
      && (nests(mountpoint, mount.mountpoint())
        || nests(mount.mountpoint(), mountpoint)))
    .then(|| mount.label())
  })
}

/// The mountpoints whose mount set up its target, see
/// [target_set_up].
static SET_UP: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Records that the mount at `mountpoint` set up its target (its
/// ensure step succeeded): from here on the shutdown-budget
/// fallback ([clear_all]) may clear it. Never called for a mount
/// that refused its target (a foreign directory, a path through
/// someone else's directory) or gave up before reaching it. A
/// target that is not in the mount root has one more condition for
/// a clear (refer to [crate::filesystem::owned]).
///
/// The clear of a mount that ended with no cleanup has the same
/// condition ([clear_unfinished]). A tmpfs filesystem mount also
/// calls this function at its start, before an ensure step. It does
/// this only if a previous start made the target that is there
/// (`set_up_from_a_previous_start` in [crate::filesystem::tmpfs]).
pub fn target_set_up(mountpoint: &Path) {
  SET_UP
    .lock()
    .expect("set up mounts lock poisoned")
    .insert(mountpoint.to_path_buf());
}

/// Tells if the mount at `mountpoint` set up its target
/// ([target_set_up]).
#[cfg(test)]
pub(crate) fn is_set_up(mountpoint: &Path) -> bool {
  SET_UP
    .lock()
    .expect("set up mounts lock poisoned")
    .contains(mountpoint)
}

/// Best-effort clear of every mount configured to clear on
/// shutdown, for the one path that skips the mounts' own cleanup:
/// the shutdown budget running out (see main.rs). Leaving secrets
/// in a tmpfs that outlives this process is the worse outcome, so
/// the tiny risk of racing a mount thread still finishing its
/// final push is accepted here. The process exits immediately
/// after.
///
/// Of the mounts that run, only those that set up their target are
/// cleared (see [target_set_up]): one refused at startup never owned
/// what is at its mountpoint, which is exactly what its refusal
/// protected (a `kind=dir|local=/etc/nginx` would otherwise be
/// emptied here after all).
///
/// Periphery does not always clear a target that is not in the
/// mount root. The clear changes such a target only if it is the
/// target of its mount. This is so when a sync of this start wrote
/// it, or when the record of a previous start names it. Refer to
/// [crate::filesystem::owned].
///
/// The function also clears the mounts that did not start
/// ([clear_not_started]). It does not wait for a call of that clear
/// that operates at this time: such a call possibly does not
/// complete. It reads the mounts that started one time, for the two
/// clears.
#[instrument("ClearAllMounts")]
pub fn clear_all() {
  let accepted = ACCEPTED.get();
  if let Some(accepted) = accepted {
    clear_set_up(accepted);
  }
  crate::declared::clear_all();
  clear_not_started_once(false, accepted);
}

/// The mountpoints of the mounts of the configuration that ended
/// with no cleanup of their own ([Unfinished]).
static UNFINISHED: Mutex<BTreeSet<PathBuf>> =
  Mutex::new(BTreeSet::new());

/// The record that the thread of a mount ended with no cleanup of
/// the mount. When the value is dropped, the mountpoint of such a
/// mount goes into [UNFINISHED].
///
/// A run of a mount with no error ends with the cleanup of the mount.
/// The mount then clears its files, or it keeps them with
/// `clear=false`. A run with an error has no cleanup. Such a mount
/// completed no sync, or it gave up ([keep_mounted]). A thread that
/// stops with a panic in a run has no cleanup too.
///
/// The thread of a mount that gave up clears the mount
/// ([Unfinished::clear]). The mountpoint of that mount does not go
/// into [UNFINISHED].
struct Unfinished {
  mountpoint: &'static Path,
  /// TRUE while the last run of the mount has no cleanup.
  open: std::cell::Cell<bool>,
}

impl Unfinished {
  /// Makes the record for the mount at `mountpoint`. A mount with
  /// no run that ended has no cleanup.
  fn of(mountpoint: &'static Path) -> Unfinished {
    Unfinished {
      mountpoint,
      open: std::cell::Cell::new(true),
    }
  }

  /// Does one run of the mount (`run`), and gives its result. The
  /// mount has no cleanup while the run operates. A run with no
  /// error ended with the cleanup of the mount.
  fn run(
    &self,
    run: impl FnOnce() -> anyhow::Result<()>,
  ) -> anyhow::Result<()> {
    self.open.set(true);
    let result = run();
    self.open.set(result.is_err());
    result
  }

  /// Clears `mount`, the mount of this record, with the conditions of
  /// [clear_unfinished]. This is the cleanup of the mount.
  fn clear(&self, mount: Mount) {
    let mountpoint = self.mountpoint.to_path_buf();
    clear_unfinished_of(&[mount], &BTreeSet::from([mountpoint]));
    self.open.set(false);
  }
}

impl Drop for Unfinished {
  fn drop(&mut self) {
    if self.open.get() {
      UNFINISHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(self.mountpoint.to_path_buf());
    }
  }
}

/// Clears the mounts of the configuration that ended with no cleanup
/// of their own ([Unfinished]). The function [mounts] calls it when
/// each thread of a mount ended, before the process stops.
///
/// The target of such a mount can have the secrets of a previous
/// start, and the contents that a pass wrote before its error. A
/// mount with `clear=false` keeps them. The conditions are the same
/// as for [clear_all]. The mount set up its target
/// ([target_set_up]). A target that is not in the mount root is the
/// target of its mount ([crate::filesystem::owned]).
#[instrument("ClearUnfinishedMounts")]
fn clear_unfinished() {
  let unfinished = std::mem::take(
    &mut *UNFINISHED.lock().unwrap_or_else(|e| e.into_inner()),
  );
  if let Some(accepted) = ACCEPTED.get() {
    clear_unfinished_of(accepted, &unfinished);
  }
}

/// [clear_unfinished] of `mounts`, for the mountpoints `unfinished`.
fn clear_unfinished_of(
  mounts: &[Mount],
  unfinished: &BTreeSet<PathBuf>,
) {
  let set_up =
    SET_UP.lock().expect("set up mounts lock poisoned").clone();
  for mount in mounts {
    if unfinished.contains(mount.mountpoint())
      && mount.clear_on_shutdown()
      && set_up.contains(mount.mountpoint())
    {
      info!(
        "{} ended with no cleanup of its own | the clear of its target {:?} follows",
        mount.label(),
        mount.mountpoint()
      );
      mount.clear();
    }
  }
}

/// Clears the targets of the mounts of the configuration that did not
/// start in this run of Periphery. A previous start possibly left the
/// secrets of such a mount in its target. That start stopped with no
/// clean shutdown, or the mount had `clear=false` at that time.
///
/// A mount does not start in these conditions:
///
/// - Periphery stops before it starts the mounts. For example, it did
///   not connect to Cicada.
/// - Cicada does not list the filesystem of a filesystem mount spec.
///
/// For the first condition, Periphery must have a device that it set
/// up ([crate::device::try_device]). This is so when Periphery did not
/// connect to Cicada. A start does not clear a target when it stops
/// because of an error. Such an error comes from
/// [crate::device::init], from an earlier check, or from the setup of
/// the mount root. This is also so when a different Periphery of the
/// node has the name of the Swarm secret driver. Refer to
/// [not_started_scope].
///
/// Without the list from Cicada, Periphery reads the first part of a
/// filesystem spec as the name of the filesystem
/// ([FilesystemMountOptions::parse_unlisted]). For a spec that gives
/// the id of the filesystem and no absolute `local=`, the clear does
/// not find the target.
///
/// The function clears a mount only with `clear=true`, and only if a
/// previous start made its target ([Mount::left_by_a_previous_start]).
/// It does not clear a mount that a start does not start
/// ([refusal]). Such a mount is in the mountpoint of a different
/// mount, or it is the second mount of a mountpoint. It also does not
/// clear a mount that collides with a mount that started ([collide]).
/// When the function examines each spec, it also removes what the
/// declared mounts of a previous run left ([crate::declared::prepare]).
///
/// The function does its work one time. A second call waits until
/// the first call is complete, and then does nothing.
pub fn clear_not_started() {
  clear_not_started_once(true, ACCEPTED.get());
}

/// What [clear_not_started] examines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotStarted {
  /// No mount.
  Nothing,
  /// The filesystem specs with a filesystem that Cicada did not list.
  /// Periphery started the mounts.
  Unlisted,
  /// Each spec of the configuration. No mount started.
  All,
}

/// Gets what [clear_not_started] examines. The inputs:
///
/// - `started`: Periphery started the mounts.
/// - `root_failed`: an error stopped the setup of the mount root
///   ([MOUNT_ROOT_FAILED]).
/// - `device`: Periphery set up its device.
///
/// An error of the configuration stops a start before the device
/// ([check_config], [crate::device::init]). The setup of the mount
/// root finds a different error of the configuration, after Periphery
/// read the specs. In these conditions, the clear does not examine a
/// mount.
fn not_started_scope(
  started: bool,
  root_failed: bool,
  device: bool,
) -> NotStarted {
  if started {
    NotStarted::Unlisted
  } else if root_failed || !device {
    NotStarted::Nothing
  } else {
    NotStarted::All
  }
}

/// [clear_not_started], with the mounts that started (`accepted`).
/// With `wait` set to `false`, the function does nothing while a
/// different call operates.
#[instrument("ClearMountsNotStarted", skip_all)]
fn clear_not_started_once(wait: bool, accepted: Option<&Vec<Mount>>) {
  static DONE: Mutex<bool> = Mutex::new(false);
  let mut done = if wait {
    DONE.lock().unwrap_or_else(|e| e.into_inner())
  } else {
    match DONE.try_lock() {
      Ok(done) => done,
      Err(TryLockError::Poisoned(e)) => e.into_inner(),
      Err(TryLockError::WouldBlock) => return,
    }
  };
  if *done {
    return;
  }
  *done = true;
  let scope = not_started_scope(
    accepted.is_some(),
    MOUNT_ROOT_FAILED.load(std::sync::atomic::Ordering::SeqCst),
    crate::device::try_device().is_some(),
  );
  let unlisted = crate::config::unlisted_filesystem_specs();
  if scope == NotStarted::All {
    // No declared mount started.
    crate::declared::prepare();
  }
  let candidates = not_started(
    scope,
    unlisted.unwrap_or_default(),
    crate::config::filesystem_specs(),
    crate::config::environment_specs(),
  );
  clear_not_started_of(
    &candidates,
    accepted.map(Vec::as_slice).unwrap_or_default(),
  );
}

/// Gets the mounts that [clear_not_started] examines (`scope`), in the
/// sequence of a start ([mounts]): the filesystem mounts, then the
/// environment mounts. Periphery reads the specs again, and writes no
/// log line and no marker for them. A spec that it cannot read gives
/// no mount.
///
/// The inputs:
///
/// - `unlisted`: the filesystem specs with a filesystem that Cicada
///   did not list.
/// - `filesystem_specs` and `environment_specs`: the specs of the
///   configuration.
fn not_started(
  scope: NotStarted,
  unlisted: &[&str],
  filesystem_specs: impl Iterator<Item = &'static str>,
  environment_specs: impl Iterator<Item = &'static str>,
) -> Vec<Mount> {
  fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
  }
  let as_unlisted = |spec: &str| {
    FilesystemMountOptions::parse_unlisted(spec)
      .ok()
      .map(|options| Mount::Filesystem(leak(options)))
  };
  match scope {
    NotStarted::Nothing => Vec::new(),
    NotStarted::Unlisted => unlisted
      .iter()
      .filter_map(|spec| as_unlisted(spec))
      .collect(),
    NotStarted::All => filesystem_specs
      .filter_map(as_unlisted)
      .chain(environment_specs.filter_map(|spec| {
        EnvironmentMountOptions::parse(spec)
          .ok()
          .map(|options| Mount::Environment(leak(options)))
      }))
      .collect(),
  }
}

/// [clear_not_started] of the mounts `mounts`, with the mounts that
/// started (`accepted`). The result has the mountpoints of the mounts
/// that the function cleared.
fn clear_not_started_of(
  mounts: &[Mount],
  accepted: &[Mount],
) -> Vec<&'static Path> {
  let mut cleared = Vec::new();
  for (index, mount) in mounts.iter().enumerate() {
    // The rule of a start: a mount in the mountpoint of a different
    // mount does not start, and the second mount of a mountpoint does
    // not start.
    if refusal(index, mounts).is_some()
      || accepted
        .iter()
        .any(|other| collide(mount, other) || collide(other, mount))
    {
      continue;
    }
    if !mount.clear_on_shutdown() || !mount.left_by_a_previous_start()
    {
      continue;
    }
    info!(
      "{} did not start in this run | the clear of what a previous start left at {:?} follows",
      mount.label(),
      mount.mountpoint()
    );
    mount.clear();
    cleared.push(mount.mountpoint());
  }
  cleared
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

#[cfg(test)]
pub(crate) mod tests {
  use super::*;

  use crate::{filesystem::safe::WriteOutcome, options::Transport};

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
    hook_runs_at(
      ready,
      &MountRef::filesystem(&options),
      options.clear_on_shutdown,
      passes,
      revocation,
    )
  }

  /// [hook_runs_of] for the mount `mount`: a test gives a different
  /// type of mount. `clear_on_shutdown` is `true` for a mount with
  /// `clear=true` ([SyncLabel::clear_on_shutdown]). A refill
  /// ([HookTrigger::Refill]) is not a hook run here: only a
  /// `container=` hook runs for it. [hook_notices_at] gives it.
  pub(crate) fn hook_runs_at<'a>(
    ready: &crate::ready::Token,
    mount: &MountRef,
    clear_on_shutdown: bool,
    passes: Vec<ScriptedPass<'a>>,
    revocation: Revocation<
      impl FnMut() -> anyhow::Result<()>,
      impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
      impl FnMut() -> anyhow::Result<()>,
    >,
  ) -> anyhow::Result<usize> {
    let notices = hook_notices_at(
      ready,
      mount,
      clear_on_shutdown,
      passes,
      revocation,
    )?;
    Ok(
      notices
        .iter()
        .filter(|trigger| !matches!(trigger, HookTrigger::Refill(_)))
        .count(),
    )
  }

  /// [hook_runs_at], with each report to the change hooks, in
  /// sequence.
  pub(crate) fn hook_notices_at<'a>(
    ready: &crate::ready::Token,
    mount: &MountRef,
    clear_on_shutdown: bool,
    passes: Vec<ScriptedPass<'a>>,
    revocation: Revocation<
      impl FnMut() -> anyhow::Result<()>,
      impl FnMut(&mut SyncChanges) -> anyhow::Result<()>,
      impl FnMut() -> anyhow::Result<()>,
    >,
  ) -> anyhow::Result<Vec<HookTrigger>> {
    let trigger = crate::ws::register_trigger(None, false);
    let total = passes.len();
    let mut passes = passes.into_iter();
    let ran = std::cell::Cell::new(0);
    let notices = std::cell::RefCell::new(Vec::new());
    sync_loop(
      SyncLabel {
        desc: "[TEST] scripted",
        kind: "test",
        name: "scripted",
        mount,
        clear_on_shutdown,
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
      |trigger| notices.borrow_mut().push(trigger),
      || ran.get() >= total,
    )?;
    Ok(notices.into_inner())
  }

  /// Core's 403 for what a mount delivers, which the scripted
  /// probes answer too.
  pub(crate) fn not_granted() -> anyhow::Error {
    crate::api::tests::core_answer(
      cicada_client::reqwest::StatusCode::FORBIDDEN,
      "Permission denied: this needs the 'secret:read' capability",
    )
  }

  /// After a refusal of Cicada, the refused marker gets the cause of
  /// a pass with an error that a new try does not correct. The loop
  /// tells it, for each kind of mount. Before a refusal,
  /// [keep_mounted] tells that error, and the marker of the token
  /// does not change. An error that a new try can correct does not
  /// change it.
  #[test]
  fn an_error_that_no_try_corrects_replaces_the_refusal_of_cicada() {
    let unrecoverable = || {
      anyhow::anyhow!("holds \"default.conf\"")
        .context(crate::filesystem::Unrecoverable)
    };
    let desc = "[ENV] Secret directory app/prod";

    // No refusal before: the token does not change.
    let token = crate::ready::Token::unreported("fresh");
    tell_unrecoverable(token, desc, &unrecoverable());
    assert_eq!(token.refusal(), None);

    // After a refusal of Cicada: the error is the cause.
    let token = crate::ready::Token::unreported("refused");
    token.refused("Core refuses what the mount delivers");
    tell_unrecoverable(token, desc, &anyhow::anyhow!("timeout"));
    assert_eq!(
      token.refusal().as_deref(),
      Some("Core refuses what the mount delivers")
    );
    tell_unrecoverable(token, desc, &unrecoverable());
    let cause = token.refusal().unwrap();
    assert!(
      cause.starts_with("[ENV] Secret directory app/prod: ")
        && cause.contains("holds \"default.conf\""),
      "{cause}"
    );
    // The words tell that Core refuses nothing: the error is on the
    // device. A refusal of Core does not have them.
    assert!(tells_unusable_target(&cause), "{cause}");
    assert!(!tells_unusable_target(
      "[ENV] Secret directory app/prod: Core refuses what the mount delivers (not granted, or gone) | 403"
    ));
    // The words count only at the end of the first part, which
    // Periphery makes: an answer of Core can have each text.
    assert!(!tells_unusable_target(&format!(
      "[ENV] Secret directory app/prod: Core refuses what the mount delivers (not granted, or gone) | 404: {TARGET_UNUSABLE}"
    )));
    assert!(!tells_unusable_target(&format!(
      "[ENV] Secret directory {TARGET_UNUSABLE}: Core refuses what the mount delivers (not granted, or gone) | 403"
    )));

    // In the loop: Cicada rejects the mount from its start, and
    // gives the access afterwards. The first sync then stops with
    // the error, and the loop tries again.
    let ready = crate::ready::Token::unreported("late");
    hook_runs_of(
      ready,
      vec![
        Box::new(|_| Err(not_granted())),
        Box::new(|_| {
          let why = ready.refusal().expect("told of the refusal");
          assert!(!why.contains("default.conf"), "{why}");
          Err(unrecoverable())
        }),
        Box::new(|_| {
          let why = ready.refusal().expect("told of the error");
          assert!(
            why.starts_with("[TEST] scripted: ")
              && why.contains("holds \"default.conf\""),
            "{why}"
          );
          Err(unrecoverable())
        }),
      ],
      Revocation {
        probe: || Err(not_granted()),
        clear: |_: &mut SyncChanges| Ok(()),
        cleared: false,
        forget: || Ok(()),
      },
    )
    .unwrap();
  }

  /// A refusal clears the target one time. After a pass that
  /// possibly wrote to the target and then stopped with an error, a
  /// new refusal clears the target again. Such a pass recorded a
  /// change, or its error is not the answer to a request. An answer
  /// of Core with an error comes before a write: the target stays as
  /// the clear left it.
  #[test]
  fn a_refusal_after_a_pass_that_possibly_wrote_clears_again() {
    use cicada_client::reqwest::StatusCode;
    let failed = || {
      crate::api::tests::core_answer(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Request failed",
      )
    };
    let refused = || -> ScriptedPass<'static> {
      Box::new(|_| Err(not_granted()))
    };
    // The clears of a mount: Core rejects the first pass, and the
    // passes of `rest` come after it.
    let clears_of = |rest: Vec<ScriptedPass<'_>>| {
      let clears = std::cell::Cell::new(0);
      let mut passes: Vec<ScriptedPass<'_>> = vec![refused()];
      passes.extend(rest);
      hook_runs(
        passes,
        Revocation {
          probe: || Err(not_granted()),
          clear: |_: &mut SyncChanges| {
            clears.set(clears.get() + 1);
            Ok(())
          },
          cleared: false,
          forget: || Ok(()),
        },
      )
      .unwrap();
      clears.get()
    };

    // One more refusal: the target stays cleared.
    assert_eq!(clears_of(vec![refused(), refused()]), 1);
    // An answer of Core with an error.
    assert_eq!(
      clears_of(vec![Box::new(|_| Err(failed())), refused()]),
      1
    );
    // An error on the device: the owner of a file cannot be set,
    // and the file has the contents.
    assert_eq!(
      clears_of(vec![
        Box::new(|_| Err(anyhow::anyhow!(
          "Failed to set owner / mode of \".env\""
        ))),
        refused()
      ]),
      2
    );
    // An answer of Core with an error, after a write.
    assert_eq!(
      clears_of(vec![
        Box::new(|changes| {
          refill(changes)?;
          Err(failed())
        }),
        refused()
      ]),
      2
    );
    // The change of that pass stays with the loop until a pass
    // syncs. A subsequent pass with an answer of Core and no write
    // does not count it again.
    assert_eq!(
      clears_of(vec![
        Box::new(|changes| {
          refill(changes)?;
          Err(failed())
        }),
        refused(),
        Box::new(|_| Err(failed())),
        refused()
      ]),
      2
    );
    assert!(possibly_wrote(&anyhow::anyhow!("local"), false));
    assert!(possibly_wrote(&failed(), true));
    assert!(!possibly_wrote(&failed(), false));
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

  /// The first sync of a target with no contents tells the hooks of
  /// the refill, one time. The time starts at the record of the clear
  /// before the start, and stops at the end of the sync. The first
  /// sync removes the record. Without a record, the time has no
  /// start. A subsequent change is a change for each hook.
  #[test]
  fn the_refill_starts_at_the_record_of_the_clear() {
    let dir = crate::tests::util::TestDir::new("refill-record");
    let options =
      crate::tests::util::filesystem_options(dir.join("app"));
    let mount = MountRef::filesystem(&options);
    let record = dir.join(".app.cicada-cleared");
    let filled = |changes: &mut SyncChanges| {
      changes.record(Path::new("A"), WriteOutcome::Created, 3);
      Ok(())
    };
    let changed = |changes: &mut SyncChanges| {
      changes.record(
        Path::new("A"),
        WriteOutcome::Replaced {
          previous_empty: false,
        },
        4,
      );
      Ok(())
    };
    let revocation = || Revocation {
      probe: || Ok(()),
      clear: |_: &mut SyncChanges| Ok(()),
      cleared: false,
      forget: || Ok(()),
    };
    for recorded in [true, false] {
      if recorded {
        std::fs::write(&record, "2027-01-15T08:00:00.5Z\n").unwrap();
      }
      let before = SystemTime::now();
      let notices = hook_notices_at(
        crate::ready::Token::reported("scripted"),
        &mount,
        true,
        vec![
          Box::new(filled),
          Box::new(|_| Ok(())),
          Box::new(changed),
        ],
        revocation(),
      )
      .unwrap();
      let [HookTrigger::Refill(refill), HookTrigger::Sync] =
        notices[..]
      else {
        panic!("{notices:?}");
      };
      let since = recorded.then(|| {
        SystemTime::UNIX_EPOCH
          + Duration::from_millis(1_800_000_000_500)
      });
      assert_eq!(refill.since, since);
      assert!(
        before <= refill.until && refill.until <= SystemTime::now()
      );
      assert!(!record.exists(), "the first sync removes the record");
    }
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
  ///
  /// The fill is a refill ([HookTrigger::Refill]), which this test
  /// does not count. A refill restarts only a container that started
  /// while the mount had no contents. A container that the deploy
  /// made and did not start does not run, and the refill does not
  /// start it.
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

  /// The environments of an environment mount do not have a
  /// secret that `keys=` names. This is a revocation, as for a
  /// `remote=` path that is not in its filesystem. The mount clears
  /// its target one time, and the hooks run. The token of the mount
  /// gets the cause. The mount fills the target again when the
  /// secret is there. Core gave the full list of the secrets for the
  /// error: the loop sends no second request to Core.
  #[test]
  fn a_secret_that_keys_names_and_cicada_does_not_have_clears_the_mount()
   {
    use std::cell::Cell;
    let missing = || {
      anyhow::Error::new(crate::environment::MissingSecrets::new(
        "app/prod",
        &["DB_USER".to_string()],
      ))
    };
    assert!(!crate::api::refused(&missing()));
    let (probes, clears) = (Cell::new(0), Cell::new(0));
    let revocation = || Revocation {
      probe: || {
        probes.set(probes.get() + 1);
        Ok(())
      },
      clear: |changes: &mut SyncChanges| {
        clears.set(clears.get() + 1);
        changes.remove_entry(Path::new(""), true);
        Ok(())
      },
      cleared: false,
      forget: || Ok(()),
    };

    let runs = hook_runs(
      vec![
        // The first sync of a new target: no hook.
        Box::new(refill),
        Box::new(|_| Err(missing())),
        Box::new(|_| Err(missing())),
        Box::new(refill),
      ],
      revocation(),
    )
    .unwrap();
    assert_eq!(runs, 2, "the clear and the refill");
    assert_eq!(clears.get(), 1, "one clear for the two passes");
    assert_eq!(probes.get(), 0, "no second request to Core");

    // Who waits for the mounts gets the cause, with the name.
    let token = crate::ready::Token::reported("keys");
    hook_runs_of(
      token,
      vec![Box::new(refill), Box::new(|_| Err(missing()))],
      revocation(),
    )
    .unwrap();
    let why = token.refusal().expect("the mount has a refusal");
    assert!(
      why.contains(
        "the environments app/prod have no secret \"DB_USER\""
      ),
      "{why}"
    );
    // Core refuses nothing here: the words do not tell that it does.
    assert!(
      why.starts_with(
        "[TEST] scripted: a secret that keys= names is missing | "
      ),
      "{why}"
    );
    assert_eq!(
      refusal_words(&not_granted()).0,
      "Core refuses what the mount delivers (not granted, or gone)"
    );
    assert_eq!(clears.get(), 2);
    assert_eq!(probes.get(), 0);
    // The refusal of the token tells the missing secret. A refusal
    // of Core does not, also with the same words in its answer.
    assert!(tells_missing_secret(&why));
    assert!(!tells_missing_secret(&format!(
      "[ENV] Environment file app: {} | 404 | {MISSING_SECRET}",
      CORE_REFUSES.0
    )));
    assert!(!tells_missing_secret(MISSING_SECRET));

    // A different error is not a revocation without the answer of
    // Core.
    let mut revoked = false;
    assert!(matches!(
      super::revocation(
        &anyhow::anyhow!("boom"),
        &mut revoked,
        || Ok(()),
        |_: &mut SyncChanges| Ok(()),
      ),
      Revoked::No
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
  /// rejects the mount. If Core cannot read a request of the mount,
  /// the token has the cause as a refusal: a new try gets the same
  /// answer.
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
    assert!(!tells_cannot_read(&why));

    // Core cannot read a request of the mount. The mount tries again
    // when the link connects: a Core with a different version comes
    // with a new connection.
    use cicada_client::reqwest::StatusCode;
    let unread = token();
    assert!(stopped(
      unread,
      label,
      &crate::api::tests::core_answer(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Unknown request type \"FindNodeMetadataWithPath\""
      )
    ));
    assert_eq!(unread.failure(), None);
    let why = unread.refusal().expect("Core cannot read the request");
    assert!(
      why.starts_with(&format!(
        "Failed to mount filesystem billing | {CORE_CANNOT_READ} | "
      )) && why.contains("FindNodeMetadataWithPath"),
      "{why}"
    );
    assert!(tells_cannot_read(&why));
    // The 422 of a proxy tells nothing of Core.
    let proxy = token();
    assert!(!stopped(
      proxy,
      label,
      &cicada_client::answer_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        b"unprocessable"
      )
    ));
    assert_eq!(proxy.refusal(), None);
    assert!(proxy.failure().is_some());
  }

  /// A mount that could not start waits before its next start. With
  /// the websocket transport, the wait ends when the link connects
  /// again, if a new connection can correct the error. A mount with
  /// a request that Core cannot read has the link connected during
  /// its full wait. The wait does not end before its time then.
  #[test]
  fn a_mount_waits_for_its_time_or_for_a_new_connection() {
    use cicada_client::reqwest::StatusCode;
    use std::cell::Cell;
    let never = || false;
    let always = || true;
    // The wait itself. The link stays connected: the full time.
    let started = Instant::now();
    assert!(!sleep_unless_stopped(
      Duration::from_millis(300),
      &never,
      &never,
      Some(&always),
    ));
    assert!(started.elapsed() >= Duration::from_millis(300));
    // The link drops and connects again: the wait ends then.
    let polls = Cell::new(0);
    let reconnects = || {
      polls.set(polls.get() + 1);
      polls.get() != 2
    };
    let started = Instant::now();
    assert!(!sleep_unless_stopped(
      Duration::from_secs(30),
      &never,
      &never,
      Some(&reconnects),
    ));
    assert!(started.elapsed() < Duration::from_secs(10));
    // A mount that must stop ends the wait.
    assert!(sleep_unless_stopped(
      Duration::from_secs(30),
      &always,
      &never,
      None,
    ));

    // The time between the first start of a mount and its second
    // start. The first start stops with `error`.
    let second_start_after =
      |transport: Transport,
       error: fn() -> anyhow::Error,
       connected: &dyn Fn() -> bool| {
        let token = crate::ready::Token::unreported("billing");
        let first = Cell::new(None::<Instant>);
        let between = Cell::new(None::<Duration>);
        let gave_up = keep_mounted_with(
          "filesystem billing",
          transport,
          token,
          |_| match first.get() {
            None => {
              first.set(Some(Instant::now()));
              Err(error())
            }
            Some(first) => {
              between.set(Some(first.elapsed()));
              token.stop();
              Ok(())
            }
          },
          |_| {},
          connected,
        );
        assert!(!gave_up);
        between.get().expect("the mount started two times")
      };
    let cannot_read = || {
      crate::api::tests::core_answer(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Unknown request type \"FindNodeMetadataWithPath\"",
      )
    };
    let other = || anyhow::anyhow!("409 Conflict");
    // Core cannot read a request, and the link stays connected: the
    // mount waits for its time (INITIAL_BACKOFF).
    assert!(
      second_start_after(Transport::Ws, cannot_read, &always)
        >= INITIAL_BACKOFF
    );
    // The link connects again (a Core with a different version): the
    // mount starts again then.
    let polls = Cell::new(0);
    let reconnects = || {
      polls.set(polls.get() + 1);
      polls.get() != 2
    };
    assert!(
      second_start_after(Transport::Ws, cannot_read, &reconnects)
        < INITIAL_BACKOFF
    );
    // A new connection does not correct a different error, and it
    // tells nothing to a mount with the http transport.
    for (transport, error) in [
      (Transport::Ws, other as fn() -> anyhow::Error),
      (Transport::Http, cannot_read),
    ] {
      let polls = Cell::new(0);
      let reconnects = || {
        polls.set(polls.get() + 1);
        polls.get() != 2
      };
      assert!(
        second_start_after(transport, error, &reconnects)
          >= INITIAL_BACKOFF,
        "{transport:?}"
      );
    }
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
      device_refill(),
    )
    .unwrap()
  }

  /// The refill that the passes of these tests give: a target on the
  /// device, with no record of a clear.
  fn device_refill() -> Option<Refill> {
    Some(Refill {
      since: None,
      until: SystemTime::UNIX_EPOCH
        + Duration::from_secs(1_800_000_000),
    })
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
      device_refill(),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "boom");
    assert!(!synced);
    assert_eq!(pending.written, 1);

    // The first success filled a fresh target: not a change the
    // applications missed, but a refill. Only the containers that
    // started while the target was empty missed it.
    created(&mut pending, "b");
    let Pass::Synced {
      changes,
      first: true,
      notify: Some(HookTrigger::Refill(told)),
    } = pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false)
    else {
      panic!("the first sync of a fresh target was not a refill");
    };
    assert_eq!(Some(told), device_refill());
    assert_eq!(changes.written, 2);
    assert!(synced);
    assert_eq!(pending, SyncChanges::default());

    // A pass that made its target and did not complete: the changes
    // stay for the next pass, without the record of the made target.
    created(&mut pending, "c");
    pending.made_target();
    assert!(matches!(
      pass(
        &mut synced,
        &mut pending,
        Err(anyhow::anyhow!("boom")),
        Transport::Ws,
        false
      ),
      Pass::Failed { .. }
    ));
    assert_eq!(pending.written, 1);
    assert!(!pending.made());
    pending.made_target();
    let Pass::Synced { changes, .. } =
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false)
    else {
      panic!("expected a synced pass");
    };
    assert!(changes.made());
    assert!(!pending.made());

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
        notify: Some(HookTrigger::Sync),
        ..
      }
    ));
    assert!(matches!(
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false),
      Pass::Synced { notify: None, .. }
    ));
    // A subsequent pass into an empty file is a change, and not a
    // refill.
    pending.record(
      Path::new("d"),
      WriteOutcome::Replaced {
        previous_empty: true,
      },
      1,
    );
    assert!(matches!(
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, false),
      Pass::Synced {
        notify: Some(HookTrigger::Sync),
        ..
      }
    ));

    // Never while shutting down.
    created(&mut pending, "c");
    assert!(matches!(
      pass(&mut synced, &mut pending, Ok(()), Transport::Ws, true),
      Pass::Synced { notify: None, .. }
    ));
  }

  /// A first sync is a refill only if it wrote contents to a target
  /// on the device that had none. A pass that wrote only empty files
  /// changed nothing that an application reads. A target that is not
  /// on the device (a Kubernetes object) has no refill: the shutdown
  /// does not clear it. A first sync while Periphery stops tells
  /// nothing. A revocation clear before the start makes the refill a
  /// change for each hook.
  #[test]
  fn a_refill_is_a_first_sync_that_wrote_contents() {
    let first_sync = |pending: &mut SyncChanges,
                      refill: Option<Refill>,
                      shutting_down: bool,
                      revoked: bool| {
      let Pass::Synced {
        first: true,
        notify,
        ..
      } = after_pass(
        &mut false,
        false,
        pending,
        Ok(()),
        Transport::Ws,
        shutting_down,
        revoked,
        refill,
      )
      .unwrap()
      else {
        panic!("expected a first sync");
      };
      notify
    };
    let mut empty = SyncChanges::default();
    empty.record(Path::new("a"), WriteOutcome::Created, 0);
    assert_eq!(
      first_sync(&mut empty, device_refill(), false, false),
      None
    );

    let full = || {
      let mut full = SyncChanges::default();
      full.record(
        Path::new("a"),
        WriteOutcome::Replaced {
          previous_empty: true,
        },
        3,
      );
      full
    };
    assert_eq!(
      first_sync(&mut full(), device_refill(), false, false),
      device_refill().map(HookTrigger::Refill)
    );
    assert_eq!(first_sync(&mut full(), None, false, false), None);
    assert_eq!(
      first_sync(&mut full(), device_refill(), true, false),
      None
    );
    assert_eq!(
      first_sync(&mut full(), device_refill(), false, true),
      Some(HookTrigger::Sync)
    );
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
      device_refill(),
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
      device_refill(),
    )
    .unwrap();
    // The refusal left the target with no contents: the containers
    // that started before the access came back get the refill.
    assert!(matches!(
      filled,
      Pass::Synced {
        first: true,
        notify: Some(HookTrigger::Refill(_)),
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
        notify: Some(HookTrigger::Sync),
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
      notify: Some(HookTrigger::Sync),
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

  /// Only a grant to a different uid opens the root for traversal. A
  /// tmpfs mount with `allow=` gives no such grant: the parser
  /// refuses the parameter there. Before, such a mount changed the
  /// root from 0700 to 0711 for no consumer.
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
        "app/prod|kind=file|mount={}",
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

  /// The mounts of the configuration end the process only for a
  /// Periphery with no declared mounts. A Swarm secret driver and a
  /// Periphery with `kubernetes_discover` continue until the
  /// shutdown, with a warning that names the mounts that could not
  /// be set up. The first two parts of the warning of a driver are as
  /// before the names came: an e2e check reads them.
  #[test]
  fn configured_mounts_do_not_end_a_periphery_with_declared_mounts() {
    assert!(configured_mounts_end_the_process(false, false));
    assert!(!configured_mounts_end_the_process(true, false));
    assert!(!configured_mounts_end_the_process(false, true));
    assert!(!configured_mounts_end_the_process(true, true));

    let failed = [
      String::from("filesystem spec 1 'billing-config'"),
      String::from("kubernetes secret tls at \"apps/web-tls\""),
    ];
    assert_eq!(
      not_in_operation(true, 2, &failed),
      "No mount of the configuration is in operation (2 could not be set up) | the Swarm secret driver continues to give its secrets | the mounts that could not be set up: filesystem spec 1 'billing-config', kubernetes secret tls at \"apps/web-tls\""
    );
    assert_eq!(
      not_in_operation(false, 1, &failed[1..]),
      "No mount of the configuration is in operation (1 could not be set up) | Periphery continues to keep the Secrets and ConfigMaps that the workloads declare | the mounts that could not be set up: kubernetes secret tls at \"apps/web-tls\""
    );
    // A thread that stopped with a panic has no name.
    assert_eq!(
      not_in_operation(false, 0, &[]),
      "No mount of the configuration is in operation (0 could not be set up) | Periphery continues to keep the Secrets and ConfigMaps that the workloads declare"
    );
  }

  /// Periphery does not start a mount in the mountpoint of a
  /// different mount, in each sequence of the two specs. The default
  /// directory of an environment contains the default targets of its
  /// child. Of two mounts with the same mountpoint, the first one of
  /// the list stays. The cause names the two mounts and the
  /// correction.
  #[test]
  fn a_mount_in_a_different_mount_is_refused() {
    let environment = |spec: &str| {
      Mount::Environment(Box::leak(Box::new(
        EnvironmentMountOptions::parse(spec).unwrap(),
      )))
    };
    let (parent, child) =
      (environment("app"), environment("app/prod"));
    for mounts in [[parent, child], [child, parent]] {
      let nested = mounts
        .iter()
        .position(|mount| {
          mount.label() == "secret directory app/prod"
        })
        .unwrap();
      let cause = refusal(nested, &mounts).unwrap();
      assert!(
        cause.starts_with(
          "Refusing to mount secret directory app/prod at "
        ) && cause.ends_with(
          " of secret directory app | give this mount a local= outside that mountpoint (a different secret= or configmap= for a Kubernetes object)"
        ),
        "{cause}"
      );
      assert_eq!(refusal(1 - nested, &mounts), None);
    }
    // The env file of the child is in the directory of the parent
    // too.
    let child_file = environment("app/prod|kind=file");
    assert!(refusal(1, &[parent, child_file]).is_some());
    assert!(refusal(0, &[child_file, parent]).is_some());
    assert_eq!(refusal(0, &[parent, child_file]), None);
    // The env file of the parent is a file: the targets of the child
    // are not in it.
    let parent_file = environment("app|kind=file");
    for other in [child, child_file] {
      for mounts in [[parent_file, other], [other, parent_file]] {
        assert_eq!(refusal(0, &mounts), None);
        assert_eq!(refusal(1, &mounts), None);
      }
    }
    // The same mountpoint: the first one of the list stays.
    let again = environment("app|uid=1000");
    assert_eq!(refusal(0, &[parent, again]), None);
    assert!(
      refusal(1, &[parent, again])
        .unwrap()
        .starts_with("Refusing to mount secret directory app at ")
    );
    // A `local=` on the spec of the child is the correction.
    let moved = environment("app/prod|local=app-prod");
    assert_eq!(refusal(0, &[parent, moved]), None);
    assert_eq!(refusal(1, &[parent, moved]), None);
    // A filesystem with the name of the environment: its `remote=`
    // folder is in the directory of the environment.
    let folder = Mount::Filesystem(Box::leak(Box::new(
      crate::tests::util::filesystem_options(
        periphery_config().default_mount_root.join("app/conf"),
      ),
    )));
    assert!(refusal(1, &[parent, folder]).is_some());
    assert_eq!(refusal(0, &[parent_file, folder]), None);
    assert_eq!(refusal(1, &[parent_file, folder]), None);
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

    // A filesystem named app1, or the secret directory of the
    // environment app1.
    let parent_dir = root.join("app1");
    assert!(nests(&child_file, &parent_dir));
    assert!(nests(&parent_file, &parent_dir));
    assert!(!nests(&parent_dir, &child_file));

    // The default directory of the child is in the directory of
    // its parent: the mount of the child is the nested one.
    let child_dir = root.join("app1/prod");
    assert!(nests(&child_dir, &parent_dir));
    assert!(!nests(&parent_dir, &child_dir));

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
        owners: Vec::new(),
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

    // A clear that changed nothing on purpose (a directory that is
    // possibly not the mount's own) is no failure: told with its
    // cause, and not tried again for this refusal.
    revoked = false;
    let kept = |_: &mut SyncChanges| -> anyhow::Result<()> {
      Err(anyhow::anyhow!("Not clearing \"/srv/app\"").context(Kept))
    };
    match revocation(&not_granted(), &mut revoked, refused, kept) {
      Revoked::Kept(cause) => assert_eq!(
        cause.root_cause().to_string(),
        "Not clearing \"/srv/app\""
      ),
      other => panic!("{other:?}"),
    }
    assert!(revoked);
    assert!(matches!(
      revocation(&not_granted(), &mut revoked, refused, kept),
      Revoked::AlreadyCleared
    ));
  }

  /// A mount that ended with no cleanup of its own is cleared before
  /// the process stops. Such a mount completed no sync, or it gave
  /// up. The conditions are those of the clear after the time limit
  /// of a shutdown: `clear=true`, a target that the mount set up,
  /// and a target that is the mount's own if it is not in the mount
  /// root. A mount that ended with its cleanup is not in the list.
  #[test]
  fn a_mount_that_ended_with_no_cleanup_is_cleared() {
    let root =
      crate::tests::util::temp_root("mount-clear-unfinished");
    let read = |path: &Path| std::fs::read_to_string(path).unwrap();
    // A secret directory with a secret in it, as the mount of a
    // previous start left it.
    let made =
      |name: &str, options: &str, set_up: bool, own: bool| {
        let dir = root.join(name);
        let mount: &'static EnvironmentMountOptions =
          Box::leak(Box::new(
            EnvironmentMountOptions::parse(&format!(
              "app/prod|kind=dir|mount={}{options}",
              dir.display()
            ))
            .unwrap(),
          ));
        if set_up {
          crate::environment::ensure_target(mount).unwrap();
        } else {
          std::fs::create_dir_all(&dir).unwrap();
        }
        if own {
          crate::environment::adopted_by_a_sync(&dir);
        }
        let secret = dir.join("DB_PASSWORD");
        std::fs::write(&secret, "hunter2").unwrap();
        (Mount::Environment(mount), secret)
      };
    // It completed no sync, or it gave up.
    let stuck = made("stuck", "", true, true);
    // It ended with its cleanup: not in the list.
    let finished = made("finished", "", true, true);
    // `clear=false` keeps the secrets.
    let kept = made("kept", "|clear=false", true, true);
    // It stopped before it set up its target.
    let idle = made("idle", "", false, true);
    // The directory of something else, with no record.
    let foreign = made("foreign", "", true, false);

    let unfinished = [&stuck, &kept, &idle, &foreign]
      .map(|(mount, _)| mount.mountpoint().to_path_buf())
      .into_iter()
      .collect::<BTreeSet<_>>();
    clear_unfinished_of(
      &[stuck.0, finished.0, kept.0, idle.0, foreign.0],
      &unfinished,
    );
    assert_eq!(read(&stuck.1), "");
    assert_eq!(read(&finished.1), "hunter2");
    assert_eq!(read(&kept.1), "hunter2");
    assert_eq!(read(&idle.1), "hunter2");
    assert_eq!(read(&foreign.1), "hunter2");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The stop clears a mount that did not start, if a previous start
  /// made its target. The conditions: `clear=true`, and the mount
  /// does not collide with a different mount. Of two mounts that
  /// collide, the clear selects the same mount as a start. A mount
  /// that collides with a mount that started is not cleared.
  #[test]
  fn a_mount_that_did_not_start_is_cleared() {
    let root = crate::tests::util::temp_root("mount-not-started");
    let read = |path: &Path| std::fs::read_to_string(path).unwrap();
    // A target that a previous start made, with a secret in it.
    let left = |name: &str| {
      let dir = root.join(name);
      std::fs::create_dir_all(&dir).unwrap();
      std::fs::write(dir.join("DB_PASSWORD"), "hunter2").unwrap();
      crate::environment::adopted_by_a_sync(&dir);
      dir.join("DB_PASSWORD")
    };
    let environment = |path: &Path, options: &str| {
      Mount::Environment(Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|mount={}{options}",
          path.display()
        ))
        .unwrap(),
      )))
    };
    let filesystem = |path: &Path| {
      Mount::Filesystem(Box::leak(Box::new(
        FilesystemMountOptions::parse_unlisted(&format!(
          "site|local={}",
          path.display()
        ))
        .unwrap(),
      )))
    };

    let cleared = left("cleared");
    let site = left("site");
    let kept = left("kept");
    let started = left("started");
    let started_sub = left("started/sub");
    let outer = left("outer");
    let inner = left("outer/inner");
    let around = left("around");
    let around_inner = left("around/inner");
    let fuse = left("fuse");
    // The directories of something else, with no record.
    let foreign = root.join("foreign/app.conf");
    std::fs::create_dir_all(root.join("foreign")).unwrap();
    std::fs::write(&foreign, "theirs").unwrap();
    let foreign_site = root.join("foreign-site/nginx.pid");
    std::fs::create_dir_all(root.join("foreign-site")).unwrap();
    std::fs::write(&foreign_site, "4242").unwrap();

    let mounts = [
      environment(&root.join("cleared"), ""),
      filesystem(&root.join("site")),
      environment(&root.join("kept"), "|clear=false"),
      environment(&root.join("foreign"), ""),
      // In the directory of a mount that started.
      environment(&root.join("started/sub"), ""),
      // The second mount of a mountpoint.
      environment(&root.join("cleared"), "|clear=false"),
      // Nested in a mount that keeps its files.
      environment(&root.join("outer"), "|clear=false"),
      environment(&root.join("outer/inner"), ""),
      // A mount that started is in its directory.
      environment(&root.join("around"), ""),
      // A FUSE mount has no files to clear.
      Mount::Filesystem(Box::leak(Box::new(
        FilesystemMountOptions::parse_unlisted(&format!(
          "site|kind=fuse|local={}",
          root.join("fuse").display()
        ))
        .unwrap(),
      ))),
      // A tmpfs filesystem mount with a target that is not there, and
      // one with the directory of something else.
      filesystem(&root.join("missing")),
      filesystem(&root.join("foreign-site")),
    ];
    let accepted = [
      environment(&root.join("started"), ""),
      environment(&root.join("around/inner"), ""),
    ];
    let selected = clear_not_started_of(&mounts, &accepted);
    assert_eq!(
      selected,
      [root.join("cleared").as_path(), root.join("site").as_path()]
    );
    assert_eq!(read(&cleared), "");
    assert_eq!(read(&site), "");
    for file in [
      &kept,
      &started,
      &started_sub,
      &outer,
      &inner,
      &around,
      &around_inner,
      &fuse,
    ] {
      assert_eq!(read(file), "hunter2", "{file:?}");
    }
    assert_eq!(read(&foreign), "theirs");
    assert_eq!(read(&foreign_site), "4242");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The clear of the mounts that did not start examines the
  /// filesystem specs that Cicada did not list after a start of the
  /// mounts. When no mount started, it examines each spec if
  /// Periphery has a device. It examines nothing after an error of the
  /// configuration, or of the mount root.
  #[test]
  fn the_clear_of_the_mounts_that_did_not_start_has_a_scope() {
    use NotStarted::*;
    // (started, root_failed, device)
    for (inputs, scope) in [
      ((true, false, true), Unlisted),
      ((false, false, true), All),
      // An error of the mount root.
      ((false, true, true), Nothing),
      // An error of the configuration, before the device.
      ((false, false, false), Nothing),
    ] {
      let (started, root_failed, device) = inputs;
      assert_eq!(
        not_started_scope(started, root_failed, device),
        scope,
        "{inputs:?}"
      );
    }
  }

  /// Periphery reads the settings of the mount root when it starts.
  /// A mode that is not an octal mode, a user that is not there, and
  /// a group that is not there are errors. Empty values are the
  /// defaults.
  #[test]
  fn the_settings_of_the_mount_root_are_read_at_the_start() {
    assert_eq!(parse_root_perm("").unwrap(), None);
    assert_eq!(parse_root_perm(" 0711 ").unwrap(), Some(0o711));
    assert_eq!(parse_root_perm("0o750").unwrap(), Some(0o750));
    for perm in ["rwx", "0799", "-1"] {
      let e = parse_root_perm(perm).unwrap_err();
      assert!(
        format!("{e:#}").contains("Invalid default_mount_root_perm"),
        "{perm}: {e:#}"
      );
    }
    assert_eq!(root_owner("", "").unwrap(), (None, None));
    assert_eq!(root_owner("root", "").unwrap(), (Some(0), Some(0)));
    assert_eq!(
      root_owner("root", "12345").unwrap(),
      (Some(0), Some(12345))
    );
    assert_eq!(root_owner("", "root").unwrap(), (None, Some(0)));
    assert!(root_owner("no-such-user-cicada", "").is_err());
    assert!(root_owner("", "no-such-group-cicada").is_err());

    // The check of the start finds each error.
    let root = Path::new("/run/cicada");
    check_root_settings(root, "0711", "root", "").unwrap();
    for (root, perm, user, group) in [
      (Path::new("run/cicada"), "", "", ""),
      (root, "rwx", "", ""),
      (root, "", "no-such-user-cicada", ""),
      (root, "", "", "no-such-group-cicada"),
    ] {
      assert!(
        check_root_settings(root, perm, user, group).is_err(),
        "{root:?} {perm:?} {user:?} {group:?}"
      );
    }
  }

  /// The mounts that did not start, in the sequence of a start. When
  /// Periphery stopped before it read the specs, these are each mount
  /// of the configuration. After a start of the mounts, these are only
  /// the filesystem specs with a filesystem that Cicada did not list.
  /// A filesystem spec is read with the name that it gives. A spec
  /// that Periphery cannot read gives no mount.
  #[test]
  fn the_mounts_that_did_not_start_are_the_mounts_with_no_thread() {
    let root = &periphery_config().default_mount_root;
    let filesystems = ["app", "gone|local=certs", "app|kind=nfs"];
    let environments = ["app/prod", "app/prod|kind=file|mount=x.env"];
    let paths = |mounts: Vec<Mount>| {
      mounts
        .iter()
        .map(|mount| {
          mount
            .mountpoint()
            .strip_prefix(root)
            .unwrap()
            .display()
            .to_string()
        })
        .collect::<Vec<_>>()
    };
    let unlisted: &[&str] = &["gone|local=certs"];

    // The mounts started: only the spec of the filesystem that Cicada
    // did not list.
    assert_eq!(
      paths(not_started(
        NotStarted::Unlisted,
        unlisted,
        filesystems.into_iter(),
        environments.into_iter(),
      )),
      ["gone/certs"]
    );
    // Periphery stopped before it read the specs.
    assert_eq!(
      paths(not_started(
        NotStarted::All,
        &[],
        filesystems.into_iter(),
        environments.into_iter(),
      )),
      ["app", "gone/certs", "app/prod", "x.env"]
    );
    assert!(
      not_started(
        NotStarted::Nothing,
        unlisted,
        filesystems.into_iter(),
        environments.into_iter(),
      )
      .is_empty()
    );
  }

  /// The thread of a mount tells if the mount ended with no cleanup
  /// of its own. A mount with no run that ended has no cleanup, and a
  /// run with an error has none. A run with no error ended with the
  /// cleanup. The thread tells it also when it stops with a panic.
  #[test]
  fn the_thread_of_a_mount_tells_a_run_with_no_cleanup() {
    let listed = |path: &Path| {
      UNFINISHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(path)
    };
    let path = |name: &str| -> &'static Path {
      Box::leak(
        PathBuf::from(format!(
          "/nonexistent/unfinished-{}/{name}",
          std::process::id()
        ))
        .into_boxed_path(),
      )
    };
    let failed = || -> anyhow::Result<()> {
      Err(anyhow::anyhow!("Failed to set owner"))
    };

    // The record by itself.
    let (started, stuck, ended, again) =
      (path("started"), path("stuck"), path("ended"), path("again"));
    drop(Unfinished::of(started));
    {
      let record = Unfinished::of(stuck);
      assert!(record.run(|| Ok(())).is_ok());
      assert!(record.run(failed).is_err());
    }
    {
      let record = Unfinished::of(ended);
      assert!(record.run(failed).is_err());
      assert!(record.run(|| Ok(())).is_ok());
    }
    assert!(listed(started) && listed(stuck) && !listed(ended));
    // A panic in a run that comes after a run with no error.
    let unwound = std::panic::catch_unwind(|| {
      let record = Unfinished::of(again);
      let _ = record.run(|| Ok(()));
      let _ = record.run(|| std::panic::resume_unwind(Box::new(())));
    });
    assert!(unwound.is_err() && listed(again));

    // In the thread of a mount: the stop comes while the first sync
    // has an error on each try, and after a run with no error.
    let supervised =
      |name: &str, result: fn() -> anyhow::Result<()>| {
        let mount = Mount::Environment(Box::leak(Box::new(
          EnvironmentMountOptions::parse(&format!(
            "app/prod|mount={}",
            path(name).display()
          ))
          .unwrap(),
        )));
        let token = crate::ready::Token::unreported(name);
        let gave_up = keep_configured(
          mount,
          token,
          |_| {
            token.stop();
            result()
          },
          |_, _| {},
        );
        (gave_up.is_some(), listed(path(name)))
      };
    assert_eq!(supervised("in-backoff", failed), (false, true));
    assert_eq!(supervised("synced", || Ok(())), (false, false));
    // A mount that gave up: its thread did the cleanup.
    assert_eq!(
      supervised("gave-up", || Err(
        anyhow::anyhow!("is not a path inside the filesystem")
          .context(crate::filesystem::Unrecoverable)
      )),
      (true, false)
    );

    let mut unfinished =
      UNFINISHED.lock().unwrap_or_else(|e| e.into_inner());
    for name in ["started", "stuck", "again", "in-backoff"] {
      unfinished.remove(path(name));
    }
  }

  /// The thread of a mount that gives up clears the target of the
  /// mount. A pass wrote a secret there before its error, and the
  /// other mounts possibly continue. With `clear=false`, the target
  /// keeps the secret. `given_up` gets the name of the mount before
  /// the clear.
  #[test]
  fn a_mount_that_gives_up_is_cleared_by_its_thread() {
    let root = crate::tests::util::temp_root("mount-gave-up");
    let gives_up = |name: &str, options: &str| {
      let dir = root.join(name);
      let secret = dir.join("DB_PASSWORD");
      let options: &'static EnvironmentMountOptions =
        Box::leak(Box::new(
          EnvironmentMountOptions::parse(&format!(
            "app/prod|kind=dir|mount={}{options}",
            dir.display()
          ))
          .unwrap(),
        ));
      let told = std::cell::RefCell::new(None);
      let name = keep_configured(
        Mount::Environment(options),
        crate::ready::Token::unreported(name),
        |_| {
          crate::environment::ensure_target(options)?;
          crate::environment::adopted_by_a_sync(&dir);
          std::fs::write(&secret, "hunter2")?;
          Err(
            anyhow::anyhow!("Failed to set owner")
              .context(crate::filesystem::Unrecoverable),
          )
        },
        |name, why| {
          let held = std::fs::read_to_string(&secret).unwrap();
          *told.borrow_mut() =
            Some((name.to_string(), why.to_string(), held));
        },
      );
      let (told, why, held) = told.into_inner().unwrap();
      assert_eq!(name, Some(told));
      assert!(why.contains("Failed to set owner"), "{why}");
      assert_eq!(held, "hunter2");
      std::fs::read_to_string(&secret).unwrap()
    };
    assert_eq!(gives_up("cleared", ""), "");
    assert_eq!(gives_up("kept", "|clear=false"), "hunter2");
    std::fs::remove_dir_all(&root).unwrap();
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
    crate::environment::adopted_by_a_sync(&own);
    std::fs::write(own.join("DB_PASSWORD"), "hunter2").unwrap();

    // A directory of something else that has files only: its ensure
    // accepts it. No sync of this start wrote it, so it is not the
    // mount's own.
    let shared = root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("app.conf"), "keep").unwrap();
    let unexamined = spec(&shared);
    crate::environment::ensure_target(unexamined).unwrap();

    clear_set_up(&[
      Mount::Environment(refused),
      Mount::Environment(spec(&idle)),
      Mount::Environment(owned),
      Mount::Environment(unexamined),
    ]);
    assert_eq!(read(&foreign.join("nginx.conf")), "keep");
    assert_eq!(read(&foreign.join("conf.d/site.conf")), "keep");
    assert_eq!(read(&idle.join("A")), "keep");
    assert_eq!(read(&own.join("DB_PASSWORD")), "");
    assert_eq!(read(&shared.join("app.conf")), "keep");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The start warns for a mount whose target is not in the mount
  /// root, and has a directory on the way that a different user can
  /// change: a secret directory, an env file and a tmpfs filesystem
  /// mount. It does not warn for a target in the mount root, for a
  /// Kubernetes object, and for a target in directories that only
  /// root and Periphery can change. The directories are next to the
  /// test binary, on a disk of the test user.
  #[test]
  fn a_target_that_a_different_user_can_get_first_is_told() {
    use std::os::unix::fs::PermissionsExt as _;
    let base = std::env::current_exe()
      .unwrap()
      .parent()
      .unwrap()
      .join(format!("cicada-open-targets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dir = |name: &str, mode: u32| {
      let path = base.join(name);
      std::fs::create_dir_all(&path).unwrap();
      std::fs::set_permissions(
        &path,
        std::fs::Permissions::from_mode(mode),
      )
      .unwrap();
      path
    };
    let open = dir("open", 0o1777);
    let closed = dir("closed", 0o755);
    std::fs::set_permissions(
      &base,
      std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let root = dir("root", 0o755);
    let environment = |spec: String| {
      Mount::Environment(Box::leak(Box::new(
        EnvironmentMountOptions::parse(&spec).unwrap(),
      )))
    };
    let filesystem = |mountpoint: PathBuf| {
      Mount::Filesystem(Box::leak(Box::new(
        crate::tests::util::filesystem_options(mountpoint),
      )))
    };
    // Only the directories of the test count: the ones above them
    // are the host's.
    let warned = |mount: Mount| {
      open_target_warning(&mount, &root).filter(|warning| {
        warning.contains(&format!(
          "{open:?} (writable by each user, mode 1777)"
        ))
      })
    };

    for mount in [
      environment(format!(
        "app/prod|local={}",
        open.join("secrets").display()
      )),
      environment(format!(
        "app/prod|kind=file|local={}",
        open.join("app.env").display()
      )),
      filesystem(open.join("conf")),
    ] {
      let warning = warned(mount).expect("a warning");
      assert!(
        warning.starts_with(&format!("{}: the target ", mount.label()))
          && warning.contains("must sit in directories that only root or the Periphery user can change"),
        "{warning}"
      );
    }
    for mount in [
      environment(format!(
        "app/prod|local={}",
        closed.join("secrets").display()
      )),
      environment(String::from("app/prod|local=secrets")),
      filesystem(root.join("conf")),
      environment(String::from(
        "app/prod|kind=kubernetes|namespace=apps",
      )),
    ] {
      assert_eq!(warned(mount), None, "{}", mount.label());
    }
    // In the mount root: the walk to the target refuses such a
    // directory, and the start does not warn.
    let open_root = dir("root/open", 0o777);
    assert_eq!(
      open_target_warning(&filesystem(open_root.join("conf")), &root),
      None
    );

    std::fs::remove_dir_all(&base).unwrap();
  }
}
