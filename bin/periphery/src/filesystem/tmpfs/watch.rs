//! Local change watching for rw tmpfs mounts.
//!
//! Without it, a local edit is only pushed on the next wake: a
//! pushed change event for the same filesystem, or the reconcile
//! interval (minutes). An inotify watch on the mount wakes the
//! mount's [MountTrigger] as soon as something changes locally, so
//! edits push within the sync debounce instead.
//!
//! The syncer's own writes fire watch events too. inotify cannot
//! attribute an event to a process, so they are not filtered out —
//! the loop self-quenches instead: the echo wake runs one extra
//! change-gated sync, which finds nothing to push or pull, writes
//! nothing, and the events stop. This makes a no-op sync touching
//! NOTHING a hard invariant: [sync::set_owner_perm] skipping
//! matching values is load-bearing here, because chown / chmod
//! fire IN_ATTRIB even when they change nothing, and [sync] used
//! to assert owner / perm on every node every sync — an infinite
//! sync loop at debounce cadence. The exception is housekeeping
//! rewritten on EVERY successful sync — the persisted base and its
//! temp file — which would re-trigger forever; the ignore set here
//! is exactly the syncer's own scan skip set ([sync::is_scratch]
//! in it also keeps editor swap churn from re-syncing on every
//! keystroke while someone edits inside the mount).
//!
//! Watching is best effort: when it cannot be set up (inotify
//! watch limits, an unsupported kernel) the mount warns once and
//! local edits push on the reconcile interval, as without it.

use std::path::Path;

use anyhow::Context as _;
use notify::{
  Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as _,
};

use super::sync;
use crate::{options::FilesystemMountOptions, ws::MountTrigger};

/// Keeps the local change watch of one rw tmpfs mount alive,
/// (re)creating it as the target appears or changes kind.
pub struct LocalWatch {
  state: State,
}

enum State {
  /// Nothing watched yet (also the terminal state of non-rw
  /// mounts, which never watch).
  Idle,
  /// Watching; dropping the watcher stops it. `dir` is the target
  /// kind watched, to detect the source switching between a
  /// folder and a single file.
  Active {
    _watcher: RecommendedWatcher,
    dir: bool,
  },
  /// Setup failed: stay on interval pushing instead of retrying
  /// (and warning) after every sync.
  Failed,
}

impl LocalWatch {
  pub fn new() -> LocalWatch {
    LocalWatch { state: State::Idle }
  }

  /// Ensures the watch matches the on-disk target. Called after
  /// every successful sync — the target's kind (folder or file)
  /// is only known once the source was fetched, and can change.
  pub fn ensure(
    &mut self,
    options: &FilesystemMountOptions,
    trigger: &MountTrigger,
  ) {
    if !options.rw {
      return;
    }
    let dir = options.local_mountpoint.is_dir();
    match &self.state {
      State::Failed => return,
      State::Active { dir: watched, .. } if *watched == dir => {
        return;
      }
      State::Idle | State::Active { .. } => {}
    }
    self.state = match watch(options, trigger, dir) {
      Ok(watcher) => {
        info!(
          "[TMPFS] Watching {:?} to push local changes immediately",
          options.local_mountpoint
        );
        State::Active {
          _watcher: watcher,
          dir,
        }
      }
      Err(e) => {
        warn!(
          "[TMPFS] Cannot watch {:?} for local changes, they are pushed every sync={}s instead | {e:#}",
          options.local_mountpoint,
          options.sync_interval.as_secs()
        );
        State::Failed
      }
    };
  }
}

fn watch(
  options: &FilesystemMountOptions,
  trigger: &MountTrigger,
  dir: bool,
) -> anyhow::Result<RecommendedWatcher> {
  let mountpoint = options.local_mountpoint.clone();
  let (root, mode, target) = if dir {
    (mountpoint, RecursiveMode::Recursive, None)
  } else {
    // inotify follows inodes, so watching the file itself would
    // detach on the first replace-by-rename. Watch the parent and
    // filter to the target path — the parent (eg. /run/cicada)
    // may hold other mounts' targets.
    let parent = mountpoint
      .parent()
      .filter(|parent| !parent.as_os_str().is_empty())
      .context("File target has no parent directory")?
      .to_path_buf();
    (parent, RecursiveMode::NonRecursive, Some(mountpoint))
  };
  let trigger = trigger.clone();
  let mut watcher = notify::recommended_watcher(
    move |event: notify::Result<Event>| match event {
      Ok(event) => {
        if relevant(&event, target.as_deref()) {
          trigger.wake();
        }
      }
      // An error carries no change information; the reconcile
      // interval bounds anything missed.
      Err(e) => debug!("[TMPFS] Local change watcher error | {e}"),
    },
  )
  .context("Failed to create the watcher")?;
  watcher
    .watch(&root, mode)
    .with_context(|| format!("Failed to watch {root:?}"))?;
  Ok(watcher)
}

/// Whether an event may reflect a local content change worth a
/// sync. Spurious wakes only cost one change-gated sync, so this
/// errs towards waking.
fn relevant(event: &Event, target: Option<&Path>) -> bool {
  // Reads. This filter is load-bearing, not just noise reduction:
  // notify's inotify mask includes open / close-write, so the
  // syncer's own local scans (reading every file) surface as
  // Access events — waking on those would re-sync forever. The
  // cost is that a write surfacing ONLY as close-write (an mmap
  // writer) is missed and falls back to the reconcile interval.
  if matches!(event.kind, EventKind::Access(_)) {
    return false;
  }
  // Eg. a rescan after an overflowed kernel event queue may carry
  // no paths at all: something may have changed.
  if event.paths.is_empty() {
    return true;
  }
  event.paths.iter().any(|path| match target {
    // A file target's own path only; housekeeping (the base
    // snapshot next to it) and sibling targets never match.
    Some(target) => path == target,
    None => !ignored(path),
  })
}

/// Housekeeping the syncer skips when scanning local changes: it
/// never syncs, so waking on it is at best useless and — for the
/// base snapshot rewritten after every sync — a feedback loop.
fn ignored(path: &Path) -> bool {
  path.file_name().is_some_and(|name| {
    sync::is_scratch(name)
      || sync::is_move_tmp(name)
      || sync::is_base_file(name)
  })
}

#[cfg(test)]
mod tests {
  use std::{path::PathBuf, time::Duration};

  use cicada_client::entities::filesystem::FilesystemId;
  use notify::event::{
    AccessKind, CreateKind, ModifyKind, RemoveKind,
  };

  use super::*;
  use crate::{
    options::{MountKind, Transport},
    ws::WakeReason,
  };

  fn options(mountpoint: PathBuf) -> FilesystemMountOptions {
    FilesystemMountOptions {
      name: "test".into(),
      filesystem: FilesystemId("test".into()),
      remote_path: None,
      local_mountpoint: mountpoint,
      kind: MountKind::Tmpfs,
      rw: true,
      interpolated: false,
      environments: Vec::new(),
      uid: None,
      gid: None,
      allow: Vec::new(),
      sync_interval: Duration::from_secs(60),
      clear_on_shutdown: true,
      transport: Transport::Ws,
    }
  }

  fn temp_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir()
      .join(format!("cicada-watch-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
  }

  fn event(kind: EventKind, path: &Path) -> Event {
    Event::new(kind).add_path(path.to_path_buf())
  }

  #[test]
  fn relevance_filters_reads_housekeeping_and_other_targets() {
    let create = EventKind::Create(CreateKind::File);
    let modify = EventKind::Modify(ModifyKind::Any);
    let remove = EventKind::Remove(RemoveKind::File);
    let access = EventKind::Access(AccessKind::Any);
    let file = Path::new("/mnt/app/config.yaml");

    // Content changes to real files are relevant.
    for kind in [create, modify, remove] {
      assert!(relevant(&event(kind, file), None));
    }
    // Reads are not.
    assert!(!relevant(&event(access, file), None));
    // Pathless events err towards waking.
    assert!(relevant(&Event::new(modify), None));

    // The syncer's housekeeping never wakes: the base snapshot
    // (rewritten after EVERY sync — waking on it would loop), its
    // temp file, sync/move temps, editor scratch.
    for name in [
      ".cicada-base",
      ".cicada-base.tmp",
      ".config.yaml.cicada-base",
      ".config.yaml.cicada-base.tmp",
      ".config.yaml.cicada-sync",
      ".cicada-move-0",
      "config.yaml.swp",
      "config.yaml~",
      ".#config.yaml",
    ] {
      let path = Path::new("/mnt/app").join(name);
      assert!(!relevant(&event(modify, &path), None), "{name}");
    }
    // A rename pairing a real file with housekeeping still wakes.
    let paired = Event::new(modify)
      .add_path("/mnt/app/.cicada-move-0".into())
      .add_path("/mnt/app/config.yaml".into());
    assert!(relevant(&paired, None));

    // A file target only reacts to its own path.
    let target = Path::new("/run/cicada/config.yaml");
    assert!(relevant(&event(modify, target), Some(target)));
    for other in [
      "/run/cicada/other.yaml",
      "/run/cicada/.config.yaml.cicada-base",
    ] {
      assert!(!relevant(
        &event(modify, Path::new(other)),
        Some(target)
      ));
    }
  }

  /// Waits until 300ms pass without a wake, so a straggling event
  /// from an earlier burst cannot re-mark the flag afterwards and
  /// flake the negative assertions that follow.
  fn settle(trigger: &crate::ws::MountTrigger) {
    while trigger.wait(Duration::from_millis(300))
      == WakeReason::Triggered
    {}
  }

  /// One test fn per scenario is fine here (unlike the trigger
  /// registry tests): each watch owns its own unregistered
  /// trigger and temp directory.
  #[test]
  fn watches_directory_target() {
    let root = temp_root("dir");
    let options = options(root.clone());
    let trigger = crate::ws::unregistered_trigger();

    let mut watch = LocalWatch::new();
    watch.ensure(&options, &trigger);
    assert!(matches!(watch.state, State::Active { dir: true, .. }));
    // Matching kind: ensure keeps the existing watcher.
    watch.ensure(&options, &trigger);

    // A local write wakes the trigger.
    std::fs::write(root.join("config.yaml"), "hello").unwrap();
    assert_eq!(
      trigger.wait(Duration::from_secs(10)),
      WakeReason::Triggered
    );

    // A write in a fresh subdirectory does too (the directory
    // creation itself is an event on the watched root, so the
    // recursive-watch registration racing the file write is fine).
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/file"), "x").unwrap();
    assert_eq!(
      trigger.wait(Duration::from_secs(10)),
      WakeReason::Triggered
    );

    // Housekeeping does not wake it. Let the burst above settle
    // first: the flag may be re-marked by an event arriving after
    // the wait consumed it.
    settle(&trigger);
    std::fs::write(root.join(".cicada-base"), "{}").unwrap();
    std::fs::write(root.join(".cicada-base.tmp"), "{}").unwrap();
    std::fs::write(root.join("config.yaml.swp"), "swap").unwrap();
    assert_eq!(
      trigger.wait(Duration::from_millis(500)),
      WakeReason::Timeout
    );

    drop(watch);
    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn watches_file_target_via_parent() {
    let root = temp_root("file");
    let target = root.join("config.yaml");
    std::fs::write(&target, "v1").unwrap();
    let options = options(target.clone());
    let trigger = crate::ws::unregistered_trigger();

    let mut watch = LocalWatch::new();
    watch.ensure(&options, &trigger);
    assert!(matches!(watch.state, State::Active { dir: false, .. }));

    // Direct write to the target wakes.
    std::fs::write(&target, "v2").unwrap();
    assert_eq!(
      trigger.wait(Duration::from_secs(10)),
      WakeReason::Triggered
    );

    // Replace-by-rename (how editors save) wakes: the watch is on
    // the parent, not the target's inode.
    settle(&trigger);
    let staged = root.join("config.yaml.new");
    std::fs::write(&staged, "v3").unwrap();
    std::fs::rename(&staged, &target).unwrap();
    assert_eq!(
      trigger.wait(Duration::from_secs(10)),
      WakeReason::Triggered
    );

    // Siblings (another mount's target, the base snapshot) do not.
    settle(&trigger);
    std::fs::write(root.join("other.yaml"), "other").unwrap();
    std::fs::write(root.join(".config.yaml.cicada-base"), "{}")
      .unwrap();
    assert_eq!(
      trigger.wait(Duration::from_millis(500)),
      WakeReason::Timeout
    );

    drop(watch);
    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn recreates_watch_when_target_changes_kind() {
    let root = temp_root("flip");
    let mountpoint = root.join("target");
    std::fs::create_dir(&mountpoint).unwrap();
    let options = options(mountpoint.clone());
    let trigger = crate::ws::unregistered_trigger();

    let mut watch = LocalWatch::new();
    watch.ensure(&options, &trigger);
    assert!(matches!(watch.state, State::Active { dir: true, .. }));

    // The source switched from a folder to a single file: ensure
    // swaps to a parent watch filtered to the target.
    std::fs::remove_dir_all(&mountpoint).unwrap();
    std::fs::write(&mountpoint, "now a file").unwrap();
    watch.ensure(&options, &trigger);
    assert!(matches!(watch.state, State::Active { dir: false, .. }));

    settle(&trigger);
    std::fs::write(&mountpoint, "edited").unwrap();
    assert_eq!(
      trigger.wait(Duration::from_secs(10)),
      WakeReason::Triggered
    );

    drop(watch);
    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn non_rw_mounts_never_watch() {
    let root = temp_root("ro");
    let options = FilesystemMountOptions {
      rw: false,
      ..options(root.clone())
    };
    let trigger = crate::ws::unregistered_trigger();
    let mut watch = LocalWatch::new();
    watch.ensure(&options, &trigger);
    assert!(matches!(watch.state, State::Idle));
    std::fs::remove_dir_all(&root).unwrap();
  }
}
