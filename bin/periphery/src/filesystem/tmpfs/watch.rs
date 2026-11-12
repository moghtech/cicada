//! Local change watching for rw tmpfs mounts.
//!
//! Without it, a local edit is only pushed on the next wake: a
//! pushed change event for the same filesystem, or the reconcile
//! interval (minutes). An inotify watch on the mount wakes the
//! mount's [MountTrigger] as soon as something changes locally, so
//! edits push within the sync debounce instead.
//!
//! The tree belongs to the mount user, and periphery (root in the
//! images) adds the watches, so a watch must never follow a symlink
//! out of it. A recursive watcher walking each directory created or
//! moved into the tree by its path (notify's, which this replaced)
//! follows a link the user puts there: one `mv` of a directory
//! holding a link to `/` and root walks the whole host filesystem,
//! adding a watch per directory until the uid's inotify watches run
//! out (the host's root daemons share them), and every write
//! anywhere then wakes the mount. Not following symlinks during the
//! walk is not enough: the walk and each watch resolve the path
//! again, after the user swapped the directory for a link. So this
//! drives inotify itself: every directory is opened from the
//! watched one, one component at a time, never through a symlink
//! ([Dir::open_dir]), its entries told apart without following one
//! ([Dir::kind]), and the watch added on exactly the directory
//! opened, named by its descriptor (`/proc/self/fd/<n>`). No deeper
//! than the sync goes ([MAX_DEPTH]).
//!
//! The syncer's own writes fire watch events too. inotify cannot
//! attribute an event to a process, so they are not filtered out —
//! the loop self-quenches instead: the echo wake runs one extra
//! change-gated sync, which finds nothing to push or pull, writes
//! nothing, and the events stop. This makes a no-op sync touching
//! NOTHING a hard invariant: [crate::filesystem::safe::set_owner_perm]
//! skipping matching values is load-bearing here, because chown /
//! chmod fire IN_ATTRIB even when they change nothing, and [sync]
//! used to assert owner / perm on every node every sync — an
//! infinite sync loop at debounce cadence. Opens and closes are
//! not watched at all, for the same reason: the syncer's scans read
//! every file, and its writes open a file read-write to compare it
//! (a close-write event even when nothing was written), so a write
//! surfacing only as close-write (an mmap writer) is left to the
//! reconcile interval. The exception is housekeeping rewritten on
//! EVERY successful sync — the persisted base and its temp file —
//! which would re-trigger forever; the ignore set here is exactly
//! the syncer's own scan skip set ([sync::is_scratch] in it also
//! keeps editor swap churn from re-syncing on every keystroke while
//! someone edits inside the mount).
//!
//! Watching is best effort: when it cannot be set up (inotify
//! watch limits, an unsupported kernel, no /proc) the mount warns
//! once and local edits push on the reconcile interval, as without
//! it.

use std::{
  collections::HashMap,
  ffi::{CString, OsStr, OsString},
  io,
  os::{
    fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd},
    unix::ffi::OsStrExt as _,
  },
  path::{Path, PathBuf},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  thread::JoinHandle,
};

use anyhow::Context as _;

use super::sync;
use crate::{
  filesystem::{
    safe::{Dir, Kind, MAX_DEPTH},
    target::Target,
  },
  options::FilesystemMountOptions,
  ws::MountTrigger,
};

/// What a watch reports: content and metadata changes, entries
/// appearing, going and moving, and the watched directory itself
/// going. Never opens or closes (see the module docs).
const MASK: u32 = libc::IN_ATTRIB
  | libc::IN_CREATE
  | libc::IN_DELETE
  | libc::IN_MODIFY
  | libc::IN_MOVED_FROM
  | libc::IN_MOVED_TO
  | libc::IN_DELETE_SELF
  | libc::IN_MOVE_SELF
  | libc::IN_ONLYDIR;

/// The fixed part of an inotify event, before its name.
const EVENT_HEADER: usize =
  std::mem::size_of::<libc::inotify_event>();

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
  Active { _watcher: Watcher, dir: bool },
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
  /// The target is reached the way a sync reaches it (see
  /// [crate::filesystem::target]).
  pub fn ensure(
    &mut self,
    options: &FilesystemMountOptions,
    trigger: &MountTrigger,
  ) {
    if !options.rw {
      return;
    }
    let target = super::resolve_target(options);
    let dir = target.as_ref().is_ok_and(|target| {
      matches!(target.kind(), Ok(Some(Kind::Dir)))
    });
    match &self.state {
      State::Failed => return,
      State::Active { dir: watched, .. } if *watched == dir => {
        return;
      }
      State::Idle | State::Active { .. } => {}
    }
    // The old watch (of the other kind) goes first.
    self.state = State::Idle;
    self.state = match target
      .and_then(|target| Watcher::start(&target, dir, trigger))
    {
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

/// A running watch: its thread reads the inotify events and wakes
/// the mount's trigger. Dropping it stops the thread.
struct Watcher {
  /// An eventfd the thread waits on next to the inotify instance:
  /// written to stop it.
  stop: OwnedFd,
  stopping: Arc<AtomicBool>,
  thread: Option<JoinHandle<()>>,
  /// The inotify instance's descriptor, owned by the thread.
  #[cfg(test)]
  inotify: RawFd,
}

impl Watcher {
  /// Watches a directory target's tree (`dir`), or the directory
  /// holding a single file target for that one name.
  fn start(
    target: &Target,
    dir: bool,
    trigger: &MountTrigger,
  ) -> anyhow::Result<Watcher> {
    let inotify = owned(unsafe {
      libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC)
    })
    .context("Failed to create an inotify instance")?;
    let stop = owned(unsafe {
      libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK)
    })
    .context("Failed to create an eventfd")?;
    let (root, file) = if dir {
      (target.open_dir().context("Failed to open the mount")?, None)
    } else {
      (
        target.parent.open_dir(Path::new(""))?,
        Some(target.name.clone()),
      )
    };
    let stopping = Arc::new(AtomicBool::new(false));
    #[cfg(test)]
    let raw_inotify = inotify.as_raw_fd();
    let mut watches = Watches {
      inotify,
      root,
      file,
      dirs: HashMap::new(),
      trigger: trigger.clone(),
      stopping: stopping.clone(),
      limited: false,
    };
    // Before the thread runs: an initial watch that cannot be set
    // up (no inotify, the watch limit already reached) fails the
    // watch as a whole.
    watches
      .add_tree(Path::new(""), 0)
      .context("Failed to add the watches")?;
    let stop_fd = stop.as_raw_fd();
    let thread = std::thread::Builder::new()
      .name("tmpfs-watch".into())
      .spawn(move || watches.run(stop_fd))
      .context("Failed to spawn the watch thread")?;
    Ok(Watcher {
      stop,
      stopping,
      thread: Some(thread),
      #[cfg(test)]
      inotify: raw_inotify,
    })
  }
}

impl Drop for Watcher {
  fn drop(&mut self) {
    self.stopping.store(true, Ordering::Relaxed);
    let one = 1u64;
    unsafe {
      libc::write(
        self.stop.as_raw_fd(),
        (&one as *const u64).cast(),
        std::mem::size_of::<u64>(),
      )
    };
    if let Some(thread) = self.thread.take() {
      let _ = thread.join();
    }
  }
}

/// A descriptor a libc call returned, or its error.
fn owned(fd: RawFd) -> io::Result<OwnedFd> {
  if fd < 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// What the watching thread keeps: the inotify instance, and which
/// directory each of its watches is on.
struct Watches {
  inotify: OwnedFd,
  /// The directory watched: the mount's own (a directory target),
  /// or the one holding a single file target.
  root: Dir,
  /// A single file target's name: only its events count, and
  /// nothing below `root` is watched. `None`: the whole tree.
  file: Option<OsString>,
  /// Each watch's directory, relative to `root`, with its depth
  /// below it.
  dirs: HashMap<i32, (PathBuf, usize)>,
  trigger: MountTrigger,
  stopping: Arc<AtomicBool>,
  /// Whether a watch could not be added (warned about once).
  limited: bool,
}

impl Watches {
  /// Watches the directory at `rel` below the root, `depth` levels
  /// down, and (watching a tree) every directory below it. Each one
  /// is opened from the root without following a symlink, so a
  /// link swapped in for one is never entered, and its watch is
  /// added on exactly the directory opened. A directory gone (or
  /// turned into something else) by the time it is reached is
  /// skipped: its parent's events tell what happened.
  fn add_tree(&mut self, rel: &Path, depth: usize) -> io::Result<()> {
    // Paths, not descriptors: a wide directory must not hold one
    // descriptor open per subdirectory waiting its turn.
    let mut pending = vec![(rel.to_path_buf(), depth)];
    while let Some((rel, depth)) = pending.pop() {
      if self.stopping.load(Ordering::Relaxed) {
        break;
      }
      let dir = match self.root.open_dir(&rel) {
        Ok(dir) => dir,
        Err(e) if rel.as_os_str().is_empty() => return Err(e),
        Err(_) => continue,
      };
      self.add(&dir, &rel, depth)?;
      if self.file.is_some() || depth + 1 >= MAX_DEPTH {
        continue;
      }
      let Ok(entries) = dir.entries() else {
        continue;
      };
      for name in entries {
        if matches!(dir.kind(&name), Ok(Kind::Dir)) {
          pending.push((rel.join(&name), depth + 1));
        }
      }
    }
    Ok(())
  }

  /// Adds the watch on `dir` (at `rel`, `depth` levels down),
  /// named by its descriptor. Watching an inode watched already
  /// (a directory moved within the tree) returns its watch again,
  /// now at its new place.
  fn add(
    &mut self,
    dir: &Dir,
    rel: &Path,
    depth: usize,
  ) -> io::Result<()> {
    let path = CString::new(format!(
      "/proc/self/fd/{}",
      dir.as_file().as_raw_fd()
    ))
    .expect("a descriptor path contains no null byte");
    let wd = unsafe {
      libc::inotify_add_watch(
        self.inotify.as_raw_fd(),
        path.as_ptr(),
        MASK,
      )
    };
    if wd < 0 {
      return Err(io::Error::last_os_error());
    }
    self.dirs.insert(wd, (rel.to_path_buf(), depth));
    Ok(())
  }

  /// Stops watching the directory at `rel` and everything below it:
  /// moved out of the tree (or within it, re-watched at its new
  /// place by the event that follows), its watches must not keep
  /// reporting from wherever it went.
  fn remove_tree(&mut self, rel: &Path) {
    let gone = self
      .dirs
      .iter()
      .filter(|(_, (dir, _))| dir.starts_with(rel))
      .map(|(wd, _)| *wd)
      .collect::<Vec<_>>();
    for wd in gone {
      unsafe { libc::inotify_rm_watch(self.inotify.as_raw_fd(), wd) };
      self.dirs.remove(&wd);
    }
  }

  /// The thread's loop: reads events until [Watcher] is dropped.
  fn run(mut self, stop: RawFd) {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
      let mut fds = [
        libc::pollfd {
          fd: self.inotify.as_raw_fd(),
          events: libc::POLLIN,
          revents: 0,
        },
        libc::pollfd {
          fd: stop,
          events: libc::POLLIN,
          revents: 0,
        },
      ];
      if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
          continue;
        }
        debug!("[TMPFS] Local change watcher stopped | {e}");
        return;
      }
      if fds[1].revents != 0 || self.stopping.load(Ordering::Relaxed)
      {
        return;
      }
      if fds[0].revents != 0 {
        self.read_events(&mut buffer);
      }
    }
  }

  /// Handles every event queued on the inotify instance.
  fn read_events(&mut self, buffer: &mut [u8]) {
    loop {
      let read = unsafe {
        libc::read(
          self.inotify.as_raw_fd(),
          buffer.as_mut_ptr().cast(),
          buffer.len(),
        )
      };
      if read <= 0 {
        let e = io::Error::last_os_error();
        if read < 0 && e.kind() == io::ErrorKind::Interrupted {
          continue;
        }
        if read < 0 && e.kind() != io::ErrorKind::WouldBlock {
          debug!("[TMPFS] Local change watcher error | {e}");
        }
        return;
      }
      let read = read as usize;
      let mut offset = 0;
      while offset + EVENT_HEADER <= read {
        let event = unsafe {
          std::ptr::read_unaligned(
            buffer[offset..].as_ptr().cast::<libc::inotify_event>(),
          )
        };
        let start = offset + EVENT_HEADER;
        let end = (start + event.len as usize).min(read);
        // NUL padded to the event's length.
        let name = buffer[start..end]
          .split(|byte| *byte == 0)
          .next()
          .filter(|name| !name.is_empty())
          .map(OsStr::from_bytes);
        self.handle(event.wd, event.mask, name);
        offset = end;
      }
    }
  }

  /// One event: watches follow directories created, moved in or
  /// moved away, and the trigger wakes on anything [relevant].
  fn handle(&mut self, wd: i32, mask: u32, name: Option<&OsStr>) {
    if mask & libc::IN_Q_OVERFLOW != 0 {
      // Events were lost: anything may have changed.
      self.trigger.wake();
      return;
    }
    let Some((dir, depth)) = self.dirs.get(&wd).cloned() else {
      // A watch removed already.
      return;
    };
    if mask & libc::IN_IGNORED != 0 {
      // The watch is gone with its directory.
      self.dirs.remove(&wd);
      return;
    }
    let path = match name {
      Some(name) => dir.join(name),
      None => dir,
    };
    if self.file.is_none() && mask & libc::IN_ISDIR != 0 {
      if mask & libc::IN_MOVED_FROM != 0 {
        self.remove_tree(&path);
      }
      if mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0
        && depth + 1 < MAX_DEPTH
        && let Err(e) = self.add_tree(&path, depth + 1)
      {
        if !self.limited {
          warn!(
            "[TMPFS] Cannot watch {path:?} for local changes, edits below it are pushed on the reconcile interval | {e}"
          );
        }
        self.limited = true;
      }
    }
    if relevant(&path, self.file.as_deref()) {
      self.trigger.wake();
    }
  }
}

/// Whether an event at `path` (relative to the directory watched)
/// may reflect a local content change worth a sync. Spurious wakes
/// only cost one change-gated sync, so this errs towards waking.
fn relevant(path: &Path, file: Option<&OsStr>) -> bool {
  match file {
    // A file target's own name only; housekeeping (the base
    // snapshot next to it) and sibling targets never match.
    Some(file) => path.as_os_str() == file,
    None => !ignored(path),
  }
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
  use std::time::Duration;

  use super::*;
  use crate::{
    tests::util::filesystem_options as options, ws::WakeReason,
  };

  fn temp_root(name: &str) -> PathBuf {
    crate::tests::util::temp_root(&format!("watch-{name}"))
  }

  /// How many watches the inotify instance holds (its fdinfo lists
  /// one `inotify wd:` line each).
  fn watch_count(watch: &LocalWatch) -> usize {
    let State::Active {
      _watcher: watcher, ..
    } = &watch.state
    else {
      panic!("not watching");
    };
    std::fs::read_to_string(format!(
      "/proc/self/fdinfo/{}",
      watcher.inotify
    ))
    .unwrap()
    .lines()
    .filter(|line| line.starts_with("inotify wd:"))
    .count()
  }

  #[test]
  fn relevance_filters_housekeeping_and_other_targets() {
    // Changes to real files are relevant, as are the watched
    // directory's own.
    assert!(relevant(Path::new("config.yaml"), None));
    assert!(relevant(Path::new("sub/config.yaml"), None));
    assert!(relevant(Path::new(""), None));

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
      assert!(
        !relevant(&Path::new("sub").join(name), None),
        "{name}"
      );
    }

    // A file target only reacts to its own name.
    let target = Some(OsStr::new("config.yaml"));
    assert!(relevant(Path::new("config.yaml"), target));
    for other in ["other.yaml", ".config.yaml.cicada-base", ""] {
      assert!(!relevant(Path::new(other), target), "{other}");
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
    // And once watched, a write down there alone wakes it.
    settle(&trigger);
    std::fs::write(root.join("sub/file"), "y").unwrap();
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

  /// The mount user's `mkdir a && ln -s / a/r && mv a b`: the
  /// directory moved in is watched, the link in it is not followed
  /// (it was: root walked and watched the whole host filesystem),
  /// nor is a link made at the top. Nothing outside the tree wakes
  /// the mount, and a directory moved away stops being watched.
  #[test]
  fn symlinks_in_the_tree_are_never_followed() {
    let base = temp_root("symlinks");
    let root = base.join("mount");
    let outside = base.join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(outside.join("deep/er")).unwrap();
    let options = options(root.clone());
    let trigger = crate::ws::unregistered_trigger();
    let mut watch = LocalWatch::new();
    watch.ensure(&options, &trigger);
    assert_eq!(watch_count(&watch), 1);

    std::fs::create_dir(root.join("a")).unwrap();
    std::os::unix::fs::symlink("/", root.join("a/r")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("a/o")).unwrap();
    std::fs::rename(root.join("a"), root.join("b")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("l")).unwrap();
    assert_eq!(
      trigger.wait(Duration::from_secs(10)),
      WakeReason::Triggered
    );
    settle(&trigger);
    // The mount and b, nothing a link names.
    assert_eq!(watch_count(&watch), 2);

    // Writes where the links point never wake the mount.
    std::fs::write(outside.join("deep/er/x"), "x").unwrap();
    std::fs::write(outside.join("y"), "y").unwrap();
    assert_eq!(
      trigger.wait(Duration::from_millis(500)),
      WakeReason::Timeout
    );

    // Moved away (here: out of the mount, on the same
    // filesystem), b is no longer watched.
    std::fs::rename(root.join("b"), base.join("b")).unwrap();
    settle(&trigger);
    assert_eq!(watch_count(&watch), 1);
    std::fs::write(base.join("b/z"), "z").unwrap();
    assert_eq!(
      trigger.wait(Duration::from_millis(500)),
      WakeReason::Timeout
    );

    drop(watch);
    std::fs::remove_dir_all(&base).unwrap();
  }

  /// The walk of a directory the watcher was told of goes from the
  /// watched root without following a symlink: one swapped in for
  /// the directory in between is not entered.
  #[test]
  fn a_link_swapped_in_for_a_new_directory_is_not_entered() {
    let base = temp_root("swapped");
    let root = base.join("mount");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(base.join("outside/inner")).unwrap();
    std::os::unix::fs::symlink(
      base.join("outside"),
      root.join("new"),
    )
    .unwrap();
    let mut watches = Watches {
      inotify: owned(unsafe {
        libc::inotify_init1(libc::IN_CLOEXEC)
      })
      .unwrap(),
      root: Dir::open(&root).unwrap(),
      file: None,
      dirs: HashMap::new(),
      trigger: crate::ws::unregistered_trigger(),
      stopping: Arc::new(AtomicBool::new(false)),
      limited: false,
    };
    watches.add_tree(Path::new(""), 0).unwrap();
    // The mount and sub.
    assert_eq!(watches.dirs.len(), 2);
    let top = watches
      .dirs
      .iter()
      .find(|(_, (rel, _))| rel.as_os_str().is_empty())
      .map(|(wd, _)| *wd)
      .unwrap();
    // Told of `new`, created as a directory: a link by now.
    watches.handle(
      top,
      libc::IN_CREATE | libc::IN_ISDIR,
      Some(OsStr::new("new")),
    );
    assert_eq!(watches.dirs.len(), 2);
    assert!(
      watches
        .dirs
        .values()
        .all(|(rel, _)| !rel.starts_with("new"))
    );
    std::fs::remove_dir_all(&base).unwrap();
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
