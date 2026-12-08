//! What a sync pass did to a mount's bytes on disk, and the rule
//! deciding whether the change hooks fire for it.

use std::{
  collections::HashSet,
  ffi::OsStr,
  fmt,
  path::{Path, PathBuf},
};

use crate::filesystem::safe::{Dir, Kind, WriteOutcome};

/// The changes made to a mount's target since the hooks last heard
/// of it, recorded by the writers (env file, secret directory, tmpfs
/// tree or file) as they go and judged by [SyncChanges::fires].
///
/// A failed pass keeps what it already did: the mount loop carries
/// the changes over to the next pass, and across remount attempts,
/// until a pass succeeds and reports them (see
/// [crate::mount::run_sync_loop]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncChanges {
  /// Files (and directories) created or rewritten.
  pub written: usize,
  /// Entries removed.
  pub removed: usize,
  /// Entries renamed (a node moved in Cicada).
  pub moved: usize,
  /// Whether any regular file held bytes before periphery touched
  /// it, rewritten or not. False for a fresh target, and for one
  /// the shutdown clear truncated: that is what tells "periphery
  /// came back" from "the contents changed while periphery was
  /// down".
  pub held_contents: bool,
  /// The target-relative paths written since the changes were last
  /// reported. A later pass finding one of them unchanged (or
  /// rewriting it) sees periphery's own bytes, not what the target
  /// held before: its before state was recorded by the write.
  written_paths: HashSet<PathBuf>,
  /// The target-relative paths that entries were renamed to since
  /// the changes were last reported ([SyncChanges::moved_to]). What
  /// is at such a path, or below such a directory, was somewhere
  /// else before, and no write records it.
  moved_paths: HashSet<PathBuf>,
  /// `true` if a sync made the target itself: a Kubernetes object
  /// that was not there ([SyncChanges::made_target]).
  made: bool,
  /// `true` if a write put contents in a file of the target after the
  /// last report of the changes ([SyncChanges::wrote_contents]).
  wrote_contents: bool,
  /// The target-relative paths of the files with contents that a pass
  /// found and kept, after the last report of the changes
  /// ([SyncChanges::found_contents]).
  found_paths: HashSet<PathBuf>,
}

impl SyncChanges {
  /// Records what the write of the file at `path` (relative to the
  /// target) did. `wanted_len` is the length of the contents
  /// written: an untouched non-empty file still means the target
  /// held contents.
  pub fn record(
    &mut self,
    path: &Path,
    outcome: WriteOutcome,
    wanted_len: usize,
  ) {
    let before = !self.written_paths.contains(path);
    match outcome {
      WriteOutcome::Unchanged => {
        self.held_contents |= before && wanted_len > 0;
        if before && wanted_len > 0 {
          self.found_paths.insert(path.to_path_buf());
        }
      }
      WriteOutcome::Created => {
        self.written += 1;
        self.wrote_contents |= wanted_len > 0;
        self.found_paths.remove(path);
        self.written_paths.insert(path.to_path_buf());
      }
      WriteOutcome::Replaced { previous_empty } => {
        self.written += 1;
        self.wrote_contents |= wanted_len > 0;
        self.held_contents |= before && !previous_empty;
        self.found_paths.remove(path);
        self.written_paths.insert(path.to_path_buf());
      }
    }
  }

  /// Tells if a write put contents in a file of the target (a key of
  /// a Kubernetes object) after the last report of the changes. A
  /// directory that a sync made, a file that a sync made empty, and a
  /// removal do not count.
  pub fn wrote_contents(&self) -> bool {
    self.wrote_contents
  }

  /// Tells if a file of the target has contents that a pass found and
  /// kept after the last report of the changes. No write of this
  /// Periphery recorded these contents: for example, a previous start
  /// wrote them and then stopped with no clear. The pass did not
  /// change the file, or it wrote the same contents again
  /// ([WriteOutcome::Unchanged]).
  ///
  /// A file that a pass removed does not count. A file that a pass
  /// wrote does not count: [SyncChanges::wrote_contents] tells about
  /// it. A write that stops with an error can make the file empty.
  /// Because of this, a file stops to count when a pass starts to
  /// write it ([SyncChanges::writing]). If the write stops with an
  /// error and the file has contents after it, the file counts again
  /// ([SyncChanges::write_stopped]).
  pub fn found_contents(&self) -> bool {
    !self.found_paths.is_empty()
  }

  /// Records that a pass starts to write the file at `path` (relative
  /// to the target). From this point, the contents that the pass
  /// found in the file do not count ([SyncChanges::found_contents]).
  /// A write that stops with an error can make the file empty. The
  /// write records its result ([SyncChanges::record]), or its error
  /// ([SyncChanges::write_stopped]).
  pub fn writing(&mut self, path: &Path) {
    self.found_paths.remove(path);
  }

  /// Records the file at `path` (relative to the target) after its
  /// write stopped with an error. The file has the name `name` in
  /// `dir`. If it is a regular file with contents after the error, it
  /// counts ([SyncChanges::found_contents]).
  ///
  /// A write can stop before it changes the file: for example, it
  /// cannot open the file, or a replace cannot write its staging
  /// file. The file then keeps its contents. A write can also stop
  /// after it wrote the file, when it cannot set the owner. A write
  /// that stops while it changes the file makes the file empty, and
  /// an empty file does not count.
  pub fn write_stopped(
    &mut self,
    dir: &Dir,
    name: &OsStr,
    path: &Path,
  ) {
    if dir
      .stat(name)
      .is_ok_and(|stat| stat.kind == Kind::File && stat.size > 0)
    {
      self.found_paths.insert(path.to_path_buf());
    }
  }

  /// The directory at `path` created.
  pub fn created(&mut self, path: &Path) {
    self.written += 1;
    self.written_paths.insert(path.to_path_buf());
  }

  /// The entry at `path` looked at and kept, with the size of a
  /// regular file (0 for anything else).
  pub fn seen(&mut self, path: &Path, size: u64) {
    let found = size > 0 && !self.written_paths.contains(path);
    self.held_contents |= found;
    if found {
      self.found_paths.insert(path.to_path_buf());
    }
  }

  /// The entry at `path` removed, knowing whether it held contents
  /// (a file: non-empty; a directory: any file below it was, not
  /// counting the ones periphery wrote, see [SyncChanges::wrote]).
  pub fn remove_entry(&mut self, path: &Path, held_contents: bool) {
    self.removed += 1;
    self.held_contents |=
      held_contents && !self.written_paths.contains(path);
    self.found_paths.retain(|found| !found.starts_with(path));
  }

  /// Whether periphery wrote the entry at `path` (relative to the
  /// target) since the changes were last reported: bytes found
  /// there are its own, not contents the target held.
  pub fn wrote(&self, path: &Path) -> bool {
    self.written_paths.contains(path)
  }

  /// Records that the sync made the target itself: the Kubernetes
  /// object was not there. A pod that uses the object waited for it.
  pub fn made_target(&mut self) {
    self.made = true;
  }

  /// Tells if a sync made the target itself
  /// ([SyncChanges::made_target]).
  pub fn made(&self) -> bool {
    self.made
  }

  /// Removes the record of [SyncChanges::made_target]. The sync that
  /// made the target did not complete. A subsequent sync must not
  /// report the record: the pods that used the target started in the
  /// time between.
  pub fn forget_made(&mut self) {
    self.made = false;
  }

  /// An entry renamed to `path` (relative to the target).
  pub fn moved_to(&mut self, path: &Path) {
    self.moved += 1;
    self.moved_paths.insert(path.to_path_buf());
  }

  /// `count` entries renamed, for a test that needs no path.
  #[cfg(test)]
  pub fn moved(&mut self, count: usize) {
    self.moved += count;
  }

  /// Whether a rename put the entry at `path` (relative to the
  /// target) in its place, itself or a directory that contains it,
  /// since the changes were last reported.
  pub fn moved_onto(&self, path: &Path) -> bool {
    self.moved_paths.iter().any(|moved| path.starts_with(moved))
  }

  /// Adds what `other` recorded after these.
  #[cfg(test)]
  pub fn merge(&mut self, other: SyncChanges) {
    self.written += other.written;
    self.removed += other.removed;
    self.moved += other.moved;
    self.held_contents |= other.held_contents;
    self.made |= other.made;
    self.wrote_contents |= other.wrote_contents;
    // What `other` wrote is not found any more, and what it found
    // after a write of these is no contents from before.
    for path in &other.written_paths {
      self.found_paths.remove(path);
    }
    self.found_paths.extend(
      other
        .found_paths
        .into_iter()
        .filter(|path| !self.written_paths.contains(path)),
    );
    self.written_paths.extend(other.written_paths);
    self.moved_paths.extend(other.moved_paths);
  }

  /// How many entries changed on disk.
  pub fn changed(&self) -> usize {
    self.written + self.removed + self.moved
  }

  /// Whether the change hooks fire for this pass: any change after
  /// the mount's first successful sync, and on the first sync only
  /// when the target already held contents. With the default
  /// `clear=true` periphery's own shutdown truncates every file, so
  /// the refill on the next start must not restart every app; with
  /// `clear=false` the contents survive, and differing ones mean a
  /// change happened while periphery was down, which the app has
  /// not seen.
  ///
  /// A first sync that does not fire can write contents to a target
  /// that had no contents. The mount loop then reports a refill
  /// ([super::HookTrigger::Refill]). Only a `container=` hook runs for
  /// a refill. It restarts only the containers that started while the
  /// target had no contents.
  pub fn fires(&self, first_sync: bool) -> bool {
    self.changed() > 0 && (!first_sync || self.held_contents)
  }
}

impl fmt::Display for SyncChanges {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "{} written, {} removed, {} moved",
      self.written, self.removed, self.moved
    )
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn changes(outcomes: &[(WriteOutcome, usize)]) -> SyncChanges {
    let mut changes = SyncChanges::default();
    for (i, (outcome, len)) in outcomes.iter().enumerate() {
      changes.record(Path::new(&i.to_string()), *outcome, *len);
    }
    changes
  }

  /// `(fires on the first sync, fires later)` for each situation.
  fn fires(changes: &SyncChanges) -> (bool, bool) {
    (changes.fires(true), changes.fires(false))
  }

  const REFILLED: WriteOutcome = WriteOutcome::Replaced {
    previous_empty: true,
  };
  const REWRITTEN: WriteOutcome = WriteOutcome::Replaced {
    previous_empty: false,
  };

  #[test]
  fn first_sync_rule() {
    // A fresh target: everything created, nothing was there.
    assert_eq!(
      fires(&changes(&[
        (WriteOutcome::Created, 3),
        (WriteOutcome::Created, 5)
      ])),
      (false, true)
    );
    // A restart with clear=true: files refilled from empty.
    assert_eq!(
      fires(&changes(&[(REFILLED, 3), (REFILLED, 5)])),
      (false, true)
    );
    // A restart with clear=false and a change made in between.
    assert_eq!(
      fires(&changes(&[
        (REWRITTEN, 3),
        (WriteOutcome::Unchanged, 5)
      ])),
      (true, true)
    );
    // Nothing changed at all.
    assert_eq!(
      fires(&changes(&[
        (WriteOutcome::Unchanged, 3),
        (WriteOutcome::Unchanged, 5)
      ])),
      (false, false)
    );
    // A secret added next to non-empty siblings.
    assert_eq!(
      fires(&changes(&[
        (WriteOutcome::Created, 3),
        (WriteOutcome::Unchanged, 5)
      ])),
      (true, true)
    );
    // An unchanged empty file is not "held contents".
    assert_eq!(
      fires(&changes(&[
        (WriteOutcome::Created, 3),
        (WriteOutcome::Unchanged, 0)
      ])),
      (false, true)
    );

    // Removals: an empty (truncated) file removed on the first
    // sync is a cleared target being reshaped, a non-empty one is
    // real contents going away.
    let mut removed_empty = SyncChanges::default();
    removed_empty.remove_entry(Path::new("a"), false);
    assert_eq!(fires(&removed_empty), (false, true));
    let mut removed_full = SyncChanges::default();
    removed_full.remove_entry(Path::new("a"), true);
    assert_eq!(fires(&removed_full), (true, true));

    // Moves and created directories count as changes; a kept
    // non-empty entry as held contents.
    let mut moved = SyncChanges::default();
    moved.moved(2);
    assert_eq!(moved.changed(), 2);
    assert_eq!(fires(&moved), (false, true));
    moved.seen(Path::new("a"), 7);
    assert_eq!(fires(&moved), (true, true));
    let mut dir = SyncChanges::default();
    dir.created(Path::new("d"));
    assert_eq!(dir.changed(), 1);
  }

  /// A clear=true restart whose first attempt refilled a file and
  /// then failed: the retry finds that file non-empty and
  /// unchanged, but those are periphery's own bytes. The first sync
  /// still does not fire.
  #[test]
  fn a_retried_first_sync_ignores_its_own_writes() {
    let mut pending = SyncChanges::default();
    // Attempt 1: refills a, creates the directory d with f, fails.
    pending.record(Path::new("a"), REFILLED, 3);
    pending.created(Path::new("d"));
    pending.record(Path::new("d/f"), WriteOutcome::Created, 2);
    // Attempt 2: a and d/f unchanged, b refilled, d/f removed.
    pending.record(Path::new("a"), WriteOutcome::Unchanged, 3);
    pending.seen(Path::new("d/f"), 2);
    pending.record(Path::new("b"), REFILLED, 5);
    pending.remove_entry(Path::new("d"), true);
    assert!(!pending.held_contents);
    assert_eq!(pending.changed(), 5);
    assert_eq!(fires(&pending), (false, true));

    // What the first attempt never reached still counts: c held
    // contents before periphery started.
    pending.record(Path::new("c"), WriteOutcome::Unchanged, 4);
    assert_eq!(fires(&pending), (true, true));
    // So does a rewrite of a file held before, once.
    let mut pending = SyncChanges::default();
    pending.record(Path::new("a"), REWRITTEN, 3);
    pending.record(Path::new("a"), REWRITTEN, 3);
    assert!(pending.held_contents);
    assert_eq!(pending.written, 2);
  }

  /// Only a write that put contents in a file counts. Contents that
  /// were in the file before, a directory, an empty file, a removal,
  /// and a move do not.
  #[test]
  fn only_a_write_with_contents_wrote_contents() {
    for (outcome, len, wrote) in [
      (WriteOutcome::Created, 3, true),
      (REFILLED, 3, true),
      (REWRITTEN, 3, true),
      (WriteOutcome::Created, 0, false),
      (REWRITTEN, 0, false),
      (WriteOutcome::Unchanged, 3, false),
    ] {
      assert_eq!(
        changes(&[(outcome, len)]).wrote_contents(),
        wrote,
        "{outcome:?}, {len} bytes"
      );
    }
    let mut other = SyncChanges::default();
    other.created(Path::new("d"));
    other.remove_entry(Path::new("a"), true);
    other.moved_to(Path::new("b"));
    other.seen(Path::new("c"), 7);
    assert_eq!(other.changed(), 3);
    assert!(!other.wrote_contents());
    // The flag stays until the changes are reported.
    other.merge(changes(&[(WriteOutcome::Created, 3)]));
    other.record(Path::new("e"), WriteOutcome::Unchanged, 3);
    assert!(other.wrote_contents());
  }

  /// Contents that a pass found count while their file keeps them.
  /// These files count: a file that a pass found and kept, and a file
  /// in which a write put the same contents again. A file that a pass
  /// removed, wrote, or started to write does not count. Also, the
  /// contents that a write of this Periphery put in a file do not
  /// count: [SyncChanges::wrote_contents] tells about them. The
  /// conditions that start the change hooks do not change
  /// ([SyncChanges::held_contents]).
  #[test]
  fn found_contents_count_while_the_file_keeps_them() {
    let a = Path::new("a");
    let found = |steps: &dyn Fn(&mut SyncChanges)| {
      let mut changes = SyncChanges::default();
      steps(&mut changes);
      (changes.found_contents(), changes.held_contents)
    };

    // Found and kept, or written again with the same contents.
    assert_eq!(found(&|c| c.seen(a, 3)), (true, true));
    assert_eq!(
      found(&|c| c.record(a, WriteOutcome::Unchanged, 3)),
      (true, true)
    );
    assert_eq!(
      found(&|c| {
        c.seen(a, 3);
        c.writing(a);
        c.record(a, WriteOutcome::Unchanged, 3);
      }),
      (true, true)
    );
    // Empty files.
    assert_eq!(found(&|c| c.seen(a, 0)), (false, false));
    assert_eq!(
      found(&|c| c.record(a, WriteOutcome::Unchanged, 0)),
      (false, false)
    );

    // A write that started: it can stop part way, which makes the
    // file empty.
    assert_eq!(
      found(&|c| {
        c.seen(a, 3);
        c.writing(a);
      }),
      (false, true)
    );
    // Contents that a write changed, also to no contents.
    for len in [3, 0] {
      let mut changes = SyncChanges::default();
      changes.seen(a, 3);
      changes.writing(a);
      changes.record(a, REWRITTEN, len);
      assert!(!changes.found_contents(), "{len} bytes");
      assert!(changes.held_contents);
      assert_eq!(changes.wrote_contents(), len > 0);
    }
    // The write of a single file target records its result, with no
    // call of `writing` before it.
    for outcome in [REWRITTEN, WriteOutcome::Created] {
      assert_eq!(
        found(&|c| {
          c.record(a, WriteOutcome::Unchanged, 3);
          c.record(a, outcome, 0);
        }),
        (false, true),
        "{outcome:?}"
      );
    }
    // Removed: the file itself, or a directory with the file.
    assert_eq!(
      found(&|c| {
        c.seen(a, 3);
        c.remove_entry(a, true);
      }),
      (false, true)
    );
    assert_eq!(
      found(&|c| {
        c.seen(Path::new("d/a"), 3);
        c.seen(Path::new("da"), 3);
        c.remove_entry(Path::new("d"), true);
      }),
      (true, true)
    );
    assert_eq!(
      found(&|c| {
        c.seen(Path::new("d/a"), 3);
        c.remove_entry(Path::new("d"), true);
      }),
      (false, true)
    );
    // A removal of a file with contents is no file that stays.
    assert_eq!(found(&|c| c.remove_entry(a, true)), (false, true));

    // The contents of a write of this Periphery, which a subsequent
    // pass finds.
    let mut own = changes(&[(WriteOutcome::Created, 3)]);
    own.seen(Path::new("0"), 3);
    own.record(Path::new("0"), WriteOutcome::Unchanged, 3);
    assert!(!own.found_contents());
    assert!(own.wrote_contents());

    // What a prune found, merged with a write that came after it.
    let mut pruned = SyncChanges::default();
    pruned.seen(Path::new("0"), 3);
    pruned.seen(Path::new("1"), 3);
    pruned.merge(changes(&[(REWRITTEN, 3)]));
    assert!(pruned.found_contents());
    pruned.merge(changes(&[(REWRITTEN, 3), (REWRITTEN, 3)]));
    assert!(!pruned.found_contents());
  }

  /// After a write stopped with an error, a file counts if it has
  /// contents ([SyncChanges::write_stopped]). The write can stop
  /// before it changes the file, and the file then keeps the contents
  /// that the pass found. An empty file, a file that is not there, a
  /// symbolic link, and a directory do not count.
  #[test]
  fn a_file_counts_after_a_stopped_write_while_it_has_contents() {
    let root = crate::tests::util::temp_root("write-stopped");
    let dir = Dir::open(&root).unwrap();
    std::fs::write(root.join("kept"), "abc").unwrap();
    std::fs::write(root.join("empty"), "").unwrap();
    std::os::unix::fs::symlink(root.join("kept"), root.join("link"))
      .unwrap();
    std::fs::create_dir(root.join("dir")).unwrap();
    let counts = |name: &str| {
      let mut changes = SyncChanges::default();
      changes.seen(Path::new(name), 3);
      changes.writing(Path::new(name));
      changes.write_stopped(&dir, OsStr::new(name), Path::new(name));
      changes.found_contents()
    };

    assert!(counts("kept"));
    for name in ["empty", "gone", "link", "dir"] {
      assert!(!counts(name), "{name}");
    }

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn display() {
    let mut a = changes(&[(WriteOutcome::Created, 1)]);
    a.remove_entry(Path::new("x"), true);
    a.moved(1);
    assert_eq!(
      (a.written, a.removed, a.moved, a.held_contents),
      (1, 1, 1, true)
    );
    assert_eq!(a.changed(), 3);
    assert_eq!(a.to_string(), "1 written, 1 removed, 1 moved");
  }
}
