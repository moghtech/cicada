//! What a sync pass did to a mount's bytes on disk, and the rule
//! deciding whether the change hooks fire for it.

use std::{
  collections::HashSet,
  fmt,
  path::{Path, PathBuf},
};

use crate::filesystem::safe::WriteOutcome;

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
        self.held_contents |= before && wanted_len > 0
      }
      WriteOutcome::Created => {
        self.written += 1;
        self.written_paths.insert(path.to_path_buf());
      }
      WriteOutcome::Replaced { previous_empty } => {
        self.written += 1;
        self.held_contents |= before && !previous_empty;
        self.written_paths.insert(path.to_path_buf());
      }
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
    self.held_contents |=
      size > 0 && !self.written_paths.contains(path);
  }

  /// The entry at `path` removed, knowing whether it held contents
  /// (a file: non-empty; a directory: any file below it was, not
  /// counting the ones periphery wrote, see [SyncChanges::wrote]).
  pub fn remove_entry(&mut self, path: &Path, held_contents: bool) {
    self.removed += 1;
    self.held_contents |=
      held_contents && !self.written_paths.contains(path);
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
