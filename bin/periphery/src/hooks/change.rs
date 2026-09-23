//! What a sync pass did to a mount's bytes on disk, and the rule
//! deciding whether the change hooks fire for it.

use std::fmt;

use crate::filesystem::tmpfs::sync::WriteOutcome;

/// The changes one sync pass made to a mount's target, accumulated
/// by the writers (env file, secret directory, tmpfs tree or file)
/// and judged by [SyncChanges::fires].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncChanges {
  /// Files (and directories) created or rewritten.
  pub written: usize,
  /// Entries removed.
  pub removed: usize,
  /// Entries renamed (a node moved in Cicada).
  pub moved: usize,
  /// Whether any regular file held bytes before the pass, touched
  /// or not. False for a fresh target, and for one the shutdown
  /// clear truncated: that is what tells "periphery came back" from
  /// "the contents changed while periphery was down".
  pub held_contents: bool,
}

impl SyncChanges {
  /// Records what a file write did. `wanted_len` is the length of
  /// the contents written: an untouched non-empty file still means
  /// the target held contents.
  pub fn record(&mut self, outcome: WriteOutcome, wanted_len: usize) {
    match outcome {
      WriteOutcome::Unchanged => self.held_contents |= wanted_len > 0,
      WriteOutcome::Created => self.written += 1,
      WriteOutcome::Replaced { previous_empty } => {
        self.written += 1;
        self.held_contents |= !previous_empty;
      }
    }
  }

  /// A directory created.
  pub fn created(&mut self) {
    self.written += 1;
  }

  /// An entry looked at and kept, with the size of a regular file
  /// (0 for anything else).
  pub fn seen(&mut self, size: u64) {
    self.held_contents |= size > 0;
  }

  /// An entry removed, knowing whether it held contents (a file:
  /// non-empty; a directory: any file below it was).
  pub fn remove_entry(&mut self, held_contents: bool) {
    self.removed += 1;
    self.held_contents |= held_contents;
  }

  /// `count` entries renamed.
  pub fn moved(&mut self, count: usize) {
    self.moved += count;
  }

  pub fn merge(&mut self, other: SyncChanges) {
    self.written += other.written;
    self.removed += other.removed;
    self.moved += other.moved;
    self.held_contents |= other.held_contents;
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
    for (outcome, len) in outcomes {
      changes.record(*outcome, *len);
    }
    changes
  }

  /// `(fires on the first sync, fires later)` for each situation.
  fn fires(changes: &SyncChanges) -> (bool, bool) {
    (changes.fires(true), changes.fires(false))
  }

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
      fires(&changes(&[
        (
          WriteOutcome::Replaced {
            previous_empty: true
          },
          3
        ),
        (
          WriteOutcome::Replaced {
            previous_empty: true
          },
          5
        ),
      ])),
      (false, true)
    );
    // A restart with clear=false and a change made in between.
    assert_eq!(
      fires(&changes(&[
        (
          WriteOutcome::Replaced {
            previous_empty: false
          },
          3
        ),
        (WriteOutcome::Unchanged, 5),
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
    removed_empty.remove_entry(false);
    assert_eq!(fires(&removed_empty), (false, true));
    let mut removed_full = SyncChanges::default();
    removed_full.remove_entry(true);
    assert_eq!(fires(&removed_full), (true, true));

    // Moves and created directories count as changes; a kept
    // non-empty entry as held contents.
    let mut moved = SyncChanges::default();
    moved.moved(2);
    assert_eq!(moved.changed(), 2);
    assert_eq!(fires(&moved), (false, true));
    moved.seen(7);
    assert_eq!(fires(&moved), (true, true));
    let mut dir = SyncChanges::default();
    dir.created();
    assert_eq!(dir.changed(), 1);
  }

  #[test]
  fn merge_and_display() {
    let mut a = changes(&[(WriteOutcome::Created, 1)]);
    let mut b = SyncChanges::default();
    b.remove_entry(true);
    b.moved(1);
    a.merge(b);
    assert_eq!(
      a,
      SyncChanges {
        written: 1,
        removed: 1,
        moved: 1,
        held_contents: true
      }
    );
    assert_eq!(a.changed(), 3);
    assert_eq!(a.to_string(), "1 written, 1 removed, 1 moved");
  }
}
