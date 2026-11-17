//! User queries, by concern:
//!
//! - [crud]: reads and lookups, the creates, and the auth surface's
//!   own-profile edits. Every create (a sign up, the init admin,
//!   CreateUser) inserts through its `user_insert`.
//! - [external_login]: the links to login providers, and the group
//!   / admin mapping of a provider's report.
//! - [workload]: the users of workload identity rules.
//! - [second_factor]: TOTP and passkey.
//! - [guarded]: the [AdminGuard], and the writes that can stand
//!   an admin down (UpdateUser, the user deletes) inside it.
//!   [sign_up_user] and [create_first_user] take it for its lock
//!   alone, so only one of them hands out the first user's flags.
//!
//! [dedupe] is here: the sign up, the external login sync and the
//! workload rules all store groups through it (and a device's
//! public key list goes through it too).
//!
//! What the submodules make public is re-exported here, so callers
//! name it `query::user::…`.

mod crud;
mod external_login;
mod guarded;
mod second_factor;
mod workload;

pub use crud::*;
pub use external_login::*;
pub use guarded::*;
pub use second_factor::*;
pub use workload::*;

/// The groups (or any list) without repeats, the first of each kept
/// in order. Linear: a set of what was kept answers "seen before",
/// since a list is as long as a request body carries and this runs
/// before the checks that would refuse the request. A scan of the
/// kept entries per entry made a 400,000 name list minutes of one
/// runtime worker.
pub(crate) fn dedupe<T: Eq + std::hash::Hash>(
  items: Vec<T>,
) -> Vec<T> {
  // Which entries to keep, decided on borrows so nothing is cloned.
  let keep = {
    let mut seen =
      std::collections::HashSet::with_capacity(items.len());
    items
      .iter()
      .map(|item| seen.insert(item))
      .collect::<Vec<_>>()
  };
  items
    .into_iter()
    .zip(keep)
    .filter_map(|(item, keep)| keep.then_some(item))
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn groups(groups: &[&str]) -> Vec<String> {
    groups.iter().map(|group| group.to_string()).collect()
  }

  #[test]
  fn dedupe_keeps_first_occurrences_in_order() {
    assert_eq!(
      dedupe(groups(&["b", "a", "b", "c", "a"])),
      ["b", "a", "c"]
    );
  }

  /// An entry that counts how often it is compared, so the test
  /// below measures the work of [dedupe] in comparisons rather than
  /// in wall clock time, which a loaded machine (the database suites
  /// run beside the unit tests) stretches at will.
  struct Counted<'a> {
    value: usize,
    comparisons: &'a std::cell::Cell<usize>,
  }

  impl PartialEq for Counted<'_> {
    fn eq(&self, other: &Self) -> bool {
      self.comparisons.set(self.comparisons.get() + 1);
      self.value == other.value
    }
  }

  impl Eq for Counted<'_> {}

  impl std::hash::Hash for Counted<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
      self.value.hash(state);
    }
  }

  /// A request body of 2 MiB carries ~400,000 short group names, and
  /// [dedupe] runs before the checks that would refuse the request,
  /// so it must be linear: a set of what was kept answers "seen
  /// before" with about one comparison per entry. The quadratic scan
  /// it replaced compared each entry with every one kept before it
  /// (millions of comparisons for this list, minutes for a 2 MiB
  /// one). Counted, not timed, so the result does not depend on how
  /// busy the machine is.
  #[test]
  fn dedupe_is_linear_in_the_list() {
    const COUNT: usize = 2_000;
    let comparisons = std::cell::Cell::new(0);
    let entry = |value| Counted {
      value,
      comparisons: &comparisons,
    };
    let mut items = (0..COUNT).map(entry).collect::<Vec<_>>();
    // Every entry again, behind the first pass: all dropped.
    items.extend((0..COUNT).map(entry));
    let deduped = dedupe(items);
    assert_eq!(deduped.len(), COUNT);
    assert!(
      deduped.iter().enumerate().all(|(i, item)| item.value == i)
    );
    // One comparison for each repeat, plus the few the set makes on
    // a tag collision; a scan of the kept entries makes about
    // COUNT * COUNT here.
    assert!(
      comparisons.get() <= 2 * COUNT,
      "deduping {} entries made {} comparisons",
      2 * COUNT,
      comparisons.get()
    );
  }
}
