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

  /// A request body of 2 MiB carries ~400,000 short group names,
  /// every one distinct: deduping them is linear, well under a
  /// second even in a debug build (the quadratic scan it replaced
  /// took minutes).
  #[test]
  fn dedupe_is_linear_in_the_list() {
    const COUNT: usize = 200_000;
    let mut names =
      (0..COUNT).map(|i| format!("g{i}")).collect::<Vec<_>>();
    // Every name again, behind the first pass: all dropped.
    names.extend((0..COUNT).map(|i| format!("g{i}")));
    let started = std::time::Instant::now();
    let deduped = dedupe(names);
    let took = started.elapsed();
    assert_eq!(deduped.len(), COUNT);
    assert!(
      deduped
        .iter()
        .enumerate()
        .all(|(i, name)| *name == format!("g{i}"))
    );
    assert!(
      took < std::time::Duration::from_secs(1),
      "deduping {} names took {took:?}",
      2 * COUNT
    );
  }
}
