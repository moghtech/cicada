//! User queries, by concern:
//!
//! - [crud]: reads and lookups, the creates, and the auth surface's
//!   own-profile edits. Every create (a sign up, the init admin,
//!   CreateUser) inserts through its `user_insert`.
//! - [external_login]: the links to login providers, and the group
//!   / admin mapping of a provider's report.
//! - [workload]: the users of workload identity rules.
//! - [second_factor]: TOTP and passkey.
//! - [guarded]: the [SuperAdminGuard], and the writes that can stand
//!   a super admin down (UpdateUser, the user deletes) inside it.
//!   [sign_up_user] and [create_first_user] take it for its lock
//!   alone, so only one of them hands out the first user's flags.
//!
//! [dedupe] is here: the sign up, the external login sync and the
//! workload rules all store groups through it.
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

/// The groups without repeats, the first of each kept in order.
pub(crate) fn dedupe(groups: Vec<String>) -> Vec<String> {
  let mut deduped = Vec::with_capacity(groups.len());
  for group in groups {
    if !deduped.contains(&group) {
      deduped.push(group);
    }
  }
  deduped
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
}
