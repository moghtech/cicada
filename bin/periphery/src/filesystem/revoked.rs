//! The record that a revocation emptied a mount's target on the
//! device (an env file, a secret directory, a tmpfs), see
//! [crate::mount::Revocation]: an empty file `.<target>.cicada-revoked`
//! beside the target, in the directory holding it.
//!
//! The revocation clear empties the target the way the shutdown clear
//! does, and runs the change hooks: the apps restart into the empty
//! target. Without a record, the refill after a Periphery restart
//! could not be told from the refill after a shutdown clear, which
//! is no change (the apps kept what they read), and the apps
//! restarted into the empty target would never hear of it. A refill
//! after a shutdown clear goes only to the `container=` hooks, for
//! the containers that started while the target had no contents
//! ([crate::hooks::HookTrigger::Refill]).
//!
//! Beside the target rather than in it: an app lists a secret
//! directory or a tmpfs whole, and reads an env file whole, so the
//! record is never among what it takes for its secrets. Nor is it
//! inside another mount's directory: a mount nested in another is
//! refused at startup (see `mount::collide`), so the directory
//! holding a target belongs to no other mount. It lives on the same
//! storage as the target's own directory entry, so it goes the way
//! the target goes: a tmpfs mount root emptied by a reboot takes
//! both. The directory is the one each sync pass reaches the target
//! through ([Target]), without following a symlink below the mount
//! root.
//!
//! Every step is best effort: the record only decides whether the
//! hooks run for a refill after a restart, so failing to write or
//! remove it never fails a mount. The caller logs it.

use std::{
  ffi::{OsStr, OsString},
  io,
  path::Path,
};

use anyhow::Context as _;

use crate::{
  config::periphery_config,
  filesystem::{
    NAME_MAX,
    safe::{Kind, hidden_name, is_absent},
    target::{Target, missing},
  },
};

/// The suffix of the record's name, see [record_name].
const SUFFIX: &str = ".cicada-revoked";

/// The record's name beside the target `name`:
/// `.<name>.cicada-revoked`, shortened (with a hash of the whole
/// name) when that would not fit a directory entry.
fn record_name(name: &OsStr) -> OsString {
  hidden_name(name, SUFFIX, NAME_MAX)
}

/// Whether the record of the target at `mountpoint` is there: the
/// last revocation clear of the target was not followed by a
/// successful pass (in this process or one before it).
pub fn recorded(mountpoint: &Path) -> bool {
  recorded_below(mountpoint, &periphery_config().default_mount_root)
}

/// Writes the record of the target at `mountpoint`, before the
/// revocation clear empties it: a crash between the two then leaves
/// a record beside a target that still holds its contents, whose
/// refill changes nothing, so no hook runs for it; the other order
/// would leave an emptied target without one. A target whose
/// directory does not exist yet was never written, and needs no
/// record. Neither does one the clear then finds nothing to empty
/// in (a mount refused from its start): the loop removes the
/// record again ([forget]), so its first sync after a restart is a
/// refill and not a change (see [crate::mount::run_sync_loop]).
pub fn record(mountpoint: &Path) -> anyhow::Result<()> {
  record_below(mountpoint, &periphery_config().default_mount_root)
}

/// [record], a failure logged rather than returned: the clear goes
/// on without its record, only a refill after a restart then runs
/// no hook.
pub fn record_logged(mountpoint: &Path) {
  if let Err(e) = record(mountpoint) {
    warn!(
      "Failed to record the revocation clear of {mountpoint:?} | the target is cleared all the same, but should Periphery restart before the access comes back, the refill will not run the change hooks | {e:#}"
    );
  }
}

/// Removes the record of the target at `mountpoint` once a pass
/// synced it: the target holds what Core serves again. Also after
/// a clear which emptied nothing, where no earlier clear left it.
pub fn forget(mountpoint: &Path) -> anyhow::Result<()> {
  forget_below(mountpoint, &periphery_config().default_mount_root)
}

/// [recorded], `root` the mount root.
fn recorded_below(mountpoint: &Path, root: &Path) -> bool {
  Target::resolve(mountpoint, root).is_ok_and(|target| {
    target
      .parent
      .kind(&record_name(&target.name))
      .is_ok_and(|kind| kind == Kind::File)
  })
}

/// [record], `root` the mount root.
fn record_below(
  mountpoint: &Path,
  root: &Path,
) -> anyhow::Result<()> {
  let target = match Target::resolve(mountpoint, root) {
    Ok(target) => target,
    Err(e) if missing(&e) => return Ok(()),
    Err(e) => return Err(e),
  };
  let name = record_name(&target.name);
  match target.parent.create_new(&name, 0o600) {
    Ok(_) => Ok(()),
    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
    Err(e) => Err(e).with_context(|| {
      format!("Failed to write {name:?} beside {mountpoint:?}")
    }),
  }
}

/// [forget], `root` the mount root.
fn forget_below(
  mountpoint: &Path,
  root: &Path,
) -> anyhow::Result<()> {
  let target = match Target::resolve(mountpoint, root) {
    Ok(target) => target,
    Err(e) if missing(&e) => return Ok(()),
    Err(e) => return Err(e),
  };
  let name = record_name(&target.name);
  match target.parent.unlink(&name) {
    Ok(()) => Ok(()),
    Err(e) if is_absent(&e) => Ok(()),
    Err(e) => Err(e).with_context(|| {
      format!("Failed to remove {name:?} beside {mountpoint:?}")
    }),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The record sits beside the target, never in it: a secret
  /// directory or a tmpfs lists only what it held, an env file is
  /// untouched. It is written once, removed once, and a target
  /// whose directory is missing needs none.
  #[test]
  fn the_record_sits_beside_the_target() {
    let base = crate::tests::util::temp_root("revoked-record");
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    for target in ["secrets", "app.env"] {
      let mountpoint = root.join(target);
      if target == "secrets" {
        std::fs::create_dir_all(&mountpoint).unwrap();
        std::fs::write(mountpoint.join("DB_PASSWORD"), "").unwrap();
      } else {
        std::fs::write(&mountpoint, "").unwrap();
      }
      assert!(!recorded_below(&mountpoint, &root));
      record_below(&mountpoint, &root).unwrap();
      // Twice is once.
      record_below(&mountpoint, &root).unwrap();
      assert!(recorded_below(&mountpoint, &root));
      assert!(
        root.join(format!(".{target}{SUFFIX}")).is_file(),
        "{target}"
      );
      if target == "secrets" {
        let listed = std::fs::read_dir(&mountpoint)
          .unwrap()
          .map(|entry| entry.unwrap().file_name())
          .collect::<Vec<_>>();
        assert_eq!(listed, ["DB_PASSWORD"]);
      } else {
        assert_eq!(std::fs::read(&mountpoint).unwrap(), b"");
      }
      forget_below(&mountpoint, &root).unwrap();
      forget_below(&mountpoint, &root).unwrap();
      assert!(!recorded_below(&mountpoint, &root));
    }
    // Never written there: nothing to record, nothing recorded.
    let unwritten = root.join("missing/dir/.env");
    record_below(&unwritten, &root).unwrap();
    assert!(!recorded_below(&unwritten, &root));
    forget_below(&unwritten, &root).unwrap();
    // Outside the root, the operator's path, beside the target too.
    let outside = base.join("outside/.env");
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    record_below(&outside, &root).unwrap();
    assert!(base.join("outside/..env.cicada-revoked").is_file());
    assert!(recorded_below(&outside, &root));
    std::fs::remove_dir_all(&base).unwrap();
  }

  /// A record that cannot be written is an error for the caller to
  /// log, never a panic: a read-only directory holding the target.
  #[test]
  fn a_record_that_cannot_be_written_is_an_error() {
    use std::os::unix::fs::PermissionsExt as _;
    if crate::filesystem::safe::is_root() {
      // Root writes a read-only directory all the same.
      return;
    }
    let base = crate::tests::util::temp_root("revoked-read-only");
    let dir = base.join("ro");
    std::fs::create_dir_all(&dir).unwrap();
    let mountpoint = dir.join(".env");
    std::fs::write(&mountpoint, "A=1\n").unwrap();
    std::fs::set_permissions(
      &dir,
      std::fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    let e =
      record_below(&mountpoint, &base.join("root")).unwrap_err();
    assert!(format!("{e:#}").contains("Failed to write"), "{e:#}");
    assert!(!recorded_below(&mountpoint, &base.join("root")));
    std::fs::set_permissions(
      &dir,
      std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::remove_dir_all(&base).unwrap();
  }
}
