//! The record of the clear that removed the contents of a mount
//! target on the device when Periphery stopped. The record is the
//! file `.<target>.cicada-cleared`, in the same directory as the
//! target. The file contains the time of the clear.
//!
//! The first sync after a start fills the target again. For most
//! hooks, this refill is not a change: an application that operated
//! while Periphery did not operate keeps the contents that it read.
//! But the container engine can start an application while the target
//! is empty, for example when Docker starts again. Such an application
//! read no contents. The record gives the start of the time in which
//! the target was empty. A `container=` hook restarts the containers
//! that started in that time (refer to [crate::hooks::Refill]).
//!
//! A clear writes the record only if it removed the contents of a
//! file. If a record is there, the clear keeps it: no sync filled the
//! target after the clear of that record. The first sync of a start
//! removes the record ([forget]). With no record, the time has no
//! start. For example, a reboot removes the tmpfs of the mount root,
//! and the record with it.
//!
//! The record is in the same directory as the target, and not in the
//! target. The record of a revocation has the same position (refer to
//! [crate::filesystem::revoked]). An error of a step does not stop a
//! mount. A record that Periphery cannot read gives a time with no
//! start. The hook then restarts more containers, and not less.

use std::{
  ffi::{OsStr, OsString},
  io::{self, Write as _},
  path::Path,
  time::SystemTime,
};

use anyhow::Context as _;

use crate::{
  config::periphery_config,
  filesystem::{
    NAME_MAX,
    safe::{FileRead, hidden_name, is_absent, read_file},
    target::{Target, missing},
  },
};

/// The last part of the name of the record, refer to [record_name].
const SUFFIX: &str = ".cicada-cleared";

/// The maximum length of a record that Periphery reads, in bytes. A
/// time in the format of [write_time] has 31 bytes.
const LIMIT: u64 = 64;

/// The name of the record of the target `name`:
/// `.<name>.cicada-cleared`. If this name is too long for a directory
/// entry, the function makes it shorter, with a hash of the full name.
fn record_name(name: &OsStr) -> OsString {
  hidden_name(name, SUFFIX, NAME_MAX)
}

/// Clears the target at `mountpoint` with `clear`, and records the
/// time of the clear ([record_below]). `clear` gives `true` if it
/// removed the contents of a file. Only that clear writes a record.
/// The result is the result of `clear`.
///
/// The time is from before the clear: a container that starts while
/// the clear operates can read an empty file. A record that Periphery
/// cannot write gives a warning, and the clear stays as it is.
pub fn clear_and_record(
  mountpoint: &Path,
  clear: impl FnOnce() -> bool,
) -> bool {
  clear_and_record_below(
    mountpoint,
    &periphery_config().default_mount_root,
    clear,
  )
}

/// Gets the time from the record of the target at `mountpoint`. The
/// result is `None` if there is no record, or if Periphery cannot
/// read the record.
pub fn read(mountpoint: &Path) -> Option<SystemTime> {
  read_below(mountpoint, &periphery_config().default_mount_root)
}

/// Removes the record of the target at `mountpoint`. The mount loop
/// uses this function after the first sync of a start: the target
/// then has the contents that Cicada gives.
pub fn forget(mountpoint: &Path) -> anyhow::Result<()> {
  forget_below(mountpoint, &periphery_config().default_mount_root)
}

/// The text of the time `at` in a record: RFC 3339 in UTC, with
/// nanoseconds.
fn write_time(at: SystemTime) -> String {
  chrono::DateTime::<chrono::Utc>::from(at)
    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

/// Reads the time from the contents `data` of a record. The result
/// is `None` if the contents are not a time in RFC 3339.
fn parse_time(data: &[u8]) -> Option<SystemTime> {
  let text = std::str::from_utf8(data).ok()?;
  chrono::DateTime::parse_from_rfc3339(text.trim())
    .ok()
    .map(SystemTime::from)
}

/// [clear_and_record], with the mount root `root`.
fn clear_and_record_below(
  mountpoint: &Path,
  root: &Path,
  clear: impl FnOnce() -> bool,
) -> bool {
  let at = SystemTime::now();
  let emptied = clear();
  if emptied && let Err(e) = record_below(mountpoint, root, at) {
    warn!(
      "Failed to record the time of the clear of {mountpoint:?} | the target is cleared all the same, but after the next start a container= hook can restart containers that started before this clear | {e:#}"
    );
  }
  emptied
}

/// Writes the record of the target at `mountpoint`, with the time
/// `at`. `root` is the mount root. If a record is there, this
/// function keeps it: the target is empty from the time of that
/// record. A target with no directory that contains it gets no
/// record: no sync wrote it.
fn record_below(
  mountpoint: &Path,
  root: &Path,
  at: SystemTime,
) -> anyhow::Result<()> {
  let target = match Target::resolve(mountpoint, root) {
    Ok(target) => target,
    Err(e) if missing(&e) => return Ok(()),
    Err(e) => return Err(e),
  };
  let name = record_name(&target.name);
  let mut file = match target.parent.create_new(&name, 0o600) {
    Ok(file) => file,
    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
      return Ok(());
    }
    Err(e) => {
      return Err(e).with_context(|| {
        format!("Failed to write {name:?} beside {mountpoint:?}")
      });
    }
  };
  file
    .write_all(format!("{}\n", write_time(at)).as_bytes())
    .with_context(|| {
      format!("Failed to write {name:?} beside {mountpoint:?}")
    })
}

/// [read], with the mount root `root`.
fn read_below(mountpoint: &Path, root: &Path) -> Option<SystemTime> {
  let target = Target::resolve(mountpoint, root).ok()?;
  let name = record_name(&target.name);
  match read_file(&target.parent, Path::new(&name), LIMIT) {
    Ok(Some(FileRead::Read { data, .. })) => parse_time(&data),
    _ => None,
  }
}

/// [forget], with the mount root `root`.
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
  use std::time::Duration;

  use super::*;

  /// The record is in the same directory as the target and not in the
  /// target. A clear after the first clear keeps the time of the first:
  /// the target is empty from that time. The record goes when the
  /// first sync removes it ([forget_below]). A target with no directory
  /// that contains it gets no record.
  #[test]
  fn the_record_keeps_the_time_of_the_first_clear() {
    let base = crate::tests::util::TestDir::new("cleared-record");
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let first = SystemTime::UNIX_EPOCH
      + Duration::new(1_800_000_000, 123_456_789);
    let second = first + Duration::from_secs(60);
    for target in ["secrets", "app.env"] {
      let mountpoint = root.join(target);
      if target == "secrets" {
        std::fs::create_dir_all(&mountpoint).unwrap();
        std::fs::write(mountpoint.join("DB_PASSWORD"), "").unwrap();
      } else {
        std::fs::write(&mountpoint, "").unwrap();
      }
      assert_eq!(read_below(&mountpoint, &root), None);
      record_below(&mountpoint, &root, first).unwrap();
      record_below(&mountpoint, &root, second).unwrap();
      assert_eq!(read_below(&mountpoint, &root), Some(first));
      assert_eq!(
        std::fs::read_to_string(
          root.join(format!(".{target}{SUFFIX}"))
        )
        .unwrap(),
        "2027-01-15T08:00:00.123456789Z\n"
      );
      if target == "secrets" {
        let listed = std::fs::read_dir(&mountpoint)
          .unwrap()
          .map(|entry| entry.unwrap().file_name())
          .collect::<Vec<_>>();
        assert_eq!(listed, ["DB_PASSWORD"]);
      }
      forget_below(&mountpoint, &root).unwrap();
      forget_below(&mountpoint, &root).unwrap();
      assert_eq!(read_below(&mountpoint, &root), None);
      // After the sync forgot the previous record, a clear writes
      // its own time.
      record_below(&mountpoint, &root, second).unwrap();
      assert_eq!(read_below(&mountpoint, &root), Some(second));
    }
    let unwritten = root.join("missing/dir/.env");
    record_below(&unwritten, &root, first).unwrap();
    assert_eq!(read_below(&unwritten, &root), None);
    forget_below(&unwritten, &root).unwrap();
  }

  /// A record that is not a time gives no time: the hook then
  /// restarts each container that started before the refill.
  /// Periphery does not read a symbolic link at the position of the
  /// record.
  #[test]
  fn a_record_that_is_not_a_time_gives_no_time() {
    let base = crate::tests::util::TestDir::new("cleared-unreadable");
    let root = base.join("root");
    let mountpoint = root.join("secrets");
    std::fs::create_dir_all(&mountpoint).unwrap();
    let record = root.join(format!(".secrets{SUFFIX}"));
    for contents in ["", "yesterday\n", "1800000000\n"] {
      std::fs::write(&record, contents).unwrap();
      assert_eq!(
        read_below(&mountpoint, &root),
        None,
        "{contents:?}"
      );
    }
    std::fs::remove_file(&record).unwrap();
    let elsewhere = base.join("elsewhere");
    std::fs::write(&elsewhere, "2027-01-15T08:00:00Z\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &record).unwrap();
    assert_eq!(read_below(&mountpoint, &root), None);
  }

  /// Only a clear that removed the contents of a file writes the
  /// record, with the time from before the clear.
  #[test]
  fn only_a_clear_that_emptied_contents_records() {
    let base = crate::tests::util::TestDir::new("cleared-clear");
    let root = base.join("root");
    let mountpoint = root.join("secrets");
    std::fs::create_dir_all(&mountpoint).unwrap();
    let mut called = false;
    assert!(!clear_and_record_below(&mountpoint, &root, || {
      called = true;
      false
    }));
    assert!(called);
    assert_eq!(read_below(&mountpoint, &root), None);

    let before = SystemTime::now();
    let mut during = None;
    assert!(clear_and_record_below(&mountpoint, &root, || {
      during = Some(SystemTime::now());
      true
    }));
    let recorded = read_below(&mountpoint, &root).unwrap();
    assert!(before <= recorded && recorded <= during.unwrap());
  }
}
