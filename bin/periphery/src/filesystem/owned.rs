//! The record that a target is the target of a mount of this
//! Periphery, for a target that is not in the mount root. The record
//! is the file `.<target>.cicada-mount` in the directory that has
//! the target.
//!
//! In the mount root, each target is the target of its mount. An
//! absolute `local=` can name a directory or a file that is not in
//! the mount root. Such a target possibly has the files of a
//! different application. Periphery removes and clears nothing there
//! before the target is the target of its mount ([own]).
//!
//! A mount gets its target at its first sync ([adopt]): when it
//! mounted a tmpfs there, or when it examined what the target has.
//! The record keeps this for the subsequent starts of Periphery. With
//! the record, a restart knows the files of the previous start. A
//! sync then removes the file of a deleted secret, and a clear
//! removes the contents of the files when Cicada rejects the mount.
//!
//! The record has the device number and the inode number of the
//! target. A different directory or file with the same path usually
//! does not agree with the record, and Periphery examines that target
//! again. A sync can make a new file at the path of a file target.
//! For this, each sync makes sure that the record agrees with the
//! target ([adopt]).
//!
//! The record tells that the target was the target of a mount of
//! this Periphery, and no more than that. It does not name the mount:
//! a mount with a different source gets the target, and Periphery
//! does not examine it. The root of each tmpfs has the same inode
//! number, and a tmpfs can get the device number of a previous tmpfs.
//! A tmpfs that replaces the tmpfs of a mount at the same path can
//! agree with the record.
//!
//! The record is adjacent to the target and not in it. The cause is
//! the same as for the record of a revocation ([super::revoked]): an
//! application reads the full secret directory. The record is on the
//! same storage as the directory entry of the target.
//!
//! An error with the record does not stop the mount. If Periphery
//! cannot write the record, the target is the target of its mount
//! for this start only, and the log tells it one time.

use std::{
  collections::BTreeSet,
  ffi::{OsStr, OsString},
  io::{self, Read as _, Write as _},
  os::unix::fs::MetadataExt as _,
  path::{Path, PathBuf},
  sync::Mutex,
};

use crate::filesystem::{
  NAME_MAX,
  safe::{Kind, hidden_name, is_absent},
  target::Target,
};

/// Gets the device number and the inode number of what is at the
/// target. The function follows the path of the target, as
/// [Target::kind] does for a target that is not in the mount root.
fn identity(target: &Target) -> io::Result<(u64, u64)> {
  std::fs::metadata(target.path())
    .map(|metadata| (metadata.dev(), metadata.ino()))
}

/// The suffix of the name of the record, see [record_name].
const SUFFIX: &str = ".cicada-mount";

/// The most that [recorded] reads of a record: two numbers.
const MAX_RECORD_BYTES: u64 = 64;

/// Gets the name of the record of the target `name`:
/// `.<name>.cicada-mount`. A name that is too long for a directory
/// entry has a hash of the full name.
fn record_name(name: &OsStr) -> OsString {
  hidden_name(name, SUFFIX, NAME_MAX)
}

/// The targets that are the target of their mount in this start of
/// Periphery, by their path. These targets are not in the mount
/// root.
static OWN: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// The targets with a record that Periphery could not write: told
/// one time for each target.
static UNRECORDED: Mutex<BTreeSet<PathBuf>> =
  Mutex::new(BTreeSet::new());

fn locked(
  set: &'static Mutex<BTreeSet<PathBuf>>,
) -> std::sync::MutexGuard<'static, BTreeSet<PathBuf>> {
  set.lock().unwrap_or_else(|e| e.into_inner())
}

/// Tells if the target is the target of its mount: Periphery can
/// remove and clear what is there.
///
/// This is so for each target in the mount root. For a different
/// target, it is so after a mount got the target in this start
/// ([claim], [adopt]). It is also so when the record of a previous
/// start agrees with the target ([recorded]). The function reads the
/// record each time. A record that agrees one time does not make the
/// path the target of the mount until Periphery stops.
pub(crate) fn own(target: &Target) -> bool {
  target.below_root()
    || locked(&OWN).contains(target.path())
    || recorded(target)
}

/// Gets the cause for which a clear does not change `target`: it is
/// not the target of its mount (`ours` is false), and it has
/// contents. No sync of this start wrote them, and no record of a
/// previous start names the target: they are possibly the files of
/// a different application. The result is `None` for a target that
/// a clear can change, and for a target with no contents.
///
/// `held` tells if the target has contents, in the way of the layout
/// of the mount. `None` is for a target that cannot be read, which
/// a clear does not change either. `ours` is [own] for an environment
/// mount, and [own] or the sync state of a previous start for a
/// tmpfs filesystem mount. `tag` starts the text (`[ENV]`,
/// `[TMPFS]`).
///
/// The clears of the two mount kinds use this one rule: they keep
/// the same targets, and they tell it with the same words.
pub(crate) fn kept(
  target: &Target,
  ours: bool,
  tag: &str,
  held: impl FnOnce() -> Option<bool>,
) -> Option<String> {
  if ours {
    return None;
  }
  held()?.then(|| {
    format!(
      "{tag} Not clearing {:?} | it is outside the mount root and has contents that no sync of this start wrote, and no record of a previous start is beside it: the contents are possibly not the mount's own | if a previous start of Periphery left them, remove them",
      target.path()
    )
  })
}

/// Tells in the log that a clear did not change a target that is not
/// the target of its mount: the warning of [kept], or (`kept` is
/// `None`) that the target has nothing of this start.
pub(crate) fn tell_kept(
  kept: Option<String>,
  tag: &str,
  mountpoint: &Path,
) {
  match kept {
    Some(why) => warn!("{why}"),
    None => {
      debug!("{tag} Nothing of this start to clear at {mountpoint:?}")
    }
  }
}

/// Tells if a previous start of Periphery made `target`: it is
/// there, of the kind that the mount writes (`wanted`; each kind for
/// `None`, a mount of a filesystem knows its kind only after a
/// fetch), and it is the target of its mount (`ours`, which reads
/// only a target that is there). The stops of the two mount kinds
/// clear such a target (refer to [crate::mount]).
pub(crate) fn left_by_a_previous_start(
  target: &Target,
  wanted: Option<Kind>,
  ours: impl FnOnce(&Target) -> bool,
) -> bool {
  let there = match target.kind() {
    Ok(Some(kind)) => wanted.is_none_or(|wanted| kind == wanted),
    Ok(None) | Err(_) => false,
  };
  there && ours(target)
}

/// Records in memory that the target is the target of its mount, for
/// this start of Periphery. The function writes no record for the
/// subsequent starts ([adopt] writes it). A target in the mount root
/// is not recorded.
///
/// The sync of a file target calls this function before it writes
/// the file. After a write that stops with an error, the file can
/// have secrets, and a clear must remove them.
pub(crate) fn claim(target: &Target) {
  if !target.below_root() {
    locked(&OWN).insert(target.path().to_path_buf());
  }
}

/// Records that the target is the target of its mount: in memory for
/// this start, and in the record for the subsequent starts. A target
/// in the mount root has no record.
///
/// A mount calls this function when it knows that the target has
/// nothing of a different application. This is so when it mounted a
/// tmpfs there, and when it examined the target in the sync that
/// writes it. Each sync of the mount calls the function again. A
/// record that agrees with the target stays as it is. A target that
/// is a new file or directory since the last sync gets a new record.
pub(crate) fn adopt(target: &Target) {
  if target.below_root() {
    return;
  }
  claim(target);
  match record(target) {
    Ok(written) => {
      locked(&UNRECORDED).remove(target.path());
      if written {
        // One line for each target that a mount gets: the place to
        // look when a `local=` named the directory of something
        // else, which had nothing in it at that time.
        info!(
          "{:?} is the target of a mount of this Periphery from here on (record {:?}) | it is not in the mount root, and each sync removes what is not the mount's there",
          target.path(),
          record_name(&target.name)
        );
      }
    }
    Err(e) => {
      if locked(&UNRECORDED).insert(target.path().to_path_buf()) {
        warn!(
          "Failed to write the record {:?} beside {:?} | the target is the mount's own until Periphery stops | the next start examines it again before its first sync, and does not clear it before that sync | {e}",
          record_name(&target.name),
          target.path()
        );
      }
    }
  }
}

/// Tells if the record of the target agrees with the target as it
/// is at this time: the same device number and inode number. The
/// result is `false` for a target that is not there, for a target
/// with no record, and for a record that Periphery cannot read.
fn recorded(target: &Target) -> bool {
  let Ok(identity) = identity(target) else {
    return false;
  };
  read(target).is_some_and(|found| found == identity)
}

/// Reads the record of the target: the device number and the inode
/// number that it has. A symbolic link with the name of the record
/// is not a record. A file of a different user is not a record: in
/// a directory that each user can write (`/dev/shm`), a different
/// user cannot make a record that makes a target the target of a
/// mount. Such a directory is no safe place for a target all the
/// same, because that user can make the target first. Periphery
/// writes into no file of such a user
/// ([crate::filesystem::safe::write_preserving_inode]), and the
/// start warns for such a directory
/// ([crate::filesystem::target::changeable_by_others]).
fn read(target: &Target) -> Option<(u64, u64)> {
  let file = target
    .parent
    .open_file(
      Path::new(&record_name(&target.name)),
      libc::O_RDONLY,
      0,
    )
    .ok()?;
  let metadata = file.metadata().ok()?;
  // SAFETY: geteuid has no conditions, and it gives no error.
  let periphery = unsafe { libc::geteuid() };
  if !metadata.is_file() || metadata.uid() != periphery {
    return None;
  }
  let mut text = String::new();
  file.take(MAX_RECORD_BYTES).read_to_string(&mut text).ok()?;
  let (device, inode) = text.trim().split_once(':')?;
  Some((device.parse().ok()?, inode.parse().ok()?))
}

/// Writes the record of the target, with the device number and the
/// inode number of the target as it is at this time. A record that
/// agrees with the target stays as it is. The result is `true` if
/// the function wrote a record.
fn record(target: &Target) -> io::Result<bool> {
  let identity = identity(target)?;
  if read(target) == Some(identity) {
    return Ok(false);
  }
  let name = record_name(&target.name);
  match target.parent.unlink(&name) {
    Ok(()) => {}
    Err(e) if is_absent(&e) => {}
    Err(e) => return Err(e),
  }
  let mut file = target.parent.create_new(&name, 0o600)?;
  file.write_all(
    format!("{}:{}\n", identity.0, identity.1).as_bytes(),
  )?;
  Ok(true)
}

/// Removes the target from the memory of this start, as a restart of
/// Periphery does. The record of the target stays.
#[cfg(test)]
pub(crate) fn restarted(target: &Target) {
  locked(&OWN).remove(target.path());
  locked(&UNRECORDED).remove(target.path());
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The mount root of the tests: the targets are not in it.
  fn root(base: &Path) -> PathBuf {
    base.join("root")
  }

  fn target(base: &Path, rel: &str) -> Target {
    Target::resolve(&base.join(rel), &root(base)).unwrap()
  }

  /// A target that is not in the mount root is the target of its
  /// mount after a mount got it. The record keeps this for the next
  /// start. A target in the mount root has no record.
  #[test]
  fn a_record_beside_the_target_keeps_the_owner_for_the_next_start() {
    let base = crate::tests::util::temp_root("owned-record");
    std::fs::create_dir_all(root(&base).join("inside")).unwrap();
    std::fs::create_dir_all(base.join("outside/secrets")).unwrap();
    std::fs::write(base.join("outside/app.env"), "A=1\n").unwrap();

    for rel in ["outside/secrets", "outside/app.env"] {
      let name =
        Path::new(rel).file_name().unwrap().to_str().unwrap();
      let record = base.join(format!("outside/.{name}{SUFFIX}"));
      assert!(!own(&target(&base, rel)), "{rel}");
      adopt(&target(&base, rel));
      assert!(own(&target(&base, rel)), "{rel}");
      assert!(record.is_file(), "{rel}");
      // The next start: the memory is empty, and the record tells.
      restarted(&target(&base, rel));
      assert!(own(&target(&base, rel)), "{rel}");
      // Twice is one record, with the same contents: the function
      // writes only a record that does not agree.
      let text = std::fs::read_to_string(&record).unwrap();
      adopt(&target(&base, rel));
      assert_eq!(std::fs::read_to_string(&record).unwrap(), text);
      assert!(!super::record(&target(&base, rel)).unwrap(), "{rel}");
      std::fs::remove_file(&record).unwrap();
      assert!(super::record(&target(&base, rel)).unwrap(), "{rel}");
      // No record: the next start does not know the target.
      restarted(&target(&base, rel));
      std::fs::remove_file(&record).unwrap();
      assert!(!own(&target(&base, rel)), "{rel}");
    }
    // The record is not in the directory.
    assert_eq!(
      std::fs::read_dir(base.join("outside/secrets"))
        .unwrap()
        .count(),
      0
    );

    // In the mount root: the mount's own, and no record.
    let inside =
      Target::resolve(&root(&base).join("inside"), &root(&base))
        .unwrap();
    assert!(own(&inside));
    adopt(&inside);
    assert!(!root(&base).join(format!(".inside{SUFFIX}")).exists());

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// The record names one directory or file. A different one with
  /// the same path does not agree with it. Text that is not two
  /// numbers is not a record. A symbolic link with the name of the
  /// record is not a record.
  #[test]
  fn a_record_of_a_different_target_does_not_count() {
    let base = crate::tests::util::temp_root("owned-replaced");
    std::fs::create_dir_all(root(&base)).unwrap();
    let dir = base.join("outside/secrets");
    std::fs::create_dir_all(&dir).unwrap();
    let record = base.join(format!("outside/.secrets{SUFFIX}"));
    let resolved = || target(&base, "outside/secrets");

    adopt(&resolved());
    restarted(&resolved());
    assert!(own(&resolved()));

    // A different directory at the path: kept beside the first one
    // until both are there, so the inode number is a different one.
    // The record agreed with the first directory a moment before,
    // and that does not make the path the mount's own.
    let moved = base.join("outside/moved");
    std::fs::rename(&dir, &moved).unwrap();
    std::fs::create_dir(&dir).unwrap();
    assert!(!own(&resolved()));
    // The mount takes the new directory: the record names it.
    adopt(&resolved());
    restarted(&resolved());
    assert!(own(&resolved()));

    // A record that is not two numbers.
    restarted(&resolved());
    std::fs::write(&record, "not a record\n").unwrap();
    assert!(!own(&resolved()));
    // A symbolic link with the name of the record.
    std::fs::remove_file(&record).unwrap();
    let elsewhere = base.join("outside/elsewhere");
    let identity = identity(&resolved()).unwrap();
    std::fs::write(
      &elsewhere,
      format!("{}:{}\n", identity.0, identity.1),
    )
    .unwrap();
    std::os::unix::fs::symlink(&elsewhere, &record).unwrap();
    assert!(!own(&resolved()));
    // The mount writes a record in its place, and not through it.
    adopt(&resolved());
    assert!(record.symlink_metadata().unwrap().is_file());
    restarted(&resolved());
    assert!(own(&resolved()));

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A sync can make a new file at the path of a file target: the
  /// file was removed, or a write replaced it. The next sync writes
  /// a record that names the new file, so the next start knows it.
  #[test]
  fn a_new_file_at_the_path_gets_a_new_record() {
    let base = crate::tests::util::temp_root("owned-new-file");
    std::fs::create_dir_all(root(&base)).unwrap();
    std::fs::create_dir_all(base.join("outside")).unwrap();
    let file = base.join("outside/app.env");
    let record = base.join(format!("outside/.app.env{SUFFIX}"));
    let resolved = || target(&base, "outside/app.env");

    std::fs::write(&file, "A=1\n").unwrap();
    adopt(&resolved());
    let first = std::fs::read_to_string(&record).unwrap();

    // A new file takes the place of the first one. The two are
    // there at the same time, so the inode numbers are different.
    let staged = base.join("outside/staged");
    std::fs::write(&staged, "A=2\n").unwrap();
    std::fs::rename(&staged, &file).unwrap();
    // In this start the path is the target of its mount, and the
    // record is that of the first file.
    assert!(own(&resolved()));
    assert_eq!(std::fs::read_to_string(&record).unwrap(), first);
    assert!(!recorded(&resolved()));

    // The sync after the write: the record names the new file.
    adopt(&resolved());
    assert_ne!(std::fs::read_to_string(&record).unwrap(), first);
    restarted(&resolved());
    assert!(own(&resolved()));

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// Root is necessary for this test, because it makes a file of a
  /// different user. The recipe `test-periphery-privileged` runs the
  /// test in a container. In a directory that each user can write, a
  /// different user can make a file with the name of the record.
  /// Such a file is not a record, and Periphery replaces it with its
  /// record.
  #[test]
  #[ignore]
  fn a_record_of_a_different_user_does_not_count() {
    assert!(crate::filesystem::safe::is_root(), "run as root");
    let base = crate::tests::util::temp_root("owned-other-user");
    std::fs::create_dir_all(root(&base)).unwrap();
    std::fs::create_dir_all(base.join("outside/secrets")).unwrap();
    let record = base.join(format!("outside/.secrets{SUFFIX}"));
    let resolved = || target(&base, "outside/secrets");

    adopt(&resolved());
    restarted(&resolved());
    assert!(own(&resolved()));

    // The same text, in the file of a different user.
    restarted(&resolved());
    std::os::unix::fs::chown(&record, Some(1234), Some(1234))
      .unwrap();
    assert!(!own(&resolved()));

    adopt(&resolved());
    assert_eq!(record.metadata().unwrap().uid(), 0);
    restarted(&resolved());
    assert!(own(&resolved()));

    // The same for the sync state of a tmpfs filesystem mount.
    let dir = crate::filesystem::safe::Dir::open(
      &base.join("outside/secrets"),
    )
    .unwrap();
    let state = base.join("outside/secrets/.cicada-base");
    std::fs::write(&state, "{}").unwrap();
    let has_base = || {
      crate::filesystem::tmpfs::sync::has_base(
        &dir,
        OsStr::new(".cicada-base"),
      )
    };
    assert!(has_base());
    std::os::unix::fs::chown(&state, Some(1234), Some(1234)).unwrap();
    assert!(!has_base());

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// The rule of a clear for a target that is not in the mount root,
  /// one for the two mount kinds ([kept], [left_by_a_previous_start]).
  /// A clear keeps only contents that are not the mount's own, and
  /// tells it with the words that the log and the end to end checks
  /// read ("Not clearing"). A target that cannot be read is not kept
  /// either: the clear cannot change it. A previous start made a
  /// target that is there, of the kind of the mount, and the mount's
  /// own.
  #[test]
  fn a_clear_keeps_only_contents_that_are_not_the_mounts() {
    let base = crate::tests::util::temp_root("owned-kept");
    std::fs::create_dir_all(root(&base)).unwrap();
    std::fs::create_dir_all(base.join("outside/secrets")).unwrap();
    let secrets = target(&base, "outside/secrets");

    assert_eq!(kept(&secrets, true, "[ENV]", || Some(true)), None);
    assert_eq!(kept(&secrets, false, "[ENV]", || Some(false)), None);
    assert_eq!(kept(&secrets, false, "[ENV]", || None), None);
    for tag in ["[ENV]", "[TMPFS]"] {
      let why = kept(&secrets, false, tag, || Some(true)).unwrap();
      assert!(
        why.starts_with(&format!(
          "{tag} Not clearing {:?} | it is outside the mount root",
          secrets.path()
        )),
        "{why}"
      );
    }

    assert!(!left_by_a_previous_start(
      &secrets,
      Some(Kind::Dir),
      own
    ));
    adopt(&secrets);
    restarted(&secrets);
    assert!(left_by_a_previous_start(&secrets, Some(Kind::Dir), own));
    assert!(left_by_a_previous_start(&secrets, None, own));
    assert!(!left_by_a_previous_start(
      &secrets,
      Some(Kind::File),
      own
    ));
    // Not there: whatever the mount's own says.
    let missing = target(&base, "outside/missing");
    assert!(!left_by_a_previous_start(&missing, None, |_| true));

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A record that Periphery cannot write does not stop the mount:
  /// the target is the mount's own for this start only.
  #[test]
  fn a_record_that_cannot_be_written_is_for_this_start_only() {
    use std::os::unix::fs::PermissionsExt as _;
    if crate::filesystem::safe::is_root() {
      // Root writes a read-only directory all the same.
      return;
    }
    let base = crate::tests::util::temp_root("owned-read-only");
    std::fs::create_dir_all(root(&base)).unwrap();
    let parent = base.join("ro");
    std::fs::create_dir_all(parent.join("secrets")).unwrap();
    std::fs::set_permissions(
      &parent,
      std::fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    let resolved = || target(&base, "ro/secrets");

    adopt(&resolved());
    assert!(own(&resolved()));
    assert!(!parent.join(format!(".secrets{SUFFIX}")).exists());
    restarted(&resolved());
    assert!(!own(&resolved()));

    std::fs::set_permissions(
      &parent,
      std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    crate::tests::util::remove_tree(&base).unwrap();
  }
}
