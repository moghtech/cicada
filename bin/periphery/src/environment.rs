//! Environment mounts: the merged secrets of one or more
//! environments, kept written to the device in one of two layouts
//! (see the `environments` field of the periphery config):
//!
//! - an environment file (`kind=env`, the default): one file in
//!   `.env` syntax, fetched rendered from Core
//!   (GetEnvironmentEnvFile);
//! - a secret directory (`kind=dir`): one file per secret, named
//!   after the secret and holding its value verbatim — the layout
//!   docker secrets and Kubernetes secret volumes use — fetched as
//!   structured entries (GetEnvironmentSecrets).
//!
//! Core does the merging either way: the environments apply in
//! order, later ones winning on secret name collisions, and
//! secret-mapping entries are included with local secrets taking
//! priority. Secret descriptions become `#` comments in the env
//! file; the directory layout has nowhere for them and drops them.

use std::{
  collections::HashSet,
  ffi::{OsStr, OsString},
  path::Path,
};

use anyhow::Context as _;
use cicada_client::api::read::{
  GetEnvironmentEnvFile, GetEnvironmentSecrets,
};
use zeroize::Zeroizing;

use crate::{
  config::periphery_config,
  filesystem::tmpfs::sync::{
    Dir, Kind, set_owner_perm, write_preserving_inode,
  },
  options::{EnvironmentFormat, EnvironmentMountOptions},
};

/// One secret of a directory mount: the file name (the secret
/// name, already checked to be a plain file name) and its value.
struct SecretFile {
  name: OsString,
  value: Zeroizing<String>,
}

/// The mount's contents in the configured layout.
enum Content {
  EnvFile(Zeroizing<String>),
  Dir(Vec<SecretFile>),
}

/// The contents as last fetched, with the fingerprint they were
/// fetched under. The fetch (GetEnvironmentEnvFile /
/// GetEnvironmentSecrets) returns every secret value of every
/// environment — mapping-resolved entries included — and Core
/// audits it as a content read, so it only runs when Core's
/// environments fingerprint moved (see
/// [crate::secrets::fingerprint]). Local drift (a file edited,
/// truncated or removed underneath the mount) is repaired from the
/// copy held here, without a fetch. In memory only: the first
/// sync of a process fetches. The copy is every secret of the
/// mounted environments for the life of the process, so its
/// values are zeroized when replaced by a refresh and when the
/// mount shuts down.
#[derive(Default)]
struct Cache {
  /// None until the first fetch — and with a volatile
  /// fingerprint, which fetches every sync.
  fingerprint: Option<String>,
  content: Option<Content>,
  /// Whether the last sync saw a volatile fingerprint, to log
  /// the fallback once.
  volatile: bool,
}

/// Keeps the file (or directory) at the mountpoint holding the
/// environments' merged secrets. Blocks until shutdown,
/// re-fetching every `sync_interval`. On shutdown the file(s) are
/// truncated, unless `clear=false` keeps their contents across
/// restarts.
pub fn mount(
  options: &EnvironmentMountOptions,
  ready: &crate::ready::Token,
) -> anyhow::Result<()> {
  let uid = options.uid.unwrap_or_else(|| unsafe { libc::getuid() });
  let gid = options.gid.unwrap_or_else(|| unsafe { libc::getgid() });
  let label = options.format.label();

  info!(
    "[ENV] Mounting {label} {} to {:?} as {uid}:{gid} with mode={:04o}, sync={}s, clear_on_shutdown={}",
    options.name,
    options.local_mountpoint,
    options.file_mode,
    options.sync_interval.as_secs(),
    options.clear_on_shutdown
  );

  ensure_target(options)?;

  // Event-driven syncing: pushed change events (and reconnects)
  // wake the trigger; `sync_interval` is the reconcile bound when
  // no event arrives.
  let trigger = crate::ws::register_trigger(None, true);

  let mut cache = Cache::default();
  crate::mount::run_sync_loop(
    crate::mount::SyncLabel {
      desc: &format!(
        "[ENV] {} {}",
        options.format.title(),
        options.name
      ),
      kind: options.format.label(),
      name: &options.name,
    },
    options.transport,
    options.sync_interval,
    &trigger,
    ready,
    || sync(options, uid, gid, &mut cache),
    || {},
  )?;

  if options.clear_on_shutdown {
    clear(options);
  } else {
    info!(
      "[ENV] Leaving contents of {:?} in place (clear=false)",
      options.local_mountpoint
    );
  }

  Ok(())
}

/// Empties the mount's file (or every secret file of a directory
/// mount) on shutdown. Truncates rather than removes, since the file(s)
/// may be bind mounted into containers, so the inodes stay in
/// place (like tmpfs filesystem mounts). Also called on the
/// shutdown-budget path (see [crate::mount::clear_all]), so it is
/// safe to run twice.
#[instrument(
  "EnvironmentClear",
  skip_all,
  fields(environment = options.name)
)]
pub fn clear(options: &EnvironmentMountOptions) {
  info!("[ENV] Clearing contents of {:?}", options.local_mountpoint);
  let result = match options.format {
    EnvironmentFormat::EnvFile => {
      crate::filesystem::tmpfs::clear::truncate_target(
        &options.local_mountpoint,
      )
    }
    EnvironmentFormat::Dir => {
      crate::filesystem::tmpfs::clear::truncate_files(
        &options.local_mountpoint,
      )
    }
  };
  if let Err(e) = result {
    warn!(
      "[ENV] Failed to clear {:?} | {e}",
      options.local_mountpoint
    );
  }
}

/// Ensures the target exists as far as it can before the first
/// sync: the parent directory of a file target, the directory
/// itself of a directory target. Stale entries of a wrong kind
/// left inside the mount root by an earlier configuration are
/// cleared. Unlike single file filesystem targets, a target outside
/// a tmpfs is allowed (it may deliberately be placed on disk), but
/// it is flagged: secrets are then written to persistent storage.
#[instrument(
  "EnvironmentEnsureTarget",
  skip_all,
  fields(environment = options.name)
)]
fn ensure_target(
  options: &EnvironmentMountOptions,
) -> anyhow::Result<()> {
  let mountpoint = &options.local_mountpoint;
  let root = &periphery_config().default_mount_root;
  let want_dir = options.format == EnvironmentFormat::Dir;
  crate::filesystem::tmpfs::clear_conflicts(
    mountpoint, want_dir, root,
  )?;
  let dir = match options.format {
    EnvironmentFormat::EnvFile => mountpoint
      .parent()
      .filter(|parent| !parent.as_os_str().is_empty())
      .with_context(|| {
        format!("File target {mountpoint:?} has no parent directory")
      })?,
    EnvironmentFormat::Dir => mountpoint.as_path(),
  };
  std::fs::create_dir_all(dir)
    .with_context(|| format!("Failed to create directory {dir:?}"))?;
  if want_dir && !mountpoint.starts_with(root) {
    refuse_foreign_entries(mountpoint)?;
  }
  match crate::filesystem::tmpfs::is_on_tmpfs(dir) {
    Ok(true) => {}
    Ok(false) => warn!(
      "[ENV] {dir:?} is not on a tmpfs | the secrets in {mountpoint:?} are written to persistent storage"
    ),
    Err(e) => warn!(
      "[ENV] Failed to check whether {dir:?} is on a tmpfs | {e:#}"
    ),
  }
  Ok(())
}

/// A secret directory is brought to hold exactly the secrets on
/// every sync, so a target outside the mount root that already
/// holds entries this mount never creates — subdirectories,
/// symlinks, special files — is almost certainly a misconfigured
/// `mount=` (a directory belonging to something else): refused for
/// good, rather than emptied. Regular files are left to the sync
/// (an earlier run's secrets kept with `clear=false`, or stale
/// ones to prune). Inside the mount root, everything is
/// periphery's to remove.
fn refuse_foreign_entries(mountpoint: &Path) -> anyhow::Result<()> {
  let entries = std::fs::read_dir(mountpoint).with_context(|| {
    format!("Failed to read directory {mountpoint:?}")
  })?;
  for entry in entries {
    let entry = entry.with_context(|| {
      format!("Failed to read directory {mountpoint:?}")
    })?;
    // Not followed: a symlink is foreign whatever it points at.
    let kind = entry.file_type().with_context(|| {
      format!("Failed to read metadata of {:?}", entry.path())
    })?;
    if !kind.is_file() {
      return Err(
        anyhow::anyhow!(
          "[ENV] {mountpoint:?} holds {:?}, which a secret directory never creates | refusing to empty a directory that is not the mount's own, use an empty directory or one holding only a previous run's secret files",
          entry.file_name()
        )
        .context(crate::filesystem::Unrecoverable),
      );
    }
  }
  Ok(())
}

/// One fetch + write pass: fetches only when the fingerprint
/// moved, and skips the write when the contents are already
/// current, so an unchanged file keeps its mtime.
fn sync(
  options: &EnvironmentMountOptions,
  uid: u32,
  gid: u32,
  cache: &mut Cache,
) -> anyhow::Result<()> {
  // Read before any fetch, so a secret changing in between shows
  // up as a changed fingerprint next sync.
  let (fingerprint, volatile) = crate::secrets::fingerprint(
    options.transport,
    &options.environments,
  )?;
  if volatile && !cache.volatile {
    info!(
      "[ENV] {} {}: secret material cannot be fingerprinted (a mapping's remote state is unavailable), re-fetching every sync",
      options.format.title(),
      options.name
    );
  }
  cache.volatile = volatile;

  if volatile
    || cache.content.is_none()
    || cache.fingerprint.as_ref() != Some(&fingerprint)
  {
    cache.content = Some(fetch(options)?);
    cache.fingerprint = (!volatile).then_some(fingerprint);
  }
  let content =
    cache.content.as_ref().context("No contents fetched")?;

  let mountpoint = &options.local_mountpoint;
  match content {
    Content::EnvFile(env_file) => {
      // In place when the file exists (truncate + rewrite), so the
      // inode — and any bind mount of this file into a container —
      // is preserved, like tmpfs single-file targets and the
      // shutdown truncate in [mount]; created privately and renamed
      // into place otherwise. Skipped when the contents are already
      // current, so an unchanged file keeps its mtime. Never
      // through a symlink.
      let (dir, name) = Dir::of_target(mountpoint)?;
      let written = write_preserving_inode(
        &dir,
        name,
        env_file.as_bytes(),
        uid,
        gid,
        options.file_mode,
      )
      .with_context(|| format!("Failed to write {mountpoint:?}"))?;
      if written {
        info!(
          "[ENV] Wrote environment file {} to {mountpoint:?} ({} bytes)",
          options.name,
          env_file.len()
        );
      }
    }
    Content::Dir(files) => {
      let (written, removed) =
        write_dir(mountpoint, files, uid, gid, options.file_mode)
          .with_context(|| {
            format!("Failed to write {mountpoint:?}")
          })?;
      if written > 0 || removed > 0 {
        info!(
          "[ENV] Wrote secret directory {} to {mountpoint:?} ({written} of {} files changed, {removed} removed)",
          options.name,
          files.len()
        );
      }
    }
  }

  Ok(())
}

/// Fetches the mount's contents from Core in the configured layout.
#[instrument(
  "EnvironmentFetch",
  skip_all,
  fields(
    environment = options.name,
    format = ?options.format,
    environments = options.environments.join(","),
  )
)]
fn fetch(
  options: &EnvironmentMountOptions,
) -> anyhow::Result<Content> {
  let api = crate::api(options.transport);
  match options.format {
    EnvironmentFormat::EnvFile => {
      Ok(Content::EnvFile(Zeroizing::new(
        api
          .read(GetEnvironmentEnvFile {
            environments: options.environments.clone(),
            // Mapping-resolved entries belong in the mounted file.
            local_only: false,
          })
          .with_context(|| {
            format!(
              "Failed to fetch env file for environments {}",
              options.name
            )
          })?
          .env_file,
      )))
    }
    EnvironmentFormat::Dir => {
      let entries = api
        .read(GetEnvironmentSecrets {
          environments: options.environments.clone(),
          local_only: false,
        })
        .with_context(|| {
          format!(
            "Failed to fetch secrets for environments {}",
            options.name
          )
        })?;
      let mut files = Vec::with_capacity(entries.len());
      for entry in entries {
        // The value is moved, not copied, so no plain copy is left
        // behind once the Zeroizing wrapper drops it.
        let value = Zeroizing::new(entry.value);
        match secret_file_name(&entry.name) {
          Some(name) => files.push(SecretFile { name, value }),
          None => warn!(
            "[ENV] Skipping secret {:?} of environments {}: its name is not usable as a file name",
            entry.name, options.name
          ),
        }
      }
      Ok(Content::Dir(files))
    }
  }
}

/// The file name a secret is written under in a directory mount:
/// the secret name itself, when it is a single plain path
/// component. Names with a `/` or NUL, `.`, `..`, the empty name
/// and the names periphery reserves for its own staging files
/// cannot be, and are skipped by the caller.
fn secret_file_name(name: &str) -> Option<OsString> {
  if name.is_empty()
    || name == "."
    || name == ".."
    || name.contains(['/', '\0'])
    // NAME_MAX: a longer name fails the write outright.
    || name.len() > 255
    || is_reserved(name)
  {
    return None;
  }
  Some(OsString::from(name))
}

/// Names the sync layer creates for itself inside the directory:
/// the private staging files of [write_preserving_inode].
fn is_reserved(name: &str) -> bool {
  name.starts_with('.') && name.ends_with(".cicada-sync")
}

/// The directory mode for secret files of `file_mode`: owner
/// access always, plus traversal and listing for the group and
/// others exactly when they may read the files.
fn dir_mode(file_mode: u32) -> u32 {
  let mut mode = 0o700;
  if file_mode & 0o040 != 0 {
    mode |= 0o050;
  }
  if file_mode & 0o004 != 0 {
    mode |= 0o005;
  }
  mode
}

/// Brings the directory at `mountpoint` to hold exactly `files`:
/// entries that are not a wanted secret file (a removed secret, a
/// stale directory, a symlink, anything of another kind under a
/// wanted name) are removed first, then every secret file is
/// written in place — unchanged files untouched, so they keep
/// their mtime, and existing ones rewritten through their inode so
/// bind mounts of individual files into containers stay valid.
/// The directory itself is owned by `uid:gid` with the mode derived
/// from `file_mode` (see [dir_mode]). Returns how many files were
/// written and how many entries removed.
fn write_dir(
  mountpoint: &Path,
  files: &[SecretFile],
  uid: u32,
  gid: u32,
  file_mode: u32,
) -> anyhow::Result<(usize, usize)> {
  let dir = Dir::open(mountpoint).with_context(|| {
    format!("Failed to open directory {mountpoint:?}")
  })?;
  set_owner_perm(dir.as_file(), uid, gid, dir_mode(file_mode))
    .with_context(|| {
      format!("Failed to set owner / mode of {mountpoint:?}")
    })?;

  let wanted = files
    .iter()
    .map(|file| file.name.as_os_str())
    .collect::<HashSet<&OsStr>>();

  // Prune before writing: a stale directory (or symlink) under a
  // secret's name would otherwise fail its write.
  let mut removed = 0;
  for name in dir.entries().with_context(|| {
    format!("Failed to read directory {mountpoint:?}")
  })? {
    let keep = wanted.contains(name.as_os_str())
      && matches!(dir.kind(&name), Ok(Kind::File));
    if keep {
      continue;
    }
    match dir.remove_all(&name) {
      Ok(()) => {
        debug!("[ENV] Removed {:?} from {mountpoint:?}", name);
        removed += 1;
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(e).with_context(|| {
          format!("Failed to remove {name:?} from {mountpoint:?}")
        });
      }
    }
  }

  let mut written = 0;
  for file in files {
    if write_preserving_inode(
      &dir,
      &file.name,
      file.value.as_bytes(),
      uid,
      gid,
      file_mode,
    )
    .with_context(|| format!("Failed to write {:?}", file.name))?
    {
      written += 1;
    }
  }
  Ok((written, removed))
}

#[cfg(test)]
mod tests {
  use std::{os::unix::fs::MetadataExt as _, path::PathBuf};

  use super::*;

  fn temp_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir()
      .join(format!("cicada-env-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
  }

  fn files(entries: &[(&str, &str)]) -> Vec<SecretFile> {
    entries
      .iter()
      .map(|(name, value)| SecretFile {
        name: OsString::from(name),
        value: Zeroizing::new(value.to_string()),
      })
      .collect()
  }

  #[test]
  fn secret_file_names_are_plain_components() {
    assert!(secret_file_name("DB_PASSWORD").is_some());
    assert!(secret_file_name("db.password").is_some());
    assert!(secret_file_name(".hidden").is_some());
    assert!(secret_file_name("").is_none());
    assert!(secret_file_name(".").is_none());
    assert!(secret_file_name("..").is_none());
    assert!(secret_file_name("a/b").is_none());
    assert!(secret_file_name("a\0b").is_none());
    assert!(secret_file_name(".x.cicada-sync").is_none());
    assert!(secret_file_name(&"a".repeat(255)).is_some());
    assert!(secret_file_name(&"a".repeat(256)).is_none());
  }

  #[test]
  fn foreign_entries_are_refused_files_are_not() {
    let root = temp_root("foreign");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    refuse_foreign_entries(&mount).unwrap();

    // A previous run's secret files are fine.
    std::fs::write(mount.join("A"), "1").unwrap();
    refuse_foreign_entries(&mount).unwrap();

    // A subdirectory is not, and the refusal is final.
    std::fs::create_dir(mount.join("sub")).unwrap();
    let err = refuse_foreign_entries(&mount).unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
    );
    std::fs::remove_dir(mount.join("sub")).unwrap();

    // Neither is a symlink, even to a regular file.
    std::os::unix::fs::symlink(mount.join("A"), mount.join("B"))
      .unwrap();
    assert!(refuse_foreign_entries(&mount).is_err());

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn dir_mode_follows_file_mode() {
    assert_eq!(dir_mode(0o600), 0o700);
    assert_eq!(dir_mode(0o640), 0o750);
    assert_eq!(dir_mode(0o644), 0o755);
    assert_eq!(dir_mode(0o444), 0o755);
    assert_eq!(dir_mode(0o604), 0o705);
  }

  #[test]
  fn write_dir_mirrors_the_secrets_exactly() {
    let root = temp_root("write-dir");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    // Stale entries from before: a file of a removed secret, a
    // directory under a secret's name, a symlink out of the tree.
    std::fs::write(mount.join("OLD"), "old").unwrap();
    std::fs::create_dir(mount.join("DB_PASSWORD")).unwrap();
    std::fs::write(root.join("outside"), "outside").unwrap();
    std::os::unix::fs::symlink(
      root.join("outside"),
      mount.join("LINK"),
    )
    .unwrap();

    let (written, removed) = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter2"), ("API_KEY", "k\n")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!((written, removed), (2, 3));
    assert_eq!(
      std::fs::read_to_string(mount.join("DB_PASSWORD")).unwrap(),
      "hunter2"
    );
    // Values verbatim, no newline appended or stripped.
    assert_eq!(
      std::fs::read_to_string(mount.join("API_KEY")).unwrap(),
      "k\n"
    );
    assert!(!mount.join("OLD").exists());
    assert!(mount.join("LINK").symlink_metadata().is_err());
    // The symlink target was not touched.
    assert_eq!(
      std::fs::read_to_string(root.join("outside")).unwrap(),
      "outside"
    );
    assert_eq!(
      std::fs::metadata(mount.join("DB_PASSWORD")).unwrap().mode()
        & 0o777,
      0o640
    );
    assert_eq!(
      std::fs::metadata(&mount).unwrap().mode() & 0o777,
      0o750
    );

    // In sync: nothing written, nothing removed, inode kept.
    let ino =
      std::fs::metadata(mount.join("DB_PASSWORD")).unwrap().ino();
    let (written, removed) = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter2"), ("API_KEY", "k\n")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!((written, removed), (0, 0));

    // A changed value is rewritten through the same inode, a
    // dropped secret is removed.
    let (written, removed) = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter3")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!((written, removed), (1, 1));
    assert_eq!(
      std::fs::read_to_string(mount.join("DB_PASSWORD")).unwrap(),
      "hunter3"
    );
    assert_eq!(
      std::fs::metadata(mount.join("DB_PASSWORD")).unwrap().ino(),
      ino
    );
    assert!(!mount.join("API_KEY").exists());

    // Local drift (a truncated file) is repaired.
    std::fs::write(mount.join("DB_PASSWORD"), "").unwrap();
    let (written, _) = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter3")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!(written, 1);
    assert_eq!(
      std::fs::read_to_string(mount.join("DB_PASSWORD")).unwrap(),
      "hunter3"
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn write_dir_clears_to_empty_and_truncate_keeps_inodes() {
    let root = temp_root("write-dir-clear");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    write_dir(
      &mount,
      &files(&[("A", "1"), ("B", "2")]),
      uid,
      gid,
      0o600,
    )
    .unwrap();
    let ino = std::fs::metadata(mount.join("A")).unwrap().ino();

    // The shutdown clear truncates in place.
    crate::filesystem::tmpfs::clear::truncate_files(&mount).unwrap();
    assert_eq!(std::fs::read_to_string(mount.join("A")).unwrap(), "");
    assert_eq!(
      std::fs::metadata(mount.join("A")).unwrap().ino(),
      ino
    );

    // No secrets at all empties the directory.
    let (written, removed) =
      write_dir(&mount, &[], uid, gid, 0o600).unwrap();
    assert_eq!((written, removed), (0, 2));
    assert!(std::fs::read_dir(&mount).unwrap().next().is_none());

    std::fs::remove_dir_all(&root).unwrap();
  }
}
