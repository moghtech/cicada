//! Environment mounts: the merged secrets of one or more
//! environments, kept written to the device (or into a cluster) in
//! one of three layouts (see the `environments` field of the
//! periphery config):
//!
//! - an environment file (`kind=file`): one file in
//!   `.env` syntax, fetched rendered from Core
//!   (GetEnvironmentEnvFile);
//! - a secret directory (`kind=dir`, the default): one file per
//!   secret, named
//!   after the secret (a `/` in the name written `_`, see
//!   [secret_file_name]) and holding its value verbatim — the
//!   layout docker secrets and Kubernetes secret volumes use —
//!   fetched as structured entries (GetEnvironmentSecrets);
//! - a Kubernetes Secret (`kind=kubernetes`): the same entries
//!   written as the keys of a `Secret` object (a name the API
//!   takes no key for folded the same way, see [secret_key_name])
//!   through the cluster's API (see [crate::kubernetes]), nothing
//!   on the device.
//!
//! A mount with `keys=` gets only the secrets that `keys=` names.
//! For such a mount, Periphery reads the entries of these secrets
//! from Core, in each layout, and writes the env file itself
//! ([env_file_of]). The fingerprint of the mount is for these
//! secrets: a change of a different secret gives no read.
//!
//! Core does the merging either way: the environments apply in
//! order, later ones winning on secret name collisions, and
//! secret-mapping entries are included with local secrets taking
//! priority. Secret descriptions become `#` comments in the env
//! file; the directory layout has nowhere for them and drops them.

use std::{
  collections::{HashMap, HashSet},
  ffi::{OsStr, OsString},
  path::Path,
};

use anyhow::Context as _;
use cicada_client::api::read::{
  EnvironmentSecretEntry, GetEnvironmentEnvFile,
  GetEnvironmentSecrets,
};
use mogh_env_parser::EnvFileEntry;
use zeroize::Zeroizing;

use crate::{
  config::periphery_config,
  filesystem::{
    owned, revoked,
    safe::{
      Dir, Kind, WriteHold, set_owner_perm, truncate_file,
      write_preserving_inode,
    },
    target::{Target, clears, missing, on_tmpfs, truncate_files},
    tmpfs,
  },
  hooks::SyncChanges,
  options::{EnvironmentFormat, EnvironmentMountOptions},
};

/// One secret of a directory mount: the file name it is written
/// under (see [secret_file_name]) and its value.
struct SecretFile {
  name: OsString,
  value: Zeroizing<String>,
}

/// The mount's contents in the configured layout.
enum Content {
  EnvFile(Zeroizing<String>),
  Dir(Vec<SecretFile>),
  Kubernetes(Vec<crate::kubernetes::ObjectEntry>),
  /// The environments do not have these secrets, and `keys=` of the
  /// mount names them ([select]). The mount then has no contents.
  /// The names are not secret values.
  Lacking(Vec<String>),
}

/// The error of a sync of an environment mount: the environments do
/// not have a secret that `keys=` of the mount names.
///
/// For this error, the mount does the same as for a `remote=` path
/// that is not in its filesystem. It clears its target and waits for
/// a change of the environments (refer to
/// [crate::mount::run_sync_loop]). It does not write a target with
/// only some of the secrets, and it does not keep a secret that
/// Cicada has no more.
#[derive(Debug)]
pub struct MissingSecrets {
  /// The environments of the mount, as its spec gives them.
  environments: String,
  /// The names that have no secret.
  names: Vec<String>,
}

impl MissingSecrets {
  /// Makes the error for the mount of `environments`: `names` have
  /// no secret.
  pub(crate) fn new(environments: &str, names: &[String]) -> Self {
    MissingSecrets {
      environments: environments.to_string(),
      names: names.to_vec(),
    }
  }
}

impl std::fmt::Display for MissingSecrets {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "the environments {} have no secret {} | add the secret in Cicada, or correct keys=",
      self.environments,
      self
        .names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect::<Vec<_>>()
        .join(", ")
    )
  }
}

impl std::error::Error for MissingSecrets {}

/// Tells if a sync stopped because the environments of its mount do
/// not have a secret that `keys=` names ([MissingSecrets]).
pub(crate) fn lacks_secrets(e: &anyhow::Error) -> bool {
  e.downcast_ref::<MissingSecrets>().is_some()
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
/// mount shuts down. With `keys=`, the fetch and the copy have only
/// the secrets that the mount gets.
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
///
/// `pending` carries the changes of failed passes over to the next
/// attempt (see [crate::mount::run_sync_loop]).
pub fn mount(
  options: &EnvironmentMountOptions,
  ready: &crate::ready::Token,
  pending: &mut SyncChanges,
) -> anyhow::Result<()> {
  if let Some(target) = &options.kubernetes {
    return mount_kubernetes(options, target, ready, pending);
  }
  let (uid, gid) = crate::options::owner(options.uid, options.gid);
  let label = options.format.label();

  info!(
    "[ENV] Mounting {label} {} to {:?} as {uid}:{gid} with mode={:04o}, sync={}s, clear_on_shutdown={}{}",
    options.name,
    options.local_mountpoint,
    options.file_mode,
    options.sync_interval.as_secs(),
    options.clear_on_shutdown,
    only_the_secrets(options),
  );

  ensure_target(options)?;

  // Event-driven syncing: pushed change events (and reconnects)
  // wake the trigger; `sync_interval` is the reconcile bound when
  // no event arrives.
  let trigger = crate::ws::register_trigger(None, true);
  ready.woken_by(&trigger);

  // Shared by the sync and the revocation's clear, which run in
  // turn on this thread.
  let cache = std::cell::RefCell::new(Cache::default());
  let mount_ref = crate::hooks::MountRef::environment(options);
  let desc = format!(
    "[ENV] {} {}{}",
    options.format.title(),
    options.name,
    options.selection()
  );
  crate::mount::run_sync_loop(
    crate::mount::SyncLabel {
      desc: &desc,
      kind: options.format.label(),
      name: &options.name,
      mount: &mount_ref,
      clear_on_shutdown: options.clear_on_shutdown,
    },
    options.transport,
    options.sync_interval,
    &trigger,
    ready,
    pending,
    |changes| {
      sync(options, uid, gid, &mut cache.borrow_mut(), changes)
    },
    || {},
    crate::mount::Revocation {
      probe: || probe(options),
      clear: |changes: &mut SyncChanges| {
        // The secrets held in memory go with the target (zeroized
        // as dropped): the refill fetches again.
        forget_secrets(&mut cache.borrow_mut());
        clear_revoked(options, changes)
      },
      cleared: revoked::recorded(&options.local_mountpoint),
      forget: || revoked::forget(&options.local_mountpoint),
    },
  )?;

  if options.clear_on_shutdown {
    crate::filesystem::cleared::clear_and_record(
      &options.local_mountpoint,
      || clear(options),
    );
  } else {
    info!(
      "[ENV] Leaving contents of {:?} in place (clear=false)",
      options.local_mountpoint
    );
  }

  Ok(())
}

/// Asks Core for the mount's environments again, metadata only
/// (their fingerprint, as every sync does first): the probe
/// confirming a refusal (see [crate::mount::Revocation]).
fn probe(options: &EnvironmentMountOptions) -> anyhow::Result<()> {
  crate::secrets::fingerprint(
    options.transport,
    &options.environments,
    options.keys.as_deref().unwrap_or_default(),
  )
  .map(|_| ())
}

/// The clear of a mount Core no longer serves its environments to
/// (see [crate::mount::Revocation]): its record beside the target
/// first ([revoked::record_logged], so a refill after a restart
/// runs the hooks), then [clear], the shutdown's, which truncates the file
/// (or every secret file of a directory) in place. A clear which
/// emptied contents is recorded as a change of the target, so the
/// change hooks run. One which found none to empty (a mount refused
/// from its start, a target cleared before) records nothing: the
/// target is as it was.
///
/// The result is an error for a target that the clear does not
/// change ([kept_from_a_clear]). The function then writes no record.
/// The error has the context [crate::mount::Kept]: the loop tells it
/// one time for the refusal, as a warning.
fn clear_revoked(
  options: &EnvironmentMountOptions,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  if let Some(why) = kept_from_a_clear(options) {
    return Err(anyhow::anyhow!(why).context(crate::mount::Kept));
  }
  revoked::record_logged(&options.local_mountpoint);
  if clear(options) {
    changes.remove_entry(Path::new(""), true);
  }
  Ok(())
}

/// Gets the cause for which a clear does not change the target of
/// the mount ([owned::kept]): it is not the target of its mount
/// ([owned::own]), and it has contents. An env file has contents when
/// it is not empty, a secret directory when it has a file that is not
/// empty.
fn kept_from_a_clear(
  options: &EnvironmentMountOptions,
) -> Option<String> {
  let mountpoint = &options.local_mountpoint;
  let target = Target::resolve(
    mountpoint,
    &periphery_config().default_mount_root,
  )
  .ok()?;
  owned::kept(&target, owned::own(&target), "[ENV]", || {
    Some(match options.format {
      EnvironmentFormat::EnvFile => std::fs::metadata(mountpoint)
        .is_ok_and(|file| file.is_file() && file.len() > 0),
      EnvironmentFormat::Dir => {
        holds_contents(&target.open_dir().ok()?).unwrap_or(true)
      }
      EnvironmentFormat::Kubernetes => false,
    })
  })
}

/// Tells in the log that a clear does not change a target that is
/// not the target of its mount ([kept_from_a_clear]).
fn tell_kept(options: &EnvironmentMountOptions) {
  owned::tell_kept(
    kept_from_a_clear(options),
    "[ENV]",
    &options.local_mountpoint,
  );
}

/// Empties the mount's file (or every secret file of a directory
/// mount) on shutdown. Truncates rather than removes, since the file(s)
/// may be bind mounted into containers, so the inodes stay in
/// place (like tmpfs filesystem mounts). Also called on the
/// shutdown-budget path (see [crate::mount::clear_all]), so it is
/// safe to run twice. The target is reached the way a sync reaches
/// it (see [crate::filesystem::target]).
///
/// Returns whether a file it emptied held contents. A target which
/// held none (never written, or cleared before) is as it was.
#[instrument(
  "EnvironmentClear",
  skip_all,
  fields(environment = options.name)
)]
pub fn clear(options: &EnvironmentMountOptions) -> bool {
  let mountpoint = &options.local_mountpoint;
  if options.kubernetes.is_some() {
    // Nothing on the device: the Secret stays, the pods reading
    // it keep their contents.
    info!(
      "[ENV] Leaving the Kubernetes Secret {} in place",
      mountpoint.display()
    );
    return false;
  }
  let root = &periphery_config().default_mount_root;
  let mut held = false;
  let result = Target::resolve(mountpoint, root).and_then(|target| {
    match options.format {
      // The directory of the file is not on a tmpfs: nothing of
      // the mount is there.
      EnvironmentFormat::EnvFile
        if !clears(&target.parent, mountpoint, "[ENV]") =>
      {
        Ok(())
      }
      // A file that no sync of this start wrote, with no record
      // of a previous start: possibly a file that the operator
      // made by hand.
      EnvironmentFormat::EnvFile if !owned::own(&target) => {
        tell_kept(options);
        Ok(())
      }
      EnvironmentFormat::EnvFile => {
        info!("[ENV] Clearing contents of {mountpoint:?}");
        truncate_file(&target.parent, &target.name)
          .map(|was_held| held = was_held)
      }
      EnvironmentFormat::Dir => {
        let dir = target.open_dir().with_context(|| {
          format!("Failed to open directory {mountpoint:?}")
        })?;
        if !clears(&dir, mountpoint, "[ENV]") {
          Ok(())
        } else if owned::own(&target) {
          info!("[ENV] Clearing contents of {mountpoint:?}");
          truncate_files(&dir, mountpoint, &mut held)
        } else {
          // No sync of this start wrote the directory, and no
          // record of a previous start names it: its files are
          // possibly not the mount's.
          tell_kept(options);
          Ok(())
        }
      }
      EnvironmentFormat::Kubernetes => Ok(()),
    }
  });
  match result {
    Ok(()) => {}
    // No sync ever wrote the target (a mount Core refused from its
    // start: the env file is only made by the first sync).
    Err(e) if missing(&e) => {
      debug!("[ENV] Nothing to clear at {mountpoint:?}")
    }
    Err(e) => warn!("[ENV] Failed to clear {mountpoint:?} | {e:#}"),
  }
  held
}

/// Ensures the target exists as far as it can before the first
/// sync: the parent directory of a file target, the directory
/// itself of a directory target. Stale entries of a wrong kind
/// left inside the mount root by an earlier configuration are
/// cleared, and the target is reached without following a symlink
/// below the root (see [crate::filesystem::target]).
///
/// The target is RAM backed, the same as the target of a tmpfs
/// filesystem mount. An env file must be in a directory on a tmpfs
/// ([tmpfs::ensure_ram_parent]). A secret directory that is not on a
/// tmpfs gets a tmpfs of its own, but only at the first write
/// ([fn@write]), after Cicada served the mount: the start covers no
/// directory with a tmpfs (refer to [Step]). Periphery writes no
/// secret to a disk.
///
/// On success the mount set up its target (see
/// [crate::mount::target_set_up]). A target that is not in the mount
/// root is the target of the mount only after its first sync. The
/// record of a previous start has the same effect ([owned::own]).
#[instrument(
  "EnvironmentEnsureTarget",
  skip_all,
  fields(environment = options.name)
)]
pub(crate) fn ensure_target(
  options: &EnvironmentMountOptions,
) -> anyhow::Result<()> {
  ensure_target_below(
    options,
    &periphery_config().default_mount_root,
    Step::Start,
  )?;
  crate::mount::target_set_up(&options.local_mountpoint);
  Ok(())
}

/// The step that makes sure of the target of a mount
/// ([ensure_target_below]).
///
/// A tmpfs that Periphery mounts on a directory covers the entries
/// of that directory. A tmpfs filesystem mount mounts its tmpfs in
/// its first sync, after Cicada answered with the files. A secret
/// directory does the same: at the start of the mount, Cicada
/// possibly refuses the mount, or does not answer. A tmpfs mounted
/// then would cover the directory of the operator for a mount that
/// writes nothing, and it would stay after Periphery stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
  /// The start of the mount ([ensure_target]): no tmpfs is mounted.
  Start,
  /// A write, after Cicada served the mount ([fn@write]): a secret
  /// directory that is not on a tmpfs gets one.
  Write,
}

/// [ensure_target] (`step` [Step::Start]) and the check of each
/// write ([Step::Write]), `root` the mount root.
fn ensure_target_below(
  options: &EnvironmentMountOptions,
  root: &Path,
  step: Step,
) -> anyhow::Result<()> {
  let mountpoint = &options.local_mountpoint;
  match options.format {
    EnvironmentFormat::EnvFile => {
      let target = Target::ensure(mountpoint, root)?;
      // Outside the root: a symbolic link, a special file or a
      // directory there is the operator's, and stops the mount.
      target.refuse_other_than_a_file()?;
      target.clear_conflict(false)?;
      tmpfs::ensure_ram_parent(&target, mountpoint)?;
    }
    EnvironmentFormat::Dir if step == Step::Start => {
      let target = Target::ensure(mountpoint, root)?;
      target.ensure_dir()?;
      let dir = target.open_dir().with_context(|| {
        format!("Failed to open directory {mountpoint:?}")
      })?;
      // A directory that is not on a tmpfs gets one at the first
      // write, which covers its entries: they are examined only on
      // a tmpfs, where the write uses the directory as it is.
      let ram = on_tmpfs(dir.as_file()).with_context(|| {
        format!("Failed to statfs {mountpoint:?}")
      })?;
      if ram && !owned::own(&target) {
        refuse_foreign_entries(&dir, mountpoint)?;
      }
    }
    EnvironmentFormat::Dir => {
      let (uid, gid) =
        crate::options::owner(options.uid, options.gid);
      let ram = tmpfs::ensure_ram_dir(
        mountpoint,
        root,
        &options.name,
        dir_mode(options.file_mode),
        uid,
        gid,
      )?;
      if ram.mounted {
        // A tmpfs that Periphery mounted now has nothing of a
        // different application.
        owned::adopt(&ram.target);
      } else if !owned::own(&ram.target) {
        refuse_foreign_entries(&ram.dir, mountpoint)?;
      }
    }
    // Nothing on the device, see [mount_kubernetes].
    EnvironmentFormat::Kubernetes => {}
  }
  Ok(())
}

/// Tells if a previous start of Periphery made the target of the
/// mount. The target is there, it is a directory or a file as the
/// layout tells, and it is the target of its mount ([owned::own]). A
/// Kubernetes Secret has no target on the device.
pub(crate) fn left_by_a_previous_start(
  options: &EnvironmentMountOptions,
) -> bool {
  let wanted = match options.format {
    EnvironmentFormat::Dir => Kind::Dir,
    EnvironmentFormat::EnvFile => Kind::File,
    EnvironmentFormat::Kubernetes => return false,
  };
  Target::resolve(
    &options.local_mountpoint,
    &periphery_config().default_mount_root,
  )
  .is_ok_and(|target| {
    owned::left_by_a_previous_start(&target, Some(wanted), owned::own)
  })
}

/// A secret directory is brought to hold exactly the secrets on
/// every sync, so a target outside the mount root that already
/// holds entries this mount never creates — subdirectories,
/// symlinks, special files — is almost certainly a misconfigured
/// `local=` (a directory belonging to something else): refused for
/// good, rather than emptied. Regular files are left to the first
/// sync, which examines them with the names of the secrets
/// ([refuse_foreign_files]): they can be an earlier run's secrets
/// kept with `clear=false`. Inside the mount root, everything is
/// periphery's to remove.
fn refuse_foreign_entries(
  dir: &Dir,
  mountpoint: &Path,
) -> anyhow::Result<()> {
  let entries = dir.entries().with_context(|| {
    format!("Failed to read directory {mountpoint:?}")
  })?;
  for name in entries {
    // Not followed: a symlink is foreign whatever it points at.
    match dir.kind(&name) {
      Ok(Kind::File) => {}
      // Gone since the listing.
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(e).with_context(|| {
          format!(
            "Failed to read metadata of {:?}",
            mountpoint.join(&name)
          )
        });
      }
      Ok(Kind::Dir | Kind::Other) => {
        return Err(
          anyhow::anyhow!(
            "[ENV] {mountpoint:?} holds {name:?}, which a secret directory never creates | refusing to empty a directory that is not the mount's own, use an empty directory or one holding only a previous run's secret files"
          )
          .context(crate::filesystem::Unrecoverable),
        );
      }
    }
  }
  Ok(())
}

/// Records that the target at `mountpoint` is the target of its
/// mount, as the first sync of a start does ([owned::adopt]). The
/// tests use it for a target that a sync wrote.
#[cfg(test)]
pub(crate) fn adopted_by_a_sync(mountpoint: &Path) {
  owned::adopt(
    &Target::resolve(
      mountpoint,
      &periphery_config().default_mount_root,
    )
    .unwrap(),
  );
}

/// Tells if the directory has a file with contents.
fn holds_contents(dir: &Dir) -> std::io::Result<bool> {
  for name in dir.entries()? {
    match dir.stat(&name) {
      Ok(stat) if stat.kind == Kind::File && stat.size > 0 => {
        return Ok(true);
      }
      Ok(_) => {}
      // Gone since the listing.
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => return Err(e),
    }
  }
  Ok(false)
}

/// Examines a secret directory that is not the directory of its
/// mount ([owned::own]), before the first sync changes it. `files`
/// are the secret files that the sync writes.
///
/// The directory can have the secret files of the previous start:
/// Periphery keeps them with `clear=false`, and a Periphery that
/// stopped with no shutdown does not clear them. It can also have
/// the files of a different application. Periphery cannot tell the
/// two apart by the files. Because of this, each file with contents
/// must have the name of a secret of the mount. An empty file and a
/// staging file of the sync ([is_reserved]) are not a problem. An
/// entry that is not a file is an error, the same as in
/// [refuse_foreign_entries].
///
/// The error is [Unrecoverable](crate::filesystem::Unrecoverable):
/// the sync changes nothing, and a new try does not correct it.
fn refuse_foreign_files(
  dir: &Dir,
  mountpoint: &Path,
  files: &[SecretFile],
) -> anyhow::Result<()> {
  let wanted = files
    .iter()
    .map(|file| file.name.as_os_str())
    .collect::<HashSet<&OsStr>>();
  let entries = dir.entries().with_context(|| {
    format!("Failed to read directory {mountpoint:?}")
  })?;
  for name in entries {
    let stat = match dir.stat(&name) {
      Ok(stat) => stat,
      // Gone since the listing.
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
      Err(e) => {
        return Err(e).with_context(|| {
          format!(
            "Failed to read metadata of {:?}",
            mountpoint.join(&name)
          )
        });
      }
    };
    if stat.kind != Kind::File {
      return Err(
        anyhow::anyhow!(
          "[ENV] {mountpoint:?} holds {name:?}, which a secret directory never creates | refusing to empty a directory that is not the mount's own: use an empty directory or one holding only a previous run's secret files, then restart Periphery"
        )
        .context(crate::filesystem::Unrecoverable),
      );
    }
    let own_file = wanted.contains(name.as_os_str())
      || stat.size == 0
      || name.to_str().is_some_and(is_reserved);
    if !own_file {
      return Err(
        anyhow::anyhow!(
          "[ENV] {mountpoint:?} holds {name:?}, a file with contents that is not a secret of the mount | refusing to empty a directory that is not the mount's own: remove the file if a previous start of Periphery left it, or use an empty directory, then restart Periphery"
        )
        .context(crate::filesystem::Unrecoverable),
      );
    }
  }
  Ok(())
}

/// One fetch + write pass: fetches only when the fingerprint
/// moved, and skips the write when the contents are already
/// current, so an unchanged file keeps its mtime. Records what
/// changed on disk into `changes` as it happens, for the change
/// hooks.
fn sync(
  options: &EnvironmentMountOptions,
  uid: u32,
  gid: u32,
  cache: &mut Cache,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  let content = present(refresh(options, cache)?, options)?;
  write(options, content, uid, gid, changes)
}

/// Writes the contents of the mount (`content`) to its target: the
/// write of [sync], after the fetch. Records what changed on disk
/// into `changes`.
fn write(
  options: &EnvironmentMountOptions,
  content: &Content,
  uid: u32,
  gid: u32,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  let mountpoint = &options.local_mountpoint;
  let root = &periphery_config().default_mount_root;
  // Each pass makes sure that the target is RAM backed, as a pass of
  // a tmpfs filesystem mount does: the first write mounts the tmpfs
  // of a secret directory that is not on one, a tmpfs that is gone
  // since is mounted again, and no secret goes to the directory
  // below it.
  ensure_target_below(options, root, Step::Write)?;
  let target = Target::resolve(mountpoint, root)?;
  match content {
    Content::EnvFile(env_file) => {
      // In place when the file exists (truncate + rewrite), so the
      // inode — and any bind mount of this file into a container —
      // is preserved, like tmpfs single-file targets and the
      // shutdown truncate in [mount]; created privately and renamed
      // into place otherwise. Skipped when the contents are already
      // current, so an unchanged file keeps its mtime. Never
      // through a symlink.
      //
      // The spec names this file, so the sync writes it also when
      // it had contents of the operator. From here on the file is
      // the file of the mount: a write that stops with an error
      // (the owner cannot be set) leaves the secrets in the file,
      // and a clear must remove them.
      owned::claim(&target);
      let outcome = write_preserving_inode(
        &target.parent,
        &target.name,
        env_file.as_bytes(),
        uid,
        gid,
        options.file_mode,
      )
      // A write that stops with an error can keep the contents of the
      // file: they stay on this host while the mount is tried again.
      .inspect_err(|_| {
        changes.write_stopped(
          &target.parent,
          &target.name,
          Path::new(""),
        )
      })
      .with_context(|| format!("Failed to write {mountpoint:?}"))?;
      changes.record(Path::new(""), outcome, env_file.len());
      // Each sync makes sure of the record: the write can make a
      // new file.
      owned::adopt(&target);
      if outcome.changed() {
        info!(
          "[ENV] Wrote environment file {} to {mountpoint:?} ({} bytes)",
          options.name,
          env_file.len()
        );
      }
    }
    Content::Dir(files) => {
      let (written, removed) = (changes.written, changes.removed);
      write_secret_dir(
        &target,
        files,
        uid,
        gid,
        options.file_mode,
        changes,
      )?;
      let (written, removed) =
        (changes.written - written, changes.removed - removed);
      if written + removed > 0 {
        info!(
          "[ENV] Wrote secret directory {} to {mountpoint:?} ({written} of {} files changed, {removed} removed)",
          options.name,
          files.len(),
        );
      }
    }
    Content::Kubernetes(_) => anyhow::bail!(
      "A Kubernetes Secret mount is synced through the cluster's API, not written to the device"
    ),
    // [present] gives no [Content::Lacking].
    Content::Lacking(_) => {
      anyhow::bail!("The mount has no contents to write")
    }
  }

  Ok(())
}

/// Writes the secret files `files` into the secret directory of
/// `target` ([write_dir_into]). The function first examines a
/// directory that is not the directory of its mount ([owned::own],
/// [refuse_foreign_files]). If the directory has a file of a
/// different application, the result is an error and the function
/// changes nothing. If not, the directory is the directory of the
/// mount from here on, and a record tells the subsequent starts
/// ([owned::adopt]).
fn write_secret_dir(
  target: &Target,
  files: &[SecretFile],
  uid: u32,
  gid: u32,
  file_mode: u32,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  let mountpoint = target.path();
  let dir = target.open_dir().with_context(|| {
    format!("Failed to open directory {mountpoint:?}")
  })?;
  if !owned::own(target) {
    refuse_foreign_files(&dir, mountpoint, files)?;
  }
  // Each sync makes sure of the record: the directory is possibly a
  // new one since the last sync.
  owned::adopt(target);
  write_dir_into(
    &dir, mountpoint, files, uid, gid, file_mode, changes,
  )
  .with_context(|| format!("Failed to write {mountpoint:?}"))
}

/// The mount's contents, fetched again only when Core's
/// environments fingerprint moved (or cannot be relied on, see
/// [Cache]): the cache serves every pass in between.
fn refresh<'a>(
  options: &EnvironmentMountOptions,
  cache: &'a mut Cache,
) -> anyhow::Result<&'a Content> {
  // Read before any fetch, so a secret changing in between shows
  // up as a changed fingerprint next sync.
  let (fingerprint, volatile) = crate::secrets::fingerprint(
    options.transport,
    &options.environments,
    options.keys.as_deref().unwrap_or_default(),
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
  cache.content.as_ref().context("No contents fetched")
}

/// Keeps the Kubernetes Secret holding the environments' merged
/// secrets, through the cluster's API (see
/// [crate::kubernetes::Kubernetes::sync_object]): the counterpart
/// of [mount] for [EnvironmentFormat::Kubernetes]. Blocks until
/// shutdown, re-fetching every `sync_interval`, and leaves the
/// Secret in place on shutdown. Before the first sync the Secret
/// is checked to be this Periphery's to write (or absent): a
/// Secret belonging to something else, like a refused request, is
/// unrecoverable, and the mount gives up.
fn mount_kubernetes(
  options: &EnvironmentMountOptions,
  target: &crate::kubernetes::ObjectTarget,
  ready: &crate::ready::Token,
  pending: &mut SyncChanges,
) -> anyhow::Result<()> {
  info!(
    "[ENV] Syncing environments {} to the Kubernetes Secret {}/{} (type {}), sync={}s{}",
    options.name,
    target.namespace,
    target.name,
    target.secret_type,
    options.sync_interval.as_secs(),
    only_the_secrets(options),
  );
  // The client is configuration: what cannot be built now never
  // will be.
  let kubernetes = crate::kubernetes::client()
    .context(crate::filesystem::Unrecoverable)?;
  let cleared =
    crate::kubernetes::block_on(kubernetes.check_object(target))?;
  crate::mount::target_set_up(&options.local_mountpoint);

  let trigger = crate::ws::register_trigger(None, true);
  ready.woken_by(&trigger);
  let cache = std::cell::RefCell::new(Cache::default());
  let mount_ref = crate::hooks::MountRef::environment(options);
  crate::mount::run_sync_loop(
    crate::mount::SyncLabel {
      desc: &format!(
        "[ENV] Kubernetes Secret {}/{}",
        target.namespace, target.name
      ),
      kind: options.format.label(),
      name: &options.name,
      mount: &mount_ref,
      clear_on_shutdown: options.clear_on_shutdown,
    },
    options.transport,
    options.sync_interval,
    &trigger,
    ready,
    pending,
    |changes| {
      sync_kubernetes(
        options,
        target,
        kubernetes,
        &mut cache.borrow_mut(),
        changes,
        ready,
      )
    },
    || {},
    crate::mount::Revocation {
      probe: || probe(options),
      clear: |changes: &mut SyncChanges| {
        forget_secrets(&mut cache.borrow_mut());
        // The names of the missing secrets stay in the cache: the
        // cause of the clear is then not a refusal of Core.
        let cause = match cache.borrow().content {
          Some(Content::Lacking(_)) => crate::mount::MISSING_SECRET,
          _ => crate::kubernetes::CORE_REJECTS,
        };
        crate::kubernetes::clear_refused(
          kubernetes, target, changes, ready, cause,
        )
      },
      cleared,
      // The record is an annotation of the object, which the sync
      // that synced it dropped with the write (see
      // crate::kubernetes::REVOKED_ANNOTATION).
      forget: || Ok(()),
    },
  )?;

  info!(
    "[ENV] Leaving the Kubernetes Secret {}/{} in place",
    target.namespace, target.name
  );
  Ok(())
}

/// One fetch + write pass of a Kubernetes Secret mount: fetches
/// only when the fingerprint moved, writes only when the Secret
/// differs (see [crate::kubernetes::Kubernetes::sync_object]),
/// which records what changed for the change hooks.
fn sync_kubernetes(
  options: &EnvironmentMountOptions,
  target: &crate::kubernetes::ObjectTarget,
  kubernetes: &crate::kubernetes::Kubernetes,
  cache: &mut Cache,
  changes: &mut SyncChanges,
  ready: &crate::ready::Token,
) -> anyhow::Result<()> {
  let Content::Kubernetes(entries) =
    present(refresh(options, cache)?, options)?
  else {
    anyhow::bail!(
      "A Kubernetes Secret mount fetched its contents in another layout"
    );
  };
  let written = crate::kubernetes::block_on(
    kubernetes.sync_object(target, entries, changes, ready),
  )?;
  if written {
    info!(
      "[ENV] Wrote the Kubernetes Secret {}/{} ({} keys)",
      target.namespace,
      target.name,
      entries.len()
    );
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
  // Each read of the secrets has a line: Core records each of them
  // as a read of contents.
  debug!(
    "[ENV] Reading the secrets of environments {} for {:?}",
    options.name, options.local_mountpoint
  );
  let api = crate::api(options.transport);
  // Core writes the env file of a mount that gets each secret. A
  // mount with keys= gets the secrets as entries, and selects.
  if options.format == EnvironmentFormat::EnvFile
    && options.keys.is_none()
  {
    return Ok(Content::EnvFile(Zeroizing::new(
      api
        .read(GetEnvironmentEnvFile {
          environments: options.environments.clone(),
          // Mapping-resolved entries belong in the mounted file.
          local_only: false,
          keys: Vec::new(),
        })
        .with_context(|| {
          format!(
            "Failed to fetch env file for environments {}",
            options.name
          )
        })?
        .env_file,
    )));
  }
  let entries =
    api.read(secrets_request(options)).with_context(|| {
      format!(
        "Failed to fetch secrets for environments {}",
        options.name
      )
    })?;
  content_of(entries, options)
}

/// Makes the request for the entries of a mount. The request names
/// the secrets of `keys=`, and Core gives only their entries. For a
/// mount with no `keys=`, Core gives each entry.
///
/// A Core that does not know `keys` always gives each entry: the
/// mount then selects ([select]).
fn secrets_request(
  options: &EnvironmentMountOptions,
) -> GetEnvironmentSecrets {
  GetEnvironmentSecrets {
    environments: options.environments.clone(),
    local_only: false,
    keys: options.keys.clone().unwrap_or_default(),
  }
}

/// Makes the contents of a mount from the merged `entries` of its
/// environments, in the layout of the mount. The mount gets the
/// secrets that `keys=` of its spec names ([select]).
///
/// Each name of `keys=` has a file or a key of its own. The parser
/// of the spec refuses a list in which two names get the same file
/// or the same key.
fn content_of(
  entries: Vec<EnvironmentSecretEntry>,
  options: &EnvironmentMountOptions,
) -> anyhow::Result<Content> {
  let entries = match select(entries, options.keys.as_deref()) {
    Ok(entries) => entries,
    Err(lacking) => return Ok(Content::Lacking(lacking)),
  };
  Ok(match options.format {
    EnvironmentFormat::EnvFile => {
      Content::EnvFile(env_file_of(entries)?)
    }
    EnvironmentFormat::Dir if options.exact_names => {
      Content::Dir(exact_dir_files(entries, &options.name))
    }
    EnvironmentFormat::Dir => {
      Content::Dir(dir_files(entries, &options.name))
    }
    EnvironmentFormat::Kubernetes => {
      Content::Kubernetes(kubernetes_entries(entries, &options.name))
    }
  })
}

/// Writes `entries` as an env file. Core writes the env file of the
/// environments with the same function
/// ([mogh_env_parser::serialize_env_file]). The description of a
/// secret is a `#` comment above its line. The function clears the
/// values from memory after it wrote them.
fn env_file_of(
  entries: Vec<EnvironmentSecretEntry>,
) -> anyhow::Result<Zeroizing<String>> {
  let mut entries = entries
    .into_iter()
    .map(|entry| EnvFileEntry {
      name: entry.name,
      value: entry.value,
      description: entry.description,
      ..Default::default()
    })
    .collect::<Vec<_>>();
  let written =
    mogh_env_parser::serialize_env_file(&entries).map(Zeroizing::new);
  for entry in &mut entries {
    drop(Zeroizing::new(std::mem::take(&mut entry.value)));
  }
  written.context("The secrets cannot be written as an env file")
}

/// Gets the contents that a mount writes to its target from
/// `content`. The result is the error [MissingSecrets] if the
/// environments do not have a secret that `keys=` names.
fn present<'a>(
  content: &'a Content,
  options: &EnvironmentMountOptions,
) -> anyhow::Result<&'a Content> {
  match content {
    Content::Lacking(names) => Err(anyhow::Error::new(
      MissingSecrets::new(&options.name, names),
    )),
    content => Ok(content),
  }
}

/// The end of the line that a mount writes at its start: the names
/// of `keys=`, if the spec has them.
fn only_the_secrets(options: &EnvironmentMountOptions) -> String {
  match &options.keys {
    Some(keys) => format!(", only the secrets {}", keys.join(", ")),
    None => String::new(),
  }
}

/// Clears the secrets that a mount has in memory, before the mount
/// clears its target for a revocation.
///
/// The names of the secrets that the environments do not have
/// ([Content::Lacking]) are not secret values. They stay with their
/// fingerprint, and the mount does not fetch again before the
/// environments change.
fn forget_secrets(cache: &mut Cache) {
  if !matches!(cache.content, Some(Content::Lacking(_))) {
    *cache = Cache::default();
  }
}

/// Selects the secrets that `keys=` of a mount names from the merged
/// `entries` of its environments. With no `keys`, the result has
/// each entry. If a name has no entry, the result is the list of
/// those names, and no entry.
///
/// Core gives only the entries that the request names, and the
/// function then finds the names with no entry. A Core that does
/// not know `keys` gives each entry: the function then also does
/// the selection.
///
/// The function clears from memory each value that the mount does
/// not use.
fn select(
  entries: Vec<EnvironmentSecretEntry>,
  keys: Option<&[String]>,
) -> Result<Vec<EnvironmentSecretEntry>, Vec<String>> {
  let Some(keys) = keys else {
    return Ok(entries);
  };
  let mut selected = Vec::with_capacity(keys.len());
  for entry in entries {
    if keys.contains(&entry.name) {
      selected.push(entry);
    } else {
      // The wrapper gets the value, and clears it.
      drop(Zeroizing::new(entry.value));
    }
  }
  let lacking = keys
    .iter()
    .filter(|key| !selected.iter().any(|entry| entry.name == **key))
    .cloned()
    .collect::<Vec<_>>();
  if lacking.is_empty() {
    return Ok(selected);
  }
  for entry in selected {
    drop(Zeroizing::new(entry.value));
  }
  Err(lacking)
}

/// A secret's name as a layout can write it, a file name or a
/// Secret key, and whether it had to differ from the secret's name.
struct Folded {
  name: String,
  substituted: bool,
}

/// Gets the name of the file that a secret directory writes for
/// the secret `name` ([secret_file_name]). The result is `None` for
/// a name that no file can have. Two secrets can get the same file
/// name: the directory then does not have one of them
/// ([fold_entries]).
pub(crate) fn file_name_of_secret(name: &str) -> Option<String> {
  secret_file_name(name).map(|file| file.name)
}

/// Gets the key that a Kubernetes Secret has for the secret `name`
/// ([secret_key_name]). The result is `None` for a name that no key
/// can have. Two secrets can get the same key: the parser of `keys=`
/// refuses a list with two such names.
pub(crate) fn key_of_secret(name: &str) -> Option<String> {
  secret_key_name(name).map(|key| key.name)
}

/// The file name a secret is written under in a directory mount:
/// the secret name itself when it is a single plain path component
/// (see [crate::filesystem::is_plain_file_name]), otherwise the
/// name with every `/` and NUL byte, the two a file name cannot
/// hold, replaced by `_`, and the reserved names `.` and `..`
/// written `_` and `__`. A Vault-style folded name `app/db` so
/// lands at `app_db`. Such a substituted name may be another
/// secret's, which [fold_entries] sorts out. None for a name no
/// file can carry even then, which the caller skips: longer than
/// NAME_MAX bytes (Core allows a secret name up to 1024), or one of
/// the names periphery reserves for its own staging files.
fn secret_file_name(name: &str) -> Option<Folded> {
  let file_name = match name {
    "." => "_".to_string(),
    ".." => "__".to_string(),
    _ => name.replace(['/', '\0'], "_"),
  };
  if !crate::filesystem::is_plain_file_name(&file_name)
    || is_reserved(&file_name)
  {
    return None;
  }
  Some(Folded {
    substituted: file_name != name,
    name: file_name,
  })
}

/// The key a secret is written under in a Kubernetes Secret: the
/// secret name itself when the API takes it as a key (alphanumerics,
/// `-`, `_` and `.`, see [crate::kubernetes::secret_key]), otherwise
/// the name with every other character replaced by `_`, and `.` and
/// `..` written `_` and `__`, so `app/db` lands at `app_db` as it
/// does in a secret directory. None for a name too long for a key
/// even then, which the caller skips.
///
/// The API rejects a key that starts with `..`. For such a name,
/// the two dots become `__`: `..x` is `__x`.
fn secret_key_name(name: &str) -> Option<Folded> {
  let key = match name {
    "." => "_".to_string(),
    _ => {
      let key = name
        .chars()
        .map(|c| {
          if crate::kubernetes::is_key_char(c) {
            c
          } else {
            '_'
          }
        })
        .collect::<String>();
      match key.strip_prefix("..") {
        Some(rest) => format!("__{rest}"),
        None => key,
      }
    }
  };
  crate::kubernetes::secret_key(&key).map(|key| Folded {
    substituted: key != name,
    name: key,
  })
}

/// The merged `entries` of a mount's `environments` (its name, for
/// the log) under the names `fold` gives them for a layout, `what`
/// naming that kind of name in the log (`file name`, `key`). Core
/// sends one entry per secret name, so two secrets share a name only
/// through a substitution, and a substituted name that collides with
/// another secret's is skipped with a warning: a secret whose name
/// needs no substitution is written as is, never clobbered by a
/// folded one, and two names folding to the same never take turns.
/// A name `fold` cannot place at all is skipped with a warning too.
/// Values are moved, never copied, so a skipped one is zeroized with
/// its entry.
fn fold_entries(
  entries: Vec<EnvironmentSecretEntry>,
  environments: &str,
  what: &str,
  fold: impl Fn(&str) -> Option<Folded>,
) -> Vec<(String, Zeroizing<String>)> {
  struct Candidate {
    secret: String,
    folded: Folded,
    value: Zeroizing<String>,
  }
  let mut candidates = Vec::with_capacity(entries.len());
  for entry in entries {
    // The value is moved, not copied, so no plain copy is left
    // behind once the Zeroizing wrapper drops it.
    let value = Zeroizing::new(entry.value);
    match fold(&entry.name) {
      Some(folded) => candidates.push(Candidate {
        secret: entry.name,
        folded,
        value,
      }),
      None => warn!(
        "[ENV] Skipping secret {:?} of environments {environments}: too long for a {what}, or a name periphery reserves",
        entry.name
      ),
    }
  }

  // Which secrets share a name.
  let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
  for (index, candidate) in candidates.iter().enumerate() {
    by_name
      .entry(candidate.folded.name.as_str())
      .or_default()
      .push(index);
  }
  let mut skipped = HashSet::new();
  for (name, indexes) in by_name {
    if indexes.len() < 2 {
      continue;
    }
    for &index in &indexes {
      if !candidates[index].folded.substituted {
        continue;
      }
      let others = indexes
        .iter()
        .filter(|&&other| other != index)
        .map(|&other| candidates[other].secret.as_str())
        .collect::<Vec<_>>();
      warn!(
        "[ENV] Skipping secret {:?} of environments {environments}: written as the {what} {name:?}, it would collide with {others:?}",
        candidates[index].secret
      );
      skipped.insert(index);
    }
  }

  candidates
    .into_iter()
    .enumerate()
    .filter(|(index, _)| !skipped.contains(index))
    .map(|(_, candidate)| {
      if candidate.folded.substituted {
        debug!(
          "[ENV] Secret {:?} of environments {environments} is written as the {what} {:?}",
          candidate.secret, candidate.folded.name
        );
      }
      (candidate.folded.name, candidate.value)
    })
    .collect()
}

/// The files of a directory mount: its secrets under the file names
/// [secret_file_name] gives them, see [fold_entries].
fn dir_files(
  entries: Vec<EnvironmentSecretEntry>,
  environments: &str,
) -> Vec<SecretFile> {
  fold_entries(entries, environments, "file name", secret_file_name)
    .into_iter()
    .map(|(name, value)| SecretFile {
      name: OsString::from(name),
      value,
    })
    .collect()
}

/// The name of the file of the secret `name` in a secret directory
/// with exact names ([EnvironmentMountOptions::exact_names]). Each
/// name has a file of its own, and no other name has that file:
///
/// * `%`, `/`, NUL, and a `.` at the start of the name are written
///   as `%` and two hexadecimal digits: `app/db` is `app%2Fdb`. The
///   other characters stay, so a usual name (`DB_PASSWORD`) is its
///   own file name. No file name starts with `.`, as each internal
///   file of the sync does.
/// * A name for which this gives no file name (an empty name, or
///   more than [crate::filesystem::NAME_MAX] bytes) is `%%` and the
///   SHA-256 of the name in hexadecimal. The first rule never gives
///   `%%`.
pub(crate) fn exact_file_name(name: &str) -> String {
  let mut file = String::with_capacity(name.len());
  for (index, c) in name.char_indices() {
    match c {
      '%' | '/' | '\0' => {
        file.push_str(&format!("%{:02X}", c as u32))
      }
      '.' if index == 0 => file.push_str("%2E"),
      c => file.push(c),
    }
  }
  if crate::filesystem::is_plain_file_name(&file) {
    return file;
  }
  use sha2::Digest as _;
  format!(
    "%%{}",
    data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(name))
  )
}

/// The files of a secret directory with exact names
/// ([EnvironmentMountOptions::exact_names]): each secret under
/// [exact_file_name] of its name. No two secrets get one file, so
/// [fold_entries] skips none of them.
fn exact_dir_files(
  entries: Vec<EnvironmentSecretEntry>,
  environments: &str,
) -> Vec<SecretFile> {
  fold_entries(entries, environments, "file name", |name| {
    let file = exact_file_name(name);
    Some(Folded {
      substituted: file != name,
      name: file,
    })
  })
  .into_iter()
  .map(|(name, value)| SecretFile {
    name: OsString::from(name),
    value,
  })
  .collect()
}

/// The entries of a Kubernetes Secret mount: its secrets under the
/// keys [secret_key_name] gives them, see [fold_entries].
fn kubernetes_entries(
  entries: Vec<EnvironmentSecretEntry>,
  environments: &str,
) -> Vec<crate::kubernetes::ObjectEntry> {
  fold_entries(entries, environments, "key", secret_key_name)
    .into_iter()
    .map(|(key, value)| crate::kubernetes::ObjectEntry { key, value })
    .collect()
}

/// Names the sync layer creates for itself inside the directory:
/// the private staging files of [write_preserving_inode] (for a
/// long name, a shortened and hashed one, decorated the same).
fn is_reserved(name: &str) -> bool {
  name.starts_with('.') && name.ends_with(".cicada-sync")
}

/// The directory mode for secret files of `file_mode`: the owner
/// reads and enters it but never writes to it, as with the folders
/// of a read-only tmpfs mount (periphery lifts its own write bit
/// while it adds or removes a file, see [write_dir_into]), plus
/// traversal and listing for the group and others exactly when they
/// may read the files.
fn dir_mode(file_mode: u32) -> u32 {
  let mut mode = 0o500;
  if file_mode & 0o040 != 0 {
    mode |= 0o050;
  }
  if file_mode & 0o004 != 0 {
    mode |= 0o005;
  }
  mode
}

/// Brings the directory `dir` (the mount's, as a pass reached it,
/// at `mountpoint`) to hold exactly `files`:
/// entries that are not a wanted secret file (a removed secret, a
/// stale directory, a symlink, anything of another kind under a
/// wanted name) are removed first, then every secret file is
/// written in place — unchanged files untouched, so they keep
/// their mtime, and existing ones rewritten through their inode so
/// bind mounts of individual files into containers stay valid.
/// The directory itself is owned by `uid:gid` with the mode derived
/// from `file_mode` (see [dir_mode]), which has no write bit: an
/// unprivileged periphery lifts its own for the duration of the
/// pass from the first entry it removes or creates, and only then,
/// since an in-sync pass must not touch anything (see [WriteHold]).
/// Records what was written and removed into `changes` as it
/// happens (see [SyncChanges]).
fn write_dir_into(
  dir: &Dir,
  mountpoint: &Path,
  files: &[SecretFile],
  uid: u32,
  gid: u32,
  file_mode: u32,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  set_owner_perm(dir.as_file(), uid, gid, dir_mode(file_mode))
    .with_context(|| {
      format!("Failed to set owner / mode of {mountpoint:?}")
    })?;

  // Owner write access on the directory, taken before the first
  // entry is removed or created and put back at the end.
  fn ensure_writable(
    hold: &mut Option<WriteHold>,
    dir: &Dir,
    mountpoint: &Path,
  ) -> anyhow::Result<()> {
    if hold.is_none() {
      *hold = Some(dir.hold_writable().with_context(|| {
        format!("Failed to make {mountpoint:?} writable")
      })?);
    }
    Ok(())
  }
  let mut hold = None;

  let wanted = files
    .iter()
    .map(|file| file.name.as_os_str())
    .collect::<HashSet<&OsStr>>();
  // The wanted files already there, rewritten through their inode
  // without touching the directory.
  let mut present = HashSet::new();

  // Prune before writing: a stale directory (or symlink) under a
  // secret's name would otherwise fail its write.
  for name in dir.entries().with_context(|| {
    format!("Failed to read directory {mountpoint:?}")
  })? {
    let stat = dir.stat(&name).ok();
    let keep = wanted.contains(name.as_os_str())
      && matches!(stat, Some(stat) if stat.kind == Kind::File);
    // Whether the entry held contents before the pass: a file's
    // size, or any file below a stale directory.
    let held = match stat {
      Some(stat) if stat.kind == Kind::File => stat.size > 0,
      Some(stat) if stat.kind == Kind::Dir => {
        dir.holds_contents(&name).unwrap_or(false)
      }
      _ => false,
    };
    if keep {
      changes.seen(Path::new(&name), u64::from(held));
      present.insert(name);
      continue;
    }
    ensure_writable(&mut hold, dir, mountpoint)?;
    match dir.remove_all(&name) {
      Ok(()) => {
        debug!("[ENV] Removed {:?} from {mountpoint:?}", name);
        changes.remove_entry(Path::new(&name), held);
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(e).with_context(|| {
          format!("Failed to remove {name:?} from {mountpoint:?}")
        });
      }
    }
  }

  for file in files {
    if !present.contains(&file.name) {
      ensure_writable(&mut hold, dir, mountpoint)?;
    }
    // What the prune found in the file counts no more: a write that
    // stops part way leaves it empty.
    changes.writing(Path::new(&file.name));
    let outcome = write_preserving_inode(
      dir,
      &file.name,
      file.value.as_bytes(),
      uid,
      gid,
      file_mode,
    )
    // A write that stops before it changes the file keeps its
    // contents, and they count again.
    .inspect_err(|_| {
      changes.write_stopped(dir, &file.name, Path::new(&file.name))
    })
    .with_context(|| format!("Failed to write {:?}", file.name))?;
    changes.record(Path::new(&file.name), outcome, file.value.len());
  }
  if let Some(hold) = hold {
    hold.release().with_context(|| {
      format!("Failed to restore the mode of {mountpoint:?}")
    })?;
  }
  Ok(())
}

/// [write_dir_into] the directory at `mountpoint`, fresh changes
/// returned.
#[cfg(test)]
fn write_dir(
  mountpoint: &Path,
  files: &[SecretFile],
  uid: u32,
  gid: u32,
  file_mode: u32,
) -> anyhow::Result<SyncChanges> {
  let mut changes = SyncChanges::default();
  write_dir_into(
    &Dir::open(mountpoint)?,
    mountpoint,
    files,
    uid,
    gid,
    file_mode,
    &mut changes,
  )?;
  Ok(changes)
}

#[cfg(test)]
mod tests {
  use std::{
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::PathBuf,
  };

  use super::*;

  fn temp_root(name: &str) -> PathBuf {
    crate::tests::util::temp_root(&format!("env-{name}"))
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
  fn secret_file_names_fold_what_no_file_name_holds() {
    let exact = |name: &str| {
      let file = secret_file_name(name).unwrap();
      assert!(!file.substituted, "{name:?}");
      file.name
    };
    let folded = |name: &str| {
      let file = secret_file_name(name).unwrap();
      assert!(file.substituted, "{name:?}");
      file.name
    };
    assert_eq!(exact("DB_PASSWORD"), "DB_PASSWORD");
    assert_eq!(exact("db.password"), "db.password");
    assert_eq!(exact(".hidden"), ".hidden");
    assert_eq!(exact("with space"), "with space");
    assert_eq!(folded("app/db"), "app_db");
    assert_eq!(folded("a/b/c"), "a_b_c");
    assert_eq!(folded("/"), "_");
    assert_eq!(folded("a\0b"), "a_b");
    assert_eq!(folded("."), "_");
    assert_eq!(folded(".."), "__");
    // Core refuses an empty name; nothing folds into one.
    assert!(secret_file_name("").is_none());
    // Periphery's own staging names, as given or folded into.
    assert!(secret_file_name(".x.cicada-sync").is_none());
    assert!(secret_file_name("./x.cicada-sync").is_none());
    // Folding never shortens a name, so the length limit stays.
    assert!(secret_file_name(&"a".repeat(255)).is_some());
    assert!(secret_file_name(&"a".repeat(256)).is_none());
    assert!(secret_file_name(&"a/".repeat(128)).is_none());
  }

  #[test]
  fn dir_files_fold_names_and_skip_collisions() {
    let entries = |names: &[&str]| {
      names
        .iter()
        .map(|name| EnvironmentSecretEntry {
          name: name.to_string(),
          value: format!("v:{name}"),
          description: String::new(),
        })
        .collect::<Vec<_>>()
    };
    // One entry per name, ordered by name, as Core sends them.
    let files = dir_files(
      entries(&[
        "a/b",
        "a_b",
        "c\0d",
        "c/d",
        "e/f",
        &"k".repeat(256),
        "x",
      ]),
      "env",
    );
    let written = files
      .iter()
      .map(|file| (file.name.to_str().unwrap(), file.value.as_str()))
      .collect::<Vec<_>>();
    // `a/b` folds onto the secret named `a_b`, which keeps its file;
    // `c\0d` and `c/d` fold onto each other and neither is written;
    // the over-long name is skipped; `e/f` folds freely.
    assert_eq!(
      written,
      [("a_b", "v:a_b"), ("e_f", "v:e/f"), ("x", "v:x")]
    );

    // A folded name is written and kept like any other.
    let root = temp_root("dir-files-fold");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let changes = write_dir(&mount, &files, uid, gid, 0o600).unwrap();
    assert_eq!(changes.written, 3);
    assert_eq!(
      std::fs::read_to_string(mount.join("e_f")).unwrap(),
      "v:e/f"
    );
    let changes = write_dir(&mount, &files, uid, gid, 0o600).unwrap();
    assert_eq!(changes.changed(), 0);
    assert_eq!(std::fs::read_dir(&mount).unwrap().count(), 3);
    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// In a directory with exact names, a usual name is its own file
  /// name, and no two names get one file: not a folded name and the
  /// name it folds onto, not a name with `%` and an encoded name,
  /// not a name with too many bytes. No file name is an internal
  /// name of the sync.
  #[test]
  fn exact_file_names_give_each_name_its_own_file() {
    assert_eq!(exact_file_name("DB_PASSWORD"), "DB_PASSWORD");
    assert_eq!(exact_file_name("db.password"), "db.password");
    assert_eq!(exact_file_name("with space"), "with space");
    assert_eq!(exact_file_name("app/db"), "app%2Fdb");
    assert_eq!(exact_file_name("a%2Fb"), "a%252Fb");
    assert_eq!(exact_file_name("a\0b"), "a%00b");
    assert_eq!(exact_file_name("."), "%2E");
    assert_eq!(exact_file_name(".."), "%2E.");
    assert_eq!(exact_file_name(".x.cicada-sync"), "%2Ex.cicada-sync");
    let long = "k".repeat(300);
    let hashed = exact_file_name(&long);
    assert!(
      hashed.starts_with("%%") && hashed.len() == 66,
      "{hashed}"
    );
    assert!(exact_file_name("").starts_with("%%"));
    let names = [
      "app/db",
      "app_db",
      "app%2Fdb",
      "a\0b",
      "a/b",
      "a_b",
      ".",
      "..",
      "_",
      "__",
      "%2E",
      ".x.cicada-sync",
      &long,
      &"k".repeat(301),
      "",
    ];
    let files = names
      .iter()
      .map(|name| exact_file_name(name))
      .collect::<std::collections::HashSet<_>>();
    assert_eq!(files.len(), names.len(), "{files:?}");
    for file in &files {
      assert!(
        crate::filesystem::is_plain_file_name(file)
          && !file.starts_with('.'),
        "{file}"
      );
    }
  }

  /// A directory with exact names writes each secret, also a secret
  /// whose name folds onto the name of a different secret, and a
  /// secret whose name is no file name. A usual directory skips
  /// them (refer to `dir_files_fold_names_and_skip_collisions`).
  #[test]
  fn exact_dir_files_write_each_secret() {
    let root = temp_root("dir-files-exact");
    let mount = root.join("secrets");
    let mut options = EnvironmentMountOptions::parse(&format!(
      "app/prod|kind=dir|local={}",
      mount.display()
    ))
    .unwrap();
    let long = "k".repeat(256);
    let names = ["a/b", "a_b", "c\0d", "c/d", long.as_str(), "x"];
    let entries = || {
      names
        .iter()
        .map(|name| EnvironmentSecretEntry {
          name: name.to_string(),
          value: format!("v:{name}"),
          description: String::new(),
        })
        .collect::<Vec<_>>()
    };
    let files_of = |options: &EnvironmentMountOptions| {
      let Content::Dir(files) =
        content_of(entries(), options).unwrap()
      else {
        panic!("a secret directory");
      };
      let written = files
        .iter()
        .map(|file| {
          (
            file.name.to_str().unwrap().to_string(),
            file.value.to_string(),
          )
        })
        .collect::<Vec<_>>();
      (files, written)
    };
    // The spec of a usual directory gives the folded names.
    let (_, folded) = files_of(&options);
    assert_eq!(
      folded,
      [
        ("a_b".to_string(), "v:a_b".to_string()),
        ("x".to_string(), "v:x".to_string()),
      ]
    );
    options.exact_names = true;
    let (files, written) = files_of(&options);
    let expected = names
      .iter()
      .map(|name| (exact_file_name(name), format!("v:{name}")))
      .collect::<Vec<_>>();
    assert_eq!(written, expected);
    assert_eq!(expected[0].0, "a%2Fb");
    assert_eq!(expected[1].0, "a_b");
    std::fs::create_dir(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let changes = write_dir(&mount, &files, uid, gid, 0o600).unwrap();
    assert_eq!(changes.written, names.len());
    assert_eq!(
      std::fs::read_dir(&mount).unwrap().count(),
      names.len()
    );
    for (file, value) in &expected {
      assert_eq!(
        &std::fs::read_to_string(mount.join(file)).unwrap(),
        value
      );
    }
    crate::tests::util::remove_tree(&root).unwrap();
  }

  #[test]
  fn secret_key_names_fold_what_no_key_holds() {
    let exact = |name: &str| {
      let key = secret_key_name(name).unwrap();
      assert!(!key.substituted, "{name:?}");
      key.name
    };
    let folded = |name: &str| {
      let key = secret_key_name(name).unwrap();
      assert!(key.substituted, "{name:?}");
      key.name
    };
    assert_eq!(exact("DB_PASSWORD"), "DB_PASSWORD");
    assert_eq!(exact("db.password"), "db.password");
    assert_eq!(exact("a-b_c.d"), "a-b_c.d");
    assert_eq!(folded("app/db"), "app_db");
    assert_eq!(folded("a/b/c"), "a_b_c");
    assert_eq!(folded("a b"), "a_b");
    assert_eq!(folded("a\0b"), "a_b");
    // One `_` per character, not per byte.
    assert_eq!(folded("\u{fc}ber"), "_ber");
    assert_eq!(folded("."), "_");
    assert_eq!(folded(".."), "__");
    // The API rejects a key that starts with two dots.
    assert_eq!(folded("..x"), "__x");
    assert_eq!(folded("..."), "__.");
    assert_eq!(folded("../x"), "___x");
    assert_eq!(exact(".x"), ".x");
    assert_eq!(exact("x..y"), "x..y");
    assert!(secret_key_name("").is_none());
    assert!(secret_key_name(&"k".repeat(253)).is_some());
    assert!(secret_key_name(&"k".repeat(254)).is_none());
    assert!(secret_key_name(&"a/".repeat(127)).is_none());
  }

  #[test]
  fn kubernetes_entries_fold_names_and_skip_collisions() {
    let entries =
      ["a/b", "a_b", "e/f", &"k".repeat(254), "ok", "x y", "x\0y"]
        .iter()
        .map(|name| EnvironmentSecretEntry {
          name: name.to_string(),
          value: format!("v:{name}"),
          description: String::new(),
        })
        .collect::<Vec<_>>();
    let written = kubernetes_entries(entries, "env")
      .into_iter()
      .map(|entry| (entry.key, entry.value.as_str().to_string()))
      .collect::<Vec<_>>();
    // `a/b` folds onto the secret named `a_b`, which keeps its key;
    // `x y` and `x\0y` fold onto each other and neither is written;
    // the over-long name is skipped; `e/f` folds freely.
    assert_eq!(
      written,
      [
        ("a_b".to_string(), "v:a_b".to_string()),
        ("e_f".to_string(), "v:e/f".to_string()),
        ("ok".to_string(), "v:ok".to_string()),
      ]
    );
  }

  fn secrets(names: &[&str]) -> Vec<EnvironmentSecretEntry> {
    names
      .iter()
      .map(|name| EnvironmentSecretEntry {
        name: name.to_string(),
        value: format!("v:{name}"),
        description: String::new(),
      })
      .collect()
  }

  /// `keys=` selects the secrets of a mount by their names in
  /// Cicada. Without `keys=`, the mount gets each secret. A name
  /// with no secret gives no entries: the result is the list of
  /// those names.
  #[test]
  fn keys_select_the_secrets_of_a_mount() {
    let names = |entries: Vec<EnvironmentSecretEntry>| {
      entries
        .into_iter()
        .map(|entry| entry.name)
        .collect::<Vec<_>>()
    };
    let keys = |names: &[&str]| {
      names
        .iter()
        .map(|name| name.to_string())
        .collect::<Vec<_>>()
    };
    let all = ["API_KEY", "DB_PASSWORD", "app/db"];

    assert_eq!(names(select(secrets(&all), None).unwrap()), all);

    // The selection has the sequence of the entries of Core.
    let selected =
      select(secrets(&all), Some(&keys(&["app/db", "API_KEY"])))
        .unwrap();
    assert_eq!(
      selected
        .iter()
        .map(|entry| (entry.name.as_str(), entry.value.as_str()))
        .collect::<Vec<_>>(),
      [("API_KEY", "v:API_KEY"), ("app/db", "v:app/db")]
    );
    // The object gets the key that the name gives.
    assert_eq!(
      kubernetes_entries(selected, "env")
        .into_iter()
        .map(|entry| entry.key)
        .collect::<Vec<_>>(),
      ["API_KEY", "app_db"]
    );

    // Names with no secret: the list has them in the sequence of
    // the spec, and the mount gets no entry.
    assert_eq!(
      select(
        secrets(&all),
        Some(&keys(&["DB_USER", "API_KEY", "TOKEN"]))
      )
      .unwrap_err(),
      ["DB_USER", "TOKEN"]
    );
    // A name is the name of the secret in Cicada, and not the key of
    // the object.
    assert_eq!(
      select(secrets(&all), Some(&keys(&["app_db"]))).unwrap_err(),
      ["app_db"]
    );
    // The names are exact.
    assert_eq!(
      select(secrets(&all), Some(&keys(&["api_key"]))).unwrap_err(),
      ["api_key"]
    );
  }

  /// The contents of an environment mount follow `keys=` of its spec,
  /// in each layout. If the environments do not have a secret that
  /// `keys=` names, the mount has no contents. Its sync then stops
  /// with the error for the missing secret. The names of the missing
  /// secrets stay in memory after the clear of the target, and the
  /// secret values do not.
  #[test]
  fn the_contents_of_a_mount_follow_keys() {
    let options =
      |spec: &str| EnvironmentMountOptions::parse(spec).unwrap();
    let of_cicada = || {
      let mut entries =
        secrets(&["API_KEY", "DB_PASSWORD", "app/db"]);
      entries[1].description = "the password".to_string();
      entries
    };

    // A Kubernetes Secret.
    let (all, picked, lacking) = (
      options("app/prod|kind=kubernetes|namespace=apps"),
      options(
        "app/prod|kind=kubernetes|namespace=apps|keys=DB_PASSWORD",
      ),
      options(
        "app/prod|kind=kubernetes|namespace=apps|keys=DB_PASSWORD,DB_USER",
      ),
    );
    let keys = |content: &Content,
                options: &EnvironmentMountOptions| {
      present(content, options).map(|content| match content {
        Content::Kubernetes(entries) => entries
          .iter()
          .map(|entry| entry.key.clone())
          .collect::<Vec<_>>(),
        _ => panic!("not the entries of a Secret"),
      })
    };
    let each = content_of(of_cicada(), &all).unwrap();
    assert_eq!(
      keys(&each, &all).unwrap(),
      ["API_KEY", "DB_PASSWORD", "app_db"]
    );
    let selected = content_of(of_cicada(), &picked).unwrap();
    assert_eq!(keys(&selected, &picked).unwrap(), ["DB_PASSWORD"]);
    let none = content_of(of_cicada(), &lacking).unwrap();
    assert!(matches!(
      &none,
      Content::Lacking(names) if *names == ["DB_USER".to_string()]
    ));
    let e = keys(&none, &lacking).unwrap_err();
    assert!(lacks_secrets(&e));
    assert!(
      format!("{e:#}").contains(
        "the environments app/prod have no secret \"DB_USER\""
      ),
      "{e:#}"
    );

    // An env file: the lines of the secrets that the spec names, as
    // Core writes them. The description of a secret is a comment.
    let env = options(
      "app/prod|kind=file|keys=app/db,DB_PASSWORD|mount=picked.env",
    );
    let Content::EnvFile(text) =
      content_of(of_cicada(), &env).unwrap()
    else {
      panic!("not an env file");
    };
    let lines = mogh_env_parser::parse_env_file(&text).unwrap();
    assert_eq!(
      lines
        .iter()
        .map(|line| (
          line.name.as_str(),
          line.value.as_str(),
          line.description.as_str()
        ))
        .collect::<Vec<_>>(),
      [
        ("DB_PASSWORD", "v:DB_PASSWORD", "the password"),
        ("app/db", "v:app/db", ""),
      ]
    );
    assert!(!text.contains("API_KEY"), "an unselected secret");
    // The request of a mount names the secrets of keys=: Core gives
    // only their entries. With no keys=, the request names none.
    let request = secrets_request(&env);
    assert_eq!(request.keys, ["app/db", "DB_PASSWORD"]);
    assert_eq!(request.environments, ["app/prod"]);
    assert!(!request.local_only);
    assert!(secrets_request(&all).keys.is_empty());
    // The text is the text of the function that Core uses, for the
    // two entries in the sequence of Cicada.
    let entry = |name: &str, description: &str| EnvFileEntry {
      name: name.to_string(),
      value: format!("v:{name}"),
      description: description.to_string(),
      ..Default::default()
    };
    assert_eq!(
      *text,
      mogh_env_parser::serialize_env_file([
        entry("DB_PASSWORD", "the password"),
        entry("app/db", ""),
      ])
      .unwrap()
    );
    let env_lacking =
      options("app/prod|kind=file|keys=DB_USER|mount=picked.env");
    let none_env = content_of(of_cicada(), &env_lacking).unwrap();
    assert!(lacks_secrets(
      &present(&none_env, &env_lacking).err().unwrap()
    ));

    // A secret directory: the files of the secrets that the spec
    // names.
    let dir = options(
      "app/prod|kind=dir|keys=app/db,API_KEY|mount=picked-dir",
    );
    let Content::Dir(files) = content_of(of_cicada(), &dir).unwrap()
    else {
      panic!("not a secret directory");
    };
    assert_eq!(
      files
        .iter()
        .map(|file| file.name.to_string_lossy().to_string())
        .collect::<Vec<_>>(),
      ["API_KEY", "app_db"]
    );
    let dir_lacking = options(
      "app/prod|kind=dir|keys=API_KEY,TOKEN|mount=picked-dir",
    );
    assert!(matches!(
      content_of(of_cicada(), &dir_lacking).unwrap(),
      Content::Lacking(names) if names == ["TOKEN".to_string()]
    ));
    // With no keys=, a mount has each secret. A spec with no `kind=`
    // is a secret directory.
    let Content::Dir(files) =
      content_of(of_cicada(), &options("app/prod|mount=each-dir"))
        .unwrap()
    else {
      panic!("not a secret directory");
    };
    assert_eq!(files.len(), 3);

    // The clear of the target: the names of the missing secrets stay
    // with their fingerprint, and the mount does not fetch again.
    let mut cache = Cache {
      fingerprint: Some("f1".to_string()),
      content: Some(none),
      volatile: false,
    };
    forget_secrets(&mut cache);
    assert!(matches!(cache.content, Some(Content::Lacking(_))));
    assert_eq!(cache.fingerprint.as_deref(), Some("f1"));
    // The secret values go away, and the next sync fetches.
    let mut cache = Cache {
      fingerprint: Some("f1".to_string()),
      content: Some(each),
      volatile: false,
    };
    forget_secrets(&mut cache);
    assert!(cache.content.is_none());
    assert!(cache.fingerprint.is_none());
  }

  /// The error of a secret that `keys=` names and the environments
  /// do not have tells the environments and the names. The sync loop
  /// finds this error also when the error has a context.
  #[test]
  fn a_missing_secret_is_told_with_its_name() {
    let e = anyhow::Error::new(MissingSecrets::new(
      "base,app/prod",
      &["DB_USER".to_string(), "x y".to_string()],
    ))
    .context("the pass");
    assert!(lacks_secrets(&e));
    assert!(!lacks_secrets(&anyhow::anyhow!("boom")));
    let text = format!("{e:#}");
    assert!(
      text.contains(
        "the environments base,app/prod have no secret \"DB_USER\", \"x y\""
      ),
      "{text}"
    );
    // The error is not an answer of Core.
    assert!(!crate::api::refused(&e));
  }

  #[test]
  fn foreign_entries_are_refused_files_are_not() {
    let root = temp_root("foreign");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    let refuse =
      || refuse_foreign_entries(&Dir::open(&mount).unwrap(), &mount);
    refuse().unwrap();

    // A previous run's secret files are fine.
    std::fs::write(mount.join("A"), "1").unwrap();
    refuse().unwrap();

    // A subdirectory is not, and the refusal is final.
    std::fs::create_dir(mount.join("sub")).unwrap();
    let err = refuse().unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
    );
    std::fs::remove_dir(mount.join("sub")).unwrap();

    // Neither is a symlink, even to a regular file.
    std::os::unix::fs::symlink(mount.join("A"), mount.join("B"))
      .unwrap();
    assert!(refuse().is_err());

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// A directory that is not in the mount root can have the files of
  /// something else. The first sync examines it with the names of
  /// the secrets. A file with contents that is not a secret of the
  /// mount is an error that a new try does not correct. The files
  /// that an earlier start of Periphery left are not an error.
  #[test]
  fn a_file_of_something_else_is_refused_before_the_first_write() {
    let root = temp_root("foreign-files");
    let mount = root.join("conf.d");
    std::fs::create_dir_all(&mount).unwrap();
    let secrets = files(&[("DB_PASSWORD", "pw"), ("API_KEY", "k")]);
    let examine = || {
      refuse_foreign_files(
        &Dir::open(&mount).unwrap(),
        &mount,
        &secrets,
      )
    };
    examine().unwrap();

    // What an earlier start left: a secret of the mount with its
    // previous value, the empty file of a secret that is gone, and
    // a staging file of a sync that stopped part way.
    std::fs::write(mount.join("DB_PASSWORD"), "old").unwrap();
    std::fs::write(mount.join("GONE"), "").unwrap();
    std::fs::write(mount.join(".API_KEY.cicada-sync"), "k").unwrap();
    examine().unwrap();

    // A file with contents that is not a secret of the mount.
    std::fs::write(mount.join("default.conf"), "server {}").unwrap();
    let err = examine().unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
    );
    let text = format!("{err:#}");
    assert!(
      text.contains(
        "holds \"default.conf\", a file with contents that is not a secret of the mount | refusing to empty a directory that is not the mount's own"
      ),
      "{text}"
    );
    // A secret that is gone, with its contents: the same error.
    std::fs::remove_file(mount.join("default.conf")).unwrap();
    std::fs::write(mount.join("GONE"), "value").unwrap();
    let text = format!("{:#}", examine().unwrap_err());
    assert!(text.contains("holds \"GONE\", a file"), "{text}");
    std::fs::remove_file(mount.join("GONE")).unwrap();
    examine().unwrap();

    // An entry that is not a file, also with the name of a secret.
    std::fs::remove_file(mount.join("DB_PASSWORD")).unwrap();
    std::fs::create_dir(mount.join("DB_PASSWORD")).unwrap();
    let err = examine().unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
        && format!("{err:#}")
          .contains("which a secret directory never creates"),
      "{err:#}"
    );

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// Periphery changes no file in a directory that is not in the
  /// mount root before the first sync examined the directory. A
  /// clear before that sync does not change the files. This is so
  /// for the clear of a mount that Cicada rejects from its start,
  /// and for the clear of the shutdown. After the sync, the
  /// directory is the directory of the mount. A sync then removes
  /// the file of a secret that is gone, and a clear empties the
  /// files.
  #[test]
  fn a_directory_with_contents_is_the_mounts_own_after_its_first_sync()
   {
    let root = temp_root("own-after-sync");
    let mount = root.join("conf.d");
    std::fs::create_dir_all(&mount).unwrap();
    std::fs::write(mount.join("default.conf"), "server {}").unwrap();
    let options: &'static EnvironmentMountOptions =
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|mount={}",
          mount.display()
        ))
        .unwrap(),
      ));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let target = || {
      Target::resolve(&mount, &periphery_config().default_mount_root)
        .unwrap()
    };
    let read =
      |name: &str| std::fs::read_to_string(mount.join(name)).unwrap();
    // The write of a sync, after its fetch.
    let sync = |secrets: &[(&str, &str)]| {
      let mut changes = SyncChanges::default();
      write(
        options,
        &Content::Dir(files(secrets)),
        uid,
        gid,
        &mut changes,
      )
      .map(|()| changes)
    };
    let record = root.join(".conf.d.cicada-revoked");

    // The directory has no entry that is not a file, so the mount
    // starts. No sync wrote it: it is not the mount's own.
    ensure_target(options).unwrap();
    assert!(!owned::own(&target()));
    // In the mount root, the same directory is the mount's own.
    assert!(owned::own(&Target::resolve(&mount, &root).unwrap()));

    // A clear before the first sync changes nothing. The clear of a
    // refusal is an error with the cause, and it writes no record.
    let mut changes = SyncChanges::default();
    let kept = clear_revoked(options, &mut changes).unwrap_err();
    assert!(
      kept.downcast_ref::<crate::mount::Kept>().is_some()
        && format!("{kept:#}").contains("Not clearing")
        && format!("{kept:#}")
          .contains("that no sync of this start wrote"),
      "{kept:#}"
    );
    assert_eq!(changes, SyncChanges::default());
    assert!(!record.exists());
    assert!(!clear(options));
    assert_eq!(read("default.conf"), "server {}");

    // The first sync: an error, and no change.
    let err = sync(&[("DB_PASSWORD", "pw")]).unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
        && format!("{err:#}").contains("then restart Periphery"),
      "{err:#}"
    );
    assert_eq!(read("default.conf"), "server {}");
    assert!(!mount.join("DB_PASSWORD").exists());
    assert!(!owned::own(&target()));
    assert!(!clear(options));
    assert_eq!(read("default.conf"), "server {}");

    // The file is moved away. What a previous start left stays: a
    // secret with its previous value, and an empty file.
    std::fs::remove_file(mount.join("default.conf")).unwrap();
    std::fs::write(mount.join("DB_PASSWORD"), "old").unwrap();
    std::fs::write(mount.join("GONE"), "").unwrap();
    let changes =
      sync(&[("DB_PASSWORD", "pw"), ("API_KEY", "k")]).unwrap();
    assert!(changes.changed() > 0);
    assert!(owned::own(&target()));
    assert_eq!(read("DB_PASSWORD"), "pw");
    assert_eq!(read("API_KEY"), "k");
    assert!(!mount.join("GONE").exists());

    // The directory of the mount: a sync removes the file of a
    // secret that is gone, with its contents.
    sync(&[("DB_PASSWORD", "pw")]).unwrap();
    assert!(!mount.join("API_KEY").exists());
    // The clear of a refusal empties the files, with its record.
    let mut changes = SyncChanges::default();
    clear_revoked(options, &mut changes).unwrap();
    assert!(changes.changed() > 0 && record.is_file());
    assert_eq!(read("DB_PASSWORD"), "");

    // A directory with no contents is not the mount's own before its
    // first sync. A clear has nothing to change there, and the clear
    // of a refusal is no error. A file that a different application
    // writes after the start is examined by the first sync too.
    let fresh = root.join("fresh");
    let options: &'static EnvironmentMountOptions =
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|mount={}",
          fresh.display()
        ))
        .unwrap(),
      ));
    ensure_target(options).unwrap();
    let fresh_target = || {
      Target::resolve(&fresh, &periphery_config().default_mount_root)
        .unwrap()
    };
    assert!(!owned::own(&fresh_target()));
    let mut changes = SyncChanges::default();
    clear_revoked(options, &mut changes).unwrap();
    assert_eq!(changes, SyncChanges::default());
    std::fs::write(fresh.join("cache.db"), "data").unwrap();
    assert!(!clear(options));
    let mut changes = SyncChanges::default();
    let err = write(
      options,
      &Content::Dir(files(&[("DB_PASSWORD", "pw")])),
      uid,
      gid,
      &mut changes,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("holds \"cache.db\""));
    assert_eq!(
      std::fs::read_to_string(fresh.join("cache.db")).unwrap(),
      "data"
    );

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// The record of a directory keeps the owner for the next start of
  /// Periphery ([owned]). With it, the first sync of that start
  /// removes the file of a deleted secret. A clear removes the
  /// contents of the files when Cicada rejects the mount from its
  /// start. A different directory at the path has no such record:
  /// the first sync examines it.
  #[test]
  fn the_record_of_a_previous_start_makes_the_directory_the_mounts_own()
   {
    let root = temp_root("own-by-record");
    let mount = root.join("secrets");
    let options: &'static EnvironmentMountOptions =
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|mount={}|clear=false",
          mount.display()
        ))
        .unwrap(),
      ));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let target = || {
      Target::resolve(&mount, &periphery_config().default_mount_root)
        .unwrap()
    };
    let read =
      |name: &str| std::fs::read_to_string(mount.join(name)).unwrap();
    let sync = |secrets: &[(&str, &str)]| {
      let mut changes = SyncChanges::default();
      write(
        options,
        &Content::Dir(files(secrets)),
        uid,
        gid,
        &mut changes,
      )
      .map(|()| changes)
    };
    // A start of Periphery: the memory of the start before is gone.
    let restart = || owned::restarted(&target());

    // The first start: the mount takes the directory at its first
    // sync, and the record is beside the directory.
    ensure_target(options).unwrap();
    sync(&[("DB_PASSWORD", "pw"), ("OLD", "value")]).unwrap();
    assert!(root.join(".secrets.cicada-mount").is_file());
    assert_eq!(std::fs::read_dir(&mount).unwrap().count(), 2);

    // The next start, with `clear=false`: the files have their
    // contents. The secret `OLD` is gone from Cicada meanwhile. The
    // sync removes its file, and it is no error.
    restart();
    ensure_target(options).unwrap();
    assert!(owned::own(&target()));
    sync(&[("DB_PASSWORD", "pw")]).unwrap();
    assert!(!mount.join("OLD").exists());
    assert_eq!(read("DB_PASSWORD"), "pw");

    // The next start: Cicada rejects the mount from its start. The
    // clear empties the files of the start before.
    restart();
    ensure_target(options).unwrap();
    let mut changes = SyncChanges::default();
    clear_revoked(options, &mut changes).unwrap();
    assert!(changes.changed() > 0);
    assert_eq!(read("DB_PASSWORD"), "");
    revoked::forget(&mount).unwrap();

    // A different directory at the path, with the file of a
    // different application: the record does not name it.
    restart();
    std::fs::rename(&mount, root.join("moved")).unwrap();
    std::fs::create_dir(&mount).unwrap();
    std::fs::write(mount.join("default.conf"), "server {}").unwrap();
    ensure_target(options).unwrap();
    assert!(!owned::own(&target()));
    assert!(clear_revoked(options, &mut changes).is_err());
    let err = sync(&[("DB_PASSWORD", "pw")]).unwrap_err();
    assert!(
      format!("{err:#}").contains("holds \"default.conf\""),
      "{err:#}"
    );
    assert_eq!(read("default.conf"), "server {}");

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// An env file that is not in the mount root is the file of the
  /// mount after a sync wrote it. The record of a previous start has
  /// the same effect. Before that, a clear does not change the file:
  /// it is possibly a file that the operator made manually. The sync
  /// writes the file that the spec names.
  #[test]
  fn an_env_file_is_cleared_only_when_it_is_the_mounts_own() {
    let root = temp_root("own-env-file");
    let file = root.join("app.env");
    std::fs::write(&file, "HAND=written\n").unwrap();
    let options: &'static EnvironmentMountOptions =
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|kind=file|mount={}|clear=false",
          file.display()
        ))
        .unwrap(),
      ));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let target = || {
      Target::resolve(&file, &periphery_config().default_mount_root)
        .unwrap()
    };
    let read = || std::fs::read_to_string(&file).unwrap();
    let record = root.join(".app.env.cicada-mount");
    let revocation_record = root.join(".app.env.cicada-revoked");

    // Cicada rejects the mount from its start: the clear does not
    // change the file, and it writes no record of a revocation.
    ensure_target(options).unwrap();
    let mut changes = SyncChanges::default();
    let kept = clear_revoked(options, &mut changes).unwrap_err();
    assert!(
      kept.downcast_ref::<crate::mount::Kept>().is_some(),
      "{kept:#}"
    );
    assert_eq!(changes, SyncChanges::default());
    assert!(!revocation_record.exists());
    assert!(!clear(options));
    assert_eq!(read(), "HAND=written\n");

    // The sync writes the file that the spec names, and the file is
    // the file of the mount from here on.
    let mut changes = SyncChanges::default();
    write(
      options,
      &Content::EnvFile(Zeroizing::new(String::from("A=1\n"))),
      uid,
      gid,
      &mut changes,
    )
    .unwrap();
    assert_eq!(read(), "A=1\n");
    assert!(owned::own(&target()) && record.is_file());

    // The next start: the record names the file, and the clear of a
    // refusal empties it.
    owned::restarted(&target());
    ensure_target(options).unwrap();
    let mut changes = SyncChanges::default();
    clear_revoked(options, &mut changes).unwrap();
    assert!(changes.changed() > 0);
    assert_eq!(read(), "");

    // An empty file with no record has nothing to lose: the clear
    // of a refusal is no error.
    owned::restarted(&target());
    std::fs::remove_file(&record).unwrap();
    let mut changes = SyncChanges::default();
    clear_revoked(options, &mut changes).unwrap();
    assert_eq!(changes, SyncChanges::default());

    // A write that stops after it wrote the secrets: Periphery is
    // not root, and it cannot give the file to a different user.
    // The file is the file of the mount all the same, and a clear
    // removes the secrets.
    if !crate::filesystem::safe::is_root() {
      let second = root.join("second.env");
      std::fs::write(&second, "HAND=written\n").unwrap();
      let options: &'static EnvironmentMountOptions =
        Box::leak(Box::new(
          EnvironmentMountOptions::parse(&format!(
            "app/prod|kind=file|mount={}",
            second.display()
          ))
          .unwrap(),
        ));
      let err = write(
        options,
        &Content::EnvFile(Zeroizing::new(String::from("A=1\n"))),
        uid + 1,
        gid,
        &mut SyncChanges::default(),
      )
      .unwrap_err();
      assert!(format!("{err:#}").contains("owner"), "{err:#}");
      // A new try gets the same error: the mount stops, and the
      // refused marker tells the cause.
      assert!(
        err
          .downcast_ref::<crate::filesystem::Unrecoverable>()
          .is_some(),
        "{err:#}"
      );
      assert_eq!(std::fs::read_to_string(&second).unwrap(), "A=1\n");
      assert!(clear(options));
      assert_eq!(std::fs::read_to_string(&second).unwrap(), "");
    }

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// A previous start wrote the env file, and the file has two names
  /// (a hard link). Because of this, it is not the file of the mount,
  /// and the write replaces its name through a staging file. A
  /// directory with the name of the staging file stops the write
  /// before it changes the file. The file keeps its contents, and it
  /// counts ([SyncChanges::write_stopped]): the contents stay on this
  /// host while Periphery tries the mount again.
  #[test]
  fn an_env_file_that_a_stopped_write_keeps_counts() {
    let root = temp_root("env-file-kept");
    let file = root.join("app.env");
    std::fs::write(&file, "A=0\n").unwrap();
    std::fs::hard_link(&file, root.join("app.env.link")).unwrap();
    std::fs::create_dir(root.join(".app.env.cicada-sync")).unwrap();
    let options: &'static EnvironmentMountOptions =
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|kind=file|mount={}",
          file.display()
        ))
        .unwrap(),
      ));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    let mut changes = SyncChanges::default();
    let err = write(
      options,
      &Content::EnvFile(Zeroizing::new(String::from("A=1\n"))),
      uid,
      gid,
      &mut changes,
    )
    .unwrap_err();
    assert!(
      format!("{err:#}").contains("stale temp file"),
      "{err:#}"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "A=0\n");
    assert!(changes.found_contents());
    assert!(!changes.wrote_contents());

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// An env file that is not in the mount root, where the operator
  /// has a symbolic link: the start of the mount refuses it for good,
  /// and so does each pass. The link and the file at its end stay as
  /// they are: Periphery writes no secret through the link, and does
  /// not remove it.
  #[test]
  fn a_symbolic_link_at_an_env_file_stops_the_mount() {
    let root = temp_root("env-file-link");
    let theirs = root.join("theirs.env");
    std::fs::write(&theirs, "THEIRS=1\n").unwrap();
    let link = root.join("app.env");
    std::os::unix::fs::symlink(&theirs, &link).unwrap();
    let options: &'static EnvironmentMountOptions =
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|kind=file|mount={}",
          link.display()
        ))
        .unwrap(),
      ));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let refused = |err: anyhow::Error| {
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
        && format!("{err:#}")
          .contains("is a symbolic link or a special file")
    };

    assert!(refused(ensure_target(options).unwrap_err()));
    let content =
      Content::EnvFile(Zeroizing::new(String::from("A=1\n")));
    assert!(refused(
      write(options, &content, uid, gid, &mut SyncChanges::default())
        .unwrap_err()
    ));
    assert!(link.symlink_metadata().unwrap().is_symlink());
    assert_eq!(
      std::fs::read_to_string(&theirs).unwrap(),
      "THEIRS=1\n"
    );

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// The target of an environment mount is RAM backed, the same as
  /// the target of a tmpfs filesystem mount. An env file must be in
  /// a directory on a tmpfs. A secret directory that is not on a
  /// tmpfs gets a tmpfs of its own at its first write, and a
  /// Periphery that cannot mount one stops the mount there. The
  /// start of the mount mounts nothing, as a tmpfs filesystem mount
  /// mounts its tmpfs only after its first fetch. Periphery writes
  /// nothing to the disk, and a clear changes nothing there.
  #[test]
  fn a_target_on_a_disk_is_not_written() {
    let base = PathBuf::from("/var/tmp")
      .join(format!("cicada-env-disk-{}", std::process::id()));
    let _ = crate::tests::util::remove_tree(&base);
    if std::fs::create_dir_all(base.join("secrets")).is_err() {
      eprintln!("no /var/tmp for a directory on a disk");
      return;
    }
    if on_tmpfs(Dir::open(&base).unwrap().as_file()).unwrap() {
      eprintln!("/var/tmp is a tmpfs: no directory on a disk");
      crate::tests::util::remove_tree(&base).unwrap();
      return;
    }
    let spec =
      |kind: &str, rel: &str| -> &'static EnvironmentMountOptions {
        Box::leak(Box::new(
          EnvironmentMountOptions::parse(&format!(
            "app/prod|kind={kind}|mount={}",
            base.join(rel).display()
          ))
          .unwrap(),
        ))
      };
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let unrecoverable = |e: &anyhow::Error| {
      e.downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
    };

    // An env file: the directory is not on a tmpfs.
    let file = spec("file", "app.env");
    let err = ensure_target(file).unwrap_err();
    assert!(
      unrecoverable(&err)
        && format!("{err:#}").contains(
          "is not on a tmpfs | a single file target must be under an existing tmpfs"
        ),
      "{err:#}"
    );
    // Each pass makes sure of it: no write.
    let mut changes = SyncChanges::default();
    let content =
      Content::EnvFile(Zeroizing::new(String::from("A=1\n")));
    assert!(write(file, &content, uid, gid, &mut changes).is_err());
    assert!(!base.join("app.env").exists());
    assert!(!clear(file));
    // A clear changes no file on a disk, also a file that is the
    // file of the mount.
    std::fs::write(base.join("app.env"), "keep").unwrap();
    adopted_by_a_sync(&base.join("app.env"));
    assert!(!clear(file));
    assert_eq!(
      std::fs::read_to_string(base.join("app.env")).unwrap(),
      "keep"
    );

    // A secret directory: its first write mounts a tmpfs on it,
    // and its start does not. Root can, and the test does not mount
    // one.
    if !crate::filesystem::safe::is_root() {
      let dir = spec("dir", "secrets");
      std::fs::write(base.join("secrets/site.conf"), "keep").unwrap();
      ensure_target(dir).unwrap();
      // The start examines no directory on a disk: the files that it
      // has are under the tmpfs of the first write.
      assert_eq!(
        std::fs::read_to_string(base.join("secrets/site.conf"))
          .unwrap(),
        "keep"
      );
      std::fs::remove_file(base.join("secrets/site.conf")).unwrap();
      let content = Content::Dir(files(&[("DB_PASSWORD", "pw")]));
      let err =
        write(dir, &content, uid, gid, &mut changes).unwrap_err();
      assert!(
        unrecoverable(&err)
          && format!("{err:#}").contains(
            "mounting tmpfs requires root or CAP_SYS_ADMIN"
          ),
        "{err:#}"
      );
      assert_eq!(
        std::fs::read_dir(base.join("secrets")).unwrap().count(),
        0
      );
      // A clear changes nothing on a disk.
      let notes = base.join("secrets/notes.txt");
      std::fs::write(&notes, "keep").unwrap();
      assert!(!clear(dir));
      assert_eq!(std::fs::read_to_string(&notes).unwrap(), "keep");
      // This is so also for a directory that is the mount's own.
      // When the tmpfs of a mount is gone, the directory below it
      // has the files that the tmpfs was on top of.
      adopted_by_a_sync(&base.join("secrets"));
      assert!(!clear(dir));
      assert_eq!(std::fs::read_to_string(&notes).unwrap(), "keep");
    }

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// Root or `CAP_SYS_ADMIN` is necessary: run the test as root, or
  /// in a user namespace
  /// (`unshare -rm <test binary> --ignored --exact ...`). A secret
  /// directory that is not on a tmpfs gets a tmpfs of its own, at its
  /// first write and not at its start. The
  /// directory of the test is not in the mount root, and it has the
  /// file of a different application. The tmpfs is on top of this
  /// file: no sync and no clear changes it, and it is there again
  /// after an unmount. The directory is adjacent to the test binary,
  /// which is on a disk.
  #[test]
  #[ignore]
  fn a_secret_directory_on_a_disk_gets_a_tmpfs() {
    let base = std::env::current_exe()
      .unwrap()
      .parent()
      .unwrap()
      .join(format!("cicada-env-tmpfs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mount = base.join("conf.d");
    std::fs::create_dir_all(&mount).unwrap();
    let site = mount.join("default.conf");
    std::fs::write(&site, "server {}").unwrap();
    let ram =
      || on_tmpfs(Dir::open(&mount).unwrap().as_file()).unwrap();
    assert!(!ram(), "the test binary's directory is on a tmpfs");
    let options: &'static EnvironmentMountOptions =
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|mount={}",
          mount.display()
        ))
        .unwrap(),
      ));
    let (uid, gid) = crate::options::owner(None, None);
    let target = || {
      Target::resolve(&mount, &periphery_config().default_mount_root)
        .unwrap()
    };

    // The start of the mount mounts nothing: Cicada possibly refuses
    // the mount, and a tmpfs then covers the directory for nothing.
    // The clear of such a refusal keeps the directory as it is.
    ensure_target(options).unwrap();
    assert!(!ram());
    assert!(!owned::own(&target()));
    assert!(
      clear_revoked(options, &mut SyncChanges::default())
        .unwrap_err()
        .downcast_ref::<crate::mount::Kept>()
        .is_some()
    );
    assert_eq!(std::fs::read_to_string(&site).unwrap(), "server {}");
    // The first write: the tmpfs is new, it has nothing of the
    // directory, and it is the directory of the mount with no
    // examination.
    let mut changes = SyncChanges::default();
    let content = Content::Dir(files(&[("DB_PASSWORD", "pw")]));
    write(options, &content, uid, gid, &mut changes).unwrap();
    assert!(ram());
    assert!(owned::own(&target()));
    assert!(base.join(".conf.d.cicada-mount").is_file());
    let secret = mount.join("DB_PASSWORD");
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "pw");
    assert_eq!(std::fs::read_dir(&mount).unwrap().count(), 1);
    // The next start uses the tmpfs that is there. Its first sync
    // makes the path the directory of the mount in the memory of
    // that start.
    owned::restarted(&target());
    ensure_target(options).unwrap();
    assert!(owned::own(&target()));
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "pw");
    write(options, &content, uid, gid, &mut changes).unwrap();

    // The operator unmounts the tmpfs: the file of the application
    // is there again. A clear does not change it, although the path
    // is the directory of the mount in this start.
    let path = std::ffi::CString::new(
      mount.clone().into_os_string().into_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::umount(path.as_ptr()) }, 0);
    assert!(!ram());
    assert!(!clear(options));
    assert_eq!(std::fs::read_to_string(&site).unwrap(), "server {}");
    // The next sync mounts a tmpfs again before it writes.
    write(options, &content, uid, gid, &mut changes).unwrap();
    assert!(ram());
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "pw");
    assert!(clear(options));
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "");

    assert_eq!(unsafe { libc::umount(path.as_ptr()) }, 0);
    assert_eq!(std::fs::read_to_string(&site).unwrap(), "server {}");
    assert_eq!(std::fs::read_dir(&mount).unwrap().count(), 1);
    std::fs::remove_dir_all(&base).unwrap();
  }

  /// Root or `CAP_SYS_ADMIN` is necessary: start the test as root, or
  /// in a user namespace
  /// (`unshare -rm <test binary> --ignored --exact ...`). The test
  /// uses a secret directory on a full tmpfs, with a file that a
  /// previous start wrote and did not clear. The tmpfs can contain
  /// 8 KiB. The directory is adjacent to the test binary.
  ///
  /// A pass finds the file with the same value, and keeps it. A new
  /// secret is too large for the tmpfs, and the pass stops: the file
  /// counts ([SyncChanges::found_contents]). The subsequent pass
  /// writes a value that is too large into the file. The write stops,
  /// and the file is empty: it does not count.
  ///
  /// In the last pass, the file has two names (a hard link). Because
  /// of this, the write replaces its name through a staging file. The
  /// staging file is too large for the tmpfs, and the write stops
  /// before it changes the file. The file keeps its value, and it
  /// counts again ([SyncChanges::write_stopped]).
  #[test]
  #[ignore]
  fn a_found_file_counts_while_a_full_tmpfs_keeps_it() {
    let base = std::env::current_exe()
      .unwrap()
      .parent()
      .unwrap()
      .join(format!("cicada-env-full-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let path = std::ffi::CString::new(
      base.clone().into_os_string().into_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(
      unsafe {
        libc::mount(
          c"tmpfs".as_ptr(),
          path.as_ptr(),
          c"tmpfs".as_ptr(),
          0,
          c"size=8k".as_ptr() as *const libc::c_void,
        )
      },
      0,
      "{}",
      std::io::Error::last_os_error()
    );
    let mountpoint = base.join("app");
    std::fs::create_dir(&mountpoint).unwrap();
    let small = mountpoint.join("A_SMALL");
    let (uid, gid) = crate::options::owner(None, None);
    let big = "x".repeat(20_000);
    let pass = |secrets: &[(&str, &str)]| {
      let mut changes = SyncChanges::default();
      let error = write_dir_into(
        &Dir::open(&mountpoint).unwrap(),
        &mountpoint,
        &files(secrets),
        uid,
        gid,
        0o400,
        &mut changes,
      )
      .unwrap_err();
      assert!(
        format!("{error:#}").contains("os error 28"),
        "{error:#}"
      );
      changes
    };

    std::fs::write(&small, "small-value").unwrap();
    let changes =
      pass(&[("A_SMALL", "small-value"), ("B_BIG", &big)]);
    assert!(changes.found_contents());
    assert!(!changes.wrote_contents());
    assert_eq!(
      std::fs::read_to_string(&small).unwrap(),
      "small-value"
    );
    assert!(!mountpoint.join("B_BIG").exists());

    let changes = pass(&[("A_SMALL", &big)]);
    assert!(!changes.found_contents());
    assert!(!changes.wrote_contents());
    assert_eq!(std::fs::read_to_string(&small).unwrap(), "");

    std::fs::write(&small, "small-value").unwrap();
    std::fs::hard_link(&small, base.join("A_LINK")).unwrap();
    let changes = pass(&[("A_SMALL", &big)]);
    assert!(changes.found_contents());
    assert!(!changes.wrote_contents());
    assert_eq!(
      std::fs::read_to_string(&small).unwrap(),
      "small-value"
    );

    assert_eq!(unsafe { libc::umount(path.as_ptr()) }, 0);
    std::fs::remove_dir_all(&base).unwrap();
  }

  /// A previous start made the target of a mount in these three
  /// conditions. The target is there, it is a directory or a file as
  /// the layout tells, and it is the target of its mount. A
  /// Kubernetes Secret has no target on the device.
  #[test]
  fn a_target_of_a_previous_start_has_the_kind_of_the_layout() {
    let root = temp_root("previous-start");
    let spec = |rest: &str| -> EnvironmentMountOptions {
      EnvironmentMountOptions::parse(&format!("app/prod|{rest}"))
        .unwrap()
    };
    let at = |name: &str, kind: &str| {
      spec(&format!(
        "kind={kind}|mount={}",
        root.join(name).display()
      ))
    };
    std::fs::create_dir_all(root.join("secrets")).unwrap();
    std::fs::write(root.join("app.env"), "A=1\n").unwrap();

    // Not the target of the mount: no record, and not in the mount
    // root.
    assert!(!left_by_a_previous_start(&at("secrets", "dir")));
    assert!(!left_by_a_previous_start(&at("app.env", "file")));
    // With the record of ownership.
    adopted_by_a_sync(&root.join("secrets"));
    adopted_by_a_sync(&root.join("app.env"));
    assert!(left_by_a_previous_start(&at("secrets", "dir")));
    assert!(left_by_a_previous_start(&at("app.env", "file")));
    // A target of a different kind, and a target that is not there.
    assert!(!left_by_a_previous_start(&at("secrets", "file")));
    assert!(!left_by_a_previous_start(&at("app.env", "dir")));
    assert!(!left_by_a_previous_start(&at("missing", "dir")));
    // A Kubernetes Secret.
    assert!(!left_by_a_previous_start(&spec(
      "kind=kubernetes|namespace=apps"
    )));

    crate::tests::util::remove_tree(&root).unwrap();
  }

  #[test]
  fn dir_mode_follows_file_mode() {
    assert_eq!(dir_mode(0o400), 0o500);
    // The owner never writes to the directory, whatever the files.
    assert_eq!(dir_mode(0o600), 0o500);
    assert_eq!(dir_mode(0o640), 0o550);
    assert_eq!(dir_mode(0o644), 0o555);
    assert_eq!(dir_mode(0o444), 0o555);
    assert_eq!(dir_mode(0o604), 0o505);
  }

  #[test]
  fn write_dir_keeps_the_directory_and_files_read_only() {
    let root = temp_root("write-dir-read-only");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let mode =
      |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
    let default = EnvironmentFormat::DEFAULT_MODE;

    let changes = write_dir(
      &mount,
      &files(&[("A", "1"), ("B", "2")]),
      uid,
      gid,
      default,
    )
    .unwrap();
    assert_eq!(changes.written, 2);
    assert_eq!(mode(&mount.join("A")), 0o400);
    assert_eq!(mode(&mount), 0o500);

    // An in-sync pass takes no write hold: the directory is not
    // even chmodded, so its ctime stands.
    let ctime = std::fs::metadata(&mount).unwrap().ctime_nsec();
    let changes = write_dir(
      &mount,
      &files(&[("A", "1"), ("B", "2")]),
      uid,
      gid,
      default,
    )
    .unwrap();
    assert_eq!(changes.changed(), 0);
    assert_eq!(
      std::fs::metadata(&mount).unwrap().ctime_nsec(),
      ctime
    );

    // Removing one file and adding another needs the write bit,
    // lifted for the pass and put back.
    let changes = write_dir(
      &mount,
      &files(&[("A", "1"), ("C", "3")]),
      uid,
      gid,
      default,
    )
    .unwrap();
    assert_eq!((changes.written, changes.removed), (1, 1));
    assert!(!mount.join("B").exists());
    assert_eq!(
      std::fs::read_to_string(mount.join("C")).unwrap(),
      "3"
    );
    assert_eq!(mode(&mount.join("C")), 0o400);
    assert_eq!(mode(&mount), 0o500);

    // A changed value is rewritten through the read-only file's
    // inode, again without touching the directory.
    let changes = write_dir(
      &mount,
      &files(&[("A", "11"), ("C", "3")]),
      uid,
      gid,
      default,
    )
    .unwrap();
    assert_eq!(changes.written, 1);
    assert_eq!(
      std::fs::read_to_string(mount.join("A")).unwrap(),
      "11"
    );
    assert_eq!(mode(&mount.join("A")), 0o400);

    // The mount user (who owns the directory) puts a hard link to
    // a file outside it under a wanted name: the pass replaces the
    // name, and the file outside keeps its bytes and mode. It used
    // to be rewritten with the secret and chmodded to the mount's
    // mode (and chowned to its uid, as root).
    let outside = root.join("outside");
    std::fs::write(&outside, "outside").unwrap();
    std::fs::set_permissions(
      &mount,
      std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::remove_file(mount.join("A")).unwrap();
    std::fs::hard_link(&outside, mount.join("A")).unwrap();
    std::fs::set_permissions(
      &mount,
      std::fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    let outside_mode = mode(&outside);
    let changes = write_dir(
      &mount,
      &files(&[("A", "11"), ("C", "3")]),
      uid,
      gid,
      default,
    )
    .unwrap();
    assert_eq!(changes.written, 1);
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside");
    assert_eq!(mode(&outside), outside_mode);
    assert_eq!(std::fs::metadata(&outside).unwrap().nlink(), 1);
    assert_eq!(
      std::fs::read_to_string(mount.join("A")).unwrap(),
      "11"
    );
    assert_eq!(mode(&mount.join("A")), 0o400);
    assert_eq!(mode(&mount), 0o500);

    crate::tests::util::remove_tree(&root).unwrap();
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

    let changes = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter2"), ("API_KEY", "k\n")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!((changes.written, changes.removed), (2, 3));
    // The stale file of a removed secret held contents.
    assert!(changes.held_contents);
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
      0o550
    );

    // In sync: nothing written, nothing removed, inode kept.
    let ino =
      std::fs::metadata(mount.join("DB_PASSWORD")).unwrap().ino();
    let changes = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter2"), ("API_KEY", "k\n")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!(changes.changed(), 0);
    assert!(changes.held_contents);

    // A changed value is rewritten through the same inode, a
    // dropped secret is removed.
    let changes = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter3")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!((changes.written, changes.removed), (1, 1));
    assert!(changes.fires(true));
    assert_eq!(
      std::fs::read_to_string(mount.join("DB_PASSWORD")).unwrap(),
      "hunter3"
    );
    assert_eq!(
      std::fs::metadata(mount.join("DB_PASSWORD")).unwrap().ino(),
      ino
    );
    assert!(!mount.join("API_KEY").exists());

    // Local drift (a truncated file) is repaired. Refilling an
    // empty file is what a periphery restart with clear=true does,
    // so it is no change on a mount's first sync, but is later.
    std::fs::write(mount.join("DB_PASSWORD"), "").unwrap();
    let changes = write_dir(
      &mount,
      &files(&[("DB_PASSWORD", "hunter3")]),
      uid,
      gid,
      0o640,
    )
    .unwrap();
    assert_eq!(changes.written, 1);
    assert!(!changes.held_contents);
    assert!(!changes.fires(true));
    assert!(changes.fires(false));
    assert_eq!(
      std::fs::read_to_string(mount.join("DB_PASSWORD")).unwrap(),
      "hunter3"
    );

    crate::tests::util::remove_tree(&root).unwrap();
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

    // The shutdown clear truncates in place, and says the files
    // held contents.
    let mut held = false;
    truncate_files(&Dir::open(&mount).unwrap(), &mount, &mut held)
      .unwrap();
    assert!(held);
    assert_eq!(std::fs::read_to_string(mount.join("A")).unwrap(), "");
    assert_eq!(
      std::fs::metadata(mount.join("A")).unwrap().ino(),
      ino
    );

    // No secrets at all empties the directory. The files were
    // already truncated, so on a first sync nothing fires.
    let changes = write_dir(&mount, &[], uid, gid, 0o600).unwrap();
    assert_eq!((changes.written, changes.removed), (0, 2));
    assert!(!changes.held_contents);
    assert!(!changes.fires(true));
    assert!(std::fs::read_dir(&mount).unwrap().next().is_none());

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// A mount Core no longer serves its environments to is cleared
  /// the way the shutdown clears it, in place (the inodes stay, for
  /// what binds them into containers), and the clear is a change of
  /// the target, for the change hooks.
  #[test]
  fn a_revoked_mount_is_cleared_in_place_as_a_change() {
    let root = temp_root("revoked-clear");
    std::fs::create_dir_all(&root).unwrap();
    let spec = |kind: &str, rel: &str| {
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|kind={kind}|mount={}",
          root.join(rel).display()
        ))
        .unwrap(),
      ))
    };

    let env_file = spec("file", "app.env");
    ensure_target(env_file).unwrap();
    std::fs::write(root.join("app.env"), "DB_PASSWORD=hunter2\n")
      .unwrap();
    // The file of the mount: a sync of this start wrote it.
    adopted_by_a_sync(&env_file.local_mountpoint);
    let ino = std::fs::metadata(root.join("app.env")).unwrap().ino();
    let mut changes = SyncChanges::default();
    clear_revoked(env_file, &mut changes).unwrap();
    assert_eq!(std::fs::read(root.join("app.env")).unwrap(), b"");
    assert_eq!(
      std::fs::metadata(root.join("app.env")).unwrap().ino(),
      ino
    );
    assert!(changes.changed() > 0 && changes.fires(false));

    let dir = spec("dir", "secrets");
    ensure_target(dir).unwrap();
    // The directory of the mount: a sync of this start wrote it.
    adopted_by_a_sync(&dir.local_mountpoint);
    std::fs::write(root.join("secrets/DB_PASSWORD"), "hunter2")
      .unwrap();
    let ino = std::fs::metadata(root.join("secrets/DB_PASSWORD"))
      .unwrap()
      .ino();
    let mut changes = SyncChanges::default();
    clear_revoked(dir, &mut changes).unwrap();
    assert_eq!(
      std::fs::read(root.join("secrets/DB_PASSWORD")).unwrap(),
      b""
    );
    assert_eq!(
      std::fs::metadata(root.join("secrets/DB_PASSWORD"))
        .unwrap()
        .ino(),
      ino
    );
    assert!(changes.changed() > 0);

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// A revocation clear with nothing to empty is no change of the
  /// target: an env file which no sync ever wrote (a mount refused
  /// from its start) is not made, and one emptied before (by the
  /// shutdown, or by this refusal in the run before) loses nothing.
  /// A secret directory likewise, empty or holding empty files. The
  /// clear used to count as a change whatever it found, so the
  /// change hook ran for a mount Core refused from its start.
  #[test]
  fn a_revocation_clear_with_nothing_to_empty_is_no_change() {
    let root = temp_root("revoked-nothing");
    std::fs::create_dir_all(&root).unwrap();
    let spec = |kind: &str, rel: &str| {
      Box::leak(Box::new(
        EnvironmentMountOptions::parse(&format!(
          "app/prod|kind={kind}|mount={}",
          root.join(rel).display()
        ))
        .unwrap(),
      ))
    };
    let cleared = |options: &EnvironmentMountOptions| {
      let mut changes = SyncChanges::default();
      clear_revoked(options, &mut changes).unwrap();
      changes
    };

    let env_file = spec("file", "app.env");
    ensure_target(env_file).unwrap();
    assert!(!clear(env_file), "never written");
    assert_eq!(cleared(env_file), SyncChanges::default());
    assert!(!root.join("app.env").exists(), "and not made");
    std::fs::write(root.join("app.env"), "").unwrap();
    assert_eq!(cleared(env_file), SyncChanges::default(), "empty");
    // The file of the mount: a sync of this start wrote it.
    adopted_by_a_sync(&env_file.local_mountpoint);
    std::fs::write(root.join("app.env"), "DB_PASSWORD=pw\n").unwrap();
    assert!(cleared(env_file).fires(true), "contents an app read");
    assert_eq!(cleared(env_file), SyncChanges::default(), "cleared");

    let dir = spec("dir", "secrets");
    ensure_target(dir).unwrap();
    assert_eq!(cleared(dir), SyncChanges::default(), "an empty dir");
    // The directory of the mount: a sync of this start wrote it.
    adopted_by_a_sync(&dir.local_mountpoint);
    std::fs::write(root.join("secrets/DB_PASSWORD"), "").unwrap();
    assert_eq!(cleared(dir), SyncChanges::default(), "empty files");
    std::fs::write(root.join("secrets/DB_PASSWORD"), "pw").unwrap();
    assert!(cleared(dir).fires(true));
    assert_eq!(cleared(dir), SyncChanges::default(), "cleared");

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// The revocation clear of an env file or a secret directory
  /// leaves its record beside the target, never among the secrets,
  /// so the refill after a restart runs the change hooks: the apps
  /// were restarted into the emptied target. After the shutdown's
  /// clear there is no record, and the refill runs none (the
  /// first-sync rule). Each run of the loop is one run of Periphery,
  /// syncing the way the mount writes what it fetched.
  #[test]
  fn the_refill_after_a_revocation_clear_runs_the_hooks_across_a_restart()
   {
    use crate::mount::{
      Revocation,
      tests::{ScriptedPass, hook_runs, not_granted},
    };
    let root = temp_root("revoked-restart");
    std::fs::create_dir_all(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    for (kind, rel) in [("file", "app.env"), ("dir", "secrets")] {
      let options: &'static EnvironmentMountOptions =
        Box::leak(Box::new(
          EnvironmentMountOptions::parse(&format!(
            "app/prod|kind={kind}|mount={}",
            root.join(rel).display()
          ))
          .unwrap(),
        ));
      ensure_target(options).unwrap();
      let mountpoint = &options.local_mountpoint;
      let secret = || -> PathBuf {
        match options.format {
          EnvironmentFormat::Dir => mountpoint.join("DB_PASSWORD"),
          _ => mountpoint.clone(),
        }
      };
      // The write of a sync, after its fetch.
      let fill = || -> ScriptedPass<'_> {
        Box::new(move |changes| {
          let content = if options.format == EnvironmentFormat::Dir {
            Content::Dir(files(&[("DB_PASSWORD", "pw")]))
          } else {
            Content::EnvFile(Zeroizing::new(String::from(
              "DB_PASSWORD=pw\n",
            )))
          };
          write(options, &content, uid, gid, changes)
        })
      };
      // Read as the mount reads it before its loop starts.
      let revocation = || Revocation {
        probe: || Err(not_granted()),
        clear: |changes: &mut SyncChanges| {
          clear_revoked(options, changes)
        },
        cleared: revoked::recorded(mountpoint),
        forget: || revoked::forget(mountpoint),
      };
      let record = root.join(format!(".{rel}.cicada-revoked"));

      // Refused from the start, the target fresh: nothing to
      // empty, so no hook, and no record stays. The grant's sync
      // fills the target as the mount's first sync: no hook.
      let runs = hook_runs(
        vec![Box::new(|_| Err(not_granted())), fill()],
        revocation(),
      )
      .unwrap();
      assert_eq!(runs, 0, "{kind}: refused from the start");
      assert_ne!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      assert!(!record.exists(), "{kind}");

      // Filled (a fresh target: no hook), then refused: cleared in
      // place, the hooks told, the record beside the target.
      let runs = hook_runs(
        vec![fill(), Box::new(|_| Err(not_granted()))],
        revocation(),
      )
      .unwrap();
      assert_eq!(runs, 1, "{kind}: the clear");
      assert_eq!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      assert!(record.is_file(), "{kind}");
      if options.format == EnvironmentFormat::Dir {
        assert_eq!(
          std::fs::read_dir(mountpoint).unwrap().count(),
          1,
          "{kind}: the record is no secret"
        );
      }

      // Restarted while the refusal lasts: the target holds nothing
      // more to empty, so this start's clear runs no hook. The
      // record of the clear which emptied it stays.
      let runs = hook_runs(
        vec![Box::new(|_| Err(not_granted()))],
        revocation(),
      )
      .unwrap();
      assert_eq!(runs, 0, "{kind}: still refused after a restart");
      assert!(record.is_file(), "{kind}");

      // Restarted with the grant back: the refill runs the hooks,
      // and the record goes.
      let runs = hook_runs(vec![fill()], revocation()).unwrap();
      assert_eq!(runs, 1, "{kind}: the refill after a revocation");
      assert_ne!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      assert!(!record.exists(), "{kind}");

      // The shutdown's clear leaves no record: its refill runs no
      // hook.
      clear(options);
      assert_eq!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      let runs = hook_runs(vec![fill()], revocation()).unwrap();
      assert_eq!(runs, 0, "{kind}: the refill after a shutdown");
      assert!(!record.exists(), "{kind}");

      // Refused at the start after the shutdown's clear (the files
      // are there, empty): as a fresh target, no hook and no record.
      clear(options);
      let runs = hook_runs(
        vec![Box::new(|_| Err(not_granted())), fill()],
        revocation(),
      )
      .unwrap();
      assert_eq!(runs, 0, "{kind}: refused after a shutdown's clear");
      assert_ne!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      assert!(!record.exists(), "{kind}");
    }
    crate::tests::util::remove_tree(&root).unwrap();
  }

  #[test]
  fn write_dir_writes_names_up_to_name_max() {
    let root = temp_root("write-dir-long");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // The longest name secret_file_name accepts: its staging file
    // must fit too, or no secret of the mount is written.
    let long = "K".repeat(255);
    assert!(secret_file_name(&long).is_some());
    let changes = write_dir(
      &mount,
      &files(&[(&long, "v"), ("SHORT", "s")]),
      uid,
      gid,
      0o600,
    )
    .unwrap();
    assert_eq!(changes.written, 2);
    assert_eq!(
      std::fs::read_to_string(mount.join(&long)).unwrap(),
      "v"
    );
    assert_eq!(
      std::fs::read_to_string(mount.join("SHORT")).unwrap(),
      "s"
    );
    assert_eq!(std::fs::read_dir(&mount).unwrap().count(), 2);

    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// The scenario C6-14 guards, one step removed: below the mount
  /// root, a symlink on the way to an environment mount, or in its
  /// place, never receives the secrets. The ensure replaces it with
  /// a real directory (the tree below the root is periphery's), and
  /// nothing outside is chowned, pruned or written. (A link inside
  /// a directory another user owns is refused before that, see
  /// filesystem::target.)
  #[test]
  fn secrets_never_land_through_a_symlink_below_the_root() {
    let base = temp_root("symlinked");
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("tool"), "#!/bin/sh").unwrap();
    let mode =
      |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o7777;
    let outside_mode = mode(&outside);
    let untouched = || {
      assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
      assert_eq!(
        std::fs::read(outside.join("tool")).unwrap(),
        b"#!/bin/sh"
      );
      assert_eq!(mode(&outside), outside_mode);
    };
    let (uid, gid) = crate::options::owner(None, None);
    let spec = |kind: &str, rel: &str| {
      EnvironmentMountOptions::parse(&format!(
        "app/prod|kind={kind}|mount={}",
        root.join(rel).display()
      ))
      .unwrap()
    };
    let secrets = files(&[("DB_PASSWORD", "hunter2")]);
    let sync_dir = |options: &EnvironmentMountOptions| {
      let dir = Target::resolve(&options.local_mountpoint, &root)
        .unwrap()
        .open_dir()
        .unwrap();
      let mut changes = SyncChanges::default();
      write_dir_into(
        &dir,
        &options.local_mountpoint,
        &secrets,
        uid,
        gid,
        0o600,
        &mut changes,
      )
      .unwrap();
    };

    // On the way: <root>/app links out of the root.
    std::os::unix::fs::symlink(&outside, root.join("app")).unwrap();
    let dir_mount = spec("dir", "app/prod");
    assert!(
      Target::resolve(&dir_mount.local_mountpoint, &root).is_err()
    );
    ensure_target_below(&dir_mount, &root, Step::Write).unwrap();
    sync_dir(&dir_mount);
    assert!(root.join("app").symlink_metadata().unwrap().is_dir());
    assert_eq!(
      std::fs::read(root.join("app/prod/DB_PASSWORD")).unwrap(),
      b"hunter2"
    );
    untouched();

    // At the target: <root>/app/prod links out of the root.
    crate::tests::util::remove_tree(&root.join("app/prod")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("app/prod"))
      .unwrap();
    ensure_target_below(&dir_mount, &root, Step::Write).unwrap();
    sync_dir(&dir_mount);
    assert!(
      root.join("app/prod").symlink_metadata().unwrap().is_dir()
    );
    untouched();

    // An env file whose name links out of the root.
    std::os::unix::fs::symlink(
      outside.join("tool"),
      root.join("app/.env"),
    )
    .unwrap();
    let file_mount = spec("file", "app/.env");
    ensure_target_below(&file_mount, &root, Step::Write).unwrap();
    let target =
      Target::resolve(&file_mount.local_mountpoint, &root).unwrap();
    write_preserving_inode(
      &target.parent,
      &target.name,
      b"DB_PASSWORD=hunter2",
      uid,
      gid,
      0o600,
    )
    .unwrap();
    assert!(
      root.join("app/.env").symlink_metadata().unwrap().is_file()
    );
    untouched();

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A secret file the mount user grew huge (sparse, 1 TiB, free to
  /// make in a directory they own) used to be read whole before
  /// every rewrite, aborting the agent. A differing size is a
  /// change, rewritten without reading.
  #[test]
  fn write_dir_never_reads_a_huge_file_whole() {
    let root = temp_root("write-dir-sparse");
    let mount = root.join("secrets");
    std::fs::create_dir(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let secrets = files(&[("DB_PASSWORD", "hunter2")]);
    write_dir(&mount, &secrets, uid, gid, 0o600).unwrap();
    std::fs::OpenOptions::new()
      .write(true)
      .open(mount.join("DB_PASSWORD"))
      .unwrap()
      .set_len(1 << 40)
      .unwrap();
    let changes =
      write_dir(&mount, &secrets, uid, gid, 0o600).unwrap();
    assert_eq!(changes.written, 1);
    assert_eq!(
      std::fs::read_to_string(mount.join("DB_PASSWORD")).unwrap(),
      "hunter2"
    );
    crate::tests::util::remove_tree(&root).unwrap();
  }
}
