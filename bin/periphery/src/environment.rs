//! Environment mounts: the merged secrets of one or more
//! environments, kept written to the device (or into a cluster) in
//! one of three layouts (see the `environments` field of the
//! periphery config):
//!
//! - an environment file (`kind=env`, the default): one file in
//!   `.env` syntax, fetched rendered from Core
//!   (GetEnvironmentEnvFile);
//! - a secret directory (`kind=dir`): one file per secret, named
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
use zeroize::Zeroizing;

use crate::{
  config::periphery_config,
  filesystem::{
    revoked,
    safe::{
      Dir, Kind, WriteHold, set_owner_perm, truncate_file,
      write_preserving_inode,
    },
    target::{Target, missing, on_tmpfs, truncate_files},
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

  // Shared by the sync and the revocation's clear, which run in
  // turn on this thread.
  let cache = std::cell::RefCell::new(Cache::default());
  let mount_ref = crate::hooks::MountRef::environment(options);
  crate::mount::run_sync_loop(
    crate::mount::SyncLabel {
      desc: &format!(
        "[ENV] {} {}",
        options.format.title(),
        options.name
      ),
      kind: options.format.label(),
      name: &options.name,
      mount: &mount_ref,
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
        *cache.borrow_mut() = Cache::default();
        clear_revoked(options, changes);
        Ok(())
      },
      cleared: revoked::recorded(&options.local_mountpoint),
      forget: || revoked::forget(&options.local_mountpoint),
    },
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

/// Asks Core for the mount's environments again, metadata only
/// (their fingerprint, as every sync does first): the probe
/// confirming a refusal (see [crate::mount::Revocation]).
fn probe(options: &EnvironmentMountOptions) -> anyhow::Result<()> {
  crate::secrets::fingerprint(
    options.transport,
    &options.environments,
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
fn clear_revoked(
  options: &EnvironmentMountOptions,
  changes: &mut SyncChanges,
) {
  revoked::record_logged(&options.local_mountpoint);
  if clear(options) {
    changes.remove_entry(Path::new(""), true);
  }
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
  info!("[ENV] Clearing contents of {mountpoint:?}");
  let root = &periphery_config().default_mount_root;
  let mut held = false;
  let result =
    Target::resolve(mountpoint, root).and_then(
      |target| match options.format {
        EnvironmentFormat::EnvFile => {
          truncate_file(&target.parent, &target.name)
            .map(|was_held| held = was_held)
        }
        EnvironmentFormat::Dir => {
          let dir = target.open_dir().with_context(|| {
            format!("Failed to open directory {mountpoint:?}")
          })?;
          truncate_files(&dir, mountpoint, &mut held)
        }
        EnvironmentFormat::Kubernetes => Ok(()),
      },
    );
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
/// below the root (see [crate::filesystem::target]). Unlike single
/// file filesystem targets, a target outside a tmpfs is allowed (it
/// may deliberately be placed on disk), but it is flagged: secrets
/// are then written to persistent storage.
///
/// On success the target is the mount's own (see
/// [crate::mount::target_set_up]).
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
  )?;
  crate::mount::target_set_up(&options.local_mountpoint);
  Ok(())
}

/// [ensure_target], `root` the mount root.
fn ensure_target_below(
  options: &EnvironmentMountOptions,
  root: &Path,
) -> anyhow::Result<()> {
  let mountpoint = &options.local_mountpoint;
  let target = Target::ensure(mountpoint, root)?;
  let (dir, desc) = match options.format {
    EnvironmentFormat::EnvFile => {
      target.clear_conflict(false)?;
      (None, mountpoint.parent().unwrap_or(mountpoint))
    }
    EnvironmentFormat::Dir => {
      target.ensure_dir()?;
      let dir = target.open_dir().with_context(|| {
        format!("Failed to open directory {mountpoint:?}")
      })?;
      if !target.below_root() {
        refuse_foreign_entries(&dir, mountpoint)?;
      }
      (Some(dir), mountpoint.as_path())
    }
    // Nothing on the device, see [mount_kubernetes].
    EnvironmentFormat::Kubernetes => return Ok(()),
  };
  match on_tmpfs(dir.as_ref().unwrap_or(&target.parent).as_file()) {
    Ok(true) => {}
    Ok(false) => warn!(
      "[ENV] {desc:?} is not on a tmpfs | the secrets in {mountpoint:?} are written to persistent storage"
    ),
    Err(e) => warn!(
      "[ENV] Failed to check whether {desc:?} is on a tmpfs | {e}"
    ),
  }
  Ok(())
}

/// A secret directory is brought to hold exactly the secrets on
/// every sync, so a target outside the mount root that already
/// holds entries this mount never creates — subdirectories,
/// symlinks, special files — is almost certainly a misconfigured
/// `local=` (a directory belonging to something else): refused for
/// good, rather than emptied. Regular files are left to the sync
/// (an earlier run's secrets kept with `clear=false`, or stale
/// ones to prune). Inside the mount root, everything is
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
  let content = refresh(options, cache)?;

  let mountpoint = &options.local_mountpoint;
  let target = Target::resolve(
    mountpoint,
    &periphery_config().default_mount_root,
  )?;
  match content {
    Content::EnvFile(env_file) => {
      // In place when the file exists (truncate + rewrite), so the
      // inode — and any bind mount of this file into a container —
      // is preserved, like tmpfs single-file targets and the
      // shutdown truncate in [mount]; created privately and renamed
      // into place otherwise. Skipped when the contents are already
      // current, so an unchanged file keeps its mtime. Never
      // through a symlink.
      let outcome = write_preserving_inode(
        &target.parent,
        &target.name,
        env_file.as_bytes(),
        uid,
        gid,
        options.file_mode,
      )
      .with_context(|| format!("Failed to write {mountpoint:?}"))?;
      changes.record(Path::new(""), outcome, env_file.len());
      if outcome.changed() {
        info!(
          "[ENV] Wrote environment file {} to {mountpoint:?} ({} bytes)",
          options.name,
          env_file.len()
        );
      }
    }
    Content::Dir(files) => {
      let dir = target.open_dir().with_context(|| {
        format!("Failed to open directory {mountpoint:?}")
      })?;
      let (written, removed) = (changes.written, changes.removed);
      write_dir_into(
        &dir,
        mountpoint,
        files,
        uid,
        gid,
        options.file_mode,
        changes,
      )
      .with_context(|| format!("Failed to write {mountpoint:?}"))?;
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
  }

  Ok(())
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
    "[ENV] Syncing environments {} to the Kubernetes Secret {}/{} (type {}), sync={}s",
    options.name,
    target.namespace,
    target.name,
    target.secret_type,
    options.sync_interval.as_secs(),
  );
  // The client is configuration: what cannot be built now never
  // will be.
  let kubernetes = crate::kubernetes::client()
    .context(crate::filesystem::Unrecoverable)?;
  let cleared =
    crate::kubernetes::block_on(kubernetes.check_object(target))?;
  crate::mount::target_set_up(&options.local_mountpoint);

  let trigger = crate::ws::register_trigger(None, true);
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
      )
    },
    || {},
    crate::mount::Revocation {
      probe: || probe(options),
      clear: |changes: &mut SyncChanges| {
        *cache.borrow_mut() = Cache::default();
        crate::kubernetes::clear_revoked(kubernetes, target, changes)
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
) -> anyhow::Result<()> {
  let Content::Kubernetes(entries) = refresh(options, cache)? else {
    anyhow::bail!(
      "A Kubernetes Secret mount fetched its contents in another layout"
    );
  };
  let written = crate::kubernetes::block_on(
    kubernetes.sync_object(target, entries, changes),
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
      Ok(Content::Dir(dir_files(entries, &options.name)))
    }
    EnvironmentFormat::Kubernetes => {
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
      Ok(Content::Kubernetes(kubernetes_entries(
        entries,
        &options.name,
      )))
    }
  }
}

/// A secret's name as a layout can write it, a file name or a
/// Secret key, and whether it had to differ from the secret's name.
struct Folded {
  name: String,
  substituted: bool,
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
fn secret_key_name(name: &str) -> Option<Folded> {
  let key = match name {
    "." => "_".to_string(),
    ".." => "__".to_string(),
    _ => name
      .chars()
      .map(|c| {
        if crate::kubernetes::is_key_char(c) {
          c
        } else {
          '_'
        }
      })
      .collect(),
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
    let outcome = write_preserving_inode(
      dir,
      &file.name,
      file.value.as_bytes(),
      uid,
      gid,
      file_mode,
    )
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

    let env_file = spec("env", "app.env");
    ensure_target(env_file).unwrap();
    std::fs::write(root.join("app.env"), "DB_PASSWORD=hunter2\n")
      .unwrap();
    let ino = std::fs::metadata(root.join("app.env")).unwrap().ino();
    let mut changes = SyncChanges::default();
    clear_revoked(env_file, &mut changes);
    assert_eq!(std::fs::read(root.join("app.env")).unwrap(), b"");
    assert_eq!(
      std::fs::metadata(root.join("app.env")).unwrap().ino(),
      ino
    );
    assert!(changes.changed() > 0 && changes.fires(false));

    let dir = spec("dir", "secrets");
    ensure_target(dir).unwrap();
    std::fs::write(root.join("secrets/DB_PASSWORD"), "hunter2")
      .unwrap();
    let ino = std::fs::metadata(root.join("secrets/DB_PASSWORD"))
      .unwrap()
      .ino();
    let mut changes = SyncChanges::default();
    clear_revoked(dir, &mut changes);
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
      clear_revoked(options, &mut changes);
      changes
    };

    let env_file = spec("env", "app.env");
    ensure_target(env_file).unwrap();
    assert!(!clear(env_file), "never written");
    assert_eq!(cleared(env_file), SyncChanges::default());
    assert!(!root.join("app.env").exists(), "and not made");
    std::fs::write(root.join("app.env"), "").unwrap();
    assert_eq!(cleared(env_file), SyncChanges::default(), "empty");
    std::fs::write(root.join("app.env"), "DB_PASSWORD=pw\n").unwrap();
    assert!(cleared(env_file).fires(true), "contents an app read");
    assert_eq!(cleared(env_file), SyncChanges::default(), "cleared");

    let dir = spec("dir", "secrets");
    ensure_target(dir).unwrap();
    assert_eq!(cleared(dir), SyncChanges::default(), "an empty dir");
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
    for (kind, rel) in [("env", "app.env"), ("dir", "secrets")] {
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
      let write = || -> ScriptedPass<'_> {
        Box::new(move |changes| {
          let target = Target::resolve(
            mountpoint,
            &periphery_config().default_mount_root,
          )?;
          if options.format == EnvironmentFormat::Dir {
            write_dir_into(
              &target.open_dir()?,
              mountpoint,
              &files(&[("DB_PASSWORD", "pw")]),
              uid,
              gid,
              options.file_mode,
              changes,
            )
          } else {
            let outcome = write_preserving_inode(
              &target.parent,
              &target.name,
              b"DB_PASSWORD=pw\n",
              uid,
              gid,
              options.file_mode,
            )?;
            changes.record(Path::new(""), outcome, 15);
            Ok(())
          }
        })
      };
      // Read as the mount reads it before its loop starts.
      let revocation = || Revocation {
        probe: || Err(not_granted()),
        clear: |changes: &mut SyncChanges| {
          clear_revoked(options, changes);
          Ok(())
        },
        cleared: revoked::recorded(mountpoint),
        forget: || revoked::forget(mountpoint),
      };
      let record = root.join(format!(".{rel}.cicada-revoked"));

      // Refused from the start, the target fresh: nothing to
      // empty, so no hook, and no record stays. The grant's sync
      // fills the target as the mount's first sync: no hook.
      let runs = hook_runs(
        vec![Box::new(|_| Err(not_granted())), write()],
        revocation(),
      )
      .unwrap();
      assert_eq!(runs, 0, "{kind}: refused from the start");
      assert_ne!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      assert!(!record.exists(), "{kind}");

      // Filled (a fresh target: no hook), then refused: cleared in
      // place, the hooks told, the record beside the target.
      let runs = hook_runs(
        vec![write(), Box::new(|_| Err(not_granted()))],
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
      let runs = hook_runs(vec![write()], revocation()).unwrap();
      assert_eq!(runs, 1, "{kind}: the refill after a revocation");
      assert_ne!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      assert!(!record.exists(), "{kind}");

      // The shutdown's clear leaves no record: its refill runs no
      // hook.
      clear(options);
      assert_eq!(std::fs::read(secret()).unwrap(), b"", "{kind}");
      let runs = hook_runs(vec![write()], revocation()).unwrap();
      assert_eq!(runs, 0, "{kind}: the refill after a shutdown");
      assert!(!record.exists(), "{kind}");

      // Refused at the start after the shutdown's clear (the files
      // are there, empty): as a fresh target, no hook and no record.
      clear(options);
      let runs = hook_runs(
        vec![Box::new(|_| Err(not_granted())), write()],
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
    ensure_target_below(&dir_mount, &root).unwrap();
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
    ensure_target_below(&dir_mount, &root).unwrap();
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
    let file_mount = spec("env", "app/.env");
    ensure_target_below(&file_mount, &root).unwrap();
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
