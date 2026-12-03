//! What the application loaded, kept for two reasons: the
//! background refresh compares fresh contents against it to notify
//! only on a real change, and loads serve from it while the
//! background keeps it current. Contents are zeroized when replaced
//! or dropped: interpolated configuration and environments carry
//! secrets.
//!
//! Every fetch takes a [Ticket] before it starts, and stores only
//! over contents an earlier-started fetch stored: of a foreground
//! load and a background refresh racing on one entry, the one that
//! started later wins, whichever lands last.
//!
//! An entry Core refuses, on a refresh or on a load which fetched it
//! (403: the grant revoked; 404: the file, filesystem or environment
//! gone), is dropped, so the next load fetches and surfaces the
//! refusal instead of the cache serving the old secrets. Core
//! refusing the device itself (disabled, or not taken from its
//! address) refuses every entry alike: all are dropped at once, one
//! change. Only Core's own answer drops anything: not reaching Core,
//! the answer of something in its place (a proxy's `404` page while
//! Core restarts), a key which only needs recovering, or another
//! error keeps the last contents, and the fetch is retried. The drop
//! is remembered with the refused fetch's ticket, so a load that
//! started before the refusal (and fetched what Core served then)
//! does not cache it again.
//!
//! The cache also drops an environment stack if its environments do
//! not have a secret that its `keys=` names
//! ([MissingSecrets](crate::env::MissingSecrets)).

use std::{
  collections::{HashMap, HashSet},
  path::PathBuf,
  sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
  },
};

use anyhow::Context as _;
use cicada_client::{
  answered_by_core,
  api::{
    read::{
      FindNodeMetadataWithPath, FindNodeWithPath,
      GetEnvironmentEnvFile, GetEnvironmentSecrets,
      GetEnvironmentsFingerprint, GetFilesystem,
    },
    ws::{ChangeEvent, MountInfo, MountKind},
  },
  device::{Device, device_refused},
  entities::{
    InterpolationMode, Iso8601Timestamp, device::DEVICE_KEY_EXPIRED,
    filesystem::FilesystemId,
  },
  reqwest::StatusCode,
  sync::CicadaClient,
};
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::{
  Loaded,
  env::{EnvVar, lacks_secrets},
};

/// One loaded thing: a file interpolated with a stack of
/// environments, or a stack of environments itself. The
/// environments are part of the key (`[base, prod]` and
/// `[prod, base]` differ: later wins on collisions).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Key {
  File {
    /// The filesystem reference as given (name or id).
    filesystem: String,
    /// The normalized path inside it.
    path: PathBuf,
    environments: Vec<String>,
  },
  Env {
    environments: Vec<String>,
    /// The names of `keys=`, in alphabetical sequence, each one
    /// time. Empty for all secrets of the environments.
    keys: Vec<String>,
  },
}

impl Key {
  pub(crate) fn environments(&self) -> &[String] {
    match self {
      Key::File { environments, .. }
      | Key::Env { environments, .. } => environments,
    }
  }

  pub(crate) fn loaded(&self) -> Loaded {
    match self {
      Key::File {
        filesystem,
        path,
        environments,
      } => Loaded::File {
        filesystem: filesystem.clone(),
        path: path.clone(),
        environments: environments.clone(),
      },
      Key::Env { environments, keys } => Loaded::Environments {
        environments: environments.clone(),
        keys: keys.clone(),
      },
    }
  }

  /// How the entry is declared to Core (the device page shows it,
  /// and Core subscribes the connection to its filesystem /
  /// environments' change events).
  pub(crate) fn mount_info(&self) -> MountInfo {
    let filesystem = match self {
      Key::File { filesystem, .. } => Some(filesystem.clone()),
      Key::Env { .. } => None,
    };
    MountInfo {
      filesystem,
      environments: self.environments().to_vec(),
      kind: MountKind::Loader,
      mountpoint: self.loaded().mountpoint(),
      rw: false,
    }
  }
}

/// Orders the fetches that store into the cache, see the module
/// docs. Taken with [Cache::ticket] right before a fetch starts.
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord,
)]
pub(crate) struct Ticket(u64);

/// A file's metadata, read without an audited content read: the
/// filesystem resolved by its reference and its interpolation mode
/// (which nodes on `Inherit` take), and the node at the path with
/// its update stamp, which Core bumps on any change to the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileMetadata {
  pub filesystem_id: FilesystemId,
  pub mode: InterpolationMode,
  pub node_id: String,
  pub updated_at: Iso8601Timestamp,
}

/// What a file's contents depend on, as of right before they were
/// read: its metadata, and the fingerprint of the environments they
/// are interpolated with (`None` with no environment). A refresh
/// reads the contents again only when one of these moved, the gate
/// periphery's filesystem mounts use (see [Cache::refresh]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileInputs {
  metadata: FileMetadata,
  fingerprint: Option<String>,
}

/// The cached contents of a [Key].
enum Entry {
  File {
    /// Resolved by the fetch that stored `contents`.
    filesystem_id: FilesystemId,
    contents: Zeroizing<String>,
    /// The fetch that stored `contents`.
    ticket: Ticket,
    /// What `contents` were read under, so a refresh reads them
    /// again only when one of the inputs moved. `None` when unknown
    /// (a load outside the refresh) or volatile (the environments'
    /// secret material cannot be fingerprinted), so the next
    /// refresh reads.
    inputs: Option<FileInputs>,
  },
  Env {
    /// The environments' fingerprint as of the last fetch, `None`
    /// when volatile (a mapping's remote state cannot be
    /// fingerprinted) or unknown, so the next refresh fetches.
    fingerprint: Option<String>,
    /// The forms the application asked for; only those refresh.
    env_file: Option<Zeroizing<String>>,
    /// The fetch that stored `env_file`.
    file_ticket: Ticket,
    vars: Option<Vec<EnvVar>>,
    /// The fetch that stored `vars`.
    vars_ticket: Ticket,
  },
}

/// Which form of an environment stack a load wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvForm {
  /// `.env` syntax, rendered by Core.
  File,
  /// Name / value pairs, values verbatim.
  Vars,
}

#[derive(Default)]
pub(crate) struct Cache {
  entries: Mutex<HashMap<Key, Entry>>,
  /// The entries Core refused on a refresh, with the refresh's
  /// ticket: only a fetch started after it stores them again. Taken
  /// while holding `entries`, never the other way round.
  evicted: Mutex<HashMap<Key, Ticket>>,
  /// The last [Ticket] handed out.
  tickets: AtomicU64,
}

/// What a refresh pass found.
#[derive(Debug, Default)]
pub(crate) struct Refreshed {
  /// Entries whose contents changed, or that Core refused and were
  /// dropped ([Self::evicted]), sorted as displayed.
  pub changed: Vec<Loaded>,
  /// Entries that could not be fetched, to retry.
  pub failed: Vec<Key>,
  /// Entries Core refused, dropped from the cache: the declaration
  /// to Core shrinks.
  pub evicted: Vec<Key>,
}

/// Whether Core refused the read itself (403: not granted, or the
/// device refused; 404: the file, filesystem or environment is
/// gone), as opposed to not being reachable, or a device key that
/// only needs recovering (expired), or no longer authenticating
/// (401, which a rotation's key switch can cause for a moment).
/// Core's own answer only ([answered_by_core]): what answers in its
/// place while it restarts or upgrades (a reverse proxy's `404`
/// before it routes to Core again, a firewall's `403`) says nothing
/// of the entry, and is a fetch which failed.
fn refused(e: &anyhow::Error) -> bool {
  if !answered_by_core(e) {
    return false;
  }
  match e.downcast_ref::<StatusCode>() {
    Some(&StatusCode::NOT_FOUND) => true,
    Some(&StatusCode::FORBIDDEN) => {
      !format!("{e:#}").contains(DEVICE_KEY_EXPIRED)
    }
    _ => false,
  }
}

/// Tells if the device cannot get the entry: Cicada rejects it
/// ([refused]), or its environments do not have a secret that its
/// `keys=` names ([MissingSecrets](crate::env::MissingSecrets)). The
/// cache drops such an entry.
fn gone(e: &anyhow::Error) -> bool {
  refused(e) || lacks_secrets(e)
}

/// Which entries a burst of notifications concerns, mirroring how
/// periphery routes change events to its mounts: filesystem events
/// reach the files of that filesystem, environment events every
/// entry that depends on environments (coarse on purpose: Core
/// already filtered the event against the declared environments,
/// and a spurious re-fetch is cheap), and a broad change everything.
#[derive(Debug, Default)]
pub(crate) struct Affected {
  pub all: bool,
  pub filesystems: HashSet<String>,
  pub environments: bool,
}

impl Affected {
  pub(crate) fn is_empty(&self) -> bool {
    !self.all && !self.environments && self.filesystems.is_empty()
  }

  pub(crate) fn mark_all(&mut self) {
    self.all = true;
  }

  pub(crate) fn mark_event(&mut self, event: &ChangeEvent) {
    match event {
      ChangeEvent::FilesystemChanged { id } => {
        self.filesystems.insert(id.0.clone());
      }
      ChangeEvent::EnvironmentsChanged { .. } => {
        self.environments = true;
      }
      ChangeEvent::AllChanged => self.all = true,
    }
  }
}

/// Where the contents come from. A trait so the refresh logic is
/// tested against a fake; [CicadaClient] is the real one.
pub(crate) trait Fetch {
  /// The interpolated file. With a known filesystem id one request;
  /// otherwise (or when the id is gone, 404) the filesystem is
  /// resolved by its reference first, so a filesystem recreated
  /// under the same name heals.
  fn file(
    &self,
    key: &Key,
    known_id: Option<&FilesystemId>,
  ) -> anyhow::Result<(FilesystemId, Zeroizing<String>)>;
  /// The file's metadata, see [FileMetadata]: the filesystem by its
  /// reference, then the node by its path, reading no contents.
  /// None of it is audited.
  fn file_metadata(&self, key: &Key) -> anyhow::Result<FileMetadata>;
  /// The env file of the environments, as Cicada writes it, with
  /// all secrets.
  fn env_file(
    &self,
    environments: &[String],
  ) -> anyhow::Result<Zeroizing<String>>;
  /// The secrets of the environments. With `keys`, Cicada sends only
  /// the secrets that `keys` names ([GetEnvironmentSecrets]).
  /// [fetch_env_vars] also does the selection on the device.
  fn env_vars(
    &self,
    environments: &[String],
    keys: &[String],
  ) -> anyhow::Result<Vec<EnvVar>>;
  /// `(fingerprint, volatile)`, see
  /// [GetEnvironmentsFingerprint]. With `keys`, a change of a
  /// different local secret does not move the fingerprint.
  fn fingerprint(
    &self,
    environments: &[String],
    keys: &[String],
  ) -> anyhow::Result<(String, bool)>;
}

/// The secrets of an environment stack: all secrets of the
/// environments, or only the secrets that `keys` names. A name that
/// has no secret gives the error
/// [MissingSecrets](crate::env::MissingSecrets).
pub(crate) fn fetch_env_vars(
  fetch: &impl Fetch,
  environments: &[String],
  keys: &[String],
) -> anyhow::Result<Vec<EnvVar>> {
  let vars = fetch.env_vars(environments, keys)?;
  crate::env::select(vars, environments, keys)
}

/// The env file of an environment stack. With no `keys`, it is the
/// env file of Cicada. With `keys`, the loader writes the file from
/// the selected secrets ([fetch_env_vars], [crate::env::render]),
/// because the env file of Cicada does not tell which names have no
/// secret.
pub(crate) fn fetch_env_file(
  fetch: &impl Fetch,
  environments: &[String],
  keys: &[String],
) -> anyhow::Result<Zeroizing<String>> {
  if keys.is_empty() {
    return fetch.env_file(environments);
  }
  crate::env::render(&fetch_env_vars(fetch, environments, keys)?)
}

/// Through the device ([Device::request]): while Core refuses it,
/// its loads do not each go on asking (every refused request counts
/// against the address the device shares).
impl Fetch for Device {
  fn file(
    &self,
    key: &Key,
    known_id: Option<&FilesystemId>,
  ) -> anyhow::Result<(FilesystemId, Zeroizing<String>)> {
    self.request(|client| client.file(key, known_id))
  }

  fn file_metadata(&self, key: &Key) -> anyhow::Result<FileMetadata> {
    self.request(|client| client.file_metadata(key))
  }

  fn env_file(
    &self,
    environments: &[String],
  ) -> anyhow::Result<Zeroizing<String>> {
    self.request(|client| client.env_file(environments))
  }

  fn env_vars(
    &self,
    environments: &[String],
    keys: &[String],
  ) -> anyhow::Result<Vec<EnvVar>> {
    self.request(|client| client.env_vars(environments, keys))
  }

  fn fingerprint(
    &self,
    environments: &[String],
    keys: &[String],
  ) -> anyhow::Result<(String, bool)> {
    self.request(|client| client.fingerprint(environments, keys))
  }
}

impl Fetch for CicadaClient {
  fn file(
    &self,
    key: &Key,
    known_id: Option<&FilesystemId>,
  ) -> anyhow::Result<(FilesystemId, Zeroizing<String>)> {
    let Key::File {
      filesystem,
      path,
      environments,
    } = key
    else {
      anyhow::bail!("Not a file");
    };
    let find =
      |id: &FilesystemId| -> anyhow::Result<Zeroizing<String>> {
        self
          .read(FindNodeWithPath {
            filesystem: id.clone(),
            path: path.clone(),
            interpolated: true,
            environments: environments.clone(),
          })
          .context("Failed to find file")?
          .data
          .map(Zeroizing::new)
          .context("Node has no data available")
      };
    if let Some(id) = known_id {
      match find(id) {
        Ok(contents) => return Ok((id.clone(), contents)),
        // The filesystem may have been recreated under the same
        // name: resolve the reference again below.
        Err(e)
          if e
            .downcast_ref::<cicada_client::reqwest::StatusCode>()
            == Some(
              &cicada_client::reqwest::StatusCode::NOT_FOUND,
            ) =>
        {
          debug!(
            "Filesystem {filesystem} ({}) not found, resolving it again",
            id.0
          );
        }
        Err(e) => return Err(e),
      }
    }
    let record = self
      .read(GetFilesystem {
        id: filesystem.clone(),
      })
      .context("Failed to get filesystem")?;
    let contents = find(&record.id)?;
    Ok((record.id, contents))
  }

  fn file_metadata(&self, key: &Key) -> anyhow::Result<FileMetadata> {
    let Key::File {
      filesystem, path, ..
    } = key
    else {
      anyhow::bail!("Not a file");
    };
    let record = self
      .read(GetFilesystem {
        id: filesystem.clone(),
      })
      .context("Failed to get filesystem")?;
    // By the file's metadata, in one request: no contents are read,
    // and nothing is audited. Core serves it to a device which lists
    // the file: one granted the file alone, or its folder's contents
    // (a path entry), reads no folder on the way.
    let item = self
      .read(FindNodeMetadataWithPath::new(
        record.id.clone(),
        path.clone(),
      ))
      .context("Failed to find file")?;
    Ok(FileMetadata {
      filesystem_id: record.id,
      mode: record.interpolation,
      node_id: item.id.0,
      updated_at: item.updated_at,
    })
  }

  fn env_file(
    &self,
    environments: &[String],
  ) -> anyhow::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(
      self
        .read(GetEnvironmentEnvFile {
          environments: environments.to_vec(),
          local_only: false,
          keys: Vec::new(),
        })
        .context("Failed to get the environments' env file")?
        .env_file,
    ))
  }

  fn env_vars(
    &self,
    environments: &[String],
    keys: &[String],
  ) -> anyhow::Result<Vec<EnvVar>> {
    Ok(
      self
        .read(GetEnvironmentSecrets {
          environments: environments.to_vec(),
          local_only: false,
          keys: keys.to_vec(),
        })
        .context("Failed to get the environments' secrets")?
        .into_iter()
        .map(|entry| EnvVar {
          name: entry.name,
          value: Zeroizing::new(entry.value),
          description: entry.description,
        })
        .collect(),
    )
  }

  fn fingerprint(
    &self,
    environments: &[String],
    keys: &[String],
  ) -> anyhow::Result<(String, bool)> {
    let res = self
      .read(GetEnvironmentsFingerprint {
        environments: environments.to_vec(),
        keys: keys.to_vec(),
      })
      .context("Failed to get the environments' fingerprint")?;
    Ok((res.fingerprint, res.volatile))
  }
}

impl Cache {
  fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Entry>> {
    self.entries.lock().unwrap_or_else(|e| e.into_inner())
  }

  fn evicted(
    &self,
  ) -> std::sync::MutexGuard<'_, HashMap<Key, Ticket>> {
    self.evicted.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// Whether a fetch under `ticket` may add `key`, not cached: not
  /// when a refresh started after it was refused (the fetch got what
  /// Core served before the refusal). Call holding `entries`.
  fn admits(&self, key: &Key, ticket: Ticket) -> bool {
    let mut evicted = self.evicted();
    match evicted.get(key) {
      Some(refused) if *refused > ticket => {
        debug!(
          "Not caching {}: Core refused a later refresh",
          key.loaded()
        );
        false
      }
      Some(_) => {
        evicted.remove(key);
        true
      }
      None => true,
    }
  }

  /// A new [Ticket], later than every one before. Take it right
  /// before the fetch whose result is stored with it.
  pub(crate) fn ticket(&self) -> Ticket {
    Ticket(self.tickets.fetch_add(1, Ordering::SeqCst) + 1)
  }

  pub(crate) fn cached_file(
    &self,
    key: &Key,
  ) -> Option<Zeroizing<String>> {
    match self.lock().get(key) {
      Some(Entry::File { contents, .. }) => Some(contents.clone()),
      _ => None,
    }
  }

  pub(crate) fn filesystem_id(
    &self,
    key: &Key,
  ) -> Option<FilesystemId> {
    match self.lock().get(key) {
      Some(Entry::File { filesystem_id, .. }) => {
        Some(filesystem_id.clone())
      }
      _ => None,
    }
  }

  pub(crate) fn cached_env_file(
    &self,
    key: &Key,
  ) -> Option<Zeroizing<String>> {
    match self.lock().get(key) {
      Some(Entry::Env { env_file, .. }) => env_file.clone(),
      _ => None,
    }
  }

  pub(crate) fn cached_env_vars(
    &self,
    key: &Key,
  ) -> Option<Vec<EnvVar>> {
    match self.lock().get(key) {
      Some(Entry::Env { vars, .. }) => vars.clone(),
      _ => None,
    }
  }

  /// Stores a loaded file, fetched under `ticket`, unless a fetch
  /// started later stored it already, or a refresh started later
  /// was refused. `true` when the key is new (the declaration to
  /// Core must grow).
  pub(crate) fn store_file(
    &self,
    key: Key,
    ticket: Ticket,
    filesystem_id: FilesystemId,
    contents: Zeroizing<String>,
  ) -> bool {
    let mut entries = self.lock();
    match entries.get_mut(&key) {
      Some(Entry::File {
        filesystem_id: cached_id,
        contents: cached,
        ticket: cached_ticket,
        inputs,
      }) => {
        if *cached_ticket <= ticket {
          *cached_id = filesystem_id;
          *cached = contents;
          *cached_ticket = ticket;
          // A load outside the refresh: what the inputs covered may
          // have moved, let the next refresh read.
          *inputs = None;
        } else {
          debug!("Not caching a load a later fetch already replaced");
        }
        false
      }
      _ => {
        if !self.admits(&key, ticket) {
          return false;
        }
        entries.insert(
          key,
          Entry::File {
            filesystem_id,
            contents,
            ticket,
            inputs: None,
          },
        );
        true
      }
    }
  }

  /// Stores a loaded environment stack in one form, fetched under
  /// `ticket`, keeping the other (and keeping this one when a fetch
  /// started later stored it already; nothing when a refresh started
  /// later was refused). `true` when the key is new.
  pub(crate) fn store_env(
    &self,
    key: Key,
    ticket: Ticket,
    form: EnvForm,
    env_file: Option<Zeroizing<String>>,
    vars: Option<Vec<EnvVar>>,
  ) -> bool {
    let mut entries = self.lock();
    match entries.get_mut(&key) {
      Some(Entry::Env {
        env_file: cached_file,
        file_ticket,
        vars: cached_vars,
        vars_ticket,
        fingerprint,
      }) => {
        let (cached_ticket, stored) = match form {
          EnvForm::File => (file_ticket, cached_file.is_some()),
          EnvForm::Vars => (vars_ticket, cached_vars.is_some()),
        };
        if stored && *cached_ticket > ticket {
          debug!("Not caching a load a later fetch already replaced");
          return false;
        }
        *cached_ticket = ticket;
        match form {
          EnvForm::File => *cached_file = env_file,
          EnvForm::Vars => *cached_vars = vars,
        }
        // A load outside the refresh: what the fingerprint covered
        // may have moved, let the next refresh fetch.
        *fingerprint = None;
        false
      }
      _ => {
        if !self.admits(&key, ticket) {
          return false;
        }
        entries.insert(
          key,
          Entry::Env {
            fingerprint: None,
            env_file,
            file_ticket: ticket,
            vars,
            vars_ticket: ticket,
          },
        );
        true
      }
    }
  }

  #[cfg(test)]
  pub(crate) fn keys(&self) -> Vec<Key> {
    self.lock().keys().cloned().collect()
  }

  /// Every loaded entry, in a stable order.
  pub(crate) fn loaded(&self) -> Vec<Loaded> {
    let mut loaded =
      self.lock().keys().map(Key::loaded).collect::<Vec<_>>();
    loaded.sort_by_key(ToString::to_string);
    loaded
  }

  pub(crate) fn mount_infos(&self) -> Vec<MountInfo> {
    let mut mounts =
      self.lock().keys().map(Key::mount_info).collect::<Vec<_>>();
    // A stable order, so equal sets declare equal.
    mounts.sort_by(|a, b| {
      (&a.mountpoint, &a.environments)
        .cmp(&(&b.mountpoint, &b.environments))
    });
    mounts
  }

  /// The keys a burst of notifications concerns.
  pub(crate) fn affected(&self, affected: &Affected) -> Vec<Key> {
    let entries = self.lock();
    entries
      .iter()
      .filter(|(key, entry)| {
        if affected.all {
          return true;
        }
        if affected.environments && !key.environments().is_empty() {
          return true;
        }
        match entry {
          Entry::File { filesystem_id, .. } => {
            affected.filesystems.contains(&filesystem_id.0)
          }
          Entry::Env { .. } => false,
        }
      })
      .map(|(key, _)| key.clone())
      .collect()
  }

  /// Refreshes `keys` and replaces what differs, reporting the
  /// entries that changed, the ones that could not be fetched, and
  /// the ones Core refused (dropped, see the module docs).
  /// Contents (an audited read) are fetched only when what they
  /// depend on moved, the gate periphery's mounts use: a file's
  /// metadata ([FileMetadata]) and the fingerprint of its
  /// environments, an environment stack's fingerprint. None of
  /// those checks is audited. An entry loaded outside the refresh
  /// is read once, and one whose fingerprint is volatile on every
  /// pass.
  pub(crate) fn refresh(
    &self,
    fetch: &impl Fetch,
    keys: &[Key],
  ) -> Refreshed {
    let mut refreshed = Refreshed::default();
    for key in keys {
      let ticket = self.ticket();
      match self.refresh_one(fetch, key, ticket) {
        Ok(true) => refreshed.changed.push(key.loaded()),
        Ok(false) => {}
        Err(e) if gone(&e) => {
          let dropped = self.evict_refused(key, ticket, &e);
          if dropped.is_empty() {
            continue;
          }
          if device_refused(&e) {
            warn!(
              "Core refused this device, dropped every loaded entry from the cache: loading one again asks Core | {e:#}"
            );
          } else if lacks_secrets(&e) {
            warn!(
              "{} lost a secret that keys= names, dropped it from the cache: loading it again asks Core | {e:#}",
              key.loaded()
            );
          } else {
            warn!(
              "Core refused {}, dropped it from the cache: loading it again asks Core | {e:#}",
              key.loaded()
            );
          }
          for key in dropped {
            refreshed.changed.push(key.loaded());
            refreshed.evicted.push(key);
          }
        }
        Err(e) => {
          if cicada_client::device::core_unreachable(&e) {
            debug!("Could not refresh {} | {e:#}", key.loaded());
          } else {
            error!("Failed to refresh {} | {e:#}", key.loaded());
          }
          refreshed.failed.push(key.clone());
        }
      }
    }
    refreshed.changed.sort_by_key(ToString::to_string);
    if !refreshed.changed.is_empty() {
      info!(
        "Loaded configuration changed | {}",
        refreshed
          .changed
          .iter()
          .map(ToString::to_string)
          .collect::<Vec<_>>()
          .join(", ")
      );
    }
    refreshed
  }

  /// A load which fetched `key` under `ticket` failed with `e`:
  /// when it is Core refusing the entry ([gone]), the entry is
  /// dropped as a refresh drops it ([Self::evict_refused]: every
  /// entry, where Core refused the device itself), so the cache
  /// doesn't serve it once the link is back, before the refresh which
  /// follows a reconnect gets to it. `true` when anything was dropped
  /// (the declaration to Core shrinks).
  pub(crate) fn refused_load(
    &self,
    key: &Key,
    ticket: Ticket,
    e: &anyhow::Error,
  ) -> bool {
    gone(e) && !self.evict_refused(key, ticket, e).is_empty()
  }

  /// Drops what Core's refusal `e` of `key`, fetched under `ticket`,
  /// concerns ([Self::evict]): the entry, or every entry where Core
  /// refused the device itself ([device_refused]: disabled, or not
  /// taken from its address), which it refuses all of alike. They
  /// go at once, rather than one per refresh pass as each next fetch
  /// finds out (the device runtime holds those back for a while, see
  /// [Device::request]). Returns the keys dropped.
  fn evict_refused(
    &self,
    key: &Key,
    ticket: Ticket,
    e: &anyhow::Error,
  ) -> Vec<Key> {
    let keys = if device_refused(e) {
      self.lock().keys().cloned().collect()
    } else {
      vec![key.clone()]
    };
    keys
      .into_iter()
      .filter(|key| self.evict(key, ticket))
      .collect()
  }

  /// Drops an entry Core refused, unless a fetch started after
  /// `ticket` stored it meanwhile (access came back), and remembers
  /// the refusal against loads started before it. `true` when it was
  /// dropped.
  fn evict(&self, key: &Key, ticket: Ticket) -> bool {
    let mut entries = self.lock();
    let newer = match entries.get(key) {
      None => return false,
      Some(Entry::File { ticket: cached, .. }) => *cached > ticket,
      Some(Entry::Env {
        file_ticket,
        vars_ticket,
        ..
      }) => *file_ticket > ticket || *vars_ticket > ticket,
    };
    if newer {
      return false;
    }
    entries.remove(key);
    self.evicted().insert(key.clone(), ticket);
    true
  }

  /// `Ok(true)` when the contents changed. Fetched under `ticket`:
  /// contents a later-started fetch stored are kept. An entry no
  /// longer cached (dropped) is not fetched.
  fn refresh_one(
    &self,
    fetch: &impl Fetch,
    key: &Key,
    ticket: Ticket,
  ) -> anyhow::Result<bool> {
    if !self.lock().contains_key(key) {
      return Ok(false);
    }
    match key {
      Key::File { environments, .. } => {
        // The inputs before the contents, so a change in between
        // shows as moved inputs on the next pass (as periphery
        // reads its scope before any contents).
        let metadata = fetch.file_metadata(key)?;
        let (fingerprint, volatile) = if environments.is_empty() {
          (None, false)
        } else {
          // A file is interpolated with all secrets.
          let (fingerprint, volatile) =
            fetch.fingerprint(environments, &[])?;
          (Some(fingerprint), volatile)
        };
        let inputs = FileInputs {
          metadata,
          fingerprint,
        };
        match self.lock().get(key) {
          Some(Entry::File {
            inputs: Some(cached),
            ..
          }) if !volatile && *cached == inputs => {
            debug!("{} unchanged (metadata)", key.loaded());
            return Ok(false);
          }
          Some(Entry::File { .. }) => {}
          // Dropped meanwhile: the next load fetches it.
          _ => return Ok(false),
        }
        let (filesystem_id, contents) =
          fetch.file(key, Some(&inputs.metadata.filesystem_id))?;
        let mut entries = self.lock();
        let Some(Entry::File {
          filesystem_id: cached_id,
          contents: cached,
          ticket: cached_ticket,
          inputs: cached_inputs,
        }) = entries.get_mut(key)
        else {
          return Ok(false);
        };
        if *cached_ticket > ticket {
          // A load that started later stored newer contents.
          return Ok(false);
        }
        let changed = *cached != contents;
        *cached_id = filesystem_id;
        *cached_ticket = ticket;
        // Volatile: read again next pass, whatever the inputs say.
        *cached_inputs = (!volatile).then_some(inputs);
        if changed {
          *cached = contents;
        }
        Ok(changed)
      }
      Key::Env { environments, keys } => {
        let (fingerprint, volatile) =
          fetch.fingerprint(environments, keys)?;
        let (want_file, want_vars) = match self.lock().get(key) {
          Some(Entry::Env {
            fingerprint: cached,
            env_file,
            vars,
            ..
          }) => {
            if !volatile
              && cached.as_deref() == Some(fingerprint.as_str())
            {
              debug!(
                "Environments {} unchanged (fingerprint)",
                environments.join("+")
              );
              return Ok(false);
            }
            (env_file.is_some(), vars.is_some())
          }
          _ => return Ok(false),
        };
        let (env_file, vars) = if keys.is_empty() {
          (
            want_file
              .then(|| fetch.env_file(environments))
              .transpose()?,
            want_vars
              .then(|| fetch.env_vars(environments, keys))
              .transpose()?,
          )
        } else {
          // One read for the two forms: the loader writes the env
          // file from the selected secrets.
          let vars = fetch_env_vars(fetch, environments, keys)?;
          let env_file = want_file
            .then(|| crate::env::render(&vars))
            .transpose()?;
          (env_file, want_vars.then_some(vars))
        };
        let mut entries = self.lock();
        let Some(Entry::Env {
          fingerprint: cached_fingerprint,
          env_file: cached_file,
          file_ticket,
          vars: cached_vars,
          vars_ticket,
        }) = entries.get_mut(key)
        else {
          return Ok(false);
        };
        let mut changed = false;
        // A form a later-started load stored is newer than this
        // fetch: kept, and the fingerprint is not trusted over it.
        let mut superseded = false;
        if let Some(env_file) = env_file {
          if *file_ticket > ticket {
            superseded = true;
          } else {
            *file_ticket = ticket;
            if cached_file.as_ref() != Some(&env_file) {
              *cached_file = Some(env_file);
              changed = true;
            }
          }
        }
        if let Some(vars) = vars {
          if *vars_ticket > ticket {
            superseded = true;
          } else {
            *vars_ticket = ticket;
            if cached_vars.as_ref() != Some(&vars) {
              *cached_vars = Some(vars);
              changed = true;
            }
          }
        }
        *cached_fingerprint =
          (!volatile && !superseded).then_some(fingerprint);
        Ok(changed)
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::{cell::RefCell, collections::BTreeMap};

  use super::*;

  /// A fake Core: contents by key, counting content reads.
  #[derive(Default)]
  struct Fake {
    /// Contents and update stamp by path: a write moves the stamp,
    /// as Core bumps `updated_at`.
    files: RefCell<BTreeMap<String, (String, u32)>>,
    /// The filesystem's interpolation mode.
    mode: RefCell<InterpolationMode>,
    env_file: RefCell<String>,
    vars: RefCell<Vec<(String, String)>>,
    fingerprint: RefCell<(String, bool)>,
    /// Content reads, what Core audits.
    fetches: RefCell<usize>,
    /// Fingerprint requests.
    fingerprints: RefCell<usize>,
    fail: RefCell<bool>,
    /// Every request is answered with this status and body
    /// ([core_answer], or the page of a proxy in Core's place).
    refuse: RefCell<Option<(StatusCode, String)>>,
    /// Runs inside a file fetch, standing in for a load that
    /// happens meanwhile.
    during_fetch: RefCell<Option<Box<dyn Fn()>>>,
  }

  /// Core's error body with `message`, as Core answers a request it
  /// refuses.
  fn core_answer(
    status: StatusCode,
    message: &str,
  ) -> (StatusCode, String) {
    (
      status,
      serde_json::json!({ "error": message, "trace": [] })
        .to_string(),
    )
  }

  /// The error a client makes of the answer.
  fn answer((status, body): &(StatusCode, String)) -> anyhow::Error {
    cicada_client::answer_error(*status, body.as_bytes())
  }

  impl Fake {
    fn refusal(&self) -> anyhow::Result<()> {
      match &*self.refuse.borrow() {
        Some(refusal) => Err(answer(refusal)),
        None => Ok(()),
      }
    }

    /// Writes a file: its stamp moves with its contents.
    fn write(&self, path: &str, contents: &str) {
      let mut files = self.files.borrow_mut();
      let stamp = files.get(path).map_or(1, |(_, stamp)| stamp + 1);
      files.insert(path.into(), (contents.into(), stamp));
    }

    /// Changes a file without touching its contents (a perm): its
    /// stamp moves.
    fn touch(&self, path: &str) {
      let mut files = self.files.borrow_mut();
      let (_, stamp) = files.get_mut(path).expect("no such file");
      *stamp += 1;
    }

    fn stamp(stamp: u32) -> Iso8601Timestamp {
      format!("2026-01-01T00:{:02}:{:02}Z", stamp / 60, stamp % 60)
        .parse()
        .unwrap()
    }
  }

  impl Fetch for Fake {
    fn file(
      &self,
      key: &Key,
      _known_id: Option<&FilesystemId>,
    ) -> anyhow::Result<(FilesystemId, Zeroizing<String>)> {
      *self.fetches.borrow_mut() += 1;
      if *self.fail.borrow() {
        anyhow::bail!("Core exploded");
      }
      self.refusal()?;
      if let Some(during) = &*self.during_fetch.borrow() {
        during();
      }
      let Key::File { path, .. } = key else {
        unreachable!()
      };
      let contents = self
        .files
        .borrow()
        .get(&path.display().to_string())
        .map(|(contents, _)| contents.clone())
        .context("no such file")?;
      Ok((FilesystemId("fs_app".into()), Zeroizing::new(contents)))
    }

    fn file_metadata(
      &self,
      key: &Key,
    ) -> anyhow::Result<FileMetadata> {
      if *self.fail.borrow() {
        anyhow::bail!("Core exploded");
      }
      self.refusal()?;
      let Key::File { path, .. } = key else {
        unreachable!()
      };
      let stamp = self
        .files
        .borrow()
        .get(&path.display().to_string())
        .map(|(_, stamp)| *stamp)
        .context("no such file")?;
      Ok(FileMetadata {
        filesystem_id: FilesystemId("fs_app".into()),
        mode: *self.mode.borrow(),
        node_id: format!("node_{}", path.display()),
        updated_at: Fake::stamp(stamp),
      })
    }

    fn env_file(
      &self,
      _: &[String],
    ) -> anyhow::Result<Zeroizing<String>> {
      *self.fetches.borrow_mut() += 1;
      self.refusal()?;
      Ok(Zeroizing::new(self.env_file.borrow().clone()))
    }

    /// As Cicada answers: with `keys`, only the named secrets that
    /// are there.
    fn env_vars(
      &self,
      _: &[String],
      keys: &[String],
    ) -> anyhow::Result<Vec<EnvVar>> {
      *self.fetches.borrow_mut() += 1;
      Ok(
        self
          .vars
          .borrow()
          .iter()
          .filter(|(name, _)| keys.is_empty() || keys.contains(name))
          .map(|(name, value)| EnvVar {
            name: name.clone(),
            value: Zeroizing::new(value.clone()),
            description: String::new(),
          })
          .collect(),
      )
    }

    /// The fingerprint the test sets. With `keys`, as Cicada makes
    /// it: only the named secrets are a part of it.
    fn fingerprint(
      &self,
      _: &[String],
      keys: &[String],
    ) -> anyhow::Result<(String, bool)> {
      *self.fingerprints.borrow_mut() += 1;
      self.refusal()?;
      let (fingerprint, volatile) = self.fingerprint.borrow().clone();
      if keys.is_empty() {
        return Ok((fingerprint, volatile));
      }
      let named = self
        .vars
        .borrow()
        .iter()
        .filter(|(name, _)| keys.contains(name))
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join(";");
      Ok((named, volatile))
    }
  }

  fn file_key(name: &str) -> Key {
    Key::File {
      filesystem: "app".into(),
      path: PathBuf::from(name),
      environments: vec!["prod".into()],
    }
  }

  fn env_key() -> Key {
    Key::Env {
      environments: vec!["base".into(), "prod".into()],
      keys: Vec::new(),
    }
  }

  #[test]
  fn keys_declare_as_loader_mounts() {
    let cache = Cache::default();
    assert!(cache.store_file(
      file_key("config.yaml"),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 1".into()),
    ));
    // Storing the same key again is not new.
    assert!(!cache.store_file(
      file_key("config.yaml"),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 2".into()),
    ));
    assert!(cache.store_env(
      env_key(),
      cache.ticket(),
      EnvForm::File,
      Some(Zeroizing::new("A=1".into())),
      None
    ));
    let mounts = cache.mount_infos();
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0].mountpoint, ".env");
    assert_eq!(mounts[0].filesystem, None);
    assert_eq!(mounts[0].environments, ["base", "prod"]);
    assert_eq!(mounts[0].kind, MountKind::Loader);
    assert_eq!(mounts[1].mountpoint, "app/config.yaml");
    assert_eq!(mounts[1].filesystem.as_deref(), Some("app"));
    assert!(!mounts[1].rw);
  }

  #[test]
  fn events_route_to_the_entries_they_concern() {
    let cache = Cache::default();
    cache.store_file(
      file_key("a.yaml"),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a".into()),
    );
    let plain = Key::File {
      filesystem: "other".into(),
      path: PathBuf::from("b.yaml"),
      environments: Vec::new(),
    };
    cache.store_file(
      plain.clone(),
      cache.ticket(),
      FilesystemId("fs_other".into()),
      Zeroizing::new("b".into()),
    );
    cache.store_env(
      env_key(),
      cache.ticket(),
      EnvForm::Vars,
      None,
      Some(Vec::new()),
    );

    let mut affected = Affected::default();
    assert!(affected.is_empty());
    affected.mark_event(&ChangeEvent::FilesystemChanged {
      id: FilesystemId("fs_other".into()),
    });
    assert_eq!(cache.affected(&affected), vec![plain.clone()]);

    let mut affected = Affected::default();
    affected.mark_event(&ChangeEvent::EnvironmentsChanged {
      ids: Vec::new(),
    });
    let mut keys = cache.affected(&affected);
    keys.sort_by_key(|key| key.loaded().to_string());
    // Interpolated file + env stack, not the plain file.
    assert_eq!(keys, vec![env_key(), file_key("a.yaml")]);

    let mut affected = Affected::default();
    affected.mark_all();
    assert_eq!(cache.affected(&affected).len(), 3);
  }

  /// A refresh reads an entry's contents (what Core audits) only
  /// when what they depend on moved: a file's node, the
  /// filesystem's interpolation mode and its environments'
  /// fingerprint, an environment stack's fingerprint. Notified only
  /// when the contents really changed.
  #[test]
  fn refresh_reads_contents_only_when_the_inputs_moved() {
    let fake = Fake::default();
    fake.write("config.yaml", "a: 1");
    *fake.env_file.borrow_mut() = "A=1\n".into();
    *fake.fingerprint.borrow_mut() = ("fp1".into(), false);

    let cache = Cache::default();
    cache.store_file(
      file_key("config.yaml"),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 1".into()),
    );
    cache.store_env(
      env_key(),
      cache.ticket(),
      EnvForm::File,
      Some(Zeroizing::new("A=1\n".into())),
      None,
    );
    let keys = vec![file_key("config.yaml"), env_key()];

    // Nothing changed: no notification. Both were loaded outside
    // the refresh (their inputs unknown), so each is read once.
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert!(refreshed.failed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 2);

    // Nothing moved: neither is read at all.
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 2);

    // The file changed, its stamp with it: read and notified.
    fake.write("config.yaml", "a: 2");
    let refreshed = cache.refresh(&fake, &keys);
    assert_eq!(
      refreshed.changed,
      vec![file_key("config.yaml").loaded()]
    );
    assert_eq!(
      cache
        .cached_file(&file_key("config.yaml"))
        .unwrap()
        .as_str(),
      "a: 2"
    );
    assert_eq!(*fake.fetches.borrow(), 3);

    // The node moved without its contents (a perm change): read,
    // not notified.
    fake.touch("config.yaml");
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 4);

    // The filesystem's interpolation mode changed, which nodes on
    // `Inherit` take: read, not notified here.
    *fake.mode.borrow_mut() = InterpolationMode::CurlyBrackets;
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 5);

    // The fingerprint moved but both renderings are the same (a
    // description edit): both read, neither notified.
    *fake.fingerprint.borrow_mut() = ("fp2".into(), false);
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 7);

    // The fingerprint moved with the env file's contents: notified.
    *fake.fingerprint.borrow_mut() = ("fp3".into(), false);
    *fake.env_file.borrow_mut() = "A=2\n".into();
    let refreshed = cache.refresh(&fake, &keys);
    assert_eq!(refreshed.changed, vec![env_key().loaded()]);
    assert_eq!(
      cache.cached_env_file(&env_key()).unwrap().as_str(),
      "A=2\n"
    );
    assert_eq!(*fake.fetches.borrow(), 9);

    // Volatile: both read every pass, still gated by contents.
    *fake.fingerprint.borrow_mut() = ("fp3".into(), true);
    for pass in 1..=2 {
      let refreshed = cache.refresh(&fake, &keys);
      assert!(refreshed.changed.is_empty());
      assert_eq!(*fake.fetches.borrow(), 9 + 2 * pass);
    }
    // Fingerprinted again: read once more, then gated again.
    *fake.fingerprint.borrow_mut() = ("fp3".into(), false);
    cache.refresh(&fake, &keys);
    assert_eq!(*fake.fetches.borrow(), 15);
    cache.refresh(&fake, &keys);
    assert_eq!(*fake.fetches.borrow(), 15);

    // A load outside the refresh: read once on the next pass.
    cache.store_file(
      file_key("config.yaml"),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 2".into()),
    );
    cache.refresh(&fake, &keys);
    assert_eq!(*fake.fetches.borrow(), 16);
    cache.refresh(&fake, &keys);
    assert_eq!(*fake.fetches.borrow(), 16);

    // A file read with no environment asks for no fingerprint.
    let plain = Key::File {
      filesystem: "app".into(),
      path: PathBuf::from("plain.toml"),
      environments: Vec::new(),
    };
    fake.write("plain.toml", "x = 1");
    cache.store_file(
      plain.clone(),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("x = 1".into()),
    );
    let fingerprints = *fake.fingerprints.borrow();
    cache.refresh(&fake, std::slice::from_ref(&plain));
    cache.refresh(&fake, std::slice::from_ref(&plain));
    assert_eq!(*fake.fetches.borrow(), 17);
    assert_eq!(*fake.fingerprints.borrow(), fingerprints);

    // A failed fetch keeps the last contents and reports the key.
    *fake.fail.borrow_mut() = true;
    let refreshed = cache.refresh(&fake, &[file_key("config.yaml")]);
    assert_eq!(refreshed.failed, vec![file_key("config.yaml")]);
    assert_eq!(
      cache
        .cached_file(&file_key("config.yaml"))
        .unwrap()
        .as_str(),
      "a: 2"
    );
  }

  /// Core refusing an entry (a revoked grant, a deleted file) drops
  /// it, so the next load asks Core and gets the refusal instead of
  /// old secrets; it is reported as changed. An unreachable Core,
  /// or a key that only needs recovering, keeps the last contents.
  #[test]
  fn refused_entries_are_dropped() {
    let fake = Fake::default();
    fake.write("config.yaml", "a: 1");
    *fake.fingerprint.borrow_mut() = ("fp1".into(), false);
    let cache = Cache::default();
    let store = |cache: &Cache| {
      cache.store_file(
        file_key("config.yaml"),
        cache.ticket(),
        FilesystemId("fs_app".into()),
        Zeroizing::new("a: 1".into()),
      );
      cache.store_env(
        env_key(),
        cache.ticket(),
        EnvForm::File,
        Some(Zeroizing::new("A=1\n".into())),
        None,
      );
    };
    store(&cache);
    let keys = vec![file_key("config.yaml"), env_key()];

    // A load that starts before the refusal.
    let slow = cache.ticket();
    *fake.refuse.borrow_mut() = Some(core_answer(
      StatusCode::FORBIDDEN,
      "Device is not permitted to read this environment",
    ));
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.failed.is_empty());
    assert_eq!(refreshed.evicted.len(), 2);
    // Sorted as displayed.
    assert_eq!(
      refreshed.changed,
      vec![env_key().loaded(), file_key("config.yaml").loaded()]
    );
    assert!(cache.cached_file(&file_key("config.yaml")).is_none());
    assert!(cache.cached_env_file(&env_key()).is_none());
    assert!(cache.mount_infos().is_empty());
    // Nothing left to refresh.
    let refreshed = cache.refresh(&fake, &keys);
    assert!(
      refreshed.changed.is_empty() && refreshed.failed.is_empty()
    );
    // The slow load lands after the refusal: what Core served
    // before it is not cached again.
    assert!(!cache.store_file(
      file_key("config.yaml"),
      slow,
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 1".into()),
    ));
    assert!(!cache.store_env(
      env_key(),
      slow,
      EnvForm::Vars,
      None,
      Some(Vec::new()),
    ));
    assert!(cache.cached_file(&file_key("config.yaml")).is_none());
    assert!(cache.cached_env_vars(&env_key()).is_none());
    assert!(cache.mount_infos().is_empty());

    // A load started after the refusal (access came back) caches.
    store(&cache);
    assert!(cache.cached_file(&file_key("config.yaml")).is_some());
    assert!(cache.cached_env_file(&env_key()).is_some());

    // Gone (404): dropped too.
    *fake.refuse.borrow_mut() =
      Some(core_answer(StatusCode::NOT_FOUND, "No node at path"));
    let refreshed = cache.refresh(&fake, &[file_key("config.yaml")]);
    assert_eq!(refreshed.evicted, vec![file_key("config.yaml")]);

    // An expired device key recovers: kept, retried.
    store(&cache);
    *fake.refuse.borrow_mut() = Some(core_answer(
      StatusCode::FORBIDDEN,
      cicada_client::entities::device::DEVICE_KEY_EXPIRED,
    ));
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.evicted.is_empty());
    assert_eq!(refreshed.failed.len(), 2);
    assert!(cache.cached_file(&file_key("config.yaml")).is_some());
  }

  /// What answers in Core's place while it restarts (a reverse
  /// proxy's `404` page, a firewall's `403`, json of another shape)
  /// is no refusal of Core's: the entries are kept, nothing is
  /// reported changed, and the fetch is retried.
  #[test]
  fn an_answer_in_cores_place_drops_nothing() {
    let fake = Fake::default();
    fake.write("config.yaml", "a: 1");
    *fake.fingerprint.borrow_mut() = ("fp1".into(), false);
    let cache = Cache::default();
    cache.store_file(
      file_key("config.yaml"),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 1".into()),
    );
    cache.store_env(
      env_key(),
      cache.ticket(),
      EnvForm::File,
      Some(Zeroizing::new("A=1\n".into())),
      None,
    );
    let keys = vec![file_key("config.yaml"), env_key()];
    for page in [
      (StatusCode::NOT_FOUND, String::from("404 page not found")),
      (
        StatusCode::FORBIDDEN,
        String::from("<html><body>Request blocked</body></html>"),
      ),
      (
        StatusCode::FORBIDDEN,
        String::from(r#"{"message":"Device is disabled"}"#),
      ),
    ] {
      *fake.refuse.borrow_mut() = Some(page.clone());
      let refreshed = cache.refresh(&fake, &keys);
      assert!(refreshed.evicted.is_empty(), "{page:?}");
      assert!(refreshed.changed.is_empty(), "{page:?}");
      assert_eq!(refreshed.failed, keys, "{page:?}");
      assert!(!cache.refused_load(
        &file_key("config.yaml"),
        cache.ticket(),
        &answer(&page)
      ));
    }
    assert!(cache.cached_file(&file_key("config.yaml")).is_some());
    assert!(cache.cached_env_file(&env_key()).is_some());
    // Core back, refusing: dropped.
    *fake.refuse.borrow_mut() =
      Some(core_answer(StatusCode::NOT_FOUND, "No node at path"));
    let refreshed = cache.refresh(&fake, &keys);
    assert_eq!(refreshed.evicted.len(), 2);
  }

  /// Core refusing the device itself (disabled, or not from its
  /// address) refuses every entry alike: the first refusal drops
  /// them all in one pass, one change, though the fetches after it
  /// are held back by the device and never reach Core. A load
  /// refused so drops them all as well.
  #[test]
  fn a_refused_device_drops_every_entry_at_once() {
    use cicada_client::entities::device::{
      DEVICE_ADDRESS_NOT_ALLOWED, DEVICE_DISABLED,
    };
    for refusal in [
      DEVICE_DISABLED.to_string(),
      format!(
        "Request from ip 10.0.0.9 is not in the CIDR whitelist: {DEVICE_ADDRESS_NOT_ALLOWED}"
      ),
    ] {
      let fake = Fake::default();
      let cache = Cache::default();
      let keys = ["a.yaml", "b.yaml", "c.yaml"]
        .map(|name| {
          fake.write(name, "x: 1");
          cache.store_file(
            file_key(name),
            cache.ticket(),
            FilesystemId("fs_app".into()),
            Zeroizing::new("x: 1".into()),
          );
          file_key(name)
        })
        .to_vec();
      cache.store_env(
        env_key(),
        cache.ticket(),
        EnvForm::Vars,
        None,
        Some(Vec::new()),
      );
      // The device's hold: only the first fetch reaches Core.
      let answered = std::rc::Rc::new(RefCell::new(0));
      *fake.refuse.borrow_mut() =
        Some(core_answer(StatusCode::FORBIDDEN, &refusal));
      let held = HeldBack {
        fake: &fake,
        answered: answered.clone(),
      };
      // Not even an entry the pass does not refresh is kept.
      let refreshed = cache.refresh(&held, &keys[1..]);
      assert_eq!(*answered.borrow(), 1);
      assert!(refreshed.failed.is_empty(), "{refusal}");
      assert_eq!(refreshed.evicted.len(), 4, "{refusal}");
      assert_eq!(refreshed.changed.len(), 4, "{refusal}");
      assert!(cache.mount_infos().is_empty(), "{refusal}");

      // A load refused so drops every entry as well.
      let cache = Cache::default();
      for key in &keys {
        cache.store_file(
          key.clone(),
          cache.ticket(),
          FilesystemId("fs_app".into()),
          Zeroizing::new("x: 1".into()),
        );
      }
      let refused =
        answer(&core_answer(StatusCode::FORBIDDEN, &refusal));
      assert!(cache.refused_load(&keys[0], cache.ticket(), &refused));
      assert!(cache.mount_infos().is_empty(), "{refusal}");
    }
  }

  /// [Fake] behind the device's hold: once Core refused a request,
  /// the next ones fail unsent, as [Device::request] fails them
  /// (no status, nothing Core said).
  struct HeldBack<'a> {
    fake: &'a Fake,
    answered: std::rc::Rc<RefCell<usize>>,
  }

  impl HeldBack<'_> {
    fn ask<T>(
      &self,
      ask: impl FnOnce(&Fake) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
      if *self.answered.borrow() > 0 {
        anyhow::bail!(
          "This device is disabled on Cicada Core (tried a moment ago, and not again yet)"
        );
      }
      *self.answered.borrow_mut() += 1;
      ask(self.fake)
    }
  }

  impl Fetch for HeldBack<'_> {
    fn file(
      &self,
      key: &Key,
      known_id: Option<&FilesystemId>,
    ) -> anyhow::Result<(FilesystemId, Zeroizing<String>)> {
      self.ask(|fake| fake.file(key, known_id))
    }

    fn file_metadata(
      &self,
      key: &Key,
    ) -> anyhow::Result<FileMetadata> {
      self.ask(|fake| fake.file_metadata(key))
    }

    fn env_file(
      &self,
      environments: &[String],
    ) -> anyhow::Result<Zeroizing<String>> {
      self.ask(|fake| fake.env_file(environments))
    }

    fn env_vars(
      &self,
      environments: &[String],
      keys: &[String],
    ) -> anyhow::Result<Vec<EnvVar>> {
      self.ask(|fake| fake.env_vars(environments, keys))
    }

    fn fingerprint(
      &self,
      environments: &[String],
      keys: &[String],
    ) -> anyhow::Result<(String, bool)> {
      self.ask(|fake| fake.fingerprint(environments, keys))
    }
  }

  /// A load Core refuses (made while the link is down, or of an
  /// entry not cached) drops the entry like a refused refresh: the
  /// cache never serves what Core just refused, once the link is
  /// back. Not reaching Core, or a key which only needs recovering,
  /// keeps it; so does a load which started later and stored it.
  #[test]
  fn a_refused_load_drops_the_entry() {
    let cache = Cache::default();
    let key = file_key("config.yaml");
    let store = |cache: &Cache| {
      cache.store_file(
        key.clone(),
        cache.ticket(),
        FilesystemId("fs_app".into()),
        Zeroizing::new("a: 1".into()),
      );
    };
    store(&cache);
    let refusal = |status, message: &'static str| {
      answer(&core_answer(status, message))
    };
    for kept in [
      anyhow::anyhow!("connection refused"),
      refusal(StatusCode::UNAUTHORIZED, "Invalid client credentials"),
      refusal(
        StatusCode::FORBIDDEN,
        cicada_client::entities::device::DEVICE_KEY_EXPIRED,
      ),
    ] {
      let ticket = cache.ticket();
      assert!(!cache.refused_load(&key, ticket, &kept), "{kept:#}");
      assert!(cache.cached_file(&key).is_some(), "{kept:#}");
    }
    // Refused: dropped, and the load which started before it does
    // not store it again.
    let before = cache.ticket();
    let ticket = cache.ticket();
    let forbidden =
      refusal(StatusCode::FORBIDDEN, "Device may not read this");
    assert!(cache.refused_load(&key, ticket, &forbidden));
    assert!(cache.cached_file(&key).is_none());
    assert!(cache.mount_infos().is_empty());
    assert!(!cache.store_file(
      key.clone(),
      before,
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 1".into()),
    ));
    // A load which started after the refusal stored it again (access
    // came back): a refusal of an earlier one keeps it.
    store(&cache);
    let gone = refusal(StatusCode::NOT_FOUND, "No node at path");
    assert!(!cache.refused_load(&key, ticket, &gone));
    assert!(cache.cached_file(&key).is_some());
    let ticket = cache.ticket();
    assert!(cache.refused_load(&key, ticket, &gone));
    assert!(cache.cached_file(&key).is_none());
  }

  /// Of a foreground load and a refresh racing on one entry, the
  /// one that started later wins, whichever stores last.
  #[test]
  fn the_later_started_fetch_wins() {
    let cache = std::rc::Rc::new(Cache::default());
    let fake = Fake::default();
    let key = file_key("config.yaml");
    cache.store_file(
      key.clone(),
      cache.ticket(),
      FilesystemId("fs_app".into()),
      Zeroizing::new("v1".into()),
    );

    // A slow load started before a refresh lands after it: the
    // refresh's newer contents stay.
    let slow_load = cache.ticket();
    fake.write("config.yaml", "v2");
    let refreshed = cache.refresh(&fake, std::slice::from_ref(&key));
    assert_eq!(refreshed.changed, vec![key.loaded()]);
    assert!(!cache.store_file(
      key.clone(),
      slow_load,
      FilesystemId("fs_app".into()),
      Zeroizing::new("v1".into()),
    ));
    assert_eq!(cache.cached_file(&key).unwrap().as_str(), "v2");

    // A load started during a refresh stores first: the refresh's
    // older contents do not replace it, and nothing is notified.
    fake.write("config.yaml", "v3");
    let loading = cache.clone();
    let loaded = key.clone();
    *fake.during_fetch.borrow_mut() = Some(Box::new(move || {
      loading.store_file(
        loaded.clone(),
        loading.ticket(),
        FilesystemId("fs_app".into()),
        Zeroizing::new("v4".into()),
      );
    }));
    let refreshed = cache.refresh(&fake, std::slice::from_ref(&key));
    assert!(refreshed.changed.is_empty());
    assert_eq!(cache.cached_file(&key).unwrap().as_str(), "v4");

    // The same per form of an environment stack.
    let older = cache.ticket();
    let newer = cache.ticket();
    cache.store_env(
      env_key(),
      newer,
      EnvForm::File,
      Some(Zeroizing::new("A=2\n".into())),
      None,
    );
    cache.store_env(
      env_key(),
      older,
      EnvForm::File,
      Some(Zeroizing::new("A=1\n".into())),
      None,
    );
    assert_eq!(
      cache.cached_env_file(&env_key()).unwrap().as_str(),
      "A=2\n"
    );
    // The other form is not newer: stored.
    cache.store_env(
      env_key(),
      older,
      EnvForm::Vars,
      None,
      Some(Vec::new()),
    );
    assert!(cache.cached_env_vars(&env_key()).is_some());
  }

  #[test]
  fn env_forms_are_kept_side_by_side() {
    let cache = Cache::default();
    cache.store_env(
      env_key(),
      cache.ticket(),
      EnvForm::File,
      Some(Zeroizing::new("A=1\n".into())),
      None,
    );
    assert!(cache.cached_env_vars(&env_key()).is_none());
    assert!(!cache.store_env(
      env_key(),
      cache.ticket(),
      EnvForm::Vars,
      None,
      Some(vec![EnvVar {
        name: "A".into(),
        value: Zeroizing::new("1".into()),
        description: String::new(),
      }])
    ));
    assert!(cache.cached_env_file(&env_key()).is_some());
    assert_eq!(cache.cached_env_vars(&env_key()).unwrap().len(), 1);
    assert_eq!(cache.keys().len(), 1);
  }

  /// A stack with `keys=` gets only the named secrets, in its two
  /// forms. A change of a different secret does not move its
  /// fingerprint: the refresh does not read the secrets, and the
  /// entry does not change. A change of a named secret changes it.
  /// If a named secret goes, the refresh drops the entry, as for a
  /// refusal of Cicada, and the change lists it.
  #[test]
  fn a_keyed_stack_follows_only_its_secrets() {
    let fake = Fake::default();
    *fake.vars.borrow_mut() =
      vec![("A".into(), "1".into()), ("B".into(), "2".into())];
    let environments = vec!["prod".to_string()];
    let keys = vec!["A".to_string()];
    let key = Key::Env {
      environments: environments.clone(),
      keys: keys.clone(),
    };
    let vars = fetch_env_vars(&fake, &environments, &keys).unwrap();
    assert_eq!(
      vars.iter().map(|var| var.name.as_str()).collect::<Vec<_>>(),
      ["A"]
    );
    let file = fetch_env_file(&fake, &environments, &keys).unwrap();
    assert_eq!(file.as_str(), "A=1\n");
    // The env file of Cicada is not read for keys=.
    assert_eq!(*fake.fetches.borrow(), 2);
    let cache = Cache::default();
    cache.store_env(
      key.clone(),
      cache.ticket(),
      EnvForm::File,
      Some(file),
      None,
    );
    cache.store_env(
      key.clone(),
      cache.ticket(),
      EnvForm::Vars,
      None,
      Some(vars),
    );
    let keyed = std::slice::from_ref(&key);
    // The first pass reads one time for the two forms, and finds
    // nothing new.
    assert!(cache.refresh(&fake, keyed).changed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 3);

    // A different secret changes: no read, no change.
    fake.vars.borrow_mut()[1].1 = "3".into();
    assert!(cache.refresh(&fake, keyed).changed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 3);

    // The named secret changes: one read, a change, the two forms
    // with the new value.
    fake.vars.borrow_mut()[0].1 = "4".into();
    let refreshed = cache.refresh(&fake, keyed);
    assert_eq!(refreshed.changed, [key.loaded()]);
    assert_eq!(*fake.fetches.borrow(), 4);
    assert_eq!(
      cache.cached_env_file(&key).unwrap().as_str(),
      "A=4\n"
    );
    assert_eq!(
      cache.cached_env_vars(&key).unwrap()[0].value.as_str(),
      "4"
    );

    // The named secret goes: the entry is dropped and listed.
    fake.vars.borrow_mut().remove(0);
    let refreshed = cache.refresh(&fake, keyed);
    assert_eq!(refreshed.changed, [key.loaded()]);
    assert_eq!(refreshed.evicted, std::slice::from_ref(&key));
    assert!(refreshed.failed.is_empty());
    assert!(cache.keys().is_empty());
    // A load of it gives the error, which names what is missing.
    let e = fetch_env_file(&fake, &environments, &keys).unwrap_err();
    assert!(lacks_secrets(&e));
    assert_eq!(
      e.to_string(),
      "The environments prod have no secret \"A\" | add the secret in Cicada, or correct keys="
    );
    // A load which gets the error drops a cached entry.
    let ticket = cache.ticket();
    cache.store_env(
      key.clone(),
      ticket,
      EnvForm::File,
      Some(Zeroizing::new("A=4\n".into())),
      None,
    );
    assert!(cache.refused_load(&key, cache.ticket(), &e));
    assert!(cache.keys().is_empty());
  }

  /// Two stacks of the same environments, one with `keys=`, are two
  /// entries, declared under two mountpoints.
  #[test]
  fn a_keyed_stack_is_an_entry_of_its_own() {
    let cache = Cache::default();
    let keyed = Key::Env {
      environments: vec!["prod".into()],
      keys: vec!["A".into(), "B".into()],
    };
    let all = Key::Env {
      environments: vec!["prod".into()],
      keys: Vec::new(),
    };
    for key in [&keyed, &all] {
      assert!(cache.store_env(
        key.clone(),
        cache.ticket(),
        EnvForm::File,
        Some(Zeroizing::new(String::new())),
        None,
      ));
    }
    let mountpoints = cache
      .mount_infos()
      .into_iter()
      .map(|mount| mount.mountpoint)
      .collect::<Vec<_>>();
    assert_eq!(mountpoints, [".env", ".env (keys=A,B)"]);
  }

  /// A stack with 1024 names in `keys=` (34 KiB of names) is declared
  /// to Core, and the declaration stays complete: its mountpoint is
  /// cut to the length Core takes. A mount with a longer one is left
  /// out of the declaration, so Core would push no change event for
  /// its environment, and the cache would stop serving every entry.
  #[test]
  fn a_keyed_stack_of_many_names_stays_declared() {
    let names = (0..1024)
      .map(|i| format!("SECRET_NAME_{i:04}_{}", "X".repeat(16)))
      .collect::<Vec<_>>();
    let path = crate::CicadaPath::parse(&format!(
      "cicada://.env?env=prod&keys={}",
      names.join("+")
    ))
    .unwrap();
    assert_eq!(path.keys().len(), 1024);
    let key = Key::Env {
      environments: path.environments().to_vec(),
      keys: path.keys().to_vec(),
    };
    let cache = Cache::default();
    assert!(cache.store_env(
      key,
      cache.ticket(),
      EnvForm::File,
      Some(Zeroizing::new(String::new())),
      None,
    ));
    let mounts = cache.mount_infos();
    let [mount] = mounts.as_slice() else {
      panic!("one mount: {mounts:?}");
    };
    assert!(
      cicada_client::api::ws::mount_fits(mount),
      "a mountpoint of {} bytes",
      mount.mountpoint.len()
    );
    assert!(
      mount.mountpoint.starts_with(".env (keys=SECRET_NAME_0000_")
    );
    assert_eq!(mount.environments, ["prod"]);
    // The link declares the mount, and the declaration names every
    // environment: Core subscribes the connection to `prod`.
    let device = Device::new(
      cicada_client::device::DeviceConfig {
        address: String::from("http://127.0.0.1:1"),
        // Exactly 32 raw bytes: mogh_pki refuses a shorter inline
        // key.
        private_key: String::from("the-32-byte-key-of-loader-tests!"),
        device_name: String::from("keys"),
        ..Default::default()
      },
      cicada_client::device::Shutdown::new(),
    )
    .unwrap();
    assert!(device.link().set_mounts(mounts));
  }
}
