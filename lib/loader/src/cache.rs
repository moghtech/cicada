//! What the application loaded, kept for two reasons: the
//! background refresh compares fresh contents against it to notify
//! only on a real change, and loads serve from it while the
//! background keeps it current. Contents are zeroized when replaced
//! or dropped: interpolated configuration and environments carry
//! secrets.

use std::{
  collections::{HashMap, HashSet},
  path::PathBuf,
  sync::Mutex,
};

use anyhow::Context as _;
use cicada_client::{
  CicadaClient,
  api::{
    read::{
      FindNodeWithPath, GetEnvironmentEnvFile, GetEnvironmentSecrets,
      GetEnvironmentsFingerprint, GetFilesystem,
    },
    ws::{ChangeEvent, MountInfo, MountKind},
  },
  entities::filesystem::FilesystemId,
};
use tracing::{debug, error, info};
use zeroize::Zeroizing;

use crate::{Loaded, env::EnvVar};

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
  },
}

impl Key {
  pub(crate) fn environments(&self) -> &[String] {
    match self {
      Key::File { environments, .. } | Key::Env { environments } => {
        environments
      }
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
      Key::Env { environments } => Loaded::Environments {
        environments: environments.clone(),
      },
    }
  }

  /// How the entry is declared to Core (the device page shows it,
  /// and Core subscribes the connection to its filesystem /
  /// environments' change events).
  pub(crate) fn mount_info(&self) -> MountInfo {
    match self {
      Key::File {
        filesystem,
        path,
        environments,
      } => MountInfo {
        filesystem: Some(filesystem.clone()),
        environments: environments.clone(),
        kind: MountKind::Loader,
        mountpoint: format!("{filesystem}/{}", path.display()),
        rw: false,
      },
      Key::Env { environments } => MountInfo {
        filesystem: None,
        environments: environments.clone(),
        kind: MountKind::Loader,
        mountpoint: String::from(".env"),
        rw: false,
      },
    }
  }
}

/// The cached contents of a [Key].
enum Entry {
  File {
    /// Resolved once, so a refresh skips GetFilesystem.
    filesystem_id: FilesystemId,
    contents: Zeroizing<String>,
  },
  Env {
    /// The environments' fingerprint as of the last fetch, `None`
    /// when volatile (a mapping's remote state cannot be
    /// fingerprinted) or unknown, so the next refresh fetches.
    fingerprint: Option<String>,
    /// The forms the application asked for; only those refresh.
    env_file: Option<Zeroizing<String>>,
    vars: Option<Vec<EnvVar>>,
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
}

/// What a refresh pass found.
#[derive(Debug, Default)]
pub(crate) struct Refreshed {
  /// Entries whose contents changed, in the order given.
  pub changed: Vec<Loaded>,
  /// Entries that could not be fetched, to retry.
  pub failed: Vec<Key>,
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
  fn env_file(
    &self,
    environments: &[String],
  ) -> anyhow::Result<Zeroizing<String>>;
  fn env_vars(
    &self,
    environments: &[String],
  ) -> anyhow::Result<Vec<EnvVar>>;
  /// `(fingerprint, volatile)`, see
  /// [GetEnvironmentsFingerprint].
  fn fingerprint(
    &self,
    environments: &[String],
  ) -> anyhow::Result<(String, bool)>;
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

  fn env_file(
    &self,
    environments: &[String],
  ) -> anyhow::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(
      self
        .read(GetEnvironmentEnvFile {
          environments: environments.to_vec(),
          local_only: false,
        })
        .context("Failed to get the environments' env file")?
        .env_file,
    ))
  }

  fn env_vars(
    &self,
    environments: &[String],
  ) -> anyhow::Result<Vec<EnvVar>> {
    Ok(
      self
        .read(GetEnvironmentSecrets {
          environments: environments.to_vec(),
          local_only: false,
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
  ) -> anyhow::Result<(String, bool)> {
    let res = self
      .read(GetEnvironmentsFingerprint {
        environments: environments.to_vec(),
      })
      .context("Failed to get the environments' fingerprint")?;
    Ok((res.fingerprint, res.volatile))
  }
}

impl Cache {
  fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Entry>> {
    self.entries.lock().unwrap_or_else(|e| e.into_inner())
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

  /// Stores a loaded file. `true` when the key is new (the
  /// declaration to Core must grow).
  pub(crate) fn store_file(
    &self,
    key: Key,
    filesystem_id: FilesystemId,
    contents: Zeroizing<String>,
  ) -> bool {
    self
      .lock()
      .insert(
        key,
        Entry::File {
          filesystem_id,
          contents,
        },
      )
      .is_none()
  }

  /// Stores a loaded environment stack in one form, keeping the
  /// other. `true` when the key is new.
  pub(crate) fn store_env(
    &self,
    key: Key,
    form: EnvForm,
    env_file: Option<Zeroizing<String>>,
    vars: Option<Vec<EnvVar>>,
  ) -> bool {
    let mut entries = self.lock();
    match entries.get_mut(&key) {
      Some(Entry::Env {
        env_file: cached_file,
        vars: cached_vars,
        fingerprint,
      }) => {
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
        entries.insert(
          key,
          Entry::Env {
            fingerprint: None,
            env_file,
            vars,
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

  /// Re-fetches `keys` and replaces what differs, reporting the
  /// entries that changed and the ones that could not be fetched.
  /// Environment stacks ask for the fingerprint first (not an
  /// audited content read) and only fetch when it moved, the gate
  /// periphery's env file mounts use.
  pub(crate) fn refresh(
    &self,
    fetch: &impl Fetch,
    keys: &[Key],
  ) -> Refreshed {
    let mut refreshed = Refreshed::default();
    for key in keys {
      match self.refresh_one(fetch, key) {
        Ok(true) => refreshed.changed.push(key.loaded()),
        Ok(false) => {}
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

  /// `Ok(true)` when the contents changed.
  fn refresh_one(
    &self,
    fetch: &impl Fetch,
    key: &Key,
  ) -> anyhow::Result<bool> {
    match key {
      Key::File { .. } => {
        let known_id = self.filesystem_id(key);
        let (filesystem_id, contents) =
          fetch.file(key, known_id.as_ref())?;
        let mut entries = self.lock();
        match entries.get_mut(key) {
          Some(Entry::File {
            filesystem_id: cached_id,
            contents: cached,
          }) => {
            let changed = *cached != contents;
            *cached_id = filesystem_id;
            if changed {
              *cached = contents;
            }
            Ok(changed)
          }
          // Evicted meanwhile (never happens today, entries are
          // only ever added): store it.
          _ => {
            entries.insert(
              key.clone(),
              Entry::File {
                filesystem_id,
                contents,
              },
            );
            Ok(true)
          }
        }
      }
      Key::Env { environments } => {
        let (fingerprint, volatile) =
          fetch.fingerprint(environments)?;
        let (want_file, want_vars) = match self.lock().get(key) {
          Some(Entry::Env {
            fingerprint: cached,
            env_file,
            vars,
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
        let env_file = want_file
          .then(|| fetch.env_file(environments))
          .transpose()?;
        let vars = want_vars
          .then(|| fetch.env_vars(environments))
          .transpose()?;
        let mut entries = self.lock();
        let Some(Entry::Env {
          fingerprint: cached_fingerprint,
          env_file: cached_file,
          vars: cached_vars,
        }) = entries.get_mut(key)
        else {
          return Ok(false);
        };
        let mut changed = false;
        if let Some(env_file) = env_file
          && cached_file.as_ref() != Some(&env_file)
        {
          *cached_file = Some(env_file);
          changed = true;
        }
        if let Some(vars) = vars
          && cached_vars.as_ref() != Some(&vars)
        {
          *cached_vars = Some(vars);
          changed = true;
        }
        *cached_fingerprint = (!volatile).then_some(fingerprint);
        Ok(changed)
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::{cell::RefCell, collections::BTreeMap};

  use super::*;

  /// A fake Core: contents by key, counting fetches.
  #[derive(Default)]
  struct Fake {
    files: RefCell<BTreeMap<String, String>>,
    env_file: RefCell<String>,
    vars: RefCell<Vec<(String, String)>>,
    fingerprint: RefCell<(String, bool)>,
    fetches: RefCell<usize>,
    fail: RefCell<bool>,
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
      let Key::File { path, .. } = key else {
        unreachable!()
      };
      let contents = self
        .files
        .borrow()
        .get(&path.display().to_string())
        .cloned()
        .context("no such file")?;
      Ok((FilesystemId("fs_app".into()), Zeroizing::new(contents)))
    }

    fn env_file(
      &self,
      _: &[String],
    ) -> anyhow::Result<Zeroizing<String>> {
      *self.fetches.borrow_mut() += 1;
      Ok(Zeroizing::new(self.env_file.borrow().clone()))
    }

    fn env_vars(&self, _: &[String]) -> anyhow::Result<Vec<EnvVar>> {
      *self.fetches.borrow_mut() += 1;
      Ok(
        self
          .vars
          .borrow()
          .iter()
          .map(|(name, value)| EnvVar {
            name: name.clone(),
            value: Zeroizing::new(value.clone()),
            description: String::new(),
          })
          .collect(),
      )
    }

    fn fingerprint(
      &self,
      _: &[String],
    ) -> anyhow::Result<(String, bool)> {
      Ok(self.fingerprint.borrow().clone())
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
    }
  }

  #[test]
  fn keys_declare_as_loader_mounts() {
    let cache = Cache::default();
    assert!(cache.store_file(
      file_key("config.yaml"),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 1".into()),
    ));
    // Storing the same key again is not new.
    assert!(!cache.store_file(
      file_key("config.yaml"),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 2".into()),
    ));
    assert!(cache.store_env(
      env_key(),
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
      FilesystemId("fs_other".into()),
      Zeroizing::new("b".into()),
    );
    cache.store_env(env_key(), EnvForm::Vars, None, Some(Vec::new()));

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

  #[test]
  fn refresh_notifies_only_on_real_change_and_gates_env_by_fingerprint()
   {
    let fake = Fake::default();
    fake
      .files
      .borrow_mut()
      .insert("config.yaml".into(), "a: 1".into());
    *fake.env_file.borrow_mut() = "A=1\n".into();
    *fake.fingerprint.borrow_mut() = ("fp1".into(), false);

    let cache = Cache::default();
    cache.store_file(
      file_key("config.yaml"),
      FilesystemId("fs_app".into()),
      Zeroizing::new("a: 1".into()),
    );
    cache.store_env(
      env_key(),
      EnvForm::File,
      Some(Zeroizing::new("A=1\n".into())),
      None,
    );
    let keys = vec![file_key("config.yaml"), env_key()];

    // Nothing changed: no notification. The env stack was fetched
    // once (its fingerprint was unknown), the file re-read.
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert!(refreshed.failed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 2);

    // Same fingerprint: the env stack is not fetched at all.
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert_eq!(*fake.fetches.borrow(), 3);

    // The file changed.
    fake
      .files
      .borrow_mut()
      .insert("config.yaml".into(), "a: 2".into());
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

    // The fingerprint moved but the rendering is the same (a
    // description edit): fetched, not notified.
    *fake.fingerprint.borrow_mut() = ("fp2".into(), false);
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());

    // The fingerprint moved with the contents: notified.
    *fake.fingerprint.borrow_mut() = ("fp3".into(), false);
    *fake.env_file.borrow_mut() = "A=2\n".into();
    let refreshed = cache.refresh(&fake, &keys);
    assert_eq!(refreshed.changed, vec![env_key().loaded()]);
    assert_eq!(
      cache.cached_env_file(&env_key()).unwrap().as_str(),
      "A=2\n"
    );

    // Volatile: fetched every time, still gated by contents.
    *fake.fingerprint.borrow_mut() = ("fp3".into(), true);
    let before = *fake.fetches.borrow();
    let refreshed = cache.refresh(&fake, &keys);
    assert!(refreshed.changed.is_empty());
    assert!(*fake.fetches.borrow() > before);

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

  #[test]
  fn env_forms_are_kept_side_by_side() {
    let cache = Cache::default();
    cache.store_env(
      env_key(),
      EnvForm::File,
      Some(Zeroizing::new("A=1\n".into())),
      None,
    );
    assert!(cache.cached_env_vars(&env_key()).is_none());
    assert!(!cache.store_env(
      env_key(),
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
}
