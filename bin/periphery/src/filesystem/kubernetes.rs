//! Filesystem mounts into a Kubernetes Secret or ConfigMap
//! (`kind=kubernetes`, see [crate::kubernetes]): the files directly
//! under the mounted path (or the one file `remote=` names), their
//! contents interpolated as a read-only tmpfs mount delivers them,
//! kept as the keys of one object through the cluster's API. The
//! object is a flat map, so a folder below the path cannot be
//! carried and is skipped, with a warning: mount it as an object of
//! its own with `remote=`.
//!
//! The listing (metadata) runs every sync; a file's contents are
//! read only when its `updated_at` moved or the interpolation
//! inputs changed, as the tmpfs sync reads them (see
//! [crate::filesystem::tmpfs::sync::fetch]).

use std::collections::{HashMap, HashSet};

use anyhow::Context as _;
use cicada_client::{
  api::read::{GetNode, ListNodes},
  entities::{
    Iso8601Timestamp,
    node::{NodeKind, NodeListItem},
  },
};
use zeroize::Zeroizing;

use crate::{
  filesystem::{
    has_components,
    tmpfs::sync::fetch::{Scope, check_decrypted, root_item, scope},
  },
  hooks::SyncChanges,
  kubernetes::{self, ObjectEntry, ObjectTarget},
  options::FilesystemMountOptions,
};

/// File contents already read, keyed by node id (see
/// `crate::filesystem::tmpfs::sync::fetch::ContentCache`, whose
/// rules these are), and the names warned about once.
#[derive(Default)]
struct Cache {
  scope: Option<Scope>,
  files: HashMap<String, (Iso8601Timestamp, Zeroizing<String>)>,
  warned: HashSet<String>,
}

impl Cache {
  fn enter(&mut self, name: &str, scope: Scope) {
    if self.scope.as_ref() == Some(&scope) {
      return;
    }
    match (&self.scope, &scope) {
      (_, Scope::Live) => info!(
        "[K8S] Filesystem {name}: secret material cannot be fingerprinted (a mapping's remote state is unavailable), file contents are re-read every sync"
      ),
      (Some(_), _) => debug!(
        "[K8S] Filesystem {name}: interpolation inputs changed, re-reading file contents"
      ),
      (None, _) => {}
    }
    self.files.clear();
    self.scope = Some(scope);
  }

  fn get(&self, item: &NodeListItem) -> Option<&Zeroizing<String>> {
    let (updated_at, contents) = self.files.get(&item.id.0)?;
    (*updated_at == item.updated_at).then_some(contents)
  }

  fn insert(
    &mut self,
    item: &NodeListItem,
    contents: &Zeroizing<String>,
  ) {
    if matches!(self.scope, Some(Scope::Live)) {
      return;
    }
    self
      .files
      .insert(item.id.0.clone(), (item.updated_at, contents.clone()));
  }

  /// Whether `what` was warned about before (and marks it).
  fn warned(&mut self, what: String) -> bool {
    !self.warned.insert(what)
  }
}

/// Keeps the object holding the mounted files. Blocks until
/// shutdown, re-syncing every `sync_interval`, and leaves the
/// object in place on shutdown. The counterpart of
/// [crate::filesystem::tmpfs::mount] for [crate::options::MountKind::Kubernetes].
pub fn mount(
  options: FilesystemMountOptions,
  ready: &crate::ready::Token,
  pending: &mut SyncChanges,
) -> anyhow::Result<()> {
  let target = options
    .kubernetes
    .as_ref()
    .context("A Kubernetes filesystem mount names no object")?;
  info!(
    "[K8S] Syncing filesystem {} ({}){} to the {target} with envs={}, interpolated={}, sync={}s",
    options.name,
    options.filesystem.0,
    options
      .remote_path
      .as_ref()
      .map(|path| format!(" path {path:?}"))
      .unwrap_or_default(),
    options.environments.join(","),
    options.interpolated,
    options.sync_interval.as_secs(),
  );
  // The client is configuration: what cannot be built now never
  // will be.
  let kubernetes =
    kubernetes::client().context(crate::filesystem::Unrecoverable)?;
  let cleared =
    kubernetes::block_on(kubernetes.check_object(target))?;
  crate::mount::target_set_up(&options.local_mountpoint);

  let trigger = crate::ws::register_trigger(
    Some(options.filesystem.0.clone()),
    options.interpolated,
  );
  ready.woken_by(&trigger);
  let cache = std::cell::RefCell::new(Cache::default());
  let mount_ref = crate::hooks::MountRef::filesystem(&options);
  crate::mount::run_sync_loop(
    crate::mount::SyncLabel {
      desc: &format!("[K8S] Filesystem {}", options.name),
      kind: "kubernetes",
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
      sync(
        &options,
        target,
        kubernetes,
        &mut cache.borrow_mut(),
        changes,
        ready,
      )
    },
    || {},
    crate::mount::Revocation {
      probe: || {
        crate::filesystem::tmpfs::sync::fetch::probe(&options)
      },
      clear: |changes: &mut SyncChanges| {
        // The contents read go with the object's.
        *cache.borrow_mut() = Cache::default();
        kubernetes::clear_revoked(kubernetes, target, changes, ready)
      },
      cleared,
      // The record is an annotation of the object, which the sync
      // that synced it dropped with the write (see
      // kubernetes::REVOKED_ANNOTATION).
      forget: || Ok(()),
    },
  )?;

  info!("[K8S] Leaving the {target} in place");
  Ok(())
}

/// One fetch + write pass: the files listed, their contents read
/// when they may have changed, the object written only when a key
/// differs (see [kubernetes::Kubernetes::sync_object]), which
/// records what changed for the change hooks.
fn sync(
  options: &FilesystemMountOptions,
  target: &ObjectTarget,
  kubernetes: &kubernetes::Kubernetes,
  cache: &mut Cache,
  changes: &mut SyncChanges,
  ready: &crate::ready::Token,
) -> anyhow::Result<()> {
  let entries = fetch(options, cache)?;
  let written = kubernetes::block_on(
    kubernetes.sync_object(target, &entries, changes, ready),
  )?;
  if written {
    info!(
      "[K8S] Wrote the {target} ({} keys) from filesystem {}",
      entries.len(),
      options.name
    );
  }
  Ok(())
}

/// The mount's entries: the files directly under its path, each
/// under its name, in listing order.
#[instrument(
  "KubernetesFetch",
  skip_all,
  fields(filesystem = options.name)
)]
fn fetch(
  options: &FilesystemMountOptions,
  cache: &mut Cache,
) -> anyhow::Result<Vec<ObjectEntry>> {
  // Before any contents are read, so a secret changing in between
  // shows up as a scope change next fetch.
  cache.enter(&options.name, scope(options)?);
  let mut entries = Vec::new();
  let mut seen = HashSet::new();
  let parent = match &options.remote_path {
    Some(path) if has_components(path) => {
      let item = root_item(options, path)?;
      if matches!(item.kind, NodeKind::File) {
        // The one file is the whole mount: with no key for it the
        // pass fails, rather than empty the object of its keys.
        let Some(key) = kubernetes::secret_key(&item.name) else {
          anyhow::bail!(
            "{:?} is not usable as a key (alphanumerics, '-', '_' and '.') | rename the file, or mount its folder with remote=",
            item.name
          );
        };
        let contents = fetch_file(options, cache, &item)?;
        seen.insert(item.id.0.clone());
        cache.files.retain(|id, _| seen.contains(id));
        return Ok(vec![ObjectEntry {
          key,
          value: contents,
        }]);
      }
      item.inode
    }
    _ => 1,
  };
  let items = crate::api(options.transport)
    .read(ListNodes::all(options.filesystem.clone(), parent))
    .with_context(|| {
      format!(
        "Failed to list nodes under {:?}",
        options
          .remote_path
          .as_deref()
          .unwrap_or(std::path::Path::new("filesystem root"))
      )
    })?;
  for item in items {
    match item.kind {
      NodeKind::Folder => {
        if !cache.warned(format!("folder {}", item.name)) {
          warn!(
            "[K8S] Filesystem {}: skipping folder {:?}, which a Secret or ConfigMap cannot hold | mount it as an object of its own with remote=",
            options.name, item.name
          );
        }
      }
      NodeKind::File => {
        let Some(key) = key(options, cache, &item) else {
          continue;
        };
        seen.insert(item.id.0.clone());
        let value = fetch_file(options, cache, &item)?;
        entries.push(ObjectEntry { key, value });
      }
    }
  }
  cache.files.retain(|id, _| seen.contains(id));
  Ok(entries)
}

/// The key a listed file is written under, when its name is one
/// (see [kubernetes::secret_key]); otherwise None, warned about
/// once.
fn key(
  options: &FilesystemMountOptions,
  cache: &mut Cache,
  item: &NodeListItem,
) -> Option<String> {
  let key = kubernetes::secret_key(&item.name);
  if key.is_none() && !cache.warned(format!("name {}", item.name)) {
    warn!(
      "[K8S] Filesystem {}: skipping file {:?}, its name is not usable as a key (alphanumerics, '-', '_' and '.')",
      options.name, item.name
    );
  }
  key
}

/// The contents of a listed file: from the cache when current,
/// read from Cicada (and cached) otherwise. A file Core cannot send
/// over the mount's transport fails the pass: left out, its key
/// would be removed from the object.
fn fetch_file(
  options: &FilesystemMountOptions,
  cache: &mut Cache,
  item: &NodeListItem,
) -> anyhow::Result<Zeroizing<String>> {
  if let Some(contents) = cache.get(item) {
    return Ok(contents.clone());
  }
  let entity = crate::api(options.transport)
    .read(GetNode {
      id: item.id.clone(),
      interpolated: options.interpolated,
      environments: options.environments.clone(),
    })
    .map_err(|e| {
      if crate::api::too_large(&e) {
        e.context(format!(
          "{:?} is too large to fetch over this transport, and a Secret or ConfigMap holds 1 MiB at most | use transport=http for this mount, or leave the file out with remote=",
          item.name
        ))
      } else {
        e.context(format!("Failed to get node data for {:?}", item.name))
      }
    })?;
  check_decrypted(
    &entity.data,
    &entity.encryption_key,
    std::path::Path::new(&item.name),
  )?;
  let contents = Zeroizing::new(entity.data.unwrap_or_default());
  cache.insert(item, &contents);
  Ok(contents)
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    filesystem::FilesystemId, node::NodeId,
  };

  use super::*;

  fn item(id: &str, updated_at: &str) -> NodeListItem {
    NodeListItem {
      checkpoint_retention: None,
      id: NodeId(id.into()),
      filesystem: FilesystemId("test".into()),
      inode: 2,
      parent: 1,
      name: id.into(),
      perm: None,
      kind: NodeKind::File,
      checkpointing: Default::default(),
      interpolation: Default::default(),
      encryption_key: None,
      encryption_key_name: None,
      synced_oid: None,
      size: 0,
      archived: None,
      created_at: Default::default(),
      updated_at: updated_at.parse().unwrap(),
    }
  }

  /// Contents are kept while the file's `updated_at` stands and the
  /// scope (the interpolation inputs) is the one they were read
  /// under; a live scope keeps nothing; a name is warned about once.
  #[test]
  fn the_cache_follows_updated_at_and_the_scope() {
    let t1 = "2026-01-01T00:00:00Z";
    let t2 = "2026-01-02T00:00:00Z";
    let contents = Zeroizing::new(String::from("k = 1"));
    let mut cache = Cache::default();

    cache.enter("app", Scope::Static);
    cache.insert(&item("a", t1), &contents);
    assert_eq!(cache.get(&item("a", t1)), Some(&contents));
    assert_eq!(cache.get(&item("a", t2)), None);
    assert_eq!(cache.get(&item("b", t1)), None);

    // The same scope again keeps the contents.
    cache.enter("app", Scope::Static);
    assert_eq!(cache.get(&item("a", t1)), Some(&contents));

    // Another scope drops them: they may have been read under
    // other secrets.
    let interpolated = |fingerprint: &str| Scope::Interpolated {
      mode: Default::default(),
      fingerprint: fingerprint.into(),
    };
    cache.enter("app", interpolated("f1"));
    assert_eq!(cache.get(&item("a", t1)), None);
    cache.insert(&item("a", t1), &contents);
    cache.enter("app", interpolated("f1"));
    assert_eq!(cache.get(&item("a", t1)), Some(&contents));
    cache.enter("app", interpolated("f2"));
    assert_eq!(cache.get(&item("a", t1)), None);

    // Live: nothing is kept.
    cache.enter("app", Scope::Live);
    cache.insert(&item("a", t1), &contents);
    assert_eq!(cache.get(&item("a", t1)), None);

    assert!(!cache.warned(String::from("name a/b")));
    assert!(cache.warned(String::from("name a/b")));
    assert!(!cache.warned(String::from("folder d")));
  }
}
