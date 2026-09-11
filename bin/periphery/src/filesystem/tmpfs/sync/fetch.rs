//! Reading the remote tree from Cicada: the metadata listing every
//! sync, file contents only when they may have changed.

use std::{
  collections::{HashMap, HashSet},
  ffi::OsStr,
  path::{Component, Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::{
  api::read::{FindNodeWithPath, GetFilesystem, GetNode, ListNodes},
  entities::{
    InterpolationMode, Iso8601Timestamp,
    node::{NodeKind, NodeListItem},
  },
};

use super::{Node, Remote, RemoteNode, RemoteTree};
use crate::options::FilesystemMountOptions;

/// File contents already read from Cicada, keyed by node id.
///
/// Reading contents (`GetNode`) is the expensive part of a sync, and
/// the one Core audits as a content read. `ListNodes` carries every
/// file's `updated_at`, which Core bumps on any change to the node,
/// so a sync only reads the contents of files whose `updated_at`
/// moved since they were last read. In memory only: the first sync
/// of a process reads everything.
#[derive(Default)]
pub(super) struct ContentCache {
  /// What the cached contents were read under. None until the first
  /// fetch. A change drops everything, see [Scope].
  scope: Option<Scope>,
  files: HashMap<String, CachedFile>,
}

struct CachedFile {
  /// The node's `updated_at` when its contents were read.
  updated_at: Iso8601Timestamp,
  node: Node,
}

/// What a file's contents depend on besides the node itself. The
/// node's `updated_at` covers the node, this covers the rest.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scope {
  /// Not interpolated: nothing else.
  Static,
  /// Interpolated: the contents also change when the secrets do,
  /// which leaves the node's `updated_at` alone. The interpolation
  /// inputs as of the fetch — only what the contents depend on:
  /// the filesystem / environment rows' own `updated_at`s move for
  /// unrelated reasons too (a provider sync stamp every poll, a
  /// key rotation bumping the row), and must not drop the cache.
  /// (An environment-wide key rotation still re-encrypts every
  /// secret row and so re-reads once — rare and harmless.)
  Interpolated {
    /// The filesystem's interpolation mode: nodes on `Inherit`
    /// take it.
    mode: InterpolationMode,
    /// Core's fingerprint over the environments' secret material:
    /// resolved environment ids, local secrets, mapping chains
    /// and the mappings' remote store state (metadata only), see
    /// [crate::secrets::fingerprint].
    fingerprint: String,
  },
  /// Interpolated, and the environments' secret material cannot
  /// be fingerprinted (some mapping's remote store exposes no
  /// metadata to the configured credential): values can change
  /// without anything observable moving, so contents are re-read
  /// every sync.
  Live,
}

impl ContentCache {
  /// Moves the cache to the scope of the current fetch, dropping the
  /// cached contents when it changed: they may have been read under
  /// different secrets.
  fn enter(&mut self, name: &str, scope: Scope) {
    if self.scope.as_ref() == Some(&scope) {
      return;
    }
    match (&self.scope, &scope) {
      (_, Scope::Live) => info!(
        "Filesystem {name}: secret material cannot be fingerprinted (a mapping's remote state is unavailable), file contents are re-read every sync"
      ),
      (Some(_), _) => debug!(
        "Filesystem {name}: interpolation inputs changed, re-reading file contents"
      ),
      (None, _) => {}
    }
    self.files.clear();
    self.scope = Some(scope);
  }

  /// The cached contents of a listed file, if they are current.
  fn get(&self, item: &NodeListItem) -> Option<&Node> {
    let cached = self.files.get(&item.id.0)?;
    (cached.updated_at == item.updated_at).then_some(&cached.node)
  }

  fn insert(&mut self, item: &NodeListItem, node: &Node) {
    if matches!(self.scope, Some(Scope::Live)) {
      return;
    }
    self.files.insert(
      item.id.0.clone(),
      CachedFile {
        updated_at: item.updated_at,
        node: node.clone(),
      },
    );
  }

  /// Forgets files no longer in the fetched tree.
  fn retain(&mut self, seen: &HashSet<String>) {
    self.files.retain(|id, _| seen.contains(id));
  }
}

/// Reads the interpolation inputs of the mount, metadata only.
fn scope(options: &FilesystemMountOptions) -> anyhow::Result<Scope> {
  if !options.interpolated {
    return Ok(Scope::Static);
  }
  let filesystem = crate::api(options.transport)
    .read(GetFilesystem {
      id: options.filesystem.0.clone(),
    })
    .context("Failed to get filesystem")?;
  let (fingerprint, volatile) = crate::secrets::fingerprint(
    options.transport,
    &options.environments,
  )?;
  if volatile {
    return Ok(Scope::Live);
  }
  Ok(Scope::Interpolated {
    mode: filesystem.interpolation,
    fingerprint,
  })
}

fn has_components(path: &Path) -> bool {
  path
    .components()
    .any(|component| matches!(component, Component::Normal(_)))
}

/// Locates the node at `path` without reading its contents (every
/// direct node lookup returns file contents): the parent folder is
/// looked up, and the node picked out of its listing.
fn find_item(
  options: &FilesystemMountOptions,
  path: &Path,
) -> anyhow::Result<NodeListItem> {
  let name = path
    .file_name()
    .and_then(OsStr::to_str)
    .with_context(|| format!("Invalid path {path:?}"))?;
  let parent = match path.parent() {
    Some(parent) if has_components(parent) => {
      crate::api(options.transport)
        .read(FindNodeWithPath {
          filesystem: options.filesystem.clone(),
          path: parent.to_path_buf(),
          interpolated: false,
          environments: Vec::new(),
        })
        .with_context(|| {
          format!("Failed to find node at {parent:?}")
        })?
        .inode
    }
    _ => 1,
  };
  crate::api(options.transport)
    .read(ListNodes {
      terms: vec![name.to_string()],
      ..ListNodes::all(options.filesystem.clone(), parent)
    })
    .with_context(|| format!("Failed to find node at {path:?}"))?
    .into_iter()
    .find(|item| item.name == name)
    .with_context(|| format!("Failed to find node at {path:?}"))
}

/// The contents of a listed file: from the cache when current,
/// read from Cicada (and cached) otherwise.
fn fetch_file(
  options: &FilesystemMountOptions,
  cache: &mut ContentCache,
  item: &NodeListItem,
  rel: &Path,
) -> anyhow::Result<Node> {
  if let Some(node) = cache.get(item) {
    return Ok(node.clone());
  }
  let entity = crate::api(options.transport)
    .read(GetNode {
      id: item.id.clone(),
      interpolated: options.interpolated,
      environments: options.environments.clone(),
    })
    .with_context(|| {
      format!("Failed to get node data for {rel:?}")
    })?;
  check_decrypted(&entity.data, &entity.encryption_key, rel)?;
  let node = Node::file(
    item.perm.unwrap_or(0o644) as u32,
    entity.data.map(String::into_bytes).unwrap_or_default(),
  );
  cache.insert(item, &node);
  Ok(node)
}

#[instrument(
  "TmpfsFetch",
  skip_all,
  fields(filesystem = options.name)
)]
pub(super) fn fetch(
  options: &FilesystemMountOptions,
  cache: &mut ContentCache,
) -> anyhow::Result<Remote> {
  // Before any contents are read, so a secret changing in between
  // shows up as a scope change next fetch.
  cache.enter(&options.name, scope(options)?);
  let mut seen = HashSet::new();

  let root_inode = if let Some(path) = &options.remote_path
    && has_components(path)
  {
    let item = find_item(options, path)?;
    if matches!(item.kind, NodeKind::File) {
      let node = fetch_file(options, cache, &item, path)?;
      seen.insert(item.id.0.clone());
      cache.retain(&seen);
      return Ok(Remote::File(RemoteNode {
        id: item.id,
        inode: item.inode,
        node,
      }));
    }
    item.inode
  } else {
    1
  };

  let mut nodes = HashMap::new();
  let mut stack = vec![(root_inode, PathBuf::new())];

  while let Some((parent, rel)) = stack.pop() {
    let items = crate::api(options.transport)
      .read(ListNodes::all(options.filesystem.clone(), parent))
      .with_context(|| {
        format!(
          "Failed to list nodes under {:?}",
          if rel.as_os_str().is_empty() {
            Path::new("filesystem root")
          } else {
            &rel
          }
        )
      })?;
    for item in items {
      // A name with path separators or '..' could escape the
      // mountpoint when written to the real filesystem.
      if item.name.is_empty()
        || item.name == "."
        || item.name == ".."
        || item.name.contains('/')
        || item.name.contains('\0')
      {
        warn!(
          "Filesystem {}: skipping node with unsafe name {:?}",
          options.name, item.name
        );
        continue;
      }
      let rel = rel.join(&item.name);
      let node = match item.kind {
        NodeKind::Folder => {
          stack.push((item.inode, rel.clone()));
          Node::folder(item.perm.unwrap_or(0o755) as u32)
        }
        NodeKind::File => {
          seen.insert(item.id.0.clone());
          fetch_file(options, cache, &item, &rel)?
        }
      };
      nodes.insert(
        rel,
        RemoteNode {
          id: item.id,
          inode: item.inode,
          node,
        },
      );
    }
  }

  cache.retain(&seen);
  Ok(Remote::Tree(RemoteTree { root_inode, nodes }))
}

/// Core returns no data (rather than an error) when the node's
/// encryption key is not initialized. Treating that as an empty file
/// would truncate files in the mount, so fail the sync and keep the
/// last good contents instead.
fn check_decrypted(
  data: &Option<String>,
  encryption_key: &Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
  rel: &Path,
) -> anyhow::Result<()> {
  if data.is_none() && encryption_key.is_some() {
    return Err(anyhow::anyhow!(
      "Encryption key not initialized for {rel:?}, keeping current tmpfs contents"
    ));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    filesystem::FilesystemId, node::NodeId,
  };

  use super::{super::test_support::file, *};

  fn item(id: &str, updated_at: &str) -> NodeListItem {
    NodeListItem {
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
      synced_oid: None,
      size: 0,
      archived: None,
      created_at: Default::default(),
      updated_at: updated_at.parse().unwrap(),
    }
  }

  #[test]
  fn content_cache_reuses_until_updated_at_or_scope_moves() {
    let t1 = "2026-01-01T00:00:00Z";
    let t2 = "2026-01-01T00:00:01Z";
    let mut cache = ContentCache::default();
    cache.enter("test", Scope::Static);

    let a = file(0o644, "a");
    cache.insert(&item("a", t1), &a);
    assert_eq!(cache.get(&item("a", t1)), Some(&a));
    // Any change to the node bumps updated_at: re-read.
    assert_eq!(cache.get(&item("a", t2)), None);
    assert_eq!(cache.get(&item("b", t1)), None);

    // Files gone from the tree are forgotten.
    cache.retain(&HashSet::from(["b".to_string()]));
    assert_eq!(cache.get(&item("a", t1)), None);

    // Same scope keeps the cache, a changed one drops it.
    cache.insert(&item("a", t1), &a);
    cache.enter("test", Scope::Static);
    assert_eq!(cache.get(&item("a", t1)), Some(&a));
    let secrets = |fingerprint: &str| Scope::Interpolated {
      mode: Default::default(),
      fingerprint: fingerprint.into(),
    };
    cache.enter("test", secrets("fp1"));
    assert_eq!(cache.get(&item("a", t1)), None);
    cache.insert(&item("a", t1), &a);
    cache.enter("test", secrets("fp1"));
    assert_eq!(cache.get(&item("a", t1)), Some(&a));
    cache.enter("test", secrets("fp2"));
    assert_eq!(cache.get(&item("a", t1)), None);
    // A filesystem interpolation mode change alone drops it too.
    cache.insert(&item("a", t1), &a);
    cache.enter(
      "test",
      Scope::Interpolated {
        mode: InterpolationMode::EnvVar,
        fingerprint: "fp2".into(),
      },
    );
    assert_eq!(cache.get(&item("a", t1)), None);

    // Live (unfingerprintable secret material) never caches.
    cache.enter("test", Scope::Live);
    cache.insert(&item("a", t1), &a);
    assert_eq!(cache.get(&item("a", t1)), None);
  }
}
