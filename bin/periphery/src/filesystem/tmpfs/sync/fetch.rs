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
use crate::filesystem::{
  safe::MAX_DEPTH,
  tmpfs::{DEFAULT_FILE_PERM, DEFAULT_FOLDER_PERM},
};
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
  /// Files whose contents Core could not send, too large for the
  /// transport ([crate::api::too_large]), by node id: the
  /// `updated_at` they were refused at. Each is warned about once,
  /// and not asked for again until that moves (or the scope
  /// changes), except under [Scope::Live], which asks every sync.
  too_large: HashMap<String, Iso8601Timestamp>,
  /// The paths of an rw mount's tree not delivered for a reserved
  /// name (see [ContentCache::skips_reserved]), each warned about
  /// once while it stays in the tree. Kept across a scope change:
  /// the name decides, not the contents.
  reserved: HashSet<PathBuf>,
}

struct CachedFile {
  /// The node's `updated_at` when its contents were read.
  updated_at: Iso8601Timestamp,
  node: Node,
}

/// What a file's contents depend on besides the node itself. The
/// node's `updated_at` covers the node, this covers the rest.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Scope {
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
    self.too_large.clear();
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
    self.too_large.retain(|id, _| seen.contains(id));
  }

  /// Whether the file was refused as too large as it is now, so
  /// asking again would only be refused again. Never under
  /// [Scope::Live], where the contents can change without the
  /// node's `updated_at` moving.
  fn known_too_large(&self, item: &NodeListItem) -> bool {
    !matches!(self.scope, Some(Scope::Live))
      && self.too_large.get(&item.id.0) == Some(&item.updated_at)
  }

  /// Records that the file was refused as too large. False when it
  /// already was as it is now: the warning was given.
  fn mark_too_large(&mut self, item: &NodeListItem) -> bool {
    self.too_large.insert(item.id.0.clone(), item.updated_at)
      != Some(item.updated_at)
  }

  /// Whether the node at `rel` is left out of the mount's tree: on
  /// an rw mount, a path with a name reserved for the rw sync (see
  /// [super::is_reserved]), which the local scan never sees.
  /// Delivered, it would read as deleted locally on the next pass
  /// and be deleted in Cicada. A folder left out takes its subtree
  /// with it (the walk never lists it). Warns once per path, until
  /// it leaves the tree (see [ContentCache::retain_reserved]); `seen`
  /// collects the paths left out by this fetch.
  pub(super) fn skips_reserved(
    &mut self,
    options: &FilesystemMountOptions,
    rel: &Path,
    seen: &mut HashSet<PathBuf>,
  ) -> bool {
    if !options.rw || !super::is_reserved_path(rel) {
      return false;
    }
    seen.insert(rel.to_path_buf());
    if self.reserved.insert(rel.to_path_buf()) {
      warn!(
        "Filesystem {}: not delivering {rel:?} to this rw mount | the name is reserved by Periphery's rw sync (editor scratch and Periphery's own files), and is synced by read-only mounts only",
        options.name
      );
    }
    true
  }

  /// Forgets the reserved paths no longer in the tree, so one that
  /// comes back is warned about again.
  fn retain_reserved(&mut self, seen: &HashSet<PathBuf>) {
    self.reserved.retain(|rel| seen.contains(rel));
  }
}

/// Reads the interpolation inputs of the mount, metadata only.
pub(crate) fn scope(
  options: &FilesystemMountOptions,
) -> anyhow::Result<Scope> {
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

/// Asks Core for what a filesystem mount delivers again, metadata
/// only: the filesystem, and with `interpolated` its environments'
/// fingerprint. The probe confirming a refusal (see
/// [crate::mount::Revocation]): a pass also fails with a `404` for
/// a file gone while it read the tree, which says nothing of the
/// mount.
pub(crate) fn probe(
  options: &FilesystemMountOptions,
) -> anyhow::Result<()> {
  crate::api(options.transport)
    .read(GetFilesystem {
      id: options.filesystem.0.clone(),
    })
    .context("Failed to get filesystem")?;
  if options.interpolated {
    crate::secrets::fingerprint(
      options.transport,
      &options.environments,
    )?;
  }
  Ok(())
}

/// A node's mode as the mount can hold it: Core takes any perm, but
/// only the permission bits (setuid, setgid and sticky included)
/// exist on disk, and the local side is read back that way. Others
/// would differ from it on every pass: reapplied each time, and on
/// an rw mount pushed back stripped, as a local change. Without a
/// perm, the private default of its kind
/// ([DEFAULT_FILE_PERM] / [DEFAULT_FOLDER_PERM]).
pub(super) fn node_mode(kind: NodeKind, perm: Option<u16>) -> u32 {
  let default = match kind {
    NodeKind::File => DEFAULT_FILE_PERM,
    NodeKind::Folder => DEFAULT_FOLDER_PERM,
  };
  perm.map_or(default, |perm| u32::from(perm) & 0o7777)
}

pub(crate) fn has_components(path: &Path) -> bool {
  path
    .components()
    .any(|component| matches!(component, Component::Normal(_)))
}

/// Locates the node at `path` without reading its contents (every
/// direct node lookup returns file contents): the parent folder is
/// looked up, and the node picked out of its listing.
pub(crate) fn find_item(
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
/// read from Cicada (and cached) otherwise. None when Core cannot
/// send them, too large for the mount's transport (see
/// [crate::api::too_large]): the file is skipped rather than
/// failing the whole pass on every retry, with a warning once per
/// version of it, see [RemoteNode::unfetched].
fn fetch_file(
  options: &FilesystemMountOptions,
  cache: &mut ContentCache,
  item: &NodeListItem,
  rel: &Path,
) -> anyhow::Result<Option<Node>> {
  if let Some(node) = cache.get(item) {
    return Ok(Some(node.clone()));
  }
  if cache.known_too_large(item) {
    return Ok(None);
  }
  let entity = match crate::api(options.transport).read(GetNode {
    id: item.id.clone(),
    interpolated: options.interpolated,
    environments: options.environments.clone(),
  }) {
    Ok(entity) => entity,
    Err(e) if crate::api::too_large(&e) => {
      if cache.mark_too_large(item) {
        warn!(
          "Filesystem {}: skipping {rel:?}, too large to fetch over this transport, its local copy (if any) is left as it is | use transport=http for this mount to sync it | {e:#}",
          options.name
        );
      }
      return Ok(None);
    }
    Err(e) => {
      return Err(
        e.context(format!("Failed to get node data for {rel:?}")),
      );
    }
  };
  check_decrypted(&entity.data, &entity.encryption_key, rel)?;
  let node = Node::file(
    node_mode(NodeKind::File, item.perm),
    entity.data.map(String::into_bytes).unwrap_or_default(),
  );
  cache.insert(item, &node);
  Ok(Some(node))
}

/// The remote tree of the mount. None when it targets a single
/// file whose contents are too large to fetch (see [fetch_file]):
/// there is nothing else to sync, and the target is left as it is.
#[instrument(
  "TmpfsFetch",
  skip_all,
  fields(filesystem = options.name)
)]
pub(super) fn fetch(
  options: &FilesystemMountOptions,
  cache: &mut ContentCache,
) -> anyhow::Result<Option<Remote>> {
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
      return Ok(node.map(|node| {
        Remote::File(RemoteNode {
          id: item.id,
          inode: item.inode,
          node,
          unfetched: false,
        })
      }));
    }
    item.inode
  } else {
    1
  };

  let mut nodes = HashMap::new();
  let mut reserved = HashSet::new();
  // With the depth of the folder's nodes below the mount.
  let mut stack = vec![(root_inode, PathBuf::new(), 1)];

  while let Some((parent, rel, depth)) = stack.pop() {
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
      // mountpoint when written to the real filesystem, and one
      // longer than NAME_MAX cannot be written at all: skipped,
      // rather than failing the whole pass on every sync.
      if !crate::filesystem::is_plain_file_name(&item.name) {
        warn!(
          "Filesystem {}: skipping node with unusable name {:?}",
          options.name, item.name
        );
        continue;
      }
      let rel = rel.join(&item.name);
      // Before its contents are read, or its folder listed.
      if cache.skips_reserved(options, &rel, &mut reserved) {
        continue;
      }
      let (node, unfetched) = match item.kind {
        NodeKind::Folder => {
          // No deeper than the local walks go (see MAX_DEPTH).
          if depth < MAX_DEPTH {
            stack.push((item.inode, rel.clone(), depth + 1));
          } else {
            warn!(
              "Filesystem {}: not syncing below {rel:?}, nested deeper than {MAX_DEPTH} folders",
              options.name
            );
          }
          (
            Node::folder(node_mode(NodeKind::Folder, item.perm)),
            false,
          )
        }
        NodeKind::File => {
          seen.insert(item.id.0.clone());
          match fetch_file(options, cache, &item, &rel)? {
            Some(node) => (node, false),
            // Kind and mode only, see RemoteNode::unfetched.
            None => (
              Node::file(
                node_mode(NodeKind::File, item.perm),
                Vec::new(),
              ),
              true,
            ),
          }
        }
      };
      nodes.insert(
        rel,
        RemoteNode {
          id: item.id,
          inode: item.inode,
          node,
          unfetched,
        },
      );
    }
  }

  cache.retain(&seen);
  cache.retain_reserved(&reserved);
  Ok(Some(Remote::Tree(RemoteTree { root_inode, nodes })))
}

/// Core returns no data (rather than an error) when the node's
/// encryption key is not initialized. Treating that as an empty file
/// would truncate files in the mount, so fail the sync and keep the
/// last good contents instead.
pub(crate) fn check_decrypted(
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

  /// Only the bits a mode holds on disk: anything else in Core's
  /// perm (type bits, say) would never read back locally.
  #[test]
  fn modes_keep_the_permission_bits() {
    use NodeKind::{File, Folder};
    assert_eq!(node_mode(File, Some(0o644)), 0o644);
    assert_eq!(node_mode(File, Some(0o600)), 0o600);
    assert_eq!(node_mode(File, Some(0o4755)), 0o4755);
    assert_eq!(node_mode(Folder, Some(0o1777)), 0o1777);
    assert_eq!(node_mode(File, Some(0o100644)), 0o644);
  }

  /// Without a perm in Cicada, a node is its owner's alone: other
  /// local users read nothing a mount delivers by default. A perm
  /// set in Cicada applies as set.
  #[test]
  fn nodes_without_a_perm_are_private() {
    assert_eq!(node_mode(NodeKind::File, None), 0o600);
    assert_eq!(node_mode(NodeKind::Folder, None), 0o700);
    assert_eq!(node_mode(NodeKind::File, Some(0o644)), 0o644);
    assert_eq!(node_mode(NodeKind::Folder, Some(0o755)), 0o755);
  }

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

  /// An interpolated mount's contents are resolved secrets: the
  /// cache hands out the buffer it holds (one copy, wiped when the
  /// last holder drops it), where every pass used to copy every
  /// file out of it into a plain Vec, left unwiped in freed memory.
  #[test]
  fn cached_contents_are_shared_and_wiped() {
    let t1 = "2026-01-01T00:00:00Z";
    let mut cache = ContentCache::default();
    cache.enter("test", Scope::Static);
    let node = file(0o600, "DB_PASSWORD=hunter2");
    cache.insert(&item("a", t1), &node);
    let served = cache.get(&item("a", t1)).unwrap().clone();
    assert!(std::sync::Arc::ptr_eq(&served.data, &node.data));
    let _: &zeroize::Zeroizing<Vec<u8>> = &served.data;
    // Logs and panics show sizes only.
    let shown = format!("{served:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("19"), "{shown}");
  }

  /// An rw mount leaves out every path with a reserved name in it
  /// (see [super::super::is_reserved]), an ro mount none; each is
  /// warned about once while it stays in the tree.
  #[test]
  fn reserved_paths_are_left_out_of_rw_mounts_only() {
    let rw = crate::tests::util::filesystem_options("/x".into());
    let ro = FilesystemMountOptions {
      rw: false,
      ..rw.clone()
    };
    let mut cache = ContentCache::default();
    let mut seen = HashSet::new();
    for rel in [
      "a~",
      "d.swp/x",
      ".#lock",
      "x.swx",
      ".cicada-move-1",
      "dir/.cicada-base",
      "f.cicada-sync",
    ] {
      assert!(
        cache.skips_reserved(&rw, Path::new(rel), &mut seen),
        "{rel}"
      );
      assert!(
        !cache.skips_reserved(&ro, Path::new(rel), &mut seen),
        "{rel}"
      );
    }
    for rel in ["a", "d/x", "a~b", "swp", "x.swp.bak"] {
      assert!(
        !cache.skips_reserved(&rw, Path::new(rel), &mut seen),
        "{rel}"
      );
    }
    // Warned once each: a second fetch finds them known.
    assert_eq!(cache.reserved.len(), 7);
    assert!(!cache.reserved.insert(PathBuf::from("a~")));
    // Gone from the tree, forgotten: back, warned again.
    let mut next = HashSet::new();
    cache.skips_reserved(&rw, Path::new("a~"), &mut next);
    cache.retain_reserved(&next);
    assert_eq!(cache.reserved, HashSet::from([PathBuf::from("a~")]));
  }

  /// A file Core refuses as too large (413) is warned about once
  /// and not asked for again until it changes, where failing the
  /// pass used to retry (and log) it forever.
  #[test]
  fn too_large_files_are_skipped_until_they_change() {
    let t1 = "2026-01-01T00:00:00Z";
    let t2 = "2026-01-01T00:00:01Z";
    let mut cache = ContentCache::default();
    cache.enter("test", Scope::Static);

    assert!(!cache.known_too_large(&item("big", t1)));
    // The first refusal warns, the same version again does not.
    assert!(cache.mark_too_large(&item("big", t1)));
    assert!(!cache.mark_too_large(&item("big", t1)));
    assert!(cache.known_too_large(&item("big", t1)));
    // Changed since: asked for again (it may fit now), and a
    // refusal of the new version warns again.
    assert!(!cache.known_too_large(&item("big", t2)));
    assert!(cache.mark_too_large(&item("big", t2)));
    assert!(cache.known_too_large(&item("big", t2)));

    // Kept while the file is in the tree, forgotten once gone.
    cache.retain(&HashSet::from(["big".to_string()]));
    assert!(cache.known_too_large(&item("big", t2)));
    cache.retain(&HashSet::new());
    assert!(!cache.known_too_large(&item("big", t2)));

    // A scope change (other secrets interpolated) asks again.
    cache.mark_too_large(&item("big", t1));
    cache.enter(
      "test",
      Scope::Interpolated {
        mode: Default::default(),
        fingerprint: "fp".into(),
      },
    );
    assert!(!cache.known_too_large(&item("big", t1)));

    // Live asks every sync, but warns once per version.
    cache.enter("test", Scope::Live);
    assert!(cache.mark_too_large(&item("big", t1)));
    assert!(!cache.known_too_large(&item("big", t1)));
    assert!(!cache.mark_too_large(&item("big", t1)));
  }
}
