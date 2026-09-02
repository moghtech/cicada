use std::{
  collections::{BTreeSet, HashMap, HashSet},
  ffi::OsStr,
  os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown},
  path::{Component, Path, PathBuf},
};

/// Prefix of the temporary names used while moving entries.
const MOVE_TMP_PREFIX: &str = ".cicada-move-";
/// Suffix of the persisted base snapshot (see [base_file_path]).
const BASE_FILE_SUFFIX: &str = ".cicada-base";

use anyhow::Context as _;
use cicada_client::{
  api::{
    read::{FindNodeWithPath, GetFilesystem, GetNode, ListNodes},
    write::{CreateNode, DeleteNode, UpdateNode, UpdateNodeData},
  },
  entities::{
    InterpolationMode, Iso8601Timestamp,
    node::{NodeId, NodeKind, NodeListItem},
  },
};

use crate::options::FilesystemMountOptions;

/// The content of a node, as far as sync is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
  kind: NodeKind,
  perm: u32,
  /// File contents. Empty for folders,
  /// and for a base loaded from disk (only the digest is kept).
  data: Vec<u8>,
  /// SHA-256 of `data`. Comparisons go through this, so a base
  /// restored from disk (without contents) still compares.
  digest: [u8; 32],
}

impl Node {
  fn file(perm: u32, data: Vec<u8>) -> Node {
    Node {
      kind: NodeKind::File,
      perm,
      digest: digest(&data),
      data,
    }
  }

  fn folder(perm: u32) -> Node {
    Node {
      kind: NodeKind::Folder,
      perm,
      digest: digest(&[]),
      data: Vec::new(),
    }
  }

  /// Same kind, permissions and contents.
  fn same(&self, other: &Node) -> bool {
    self.kind == other.kind
      && self.perm == other.perm
      && self.digest == other.digest
  }
}

fn same_opt(a: Option<&Node>, b: Option<&Node>) -> bool {
  match (a, b) {
    (None, None) => true,
    (Some(a), Some(b)) => a.same(b),
    _ => false,
  }
}

fn digest(data: &[u8]) -> [u8; 32] {
  use sha2::Digest as _;
  sha2::Sha256::digest(data).into()
}

struct RemoteNode {
  id: NodeId,
  inode: u64,
  node: Node,
}

struct RemoteTree {
  root_inode: u64,
  nodes: HashMap<PathBuf, RemoteNode>,
}

/// What the mount options resolve to in Cicada: a folder, mirrored
/// as a directory tree, or (with `path` naming a file) a single file.
enum Remote {
  Tree(RemoteTree),
  File(RemoteNode),
}

/// Keeps a tmpfs mount in sync with its source filesystem.
///
/// Pull is always on: the remote tree is mirrored into the tmpfs
/// every sync. With `rw`, local changes since the last sync are
/// pushed to Cicada first, using a three way comparison against
/// the tree as of the last sync. When a path changed on both sides,
/// the Cicada version wins.
///
/// Local files and folders are modified in place wherever possible
/// (in place writes, renames for nodes moved in Cicada) so their
/// kernel inodes stay stable, keeping bind mounts of sub paths into
/// containers valid across syncs and restarts.
///
/// Each sync lists the remote tree (metadata only) and re-reads the
/// contents of a file only when its `updated_at` moved since they
/// were last read, see [ContentCache].
pub struct Syncer<'a> {
  options: &'a FilesystemMountOptions,
  uid: u32,
  gid: u32,
  /// State as of the last successful sync, with node ids so moves in
  /// Cicada can be detected. None until the first sync completes
  /// (and after a fresh mount), which makes that sync pull only:
  /// there is no base to diff local against.
  base: Option<Remote>,
  cache: ContentCache,
}

impl<'a> Syncer<'a> {
  pub fn new(
    options: &'a FilesystemMountOptions,
    uid: u32,
    gid: u32,
  ) -> Syncer<'a> {
    // With clear=false the contents survive restarts, and so does
    // the base, so local edits made in between can still be pushed.
    let base = if options.clear_on_shutdown {
      None
    } else {
      load_base(options)
    };
    Syncer {
      options,
      uid,
      gid,
      base,
      cache: ContentCache::default(),
    }
  }

  pub fn sync(&mut self) -> anyhow::Result<()> {
    let remote = fetch(self.options, &mut self.cache)?;

    // The kind of target (directory or file) is only known from the
    // source, so the target is ensured here, after fetching. A fresh
    // (empty) target must forget the base, otherwise its emptiness
    // would look like everything was deleted locally and be pushed.
    let fresh = match &remote {
      Remote::Tree(_) => {
        super::ensure_dir_target(self.options, self.uid, self.gid)?
      }
      Remote::File(_) => super::ensure_file_target(self.options)?,
    };
    if fresh {
      self.base = None;
    }

    match remote {
      Remote::Tree(mut tree) => {
        let base = match &self.base {
          Some(Remote::Tree(base)) => Some(&base.nodes),
          // Source changed kind since last sync, nothing to diff.
          _ => None,
        };

        if self.push_tree(base, &tree)? {
          // Re-fetch so server assigned ids / inodes
          // of pushed nodes are reflected.
          tree = match fetch(self.options, &mut self.cache)? {
            Remote::Tree(tree) => tree,
            Remote::File(_) => {
              return Err(anyhow::anyhow!(
                "Source changed from folder to file during sync"
              ));
            }
          };
        }

        if let Some(base) = base {
          apply_moves(&self.options.local_mountpoint, base, &tree)?;
        }
        prune(
          &self.options.local_mountpoint,
          Path::new(""),
          &tree.nodes,
          self.options.rw,
        )?;
        apply(self.options, &tree.nodes, self.uid, self.gid)?;

        self.base = Some(Remote::Tree(tree));
      }
      Remote::File(mut node) => {
        let base = match &self.base {
          Some(Remote::File(base)) => Some(base),
          _ => None,
        };

        if self.push_file(base, &node)? {
          node = match fetch(self.options, &mut self.cache)? {
            Remote::File(node) => node,
            Remote::Tree(_) => {
              return Err(anyhow::anyhow!(
                "Source changed from file to folder during sync"
              ));
            }
          };
        }

        apply_file(self.options, &node, self.uid, self.gid)?;

        self.base = Some(Remote::File(node));
      }
    }

    if !self.options.clear_on_shutdown
      && let Some(base) = &self.base
      && let Err(e) = save_base(self.options, base)
    {
      // Not fatal: without it the next start is pull only.
      warn!(
        "[TMPFS] Failed to persist sync state for {} | {e:#}",
        self.options.name
      );
    }

    Ok(())
  }

  /// Pushes local changes to Cicada without pulling anything back.
  /// Used on shutdown so rw edits made since the last sync are not
  /// lost when the tmpfs is cleared.
  pub fn flush(&mut self) -> anyhow::Result<()> {
    if !self.options.rw {
      return Ok(());
    }
    match (&self.base, fetch(self.options, &mut self.cache)?) {
      (Some(Remote::Tree(base)), Remote::Tree(remote)) => {
        self.push_tree(Some(&base.nodes), &remote)?;
      }
      (Some(Remote::File(base)), Remote::File(remote)) => {
        self.push_file(Some(base), &remote)?;
      }
      _ => {}
    }
    Ok(())
  }

  /// With `rw` and a base to diff against, pushes local changes to
  /// Cicada. Returns whether anything was pushed. Any push failure
  /// aborts before prune/apply, so local edits survive and are
  /// retried next cycle.
  fn push_tree(
    &self,
    base: Option<&HashMap<PathBuf, RemoteNode>>,
    remote: &RemoteTree,
  ) -> anyhow::Result<bool> {
    if !self.options.rw {
      return Ok(false);
    }
    let Some(base) = base else {
      return Ok(false);
    };
    let local = scan_local(&self.options.local_mountpoint)?;
    let ops = plan(base, &local, remote);
    self.execute_ops(remote, ops)
  }

  /// Single file equivalent of [Syncer::push_tree].
  fn push_file(
    &self,
    base: Option<&RemoteNode>,
    remote: &RemoteNode,
  ) -> anyhow::Result<bool> {
    if !self.options.rw {
      return Ok(false);
    }
    let Some(base) = base else {
      return Ok(false);
    };
    let local = scan_local_file(&self.options.local_mountpoint)?;
    let ops = plan_file(base, local.as_ref(), remote);
    // File ops only update by id, the tree is not consulted.
    let tree = RemoteTree {
      root_inode: 0,
      nodes: HashMap::new(),
    };
    self.execute_ops(&tree, ops)
  }

  fn execute_ops(
    &self,
    remote: &RemoteTree,
    ops: Vec<Op>,
  ) -> anyhow::Result<bool> {
    if ops.is_empty() {
      return Ok(false);
    }
    info!(
      "Filesystem {}: pushing {} local change(s) to Cicada",
      self.options.name,
      ops.len()
    );
    execute(self.options, remote, ops)?;
    Ok(true)
  }
}

/// Where the base snapshot is persisted: inside the mount for a
/// directory target (`<mount>/.cicada-base`), next to the file for a
/// file target (`<parent>/.<name>.cicada-base`).
pub fn base_file_path(mountpoint: &Path) -> Option<PathBuf> {
  if mountpoint.is_dir() {
    return Some(mountpoint.join(BASE_FILE_SUFFIX));
  }
  let name = mountpoint.file_name()?.to_string_lossy();
  Some(
    mountpoint
      .parent()?
      .join(format!(".{name}{BASE_FILE_SUFFIX}")),
  )
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedBase {
  version: u32,
  kind: PersistedKind,
  root_inode: u64,
  nodes: Vec<PersistedNode>,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
enum PersistedKind {
  Tree,
  File,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedNode {
  rel: PathBuf,
  id: String,
  inode: u64,
  kind: NodeKind,
  perm: u32,
  /// Hex SHA-256 of the contents. The contents themselves are not
  /// stored, the files in the mount are the contents.
  digest: String,
}

const PERSISTED_BASE_VERSION: u32 = 1;

fn save_base(
  options: &FilesystemMountOptions,
  base: &Remote,
) -> anyhow::Result<()> {
  let to_persisted = |rel: &Path, r: &RemoteNode| PersistedNode {
    rel: rel.to_path_buf(),
    id: r.id.0.clone(),
    inode: r.inode,
    kind: r.node.kind,
    perm: r.node.perm,
    digest: hex(&r.node.digest),
  };
  let persisted = match base {
    Remote::Tree(tree) => PersistedBase {
      version: PERSISTED_BASE_VERSION,
      kind: PersistedKind::Tree,
      root_inode: tree.root_inode,
      nodes: tree
        .nodes
        .iter()
        .map(|(rel, r)| to_persisted(rel, r))
        .collect(),
    },
    Remote::File(node) => PersistedBase {
      version: PERSISTED_BASE_VERSION,
      kind: PersistedKind::File,
      root_inode: 0,
      nodes: vec![to_persisted(Path::new(""), node)],
    },
  };
  let path = base_file_path(&options.local_mountpoint)
    .context("Mountpoint has no parent")?;
  // Append to the full name (with_extension would turn a file
  // target's `.config.yaml.cicada-base` into `.config.yaml.tmp`) so
  // [is_base_file] covers the temp file too: it must neither be
  // pushed after a crash between write and rename, nor wake the
  // local change watcher after every sync.
  let file_name = path
    .file_name()
    .context("Base path has no file name")?
    .to_string_lossy();
  let tmp = path.with_file_name(format!("{file_name}.tmp"));
  std::fs::write(&tmp, serde_json::to_vec(&persisted)?)
    .with_context(|| format!("Failed to write {tmp:?}"))?;
  std::fs::set_permissions(
    &tmp,
    std::fs::Permissions::from_mode(0o600),
  )?;
  std::fs::rename(&tmp, &path)
    .with_context(|| format!("Failed to rename {tmp:?} to {path:?}"))
}

/// Loads a persisted base, if there is a valid one. Any problem just
/// means the first sync is pull only, as without persistence.
fn load_base(options: &FilesystemMountOptions) -> Option<Remote> {
  let path = base_file_path(&options.local_mountpoint)?;
  let bytes = match std::fs::read(&path) {
    Ok(bytes) => bytes,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return None;
    }
    Err(e) => {
      warn!("[TMPFS] Failed to read sync state {path:?} | {e}");
      return None;
    }
  };
  let persisted: PersistedBase = match serde_json::from_slice(&bytes)
  {
    Ok(persisted) => persisted,
    Err(e) => {
      warn!("[TMPFS] Ignoring invalid sync state {path:?} | {e}");
      return None;
    }
  };
  if persisted.version != PERSISTED_BASE_VERSION {
    warn!(
      "[TMPFS] Ignoring sync state {path:?} with unknown version {}",
      persisted.version
    );
    return None;
  }
  let from_persisted = |p: PersistedNode| {
    let digest = unhex(&p.digest)?;
    Some((
      p.rel,
      RemoteNode {
        id: NodeId(p.id),
        inode: p.inode,
        node: Node {
          kind: p.kind,
          perm: p.perm,
          data: Vec::new(),
          digest,
        },
      },
    ))
  };
  let mut nodes = Vec::with_capacity(persisted.nodes.len());
  for p in persisted.nodes {
    let Some(node) = from_persisted(p) else {
      warn!(
        "[TMPFS] Ignoring sync state {path:?} with invalid digest"
      );
      return None;
    };
    nodes.push(node);
  }
  info!(
    "[TMPFS] Restored sync state for {} from {path:?}",
    options.name
  );
  match persisted.kind {
    PersistedKind::Tree => Some(Remote::Tree(RemoteTree {
      root_inode: persisted.root_inode,
      nodes: nodes.into_iter().collect(),
    })),
    PersistedKind::File => {
      nodes.into_iter().next().map(|(_, node)| Remote::File(node))
    }
  }
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(hex: &str) -> Option<[u8; 32]> {
  if hex.len() != 64 {
    return None;
  }
  let mut out = [0u8; 32];
  for (i, byte) in out.iter_mut().enumerate() {
    *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
  }
  Some(out)
}

/// File contents already read from Cicada, keyed by node id.
///
/// Reading contents (`GetNode`) is the expensive part of a sync, and
/// the one Core audits as a content read. `ListNodes` carries every
/// file's `updated_at`, which Core bumps on any change to the node,
/// so a sync only reads the contents of files whose `updated_at`
/// moved since they were last read. In memory only: the first sync
/// of a process reads everything.
#[derive(Default)]
struct ContentCache {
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
enum Scope {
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
  fn get(&self, item: &NodeListItem) -> Option<Node> {
    let cached = self.files.get(&item.id.0)?;
    (cached.updated_at == item.updated_at)
      .then(|| cached.node.clone())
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
      filesystem: options.filesystem.clone(),
      parent,
      terms: vec![name.to_string()],
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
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
    return Ok(node);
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

fn fetch(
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
      .read(ListNodes {
        filesystem: options.filesystem.clone(),
        parent,
        // limit 0 ensures the full list
        terms: Vec::new(),
        limit: Some(0),
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      })
      .with_context(|| {
        format!(
          "Failed to list nodes under {:?}",
          if rel.is_empty() {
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

fn scan_local_file(path: &Path) -> anyhow::Result<Option<Node>> {
  match path.symlink_metadata() {
    Ok(metadata) if metadata.is_file() => Ok(Some(Node::file(
      metadata.permissions().mode() & 0o777,
      std::fs::read(path)
        .with_context(|| format!("Failed to read {path:?}"))?,
    ))),
    Ok(_) => Ok(None),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
    Err(e) => Err(e).with_context(|| {
      format!("Failed to read metadata of {path:?}")
    }),
  }
}

/// Scratch files which should never be pushed to Cicada,
/// nor pruned out from under a running editor.
pub(super) fn is_scratch(name: &OsStr) -> bool {
  let name = name.to_string_lossy();
  name.ends_with(".cicada-sync")
    || name.ends_with('~')
    || name.ends_with(".swp")
    || name.ends_with(".swx")
    || name.starts_with(".#")
}

/// Temporary names from an interrupted move. Never pushed to
/// Cicada, but pruned like anything else not in the source.
pub(super) fn is_move_tmp(name: &OsStr) -> bool {
  name.to_string_lossy().starts_with(MOVE_TMP_PREFIX)
}

/// The persisted base snapshot, or its temp file (`contains`, not
/// `ends_with`, so `.cicada-base.tmp` left by a crash between write
/// and rename is never pushed as a local file; the next
/// [save_base] renames it away). Never pushed, never pruned — which
/// also means a node named with this substring in Cicada is synced
/// down but local edits to it are ignored and its deletion never
/// prunes: the name is effectively reserved.
pub(super) fn is_base_file(name: &OsStr) -> bool {
  name.to_string_lossy().contains(BASE_FILE_SUFFIX)
}

fn scan_local(
  mountpoint: &Path,
) -> anyhow::Result<HashMap<PathBuf, Node>> {
  let mut local = HashMap::new();
  let mut stack = vec![PathBuf::new()];
  while let Some(rel_dir) = stack.pop() {
    let abs_dir = mountpoint.join(&rel_dir);
    let entries = std::fs::read_dir(&abs_dir).with_context(|| {
      format!("Failed to read directory {abs_dir:?}")
    })?;
    for entry in entries {
      let entry = entry.with_context(|| {
        format!("Failed to read entry in {abs_dir:?}")
      })?;
      if is_scratch(&entry.file_name())
        || is_move_tmp(&entry.file_name())
        || is_base_file(&entry.file_name())
      {
        continue;
      }
      let rel = rel_dir.join(entry.file_name());
      let abs = entry.path();
      let metadata = entry.metadata().with_context(|| {
        format!("Failed to read metadata of {abs:?}")
      })?;
      let perm = metadata.permissions().mode() & 0o777;
      if metadata.is_dir() {
        stack.push(rel.clone());
        local.insert(rel, Node::folder(perm));
      } else if metadata.is_file() {
        let data = std::fs::read(&abs)
          .with_context(|| format!("Failed to read {abs:?}"))?;
        local.insert(rel, Node::file(perm, data));
      }
      // Symlinks and special files cannot be represented
      // in Cicada. They are left to prune.
    }
  }
  Ok(local)
}

#[derive(Debug)]
enum Op {
  Create {
    rel: PathBuf,
    node: Node,
  },
  UpdateData {
    rel: PathBuf,
    id: NodeId,
    data: Vec<u8>,
  },
  UpdatePerm {
    rel: PathBuf,
    id: NodeId,
    perm: u32,
  },
  Delete {
    rel: PathBuf,
    id: NodeId,
  },
}

/// Three way comparison of local vs remote against the last synced
/// base. Returns the operations which bring Cicada up to date with
/// local changes. Creates / updates come parents first, deletes come
/// children first.
fn plan(
  base: &HashMap<PathBuf, RemoteNode>,
  local: &HashMap<PathBuf, Node>,
  remote: &RemoteTree,
) -> Vec<Op> {
  // Parents before children, deterministic order.
  let paths = base
    .keys()
    .chain(local.keys())
    .map(|rel| (rel.components().count(), rel.clone()))
    .collect::<BTreeSet<_>>();

  let mut ops = Vec::new();
  let mut deletes = Vec::new();

  for (_, rel) in paths {
    let b = base.get(&rel).map(|b| &b.node);
    let l = local.get(&rel);
    let r = remote.nodes.get(&rel);
    let r_node = r.map(|r| &r.node);

    if same_opt(l, b) {
      // Not changed locally, pull handles any remote change.
      continue;
    }
    if !same_opt(r_node, b) {
      if !same_opt(l, r_node) {
        warn!(
          "Conflict: {rel:?} changed both locally and in Cicada | keeping the Cicada version"
        );
      }
      continue;
    }

    match (l, r) {
      (None, Some(r)) => deletes.push(Op::Delete {
        rel,
        id: r.id.clone(),
      }),
      (None, None) => {}
      (Some(l), None) => ops.push(Op::Create {
        rel,
        node: l.clone(),
      }),
      (Some(l), Some(r)) => {
        if l.kind != r.node.kind {
          warn!(
            "{rel:?} changed kind locally (file <-> folder) | this is not supported, keeping the Cicada version"
          );
          continue;
        }
        if l.digest != r.node.digest {
          ops.push(Op::UpdateData {
            rel: rel.clone(),
            id: r.id.clone(),
            data: l.data.clone(),
          });
        }
        if l.perm != r.node.perm {
          ops.push(Op::UpdatePerm {
            rel,
            id: r.id.clone(),
            perm: l.perm,
          });
        }
      }
    }
  }

  // Children before parents
  deletes.reverse();
  ops.extend(deletes);
  ops
}

/// Single file equivalent of [plan]. A locally deleted file is not
/// pushed as a deletion, the target is recreated by apply instead.
fn plan_file(
  base: &RemoteNode,
  local: Option<&Node>,
  remote: &RemoteNode,
) -> Vec<Op> {
  let rel = PathBuf::from(".");
  let Some(local) = local else {
    return Vec::new();
  };
  if local.same(&base.node) {
    return Vec::new();
  }
  if !remote.node.same(&base.node) {
    if !local.same(&remote.node) {
      warn!(
        "Conflict: file changed both locally and in Cicada | keeping the Cicada version"
      );
    }
    return Vec::new();
  }
  let mut ops = Vec::new();
  if local.digest != remote.node.digest {
    ops.push(Op::UpdateData {
      rel: rel.clone(),
      id: remote.id.clone(),
      data: local.data.clone(),
    });
  }
  if local.perm != remote.node.perm {
    ops.push(Op::UpdatePerm {
      rel,
      id: remote.id.clone(),
      perm: local.perm,
    });
  }
  ops
}

fn execute(
  options: &FilesystemMountOptions,
  remote: &RemoteTree,
  ops: Vec<Op>,
) -> anyhow::Result<()> {
  // Inodes of folders created in this pass,
  // so their children can be created under them.
  let mut created = HashMap::<PathBuf, u64>::new();

  for op in ops {
    match op {
      Op::Create { rel, node } => {
        let parent = match rel.parent() {
          Some(parent) if parent.components().count() > 0 => remote
            .nodes
            .get(parent)
            .map(|r| r.inode)
            .or_else(|| created.get(parent).copied())
            .with_context(|| {
              format!(
                "Cannot create {rel:?}, parent folder is unknown"
              )
            })?,
          _ => remote.root_inode,
        };
        let data = match node.kind {
          NodeKind::Folder => None,
          NodeKind::File => {
            Some(String::from_utf8(node.data).with_context(|| {
              format!(
                "Cannot push {rel:?}, contents are not valid UTF-8"
              )
            })?)
          }
        };
        let name = rel
          .file_name()
          .context("Node path has no file name")?
          .to_string_lossy()
          .into_owned();
        info!("Creating {rel:?} in Cicada");
        let entity = crate::api(options.transport)
          .write(CreateNode {
            filesystem: options.filesystem.clone(),
            parent,
            name,
            perm: Some(node.perm as u16),
            kind: node.kind,
            data,
            interpolated: options.interpolated,
            environments: options.environments.clone(),
            ..Default::default()
          })
          .with_context(|| format!("Failed to create {rel:?}"))?;
        created.insert(rel, entity.inode);
      }
      Op::UpdateData { rel, id, data } => {
        let data = String::from_utf8(data).with_context(|| {
          format!("Cannot push {rel:?}, contents are not valid UTF-8")
        })?;
        info!("Updating {rel:?} contents in Cicada");
        crate::api(options.transport)
          .write(UpdateNodeData {
            id,
            data,
            interpolated: options.interpolated,
            environments: options.environments.clone(),
            ..Default::default()
          })
          .with_context(|| format!("Failed to update {rel:?}"))?;
      }
      Op::UpdatePerm { rel, id, perm } => {
        info!("Updating {rel:?} permissions in Cicada");
        crate::api(options.transport)
          .write(UpdateNode {
            id,
            perm: Some(perm as u16),
            ..Default::default()
          })
          .with_context(|| {
            format!("Failed to update {rel:?} permissions")
          })?;
      }
      Op::Delete { rel, id } => {
        info!("Deleting {rel:?} in Cicada");
        crate::api(options.transport)
          .write(DeleteNode {
            id,
            move_children: None,
            interpolated: options.interpolated,
            environments: options.environments.clone(),
          })
          .with_context(|| format!("Failed to delete {rel:?}"))?;
      }
    }
  }

  Ok(())
}

/// Renames local entries whose node moved to a different path in
/// Cicada since the last sync, instead of letting prune/apply delete
/// and recreate them. A rename keeps the kernel inode, so a bind
/// mount of that folder or file into a container stays valid.
///
/// Moves go through temporary names in two phases: first every
/// source is moved out (deepest first, so children leave a folder
/// before the folder itself moves), then each is moved to its
/// destination (shallowest first, so parents exist). This handles
/// nested moves, chains and swaps without special casing.
fn apply_moves(
  mountpoint: &Path,
  base: &HashMap<PathBuf, RemoteNode>,
  remote: &RemoteTree,
) -> anyhow::Result<()> {
  let remote_by_id = remote
    .nodes
    .iter()
    .map(|(rel, node)| (node.id.0.as_str(), (rel, node)))
    .collect::<HashMap<_, _>>();

  let mut moves = Vec::new();
  for (old, b) in base {
    let Some((new, r)) = remote_by_id.get(b.id.0.as_str()) else {
      continue;
    };
    if *new == old || r.node.kind != b.node.kind {
      continue;
    }
    // Only move what is still the entry we synced there.
    let Ok(metadata) = mountpoint.join(old).symlink_metadata() else {
      continue;
    };
    let same_kind = match b.node.kind {
      NodeKind::Folder => metadata.is_dir(),
      NodeKind::File => metadata.is_file(),
    };
    if same_kind {
      moves.push((old.clone(), (*new).clone()));
    }
  }
  if moves.is_empty() {
    return Ok(());
  }

  // Phase 1: deepest sources first, out to temporary names.
  moves.sort_by_key(|(old, _)| {
    std::cmp::Reverse(old.components().count())
  });
  let mut staged = Vec::new();
  for (i, (old, new)) in moves.into_iter().enumerate() {
    let tmp = mountpoint.join(format!("{MOVE_TMP_PREFIX}{i}"));
    let abs_old = mountpoint.join(&old);
    std::fs::rename(&abs_old, &tmp).with_context(|| {
      format!("Failed to move {abs_old:?} to {tmp:?}")
    })?;
    info!("Moving {old:?} to {new:?}");
    staged.push((tmp, new));
  }

  // Phase 2: shallowest destinations first, into place.
  staged.sort_by_key(|(_, new)| new.components().count());
  for (tmp, new) in staged {
    let abs_new = mountpoint.join(&new);
    if let Some(parent) = abs_new.parent() {
      std::fs::create_dir_all(parent).with_context(|| {
        format!("Failed to create directory {parent:?}")
      })?;
    }
    // Whatever sits at the destination is not in the source at this
    // path any more (the moved node is), so it would be pruned.
    if let Ok(metadata) = abs_new.symlink_metadata() {
      if metadata.is_dir() {
        std::fs::remove_dir_all(&abs_new)
      } else {
        std::fs::remove_file(&abs_new)
      }
      .with_context(|| format!("Failed to remove {abs_new:?}"))?;
    }
    std::fs::rename(&tmp, &abs_new).with_context(|| {
      format!("Failed to move {tmp:?} to {abs_new:?}")
    })?;
  }

  Ok(())
}

/// Removes local entries that are not in the desired tree, or whose
/// kind (file vs folder) does not match. Mismatches are recreated by
/// [apply]. With `rw`, editor scratch files are left alone.
fn prune(
  abs_dir: &Path,
  rel_dir: &Path,
  desired: &HashMap<PathBuf, RemoteNode>,
  rw: bool,
) -> anyhow::Result<()> {
  let entries = std::fs::read_dir(abs_dir).with_context(|| {
    format!("Failed to read directory {abs_dir:?}")
  })?;
  for entry in entries {
    let entry = entry.with_context(|| {
      format!("Failed to read entry in {abs_dir:?}")
    })?;
    if (rw && is_scratch(&entry.file_name()))
      || is_base_file(&entry.file_name())
    {
      continue;
    }
    let abs = entry.path();
    let rel = rel_dir.join(entry.file_name());
    // DirEntry::metadata does not follow symlinks, so a symlink never
    // counts as a matching file/folder and gets removed below.
    let metadata = entry.metadata().with_context(|| {
      format!("Failed to read metadata of {abs:?}")
    })?;
    match desired.get(&rel).map(|r| r.node.kind) {
      Some(NodeKind::Folder) if metadata.is_dir() => {
        prune(&abs, &rel, desired, rw)?
      }
      Some(NodeKind::File) if metadata.is_file() => {}
      _ => {
        if metadata.is_dir() {
          std::fs::remove_dir_all(&abs)
        } else {
          std::fs::remove_file(&abs)
        }
        .with_context(|| format!("Failed to remove {abs:?}"))?;
      }
    }
  }
  Ok(())
}

fn apply(
  options: &FilesystemMountOptions,
  desired: &HashMap<PathBuf, RemoteNode>,
  uid: u32,
  gid: u32,
) -> anyhow::Result<()> {
  // Re-assert root dir ownership in case the tmpfs
  // was mounted by an earlier run with other options.
  set_owner_perm(
    &options.local_mountpoint,
    uid,
    gid,
    super::root_mode(options.rw),
  )?;

  let mut paths = desired.keys().collect::<Vec<_>>();
  // Parents before children
  paths.sort_by_key(|path| path.components().count());

  for rel in paths {
    let node = &desired[rel].node;
    let abs = options.local_mountpoint.join(rel);
    let perm = super::mask_rw(node.perm, options.rw);
    match node.kind {
      NodeKind::Folder => {
        if !abs.is_dir() {
          std::fs::create_dir(&abs).with_context(|| {
            format!("Failed to create directory {abs:?}")
          })?;
        }
        set_owner_perm(&abs, uid, gid, perm)?;
      }
      NodeKind::File => {
        // Prune already removed anything at this path which is
        // not a regular file, so an existing entry is one.
        if let Ok(current) = std::fs::read(&abs) {
          if current != node.data {
            // In place, so the inode (and any bind mount of this
            // file into a container) is preserved. Readers may
            // briefly observe a truncated file.
            std::fs::write(&abs, &node.data)
              .with_context(|| format!("Failed to write {abs:?}"))?;
          }
          set_owner_perm(&abs, uid, gid, perm)?;
          continue;
        }
        // New file: write to a temp file and rename into place so
        // readers never observe partial contents. Stray temp
        // files from a crash are cleaned up by the next prune.
        let name = rel
          .file_name()
          .context("Node path has no file name")?
          .to_string_lossy();
        let tmp = abs
          .parent()
          .context("Node path has no parent")?
          .join(format!(".{name}.cicada-sync"));
        write_new_private(&tmp, &node.data)?;
        set_owner_perm(&tmp, uid, gid, perm)?;
        std::fs::rename(&tmp, &abs).with_context(|| {
          format!("Failed to rename {tmp:?} to {abs:?}")
        })?;
      }
    }
  }

  Ok(())
}

/// Single file equivalent of [apply]: writes the target in place
/// when it exists (keeping its inode), creates it atomically otherwise.
fn apply_file(
  options: &FilesystemMountOptions,
  remote: &RemoteNode,
  uid: u32,
  gid: u32,
) -> anyhow::Result<()> {
  let abs = &options.local_mountpoint;
  let perm = super::mask_rw(remote.node.perm, options.rw);
  if let Ok(current) = std::fs::read(abs) {
    if current != remote.node.data {
      std::fs::write(abs, &remote.node.data)
        .with_context(|| format!("Failed to write {abs:?}"))?;
    }
    return set_owner_perm(abs, uid, gid, perm);
  }
  let name = abs
    .file_name()
    .context("File target has no file name")?
    .to_string_lossy();
  let tmp = abs
    .parent()
    .context("File target has no parent")?
    .join(format!(".{name}.cicada-sync"));
  write_new_private(&tmp, &remote.node.data)?;
  set_owner_perm(&tmp, uid, gid, perm)?;
  std::fs::rename(&tmp, abs)
    .with_context(|| format!("Failed to rename {tmp:?} to {abs:?}"))
}

/// Creates `path` fresh with mode 0o600 and writes `data`: a plain
/// `std::fs::write` creates at 0644 & ~umask, leaving secret
/// contents world readable until the final perm is applied. The
/// caller still asserts the exact final owner / perm (0o600 here
/// is itself masked by the umask). A file already at `path` is a
/// stale temp from a crashed run: removed, and the create retried
/// once.
pub(crate) fn write_new_private(
  path: &Path,
  data: &[u8],
) -> anyhow::Result<()> {
  use std::io::Write as _;
  use std::os::unix::fs::OpenOptionsExt as _;
  let create = || {
    std::fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .mode(0o600)
      .open(path)
  };
  let mut file = match create() {
    Ok(file) => file,
    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
      std::fs::remove_file(path).with_context(|| {
        format!("Failed to remove stale temp file {path:?}")
      })?;
      create()
        .with_context(|| format!("Failed to create {path:?}"))?
    }
    Err(e) => {
      return Err(e)
        .with_context(|| format!("Failed to create {path:?}"));
    }
  };
  file
    .write_all(data)
    .with_context(|| format!("Failed to write {path:?}"))
}

/// Sets ownership and permissions, skipping the syscalls when they
/// already match. The idempotence matters beyond efficiency: chown
/// and chmod fire inotify IN_ATTRIB even when nothing changed, and
/// [apply] asserts owner / perm on every node every sync — done
/// unconditionally, every sync would wake the local change watcher
/// ([super::watch]) and re-sync in a loop, forever.
fn set_owner_perm(
  path: &Path,
  uid: u32,
  gid: u32,
  perm: u32,
) -> anyhow::Result<()> {
  let metadata = path.metadata().with_context(|| {
    format!("Failed to read metadata of {path:?}")
  })?;
  if metadata.uid() != uid || metadata.gid() != gid {
    chown(path, Some(uid), Some(gid))
      .with_context(|| format!("Failed to chown {path:?}"))?;
  }
  if metadata.permissions().mode() & 0o7777 != perm {
    std::fs::set_permissions(
      path,
      std::fs::Permissions::from_mode(perm),
    )
    .with_context(|| {
      format!("Failed to set permissions on {path:?}")
    })?;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use cicada_client::entities::filesystem::FilesystemId;

  use super::*;
  use crate::options::MountKind;

  fn file(perm: u32, data: &str) -> Node {
    Node::file(perm, data.as_bytes().to_vec())
  }

  fn folder() -> Node {
    Node::folder(0o755)
  }

  fn remote(node: Node, inode: u64) -> RemoteNode {
    RemoteNode {
      id: NodeId(format!("id-{inode}")),
      inode,
      node,
    }
  }

  fn options(mountpoint: PathBuf) -> FilesystemMountOptions {
    FilesystemMountOptions {
      name: "test".into(),
      filesystem: FilesystemId("test".into()),
      remote_path: None,
      local_mountpoint: mountpoint,
      kind: MountKind::Tmpfs,
      rw: true,
      interpolated: false,
      environments: Vec::new(),
      uid: None,
      gid: None,
      allow: Vec::new(),
      sync_interval: Duration::from_secs(60),
      clear_on_shutdown: true,
      transport: crate::options::Transport::Ws,
    }
  }

  fn temp_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir()
      .join(format!("cicada-tmpfs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
  }

  #[test]
  fn set_owner_perm_is_a_noop_when_already_matching() {
    let root = temp_root("owner-perm");
    let path = root.join("file");
    std::fs::write(&path, "x").unwrap();
    std::fs::set_permissions(
      &path,
      std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let metadata = path.metadata().unwrap();
    let ctime =
      || path.metadata().map(|m| (m.ctime(), m.ctime_nsec()));

    // Matching values must make no syscalls at all: chown / chmod
    // fire inotify IN_ATTRIB even when nothing changes, which
    // would make [apply] (asserting owner / perm on every node
    // every sync) loop the local change watcher forever. The
    // inode ctime proves nothing was touched.
    let before = ctime().unwrap();
    set_owner_perm(&path, metadata.uid(), metadata.gid(), 0o640)
      .unwrap();
    assert_eq!(ctime().unwrap(), before);

    // A differing mode is still applied.
    set_owner_perm(&path, metadata.uid(), metadata.gid(), 0o600)
      .unwrap();
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);

    std::fs::remove_dir_all(&root).unwrap();
  }

  fn ino(path: &Path) -> u64 {
    path.metadata().unwrap().ino()
  }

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
    assert_eq!(cache.get(&item("a", t1)), Some(a.clone()));
    // Any change to the node bumps updated_at: re-read.
    assert_eq!(cache.get(&item("a", t2)), None);
    assert_eq!(cache.get(&item("b", t1)), None);

    // Files gone from the tree are forgotten.
    cache.retain(&HashSet::from(["b".to_string()]));
    assert_eq!(cache.get(&item("a", t1)), None);

    // Same scope keeps the cache, a changed one drops it.
    cache.insert(&item("a", t1), &a);
    cache.enter("test", Scope::Static);
    assert_eq!(cache.get(&item("a", t1)), Some(a.clone()));
    let secrets = |fingerprint: &str| Scope::Interpolated {
      mode: Default::default(),
      fingerprint: fingerprint.into(),
    };
    cache.enter("test", secrets("fp1"));
    assert_eq!(cache.get(&item("a", t1)), None);
    cache.insert(&item("a", t1), &a);
    cache.enter("test", secrets("fp1"));
    assert_eq!(cache.get(&item("a", t1)), Some(a.clone()));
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

  #[test]
  fn prune_and_apply_mirror_source_exactly() {
    let root = temp_root("mirror");

    // Entries not in the source, a folder where a file
    // is expected, a file with stale contents, and an
    // editor scratch file which rw mode must leave alone.
    std::fs::write(root.join("extra.txt"), "extra").unwrap();
    std::fs::create_dir_all(root.join("extra-dir/nested")).unwrap();
    std::fs::create_dir(root.join("file.txt")).unwrap();
    std::fs::write(root.join("stale.txt"), "old").unwrap();
    std::fs::write(root.join(".stale.txt.swp"), "swap").unwrap();
    let stale_ino = ino(&root.join("stale.txt"));

    let desired = HashMap::from([
      (
        PathBuf::from("file.txt"),
        remote(file(0o644, "contents"), 2),
      ),
      (PathBuf::from("stale.txt"), remote(file(0o600, "new"), 3)),
      (PathBuf::from("sub"), remote(folder(), 4)),
      (
        PathBuf::from("sub/nested.txt"),
        remote(file(0o644, "nested"), 5),
      ),
    ]);

    let options = options(root.clone());
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    prune(&root, Path::new(""), &desired, true).unwrap();
    apply(&options, &desired, uid, gid).unwrap();

    assert!(!root.join("extra.txt").exists());
    assert!(!root.join("extra-dir").exists());
    assert!(root.join(".stale.txt.swp").exists());
    assert_eq!(
      std::fs::read(root.join("file.txt")).unwrap(),
      b"contents"
    );
    assert_eq!(
      std::fs::read(root.join("stale.txt")).unwrap(),
      b"new"
    );
    assert_eq!(
      std::fs::read(root.join("sub/nested.txt")).unwrap(),
      b"nested"
    );
    assert_eq!(
      root
        .join("stale.txt")
        .metadata()
        .unwrap()
        .permissions()
        .mode()
        & 0o777,
      0o600
    );
    // Updated in place: same inode as before the sync.
    assert_eq!(ino(&root.join("stale.txt")), stale_ino);

    // A second pass over an in-sync tree changes nothing.
    prune(&root, Path::new(""), &desired, true).unwrap();
    apply(&options, &desired, uid, gid).unwrap();
    assert_eq!(
      std::fs::read(root.join("file.txt")).unwrap(),
      b"contents"
    );

    // Without rw, scratch files are pruned too.
    prune(&root, Path::new(""), &desired, false).unwrap();
    assert!(!root.join(".stale.txt.swp").exists());

    // The local scan sees exactly the synced tree.
    let local = scan_local(&root).unwrap();
    assert_eq!(local.len(), 4);
    assert_eq!(
      local[&PathBuf::from("stale.txt")],
      file(0o600, "new")
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn clear_and_refill_keep_inodes() {
    let root = temp_root("clear");
    let desired = HashMap::from([
      (PathBuf::from("sub"), remote(folder(), 2)),
      (PathBuf::from("sub/a.txt"), remote(file(0o644, "aaa"), 3)),
      (PathBuf::from("b.txt"), remote(file(0o644, "bbb"), 4)),
    ]);
    let options = options(root.clone());
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    apply(&options, &desired, uid, gid).unwrap();
    let sub_ino = ino(&root.join("sub"));
    let a_ino = ino(&root.join("sub/a.txt"));
    let b_ino = ino(&root.join("b.txt"));

    super::super::clear::truncate_files(&root).unwrap();
    assert!(root.join("sub").is_dir());
    assert_eq!(std::fs::read(root.join("sub/a.txt")).unwrap(), b"");
    assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"");

    // Next run: pull only, refills in place.
    prune(&root, Path::new(""), &desired, true).unwrap();
    apply(&options, &desired, uid, gid).unwrap();
    assert_eq!(
      std::fs::read(root.join("sub/a.txt")).unwrap(),
      b"aaa"
    );
    assert_eq!(ino(&root.join("sub")), sub_ino);
    assert_eq!(ino(&root.join("sub/a.txt")), a_ino);
    assert_eq!(ino(&root.join("b.txt")), b_ino);

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn moves_in_cicada_rename_locally_keeping_inodes() {
    let root = temp_root("moves");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let options = options(root.clone());

    // Last sync: dir/ with a child, plus x.txt, y.txt and swap/ pair.
    let base = HashMap::from([
      (PathBuf::from("dir"), remote(folder(), 2)),
      (
        PathBuf::from("dir/child.txt"),
        remote(file(0o644, "child"), 3),
      ),
      (PathBuf::from("x.txt"), remote(file(0o644, "x"), 4)),
      (PathBuf::from("one"), remote(folder(), 5)),
      (PathBuf::from("two"), remote(folder(), 6)),
      (PathBuf::from("stays.txt"), remote(file(0o644, "s"), 7)),
    ]);
    apply(&options, &base, uid, gid).unwrap();
    let dir_ino = ino(&root.join("dir"));
    let child_ino = ino(&root.join("dir/child.txt"));
    let x_ino = ino(&root.join("x.txt"));
    let one_ino = ino(&root.join("one"));
    let two_ino = ino(&root.join("two"));

    // In Cicada since: dir -> renamed/dir (into a new folder),
    // x.txt -> renamed/dir/x.txt, one <-> two swapped.
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("renamed"), remote(folder(), 8)),
        (PathBuf::from("renamed/dir"), remote(folder(), 2)),
        (
          PathBuf::from("renamed/dir/child.txt"),
          remote(file(0o644, "child"), 3),
        ),
        (
          PathBuf::from("renamed/dir/x.txt"),
          remote(file(0o644, "x"), 4),
        ),
        (PathBuf::from("two"), remote(folder(), 5)),
        (PathBuf::from("one"), remote(folder(), 6)),
        (PathBuf::from("stays.txt"), remote(file(0o644, "s"), 7)),
      ]),
    };

    apply_moves(&root, &base, &remote).unwrap();
    prune(&root, Path::new(""), &remote.nodes, true).unwrap();
    apply(&options, &remote.nodes, uid, gid).unwrap();

    assert!(!root.join("dir").exists());
    assert!(!root.join("x.txt").exists());
    assert_eq!(ino(&root.join("renamed/dir")), dir_ino);
    assert_eq!(ino(&root.join("renamed/dir/child.txt")), child_ino);
    assert_eq!(ino(&root.join("renamed/dir/x.txt")), x_ino);
    assert_eq!(ino(&root.join("two")), one_ino);
    assert_eq!(ino(&root.join("one")), two_ino);
    assert_eq!(
      std::fs::read(root.join("renamed/dir/child.txt")).unwrap(),
      b"child"
    );
    assert!(
      std::fs::read_dir(&root)
        .unwrap()
        .all(|e| { !is_move_tmp(&e.unwrap().file_name()) })
    );

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn single_file_target_syncs_in_place_and_pushes_edits() {
    let root = temp_root("file");
    let target = root.join("config.yaml");
    let mut options = options(target.clone());
    options.remote_path = Some(PathBuf::from("config.yaml"));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    // Created atomically, then updated in place.
    let v1 = remote(file(0o600, "a: 1"), 9);
    apply_file(&options, &v1, uid, gid).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"a: 1");
    assert_eq!(
      target.metadata().unwrap().permissions().mode() & 0o777,
      0o600
    );
    let first_ino = ino(&target);
    let v2 = remote(file(0o600, "a: 2"), 9);
    apply_file(&options, &v2, uid, gid).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"a: 2");
    assert_eq!(ino(&target), first_ino);

    // Shutdown clear keeps the inode, refill restores it.
    super::super::clear::truncate_files(&root).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"");
    apply_file(&options, &v2, uid, gid).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"a: 2");
    assert_eq!(ino(&target), first_ino);

    // A local edit against an unchanged remote is pushed.
    std::fs::write(&target, "a: 3").unwrap();
    let local = scan_local_file(&target).unwrap();
    let ops = plan_file(&v2, local.as_ref(), &v2);
    assert!(matches!(
      ops.as_slice(),
      [Op::UpdateData { data, .. }] if data == b"a: 3"
    ));

    // Changed on both sides: Cicada wins, nothing pushed.
    let v3 = remote(file(0o600, "a: remote"), 9);
    assert!(plan_file(&v2, local.as_ref(), &v3).is_empty());

    // No local file: nothing to push (apply recreates it).
    std::fs::remove_file(&target).unwrap();
    assert!(plan_file(&v2, None, &v2).is_empty());

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn persisted_base_lets_next_start_push_interim_edits() {
    let root = temp_root("persist");
    let mut options = options(root.clone());
    options.clear_on_shutdown = false;
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    let tree = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o644, "v1"), 2)),
        (PathBuf::from("d"), remote(folder(), 3)),
        (PathBuf::from("d/b.txt"), remote(file(0o600, "bb"), 4)),
      ]),
    };
    apply(&options, &tree.nodes, uid, gid).unwrap();
    save_base(&options, &Remote::Tree(tree)).unwrap();
    assert!(root.join(".cicada-base").is_file());

    // "Restart": state comes back from disk, without contents.
    let Some(Remote::Tree(base)) = load_base(&options) else {
      panic!("expected a tree base");
    };
    assert_eq!(base.root_inode, 1);
    assert_eq!(base.nodes.len(), 3);
    assert_eq!(base.nodes[&PathBuf::from("a.txt")].id.0, "id-2");
    assert!(
      base.nodes[&PathBuf::from("a.txt")]
        .node
        .same(&file(0o644, "v1"))
    );
    assert!(base.nodes[&PathBuf::from("a.txt")].node.data.is_empty());

    // Edited while periphery was down, Cicada unchanged: pushed.
    std::fs::write(root.join("a.txt"), "edited offline").unwrap();
    let local = scan_local(&root).unwrap();
    assert!(!local.contains_key(&PathBuf::from(".cicada-base")));
    let remote_now = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o644, "v1"), 2)),
        (PathBuf::from("d"), remote(folder(), 3)),
        (PathBuf::from("d/b.txt"), remote(file(0o600, "bb"), 4)),
      ]),
    };
    let ops = plan(&base.nodes, &local, &remote_now);
    assert!(matches!(
      ops.as_slice(),
      [Op::UpdateData { rel, data, .. }]
        if rel == Path::new("a.txt") && data == b"edited offline"
    ));

    // The base file survives prune, and clear removes it first.
    prune(&root, Path::new(""), &remote_now.nodes, false).unwrap();
    assert!(root.join(".cicada-base").is_file());

    // Garbage is ignored rather than trusted.
    std::fs::write(root.join(".cicada-base"), "{not json").unwrap();
    assert!(load_base(&options).is_none());

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn plan_pushes_local_changes_and_lets_remote_win_conflicts() {
    let base = HashMap::from([
      (PathBuf::from("edited.txt"), remote(file(0o644, "base"), 2)),
      (PathBuf::from("chmod.txt"), remote(file(0o644, "same"), 3)),
      (PathBuf::from("deleted.txt"), remote(file(0o644, "gone"), 4)),
      (
        PathBuf::from("conflict.txt"),
        remote(file(0o644, "base"), 5),
      ),
      (
        PathBuf::from("converged.txt"),
        remote(file(0o644, "base"), 6),
      ),
      (
        PathBuf::from("remote-edit.txt"),
        remote(file(0o644, "base"), 7),
      ),
      (PathBuf::from("olddir"), remote(folder(), 8)),
      (
        PathBuf::from("olddir/child.txt"),
        remote(file(0o644, "child"), 9),
      ),
    ]);
    let local = HashMap::from([
      (PathBuf::from("edited.txt"), file(0o644, "local")),
      (PathBuf::from("chmod.txt"), file(0o600, "same")),
      (PathBuf::from("conflict.txt"), file(0o644, "local")),
      (PathBuf::from("converged.txt"), file(0o644, "both")),
      (PathBuf::from("remote-edit.txt"), file(0o644, "base")),
      (PathBuf::from("newdir"), folder()),
      (PathBuf::from("newdir/new.txt"), file(0o644, "new")),
    ]);
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("edited.txt"), remote(file(0o644, "base"), 2)),
        (PathBuf::from("chmod.txt"), remote(file(0o644, "same"), 3)),
        (
          PathBuf::from("deleted.txt"),
          remote(file(0o644, "gone"), 4),
        ),
        (
          PathBuf::from("conflict.txt"),
          remote(file(0o644, "remote"), 5),
        ),
        (
          PathBuf::from("converged.txt"),
          remote(file(0o644, "both"), 6),
        ),
        (
          PathBuf::from("remote-edit.txt"),
          remote(file(0o644, "remote"), 7),
        ),
        (PathBuf::from("olddir"), remote(folder(), 8)),
        (
          PathBuf::from("olddir/child.txt"),
          remote(file(0o644, "child"), 9),
        ),
      ]),
    };

    let ops = plan(&base, &local, &remote);
    let summary = ops
      .iter()
      .map(|op| match op {
        Op::Create { rel, .. } => format!("create {}", rel.display()),
        Op::UpdateData { rel, .. } => {
          format!("update {}", rel.display())
        }
        Op::UpdatePerm { rel, perm, .. } => {
          format!("chmod {} {perm:o}", rel.display())
        }
        Op::Delete { rel, .. } => format!("delete {}", rel.display()),
      })
      .collect::<Vec<_>>();

    assert_eq!(
      summary,
      [
        "chmod chmod.txt 600",
        "update edited.txt",
        "create newdir",
        "create newdir/new.txt",
        // Children before parents
        "delete olddir/child.txt",
        "delete olddir",
        "delete deleted.txt",
      ]
    );
  }

  #[test]
  fn plan_is_empty_when_nothing_changed_locally() {
    let base = HashMap::from([
      (PathBuf::from("a.txt"), remote(file(0o644, "a"), 2)),
      (PathBuf::from("b.txt"), remote(file(0o644, "b"), 3)),
    ]);
    let local = base
      .iter()
      .map(|(rel, r)| (rel.clone(), r.node.clone()))
      .collect();
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o644, "a"), 2)),
        (PathBuf::from("b.txt"), remote(file(0o644, "changed"), 3)),
        (PathBuf::from("c.txt"), remote(file(0o644, "added"), 4)),
      ]),
    };
    assert!(plan(&base, &local, &remote).is_empty());
  }
}
