//! Persistence of the sync base across restarts (`clear=false`
//! mounts): the tree as of the last sync, with node ids, so local
//! edits made while periphery was down can still be pushed.
//!
//! The file lives inside the mount tree, which the mount user owns:
//! it is data from an untrusted source and is validated on load
//! like anything else read from the mount. Any problem just means
//! the first sync is pull only, as without persistence.

use std::{
  collections::HashMap,
  ffi::{OsStr, OsString},
  io::{Read as _, Write as _},
  path::{Component, Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::entities::node::{NodeId, NodeKind};

use super::{BASE_FILE_SUFFIX, Node, Remote, RemoteNode, RemoteTree};
use crate::filesystem::{
  NAME_MAX,
  safe::{Dir, hidden_name, is_symlink_error},
};

/// Appended to the base file's name for the temp file it is
/// written to before the rename into place (see [save_base]).
const BASE_TMP_SUFFIX: &str = ".tmp";

/// The most of a base file [load_base] reads. A base holds about
/// 200 bytes per node, so this covers hundreds of thousands, far
/// more than a mount syncs. The file sits in the mount user's
/// directory: anything larger is theirs, and not read at all.
const MAX_BASE_BYTES: u64 = 64 << 20;

/// The name the base snapshot is persisted under, in the directory
/// it is kept in: inside the mount for a directory target
/// (`<mount>/.cicada-base`), next to the file for a single file
/// target named `file` (`<parent>/.<file>.cicada-base`, shortened
/// for a long name so it and its temp file still fit NAME_MAX, see
/// [hidden_name]).
pub fn base_file_name(file: Option<&OsStr>) -> OsString {
  match file {
    None => OsString::from(BASE_FILE_SUFFIX),
    Some(file) => hidden_name(
      file,
      BASE_FILE_SUFFIX,
      NAME_MAX - BASE_TMP_SUFFIX.len(),
    ),
  }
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

/// Tells if the sync state `name` is in `dir`. The sync state is a
/// regular file of the user of Periphery, as a previous start wrote
/// it ([save_base]). With this file, a target that is not in the
/// mount root is the target of its mount. The record of ownership has
/// the same effect ([crate::filesystem::owned]).
///
/// A file of a different user is not the sync state. In a directory
/// that a different user can write, that user then cannot make the
/// directory the directory of a mount. A symbolic link is not the
/// sync state.
pub(crate) fn has_base(dir: &Dir, name: &OsStr) -> bool {
  use std::os::unix::fs::MetadataExt as _;
  let Ok(file) = dir.open_file(Path::new(name), libc::O_RDONLY, 0)
  else {
    return false;
  };
  // SAFETY: geteuid has no conditions, and it gives no error.
  let periphery = unsafe { libc::geteuid() };
  file
    .metadata()
    .is_ok_and(|file| file.is_file() && file.uid() == periphery)
}

/// Persists `base` as `name` in `dir` (see [base_file_name]): the
/// directory a sync pass reached the target through, never a path
/// resolved again.
pub(super) fn save_base(
  dir: &Dir,
  name: &OsStr,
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
  // The root of an ro mount is read-only: lifted for the write by
  // an unprivileged periphery (see WriteHold), put back below.
  let hold = dir.hold_writable().with_context(|| {
    format!("Failed to make the directory of {name:?} writable")
  })?;
  // Append to the full name (with_extension would turn a file
  // target's `.config.yaml.cicada-base` into `.config.yaml.tmp`) so
  // [super::is_base_file] covers the temp file too: it must neither
  // be pushed after a crash between write and rename, nor wake the
  // local change watcher after every sync.
  let mut tmp = OsString::from(name);
  tmp.push(BASE_TMP_SUFFIX);
  // Private from creation (never 0644 in between), and never
  // through a symlink the mount user may have planted at the name.
  let mut file = match dir.create_new(&tmp, 0o600) {
    Ok(file) => file,
    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
      dir.unlink(&tmp).with_context(|| {
        format!("Failed to remove stale sync state temp {tmp:?}")
      })?;
      dir
        .create_new(&tmp, 0o600)
        .with_context(|| format!("Failed to create {tmp:?}"))?
    }
    Err(e) => {
      return Err(e)
        .with_context(|| format!("Failed to create {tmp:?}"));
    }
  };
  file
    .write_all(&serde_json::to_vec(&persisted)?)
    .with_context(|| format!("Failed to write {tmp:?}"))?;
  dir.rename(&tmp, dir, name).with_context(|| {
    format!("Failed to rename {tmp:?} to {name:?}")
  })?;
  hold.release().with_context(|| {
    format!(
      "Failed to put back the mode of the directory of {name:?}"
    )
  })
}

/// Loads the base persisted as `name` in `dir` (see [save_base]),
/// if there is a valid one, for the filesystem mount `mount`. Any
/// problem just means the first sync is pull only, as without
/// persistence.
pub(super) fn load_base(
  dir: &Dir,
  name: &OsStr,
  mount: &str,
) -> Option<Remote> {
  let bytes = match read_base(dir, name) {
    Ok(Some(bytes)) => bytes,
    Ok(None) => return None,
    Err(e) => {
      warn!(
        "[TMPFS] Failed to read sync state {name:?} of {mount} | {e:#}"
      );
      return None;
    }
  };
  let persisted: PersistedBase = match serde_json::from_slice(&bytes)
  {
    Ok(persisted) => persisted,
    Err(e) => {
      warn!(
        "[TMPFS] Ignoring invalid sync state {name:?} of {mount} | {e}"
      );
      return None;
    }
  };
  if persisted.version != PERSISTED_BASE_VERSION {
    warn!(
      "[TMPFS] Ignoring sync state {name:?} of {mount} with unknown version {}",
      persisted.version
    );
    return None;
  }
  let mut nodes = Vec::with_capacity(persisted.nodes.len());
  for p in persisted.nodes {
    match from_persisted(p, persisted.kind == PersistedKind::Tree) {
      Ok(node) => nodes.push(node),
      Err(e) => {
        warn!(
          "[TMPFS] Ignoring sync state {name:?} of {mount} | {e}"
        );
        return None;
      }
    }
  }
  info!("[TMPFS] Restored sync state for {mount} from {name:?}");
  match persisted.kind {
    PersistedKind::Tree => Some(Remote::Tree(RemoteTree {
      root_inode: persisted.root_inode,
      nodes: nodes.into_iter().collect::<HashMap<_, _>>(),
    })),
    PersistedKind::File => {
      nodes.into_iter().next().map(|(_, node)| Remote::File(node))
    }
  }
}

/// The base file's bytes, read without following a symlink at its
/// name (the mount user owns the directory and could plant one).
/// `None` when there is no base file.
fn read_base(
  dir: &Dir,
  name: &OsStr,
) -> anyhow::Result<Option<Vec<u8>>> {
  let file = match dir.open_file(Path::new(name), libc::O_RDONLY, 0) {
    Ok(file) => file,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Ok(None);
    }
    Err(e) if is_symlink_error(&e) => {
      return Err(anyhow::anyhow!(
        "sync state is a symlink, ignoring"
      ));
    }
    Err(e) => return Err(e.into()),
  };
  let metadata = file.metadata()?;
  if !metadata.is_file() {
    return Err(anyhow::anyhow!(
      "sync state is not a regular file, ignoring"
    ));
  }
  let too_large = || {
    anyhow::anyhow!(
      "sync state is larger than {MAX_BASE_BYTES} bytes, ignoring"
    )
  };
  if metadata.len() > MAX_BASE_BYTES {
    return Err(too_large());
  }
  let mut bytes = Vec::with_capacity(metadata.len() as usize);
  file.take(MAX_BASE_BYTES + 1).read_to_end(&mut bytes)?;
  if bytes.len() as u64 > MAX_BASE_BYTES {
    return Err(too_large());
  }
  Ok(Some(bytes))
}

/// Validates one persisted entry. The path decides what gets
/// renamed, pruned and written below the mountpoint, so it must be
/// a plain relative path: a `..` (or absolute) entry would let a
/// tampered base file move or overwrite entries outside the mount
/// (a sibling mount on the same tmpfs, say).
fn from_persisted(
  p: PersistedNode,
  tree: bool,
) -> anyhow::Result<(PathBuf, RemoteNode)> {
  let plain = p
    .rel
    .components()
    .all(|component| matches!(component, Component::Normal(_)));
  if !plain || (tree && p.rel.as_os_str().is_empty()) {
    return Err(anyhow::anyhow!("invalid node path {:?}", p.rel));
  }
  if p.id.is_empty() || p.inode == 0 {
    return Err(anyhow::anyhow!(
      "invalid node id / inode for {:?}",
      p.rel
    ));
  }
  let digest = unhex(&p.digest)
    .with_context(|| format!("invalid digest for {:?}", p.rel))?;
  Ok((
    p.rel,
    RemoteNode {
      id: NodeId(p.id),
      inode: p.inode,
      node: Node {
        kind: p.kind,
        perm: p.perm,
        data: Default::default(),
        digest,
        size: 0,
        unread: None,
      },
      unfetched: false,
    },
  ))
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

#[cfg(test)]
mod tests {
  use std::os::unix::fs::MetadataExt as _;

  use super::{
    super::{
      apply::{apply, prune},
      plan::{Op, plan, scan_local},
      test_support::{LIMIT, file, folder, remote, temp_root},
    },
    *,
  };

  /// The sync state of a directory target `dir`, as a pass keeps it.
  fn save(dir: &Dir, base: &Remote) {
    save_base(dir, &base_file_name(None), base).unwrap();
  }

  fn load(dir: &Dir) -> Option<Remote> {
    load_base(dir, &base_file_name(None), "test")
  }

  #[test]
  fn persisted_base_lets_next_start_push_interim_edits() {
    let root = temp_root("persist");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let dir = Dir::open(&root).unwrap();

    let tree = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([
        (PathBuf::from("a.txt"), remote(file(0o644, "v1"), 2)),
        (PathBuf::from("d"), remote(folder(), 3)),
        (PathBuf::from("d/b.txt"), remote(file(0o600, "bb"), 4)),
      ]),
    };
    apply(&dir, &tree.nodes, uid, gid, true, None).unwrap();
    save(&dir, &Remote::Tree(tree));
    assert!(root.join(".cicada-base").is_file());
    assert_eq!(
      root.join(".cicada-base").metadata().unwrap().mode() & 0o777,
      0o600
    );

    // "Restart": state comes back from disk, without contents.
    let Some(Remote::Tree(base)) = load(&dir) else {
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
    let local = scan_local(&dir, LIMIT).unwrap();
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
      [Op::UpdateData { rel, digest, .. }]
        if rel == Path::new("a.txt")
          && *digest == super::super::digest(b"edited offline")
    ));

    // The base file survives an rw prune (only rw mounts keep
    // one), and clear removes it first.
    prune(&dir, Path::new(""), &remote_now.nodes, true, None)
      .unwrap();
    assert!(root.join(".cicada-base").is_file());

    // An ro mount keeps no base of its own, so one left behind by
    // an earlier rw configuration is pruned away like any other
    // entry that is not in the source.
    prune(&dir, Path::new(""), &remote_now.nodes, false, None)
      .unwrap();
    assert!(!root.join(".cicada-base").exists());
    save(&dir, &Remote::Tree(remote_now));

    // Garbage is ignored rather than trusted.
    std::fs::write(root.join(".cicada-base"), "{not json").unwrap();
    assert!(load(&dir).is_none());

    // So is a well formed base whose paths point outside the
    // mount: it could move / overwrite a sibling mount's files.
    let mut escaping = PersistedBase {
      version: PERSISTED_BASE_VERSION,
      kind: PersistedKind::Tree,
      root_inode: 1,
      nodes: vec![PersistedNode {
        rel: PathBuf::from("../other/secret.yaml"),
        id: "id-9".into(),
        inode: 9,
        kind: NodeKind::File,
        perm: 0o644,
        digest: hex(&[0; 32]),
      }],
    };
    let write = |base: &PersistedBase| {
      std::fs::write(
        root.join(".cicada-base"),
        serde_json::to_vec(base).unwrap(),
      )
      .unwrap()
    };
    write(&escaping);
    assert!(load(&dir).is_none());
    escaping.nodes[0].rel = PathBuf::from("/etc/shadow");
    write(&escaping);
    assert!(load(&dir).is_none());
    escaping.nodes[0].rel = PathBuf::from("fine.yaml");
    write(&escaping);
    assert!(load(&dir).is_some());

    // A symlink planted at the base name is not read through.
    std::fs::remove_file(root.join(".cicada-base")).unwrap();
    std::fs::write(root.join("elsewhere"), "{}").unwrap();
    std::os::unix::fs::symlink(
      root.join("elsewhere"),
      root.join(".cicada-base"),
    )
    .unwrap();
    assert!(load(&dir).is_none());
    // And saving replaces the link rather than following it.
    save(
      &dir,
      &Remote::Tree(RemoteTree {
        root_inode: 1,
        nodes: HashMap::new(),
      }),
    );
    assert!(
      root
        .join(".cicada-base")
        .symlink_metadata()
        .unwrap()
        .is_file()
    );
    assert_eq!(std::fs::read(root.join("elsewhere")).unwrap(), b"{}");

    // Nor does a FIFO planted there hang the start.
    std::fs::remove_file(root.join(".cicada-base")).unwrap();
    let fifo = std::ffi::CString::new(
      root
        .join(".cicada-base")
        .into_os_string()
        .into_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(load(&dir).is_none());

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn long_file_targets_persist_their_base() {
    let root = temp_root("persist-long");
    let dir = Dir::open(&root).unwrap();
    // A single file target named up to NAME_MAX: its base file and
    // the base's temp file are decorated names of it, which must
    // still fit.
    let target = OsString::from("t".repeat(NAME_MAX));
    let name = base_file_name(Some(&target));
    assert!(name.len() + BASE_TMP_SUFFIX.len() <= NAME_MAX);
    assert!(super::super::is_base_file(&name));

    save_base(
      &dir,
      &name,
      &Remote::File(remote(file(0o644, "v1"), 2)),
    )
    .unwrap();
    assert!(root.join(&name).is_file());
    let Some(Remote::File(base)) = load_base(&dir, &name, "test")
    else {
      panic!("expected a file base");
    };
    assert_eq!(base.id.0, "id-2");
    assert!(base.node.same(&file(0o644, "v1")));

    // A name with room keeps the plain decoration, and a directory
    // target keeps it inside.
    assert_eq!(
      base_file_name(Some(OsStr::new("config.yaml"))),
      ".config.yaml.cicada-base"
    );
    assert_eq!(base_file_name(None), ".cicada-base");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The base file sits in the mount user's directory, so its size
  /// is theirs to choose: one larger than any base is ignored
  /// unread (the first sync is then pull only), however large.
  #[test]
  fn a_huge_base_file_is_never_read() {
    let root = temp_root("persist-huge");
    let dir = Dir::open(&root).unwrap();
    std::fs::File::create(root.join(".cicada-base"))
      .unwrap()
      .set_len(1 << 40)
      .unwrap();
    assert!(load(&dir).is_none());
    let err = read_base(&dir, &base_file_name(None)).unwrap_err();
    assert!(err.to_string().contains("larger than"), "{err}");
    std::fs::remove_dir_all(&root).unwrap();
  }
}
