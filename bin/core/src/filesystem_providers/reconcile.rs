//! The pure diff of a filesystem provider sync: given the
//! filesystem's current nodes and the desired source tree (a git
//! tree, or a remote Cicada filesystem's), decide what to archive,
//! create and update. Pure so the interesting edge cases (kind
//! conflicts, nested removals, perm changes) are unit tested
//! without a database or remote.

use std::collections::{HashMap, HashSet};

use cicada_client::entities::{
  InterpolationMode,
  node::{MAX_NODE_PATH_BYTES, NodeKind, NodeListItem},
};
use mogh_error::anyhow::anyhow;

/// One desired file of the source tree.
#[derive(Debug, Clone)]
pub struct SyncFile {
  /// Slash-joined, relative to the filesystem root.
  pub path: String,
  /// The source version marker stored as the node's `synced_oid`:
  /// the git blob id, or a remote Cicada node version. Equal
  /// markers mean equal content.
  pub oid: String,
  /// The perm the node should carry (null = the node default).
  pub perm: Option<u16>,
  /// The per-node interpolation mode the node should carry. None
  /// leaves it alone (git: per-node modes stay the user's).
  pub interpolation: Option<InterpolationMode>,
  /// Where the content is fetched from: the git blob id, or the
  /// remote node id.
  pub locator: String,
  /// The content size, when the source lists it (Cicada).
  pub size: Option<u64>,
}

/// One existing node, keyed by its slash-joined path.
#[derive(Debug, Clone)]
pub struct ActualNode {
  pub id: cicada_client::entities::node::NodeId,
  pub inode: u64,
  pub kind: NodeKind,
  pub synced_oid: Option<String>,
  pub perm: Option<u16>,
  pub interpolation: InterpolationMode,
}

/// The reconcile plan, applied in order: archives free conflicting
/// names, folders are created shallow-first so parents exist, then
/// files are written.
#[derive(Debug, Default)]
pub struct SyncPlan {
  /// Topmost nodes to archive: files gone from the source, folders no
  /// longer needed, and kind conflicts (a path that changed
  /// between file and folder).
  pub archive: Vec<cicada_client::entities::node::NodeId>,
  /// Folder paths to create, shallow-first.
  pub create_folders: Vec<String>,
  /// Files to create.
  pub create_files: Vec<SyncFile>,
  /// Files whose content (marker) changed.
  pub update_files:
    Vec<(cicada_client::entities::node::NodeId, SyncFile)>,
  /// Files whose content is unchanged, but whose perm or
  /// interpolation mode changed: written without fetching.
  pub update_meta:
    Vec<(cicada_client::entities::node::NodeId, SyncFile)>,
}

impl SyncPlan {
  pub fn is_empty(&self) -> bool {
    self.archive.is_empty()
      && self.create_folders.is_empty()
      && self.create_files.is_empty()
      && self.update_files.is_empty()
      && self.update_meta.is_empty()
  }
}

/// The slash-joined path of every node, walked root-wards through
/// the parent inodes (the root inode 1 has no node). Nodes whose
/// ancestry is broken (or cyclic) are skipped.
pub fn paths_by_node(
  nodes: &[NodeListItem],
) -> HashMap<String, ActualNode> {
  let by_inode: HashMap<u64, &NodeListItem> =
    nodes.iter().map(|node| (node.inode, node)).collect();
  let mut paths = HashMap::new();
  'nodes: for node in nodes {
    let mut segments = vec![node.name.as_str()];
    let mut parent = node.parent;
    // A well-formed tree walk visits at most every node once;
    // exceeding that means a parent cycle.
    let mut depth = 0;
    while parent != 1 {
      depth += 1;
      if depth > nodes.len() {
        continue 'nodes;
      }
      let Some(ancestor) = by_inode.get(&parent) else {
        continue 'nodes;
      };
      segments.push(ancestor.name.as_str());
      parent = ancestor.parent;
    }
    segments.reverse();
    paths.insert(
      segments.join("/"),
      ActualNode {
        id: node.id.clone(),
        inode: node.inode,
        kind: node.kind,
        synced_oid: node.synced_oid.clone(),
        perm: node.perm,
        interpolation: node.interpolation,
      },
    );
  }
  paths
}

/// Every ancestor folder the slash-joined file paths imply, shared
/// by [plan] and the folder sync's scoping (`SyncFilesystemFiles`)
/// so the two never diverge on what a path implies.
pub fn implied_folders<'a>(
  paths: impl IntoIterator<Item = &'a str>,
) -> HashSet<&'a str> {
  let mut folders = HashSet::new();
  for path in paths {
    let mut path = path;
    while let Some(split) = path.rfind('/') {
      path = &path[..split];
      folders.insert(path);
    }
  }
  folders
}

/// Leaves out of `desired` the files whose path is beyond
/// [MAX_NODE_PATH_BYTES] (a device addresses no longer path), as
/// the source walks leave out names Cicada would not store: the
/// sync creates no node there, and goes on without it. A file the
/// filesystem already holds at its path (stored before the limit)
/// stays desired, so it keeps syncing rather than being archived.
/// The folders a file implies are shorter than its path.
pub fn drop_beyond_path_limit(
  actual: &HashMap<String, ActualNode>,
  desired: &mut Vec<SyncFile>,
) {
  desired.retain(|file| {
    file.path.len() <= MAX_NODE_PATH_BYTES
      || actual.contains_key(&file.path)
  });
}

/// Plan the sync. A desired tree naming one path twice is refused:
/// the source changed while it was read (a remote move between two
/// folder listings), and the creates would collide.
pub fn plan(
  actual: &HashMap<String, ActualNode>,
  desired: &[SyncFile],
) -> mogh_error::anyhow::Result<SyncPlan> {
  let mut desired_files: HashMap<&str, &SyncFile> =
    HashMap::with_capacity(desired.len());
  for file in desired {
    if desired_files.insert(file.path.as_str(), file).is_some() {
      return Err(anyhow!(
        "The source lists '{}' twice (it changed while syncing); \
        retrying next sync",
        file.path
      ));
    }
  }
  // Every ancestor folder a desired file implies.
  let desired_folders =
    implied_folders(desired.iter().map(|file| file.path.as_str()));

  let mut plan = SyncPlan::default();

  // Existing nodes that no longer fit: not desired at all, or
  // desired as the other kind. Only the topmost such node is
  // archived (archiving takes the subtree along).
  let mut archived_paths: Vec<&str> = Vec::new();
  let mut ordered: Vec<(&String, &ActualNode)> =
    actual.iter().collect();
  // Shallow-first, so a removed folder is archived before its
  // descendants are considered (which are then skipped).
  ordered.sort_by_key(|(path, _)| {
    (path.matches('/').count(), path.as_str())
  });
  for (path, node) in &ordered {
    let keep = match node.kind {
      NodeKind::File => desired_files.contains_key(path.as_str()),
      NodeKind::Folder => desired_folders.contains(path.as_str()),
    };
    if keep {
      continue;
    }
    if archived_paths.iter().any(|ancestor| {
      path
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
    }) {
      // An ancestor is already being archived.
      continue;
    }
    archived_paths.push(path.as_str());
    plan.archive.push(node.id.clone());
  }

  // Folders to create, shallow-first so parents come first.
  let mut create_folders: Vec<&str> = desired_folders
    .iter()
    .filter(|path| {
      !matches!(
        actual.get(**path),
        Some(node) if matches!(node.kind, NodeKind::Folder)
      )
    })
    .copied()
    .collect();
  create_folders
    .sort_by_key(|path| (path.matches('/').count(), *path));
  plan.create_folders =
    create_folders.into_iter().map(String::from).collect();

  // Files to create or update.
  for file in desired {
    match actual.get(&file.path) {
      Some(node) if matches!(node.kind, NodeKind::File) => {
        let oid_changed =
          node.synced_oid.as_deref() != Some(file.oid.as_str());
        let meta_changed = node.perm != file.perm
          || file
            .interpolation
            .is_some_and(|mode| mode != node.interpolation);
        if oid_changed {
          plan.update_files.push((node.id.clone(), file.clone()));
        } else if meta_changed {
          plan.update_meta.push((node.id.clone(), file.clone()));
        }
      }
      // Absent, or a folder being archived above: create fresh.
      _ => plan.create_files.push(file.clone()),
    }
  }

  Ok(plan)
}

#[cfg(test)]
mod tests {
  use super::*;
  use cicada_client::entities::node::NodeId;

  /// The perm a git source gives an executable file.
  const EXECUTABLE_PERM: u16 = 0o755;

  fn file(path: &str, oid: &str, executable: bool) -> SyncFile {
    SyncFile {
      path: path.to_string(),
      oid: oid.to_string(),
      perm: executable.then_some(EXECUTABLE_PERM),
      interpolation: None,
      locator: oid.to_string(),
      size: None,
    }
  }

  fn node(
    path: &str,
    kind: NodeKind,
    oid: Option<&str>,
    perm: Option<u16>,
  ) -> (String, ActualNode) {
    (
      path.to_string(),
      ActualNode {
        id: NodeId(format!("node_{path}")),
        inode: 0,
        kind,
        synced_oid: oid.map(String::from),
        perm,
        interpolation: InterpolationMode::Inherit,
      },
    )
  }

  /// A file beyond the path limit is not created; one the
  /// filesystem holds already keeps syncing; at the limit is in.
  #[test]
  fn files_beyond_the_path_limit_are_left_out_unless_held() {
    let deep = |len: usize| {
      let name = "a".repeat(len - "d/".len());
      format!("d/{name}")
    };
    let held = deep(MAX_NODE_PATH_BYTES + 10);
    let actual = HashMap::from([
      node("d", NodeKind::Folder, None, None),
      node(&held, NodeKind::File, Some("h"), None),
    ]);
    let mut desired = vec![
      file(&deep(MAX_NODE_PATH_BYTES), "at", false),
      file(&deep(MAX_NODE_PATH_BYTES + 1), "beyond", false),
      file(&held, "h2", false),
    ];
    drop_beyond_path_limit(&actual, &mut desired);
    let oids: Vec<&str> =
      desired.iter().map(|file| file.oid.as_str()).collect();
    assert_eq!(oids, ["at", "h2"]);
    let plan = plan(&actual, &desired).unwrap();
    assert!(plan.archive.is_empty(), "the held file is kept");
    assert_eq!(plan.create_files.len(), 1);
    assert_eq!(plan.create_files[0].oid, "at");
    assert_eq!(plan.update_files.len(), 1);
  }

  #[test]
  fn plans_creates_updates_and_topmost_archives() {
    let actual = HashMap::from([
      node("keep.txt", NodeKind::File, Some("a"), None),
      node("changed.txt", NodeKind::File, Some("old"), None),
      node("gone", NodeKind::Folder, None, None),
      node("gone/inner.txt", NodeKind::File, Some("x"), None),
      node("gone/sub", NodeKind::Folder, None, None),
    ]);
    let desired = vec![
      file("keep.txt", "a", false),
      file("changed.txt", "new", false),
      file("fresh/dir/new.txt", "n", false),
    ];
    let plan = plan(&actual, &desired).unwrap();
    // Only the topmost removed folder is archived.
    assert_eq!(plan.archive.len(), 1);
    assert_eq!(plan.archive[0].0, "node_gone");
    assert_eq!(plan.create_folders, ["fresh", "fresh/dir"]);
    assert_eq!(plan.create_files.len(), 1);
    assert_eq!(plan.create_files[0].path, "fresh/dir/new.txt");
    assert_eq!(plan.update_files.len(), 1);
    assert_eq!(plan.update_files[0].0.0, "node_changed.txt");
  }

  #[test]
  fn kind_conflicts_archive_and_recreate() {
    let actual = HashMap::from([
      // A folder where git now has a file, holding a child.
      node("swap", NodeKind::Folder, None, None),
      node("swap/child.txt", NodeKind::File, Some("c"), None),
      // A file where git now has a folder.
      node("dir", NodeKind::File, Some("d"), None),
    ]);
    let desired = vec![
      file("swap", "s", false),
      file("dir/inner.txt", "i", false),
    ];
    let plan = plan(&actual, &desired).unwrap();
    let mut archived: Vec<_> =
      plan.archive.iter().map(|id| id.0.as_str()).collect();
    archived.sort();
    assert_eq!(archived, ["node_dir", "node_swap"]);
    assert_eq!(plan.create_folders, ["dir"]);
    let mut created: Vec<_> =
      plan.create_files.iter().map(|f| f.path.as_str()).collect();
    created.sort();
    assert_eq!(created, ["dir/inner.txt", "swap"]);
    assert!(plan.update_files.is_empty());
  }

  #[test]
  fn executable_bit_changes_trigger_updates() {
    let actual = HashMap::from([
      node("run.sh", NodeKind::File, Some("r"), None),
      node(
        "was-exec.sh",
        NodeKind::File,
        Some("w"),
        Some(EXECUTABLE_PERM),
      ),
    ]);
    let desired = vec![
      // Same blob, now executable.
      file("run.sh", "r", true),
      // Same blob, no longer executable.
      file("was-exec.sh", "w", false),
    ];
    let plan = plan(&actual, &desired).unwrap();
    // Same content: the perms are written without a refetch.
    assert_eq!(plan.update_meta.len(), 2);
    assert!(plan.update_files.is_empty());
    assert!(plan.archive.is_empty());
    assert!(plan.create_files.is_empty());
  }

  #[test]
  fn perm_and_mode_changes_are_metadata_only() {
    let actual = HashMap::from([
      node("a.conf", NodeKind::File, Some("m"), None),
      node("b.conf", NodeKind::File, Some("m2"), Some(0o644)),
    ]);
    let mut a = file("a.conf", "m", false);
    a.interpolation = Some(InterpolationMode::Disabled);
    let mut b = file("b.conf", "m2", false);
    b.perm = Some(0o600);
    // A mode left unset (git) is never compared.
    let plan = plan(&actual, &[a, b]).unwrap();
    assert_eq!(plan.update_meta.len(), 2);
    assert!(plan.update_files.is_empty());
    let plan = plan_unchanged(&actual);
    assert!(plan.is_empty());
  }

  fn plan_unchanged(
    actual: &HashMap<String, ActualNode>,
  ) -> SyncPlan {
    let a = file("a.conf", "m", false);
    let mut b = file("b.conf", "m2", false);
    b.perm = Some(0o644);
    plan(actual, &[a, b]).unwrap()
  }

  #[test]
  fn duplicate_paths_are_refused() {
    let desired =
      vec![file("a.conf", "m", false), file("a.conf", "n", false)];
    assert!(plan(&HashMap::new(), &desired).is_err());
  }

  #[test]
  fn no_changes_is_a_no_op() {
    let actual = HashMap::from([
      node("dir", NodeKind::Folder, None, None),
      node("dir/a.txt", NodeKind::File, Some("a"), None),
    ]);
    let desired = vec![file("dir/a.txt", "a", false)];
    let plan = plan(&actual, &desired).unwrap();
    assert!(plan.archive.is_empty());
    assert!(plan.create_folders.is_empty());
    assert!(plan.create_files.is_empty());
    assert!(plan.update_files.is_empty());
  }

  #[test]
  fn paths_join_through_parent_inodes() {
    use cicada_client::entities::node::NodeListItem;
    let item =
      |inode: u64, parent: u64, name: &str, kind| NodeListItem {
        checkpoint_retention: None,
        id: NodeId(format!("node_{inode}")),
        encryption_key_name: None,
        filesystem: cicada_client::entities::filesystem::FilesystemId(
          String::new(),
        ),
        inode,
        parent,
        name: name.to_string(),
        perm: None,
        kind,
        checkpointing: Default::default(),
        interpolation:
          cicada_client::entities::InterpolationMode::Inherit,
        encryption_key: None,
        synced_oid: None,
        size: 0,
        archived: None,
        created_at: Default::default(),
        updated_at: Default::default(),
      };
    let nodes = vec![
      item(2, 1, "configs", NodeKind::Folder),
      item(3, 2, "app.env", NodeKind::File),
      item(4, 1, "root.txt", NodeKind::File),
      // Orphan: parent inode missing.
      item(5, 99, "lost.txt", NodeKind::File),
    ];
    let paths = paths_by_node(&nodes);
    assert!(paths.contains_key("configs"));
    assert!(paths.contains_key("configs/app.env"));
    assert!(paths.contains_key("root.txt"));
    assert_eq!(paths.len(), 3);
  }
}
