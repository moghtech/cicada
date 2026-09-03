//! The pure diff of a filesystem provider sync: given the
//! filesystem's current nodes and the desired git tree, decide
//! what to archive, create and update. Pure so the interesting
//! edge cases (kind conflicts, nested removals, perm changes) are
//! unit tested without a database or repository.

use std::collections::{HashMap, HashSet};

use cicada_client::entities::node::{NodeKind, NodeListItem};

use crate::clients::git::GitFile;

/// The perm written for executable blobs. Non-executables use the
/// node default (perm null -> 0644).
pub const EXECUTABLE_PERM: u16 = 0o755;

/// One existing node, keyed by its slash-joined path.
#[derive(Debug, Clone)]
pub struct ActualNode {
  pub id: cicada_client::entities::node::NodeId,
  pub inode: u64,
  pub kind: NodeKind,
  pub synced_oid: Option<String>,
  pub perm: Option<u16>,
}

/// The reconcile plan, applied in order: archives free conflicting
/// names, folders are created shallow-first so parents exist, then
/// files are written.
#[derive(Debug, Default)]
pub struct SyncPlan {
  /// Topmost nodes to archive: files gone from git, folders no
  /// longer needed, and kind conflicts (a path that changed
  /// between file and folder).
  pub archive: Vec<cicada_client::entities::node::NodeId>,
  /// Folder paths to create, shallow-first.
  pub create_folders: Vec<String>,
  /// Files to create.
  pub create_files: Vec<GitFile>,
  /// Files whose blob (or executable bit) changed.
  pub update_files:
    Vec<(cicada_client::entities::node::NodeId, GitFile)>,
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
      },
    );
  }
  paths
}

/// The perm a synced file should carry.
pub fn desired_perm(file: &GitFile) -> Option<u16> {
  file.executable.then_some(EXECUTABLE_PERM)
}

pub fn plan(
  actual: &HashMap<String, ActualNode>,
  desired: &[GitFile],
) -> SyncPlan {
  let desired_files: HashMap<&str, &GitFile> = desired
    .iter()
    .map(|file| (file.path.as_str(), file))
    .collect();
  // Every ancestor folder a desired file implies.
  let mut desired_folders: HashSet<&str> = HashSet::new();
  for file in desired {
    let mut path = file.path.as_str();
    while let Some(split) = path.rfind('/') {
      path = &path[..split];
      desired_folders.insert(path);
    }
  }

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
        let perm_changed = node.perm != desired_perm(file);
        if oid_changed || perm_changed {
          plan.update_files.push((node.id.clone(), file.clone()));
        }
      }
      // Absent, or a folder being archived above: create fresh.
      _ => plan.create_files.push(file.clone()),
    }
  }

  plan
}

#[cfg(test)]
mod tests {
  use super::*;
  use cicada_client::entities::node::NodeId;

  fn file(path: &str, oid: &str, executable: bool) -> GitFile {
    GitFile {
      path: path.to_string(),
      oid: oid.to_string(),
      executable,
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
      },
    )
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
    let plan = plan(&actual, &desired);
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
    let plan = plan(&actual, &desired);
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
    let plan = plan(&actual, &desired);
    assert_eq!(plan.update_files.len(), 2);
    assert!(plan.archive.is_empty());
    assert!(plan.create_files.is_empty());
  }

  #[test]
  fn no_changes_is_a_no_op() {
    let actual = HashMap::from([
      node("dir", NodeKind::Folder, None, None),
      node("dir/a.txt", NodeKind::File, Some("a"), None),
    ]);
    let desired = vec![file("dir/a.txt", "a", false)];
    let plan = plan(&actual, &desired);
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
        id: NodeId(format!("node_{inode}")),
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
