use super::*;

pub(super) async fn nodes_suite()
-> cicada_client::entities::filesystem::FilesystemRecord {
  let fs = filesystem("main").await;
  let fs2 = filesystem("other").await;

  // Inode allocation starts at 2 under the root inode 1
  let folder =
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("folder"),
      kind: NodeKind::Folder,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  assert_eq!(folder.inode, 2);

  let file = query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("file.txt"),
    kind: NodeKind::File,
    perm: Some(0o644),
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  assert_eq!(file.inode, 3);
  assert_eq!(file.parent, folder.inode);

  // Duplicate name under the same parent is rejected
  let duplicate =
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: folder.inode,
      name: String::from("file.txt"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .expect_err("duplicate (filesystem, parent, name) should fail");
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(duplicate).status,
    mogh_error::StatusCode::CONFLICT
  );

  // Path walk
  let by_path = query::node::find_node_with_path(
    cicada_client::api::read::FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/folder/file.txt"),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(by_path.id.0, file.id.0);

  // Children listing: folders before files, then by name
  let sub = query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("a-sub"),
    kind: NodeKind::Folder,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let children = query::node::list_child_nodes(
    fs.id.clone(),
    folder.inode,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    children.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
    vec!["a-sub", "file.txt"],
  );

  // Sorts keep the folders-before-files grouping: a name
  // descending sort still lists the a-sub folder first.
  use cicada_client::entities::node::NodeSortBy;
  let name_desc = query::node::list_child_nodes(
    fs.id.clone(),
    folder.inode,
    &[],
    Page::ALL,
    Sort::api(NodeSortBy::Name, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(
    name_desc
      .iter()
      .map(|n| n.name.as_str())
      .collect::<Vec<_>>(),
    vec!["a-sub", "file.txt"],
  );
  // Except an explicit Kind sort, which controls the grouping:
  // ascending puts files first.
  let files_first = query::node::list_child_nodes(
    fs.id.clone(),
    folder.inode,
    &[],
    Page::ALL,
    Sort::api(NodeSortBy::Kind, Some(false)),
  )
  .await
  .unwrap();
  assert_eq!(
    files_first
      .iter()
      .map(|n| n.name.as_str())
      .collect::<Vec<_>>(),
    vec!["file.txt", "a-sub"],
  );

  // Cross-filesystem move re-homes the whole subtree with new inodes
  let moved = query::node::move_node(
    &folder.id,
    &fs.id,
    &fs2.id,
    query::node::ROOT_INODE,
  )
  .await
  .unwrap();
  assert_eq!(moved.filesystem.0, fs2.id.0);
  assert_eq!(moved.parent, 1);
  // The move UPDATE sets no updated_at itself; the database
  // trigger must bump it (periphery surfaces it as mtime).
  assert!(moved.updated_at > folder.updated_at);
  let remaining: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM nodes WHERE filesystem = $1",
  )
  .bind(crate::db::sql::id_uuid(&fs.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(remaining, 0, "all nodes moved out of source fs");
  let moved_children = query::node::list_child_nodes(
    fs2.id.clone(),
    moved.inode,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(moved_children.len(), 2);
  for child in &moved_children {
    assert_eq!(child.parent, moved.inode);
  }
  // The moved sub-folder keeps its own child linkage intact
  let moved_sub =
    moved_children.iter().find(|c| c.name == "a-sub").unwrap();
  assert!(matches!(moved_sub.kind, NodeKind::Folder));
  let moved_file = moved_children
    .iter()
    .find(|c| c.name == "file.txt")
    .unwrap();

  // Move validation: a folder cannot move into its own subtree
  // (would detach it from the root as an unreachable cycle).
  let err = query::node::move_node(
    &moved.id,
    &fs2.id,
    &fs2.id,
    moved_sub.inode,
  )
  .await
  .unwrap_err();
  assert!(format!("{err:?}").contains("own subtree"), "{err:?}");

  // The destination must be a folder...
  let err = query::node::move_node(
    &moved_sub.id,
    &fs2.id,
    &fs2.id,
    moved_file.inode,
  )
  .await
  .unwrap_err();
  assert!(format!("{err:?}").contains("not a folder"), "{err:?}");

  // ...and must exist.
  let err =
    query::node::move_node(&moved_sub.id, &fs2.id, &fs2.id, 999_999)
      .await
      .unwrap_err();
  assert!(format!("{err:?}").contains("not found"), "{err:?}");

  // Passing the node's own filesystem is normalized to a simple
  // reparent: the subtree keeps its inodes.
  let refiled = query::node::move_node(
    &moved_file.id,
    &fs2.id,
    &fs2.id,
    moved_sub.inode,
  )
  .await
  .unwrap();
  assert_eq!(refiled.inode, moved_file.inode, "inode preserved");
  assert_eq!(refiled.parent, moved_sub.inode);

  // A first recursive delete archives the subtree (rows stay,
  // hidden from listings)
  let archived = query::node::delete_node(
    NodeId(moved.id.0.clone()),
    &moved.filesystem,
    None,
  )
  .await
  .unwrap();
  assert_eq!(archived.len(), 3);
  assert!(archived.iter().all(|n| n.archived.is_some()));
  assert_eq!(
    query::node::list_child_nodes(
      fs2.id.clone(),
      1,
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
    0,
  );
  // Only the root of the archived subtree shows in the archive
  let roots = query::node::list_archived_nodes(
    None,
    Vec::new(),
    &[],
    Page::ALL,
  )
  .await
  .unwrap();
  assert_eq!(roots.len(), 1);
  assert_eq!(roots[0].node.id.0, moved.id.0);
  // The root reports what restores / deletes along with it
  assert_eq!(roots[0].folders, 1);
  assert_eq!(roots[0].files, 1);
  // A second delete removes the subtree for real, with no orphans
  let deleted = query::node::delete_node(
    NodeId(moved.id.0.clone()),
    &moved.filesystem,
    None,
  )
  .await
  .unwrap();
  assert_eq!(deleted.len(), 3);
  let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nodes")
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(left, 0, "no orphan nodes left");
  assert!(
    query::node::list_archived_nodes(
      None,
      Vec::new(),
      &[],
      Page::ALL
    )
    .await
    .unwrap()
    .is_empty()
  );
  let _ = sub;

  fs
}

pub(super) async fn inode_allocation_suite() {
  use cicada_client::entities::node::NodeKind;

  let fs = filesystem("inode-fs").await;

  let created = futures_util::future::join_all((0..24).map(|i| {
    let filesystem = fs.id.clone();
    async move {
      query::node::create_node(query::node::CreateNodeQuery {
        checkpoint_retention: None,
        filesystem,
        parent: 1,
        name: format!("inode-{i}"),
        kind: NodeKind::File,
        perm: None,
        checkpointing: None,
        interpolation: None,
      })
      .await
      .unwrap()
    }
  }))
  .await;
  let inodes = created
    .iter()
    .map(|node| node.inode)
    .collect::<std::collections::HashSet<_>>();
  assert_eq!(inodes.len(), 24, "all inodes distinct");
  assert!(inodes.iter().all(|inode| *inode >= 2));

  // Purge (archive + delete) the highest inode: it stays allocated.
  let highest = created.iter().max_by_key(|node| node.inode).unwrap();
  query::node::delete_node(
    highest.id.clone(),
    &highest.filesystem,
    None,
  )
  .await
  .unwrap();
  query::node::delete_node(
    highest.id.clone(),
    &highest.filesystem,
    None,
  )
  .await
  .unwrap();
  let next = query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("inode-after-purge"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  assert!(
    next.inode > highest.inode,
    "purged inode must not be reused"
  );

  // Purge the filesystem so later suites see an unchanged db.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

/// The node write resolvers. CopyNode: a folder copies recursively
/// (nested folders, file data re-encrypted for the new rows) into
/// the same parent under the new name, a file copies under another
/// parent, the source is untouched, and the usual refusals apply
/// (ungranted client, unknown source, a name the parent already
/// holds). Then the guards every node write shares: the name rule,
/// data writes being for files only, destinations that must be an
/// active filesystem, and response settings validated before
/// anything is written.
pub(super) async fn node_writes_suite() {
  use axum::http::StatusCode;
  use cicada_client::api::write::{
    CopyNode, CreateFilesystem, CreateNode, DeleteNode, MoveNode,
    UpdateFilesystem, UpdateNode, UpdateNodeData,
    UpdateNodeDataBytes,
  };
  use cicada_client::entities::{
    CheckpointingMode, filesystem::FilesystemId,
  };
  use mogh_resolver::Resolve as _;

  use crate::{
    db::sql::new_id,
    encryption::{Interpolation, decrypt_node, encrypt_data},
  };

  let admin_client =
    user_client("copy-admin", true, Vec::new()).await;
  let admin = write_args(admin_client.clone());
  let user =
    write_args(user_client("copy-user", false, Vec::new()).await);
  let key = seeded_memory_key("copy-key", 61).await;
  let fs = keyed_filesystem("copy-fs", &key.id).await;
  let docs = node(&fs.id, 1, "docs", NodeKind::Folder).await;
  let a = node(&fs.id, docs.inode, "a.txt", NodeKind::File).await;
  let sub = node(&fs.id, docs.inode, "sub", NodeKind::Folder).await;
  let b = node(&fs.id, sub.inode, "b.txt", NodeKind::File).await;
  for (file, value) in [(&a, "hello"), (&b, "nested")] {
    let data = encrypt_data(&key.id.0, value.as_bytes(), &file.id.0)
      .await
      .unwrap();
    query::node::update_node_data_on(
      crate::db::pool(),
      file.id.clone(),
      key.id.clone(),
      data,
      value.len() as u64,
    )
    .await
    .unwrap();
  }

  // The decrypted (name, kind, data) of a folder's children.
  async fn children(
    fs: &cicada_client::entities::filesystem::FilesystemId,
    parent: u64,
  ) -> Vec<(String, NodeKind, Option<String>, u64)> {
    let mut out = Vec::new();
    for child in query::node::list_child_nodes(
      fs.clone(),
      parent,
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    {
      let record = query::node::get_node(&child.id.0).await.unwrap();
      let entity = decrypt_node(record, &Interpolation::Disabled)
        .await
        .unwrap();
      out.push((entity.name, entity.kind, entity.data, entity.inode));
    }
    out.sort_by(|x, y| x.0.cmp(&y.0));
    out
  }

  // Folder copy: same parent, new name, whole subtree.
  let copy = CopyNode {
    id: docs.id.clone(),
    name: String::from("docs-copy"),
    parent: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_ne!(copy.id.0, docs.id.0);
  assert_eq!(copy.name, "docs-copy");
  assert_eq!(copy.kind, NodeKind::Folder);
  assert_eq!(copy.parent, 1);
  assert_eq!(copy.filesystem.0, fs.id.0);
  let top = children(&fs.id, copy.inode).await;
  assert_eq!(top.len(), 2);
  assert_eq!(
    (top[0].0.as_str(), top[0].1, top[0].2.as_deref()),
    ("a.txt", NodeKind::File, Some("hello"))
  );
  assert_eq!(
    (top[1].0.as_str(), top[1].1),
    ("sub", NodeKind::Folder)
  );
  let nested = children(&fs.id, top[1].3).await;
  assert_eq!(
    nested
      .iter()
      .map(|(n, _, d, _)| (n.as_str(), d.as_deref()))
      .collect::<Vec<_>>(),
    [("b.txt", Some("nested"))]
  );
  // The copies are new rows: the source tree is unchanged.
  let source = children(&fs.id, docs.inode).await;
  assert_eq!(source.len(), 2);
  assert_eq!(source[0].2.as_deref(), Some("hello"));
  assert_eq!(
    children(&fs.id, 1)
      .await
      .iter()
      .map(|(n, ..)| n.as_str())
      .collect::<Vec<_>>(),
    ["docs", "docs-copy"]
  );

  // File copy under another parent, decrypting in the response.
  let copy = CopyNode {
    id: a.id.clone(),
    name: String::from("a2.txt"),
    parent: Some(sub.inode),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(copy.parent, sub.inode);
  assert_eq!(copy.kind, NodeKind::File);
  assert_eq!(copy.data.as_deref(), Some("hello"));
  assert_eq!(
    children(&fs.id, sub.inode)
      .await
      .iter()
      .map(|(n, ..)| n.as_str())
      .collect::<Vec<_>>(),
    ["a2.txt", "b.txt"]
  );

  // Refusals: no grant, unknown source, taken name.
  let err = CopyNode {
    id: a.id.clone(),
    name: String::from("a3.txt"),
    parent: None,
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = CopyNode {
    id: NodeId::from_u128(new_id().as_u128()),
    name: String::from("a3.txt"),
    parent: None,
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let err = CopyNode {
    id: docs.id.clone(),
    name: String::from("docs-copy"),
    parent: None,
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );

  // ==== names ====

  // A filesystem mounts at `<mount_root>/<name>` and a node is a
  // path component below it: a name that could not be one is
  // refused (trimmed first, so surrounding whitespace is only
  // normalized away).
  let bad_names = ["", "   ", ".", "..", "a/b", "x\0y"];
  for name in bad_names {
    let err =
      filesystem_body(name).resolve(&admin).await.unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "CreateFilesystem {name:?}"
    );
    let err = UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs.id.clone(),
      name: Some(String::from(name)),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "UpdateFilesystem {name:?}"
    );
    let err = CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from(name),
      kind: NodeKind::Folder,
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "CreateNode {name:?}"
    );
    let err = UpdateNode {
      id: a.id.clone(),
      name: Some(String::from(name)),
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "UpdateNode {name:?}"
    );
    let err = CopyNode {
      id: a.id.clone(),
      name: String::from(name),
      parent: None,
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "CopyNode {name:?}"
    );
  }
  // A name only needing a trim is accepted, and stored trimmed.
  let trimmed = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("  spaced.txt  "),
    kind: NodeKind::File,
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(trimmed.name, "spaced.txt");

  // ==== CreateNode's default checkpoint ====

  // Without `checkpoint`, the new file's own checkpointing mode
  // decides whether its contents are recorded, `Inherit` taking
  // the filesystem's, like UpdateNodeData on an existing file.
  let quiet_fs =
    query::filesystem::create_filesystem(CreateFilesystem {
      checkpointing: Some(CheckpointingMode::Disabled),
      encryption_key: Some(key.id.clone()),
      ..filesystem_body("ckpt-quiet-fs")
    })
    .await
    .unwrap();
  for (filesystem, name, checkpointing, recorded) in [
    (&fs.id, "ckpt-inherit.txt", None, true),
    (
      &fs.id,
      "ckpt-disabled.txt",
      Some(CheckpointingMode::Disabled),
      false,
    ),
    (&quiet_fs.id, "ckpt-inherit.txt", None, false),
    (
      &quiet_fs.id,
      "ckpt-inherit-explicit.txt",
      Some(CheckpointingMode::Inherit),
      false,
    ),
    (
      &quiet_fs.id,
      "ckpt-enabled.txt",
      Some(CheckpointingMode::Enabled),
      true,
    ),
  ] {
    let file = CreateNode {
      filesystem: filesystem.clone(),
      parent: 1,
      name: String::from(name),
      kind: NodeKind::File,
      checkpointing,
      data: Some(String::from("contents")),
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap();
    let (version, _) = query::checkpoint::current_version(
      &CheckpointTarget::Node(file.id.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
      version,
      i32::from(recorded),
      "{name} ({checkpointing:?})"
    );
  }

  // ==== only files hold data ====

  let err = UpdateNodeData {
    id: docs.id.clone(),
    data: String::from("folders hold no data"),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let err = UpdateNodeDataBytes {
    filesystem: fs.id.clone(),
    inode: docs.inode,
    data: b"folders hold no data".to_vec(),
    offset: 0,
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  // ==== the destination filesystem must exist and be active ====

  // An id no filesystem has is a 404, not a foreign key 500.
  let ghost = FilesystemId::from_u128(new_id().as_u128());
  let err = CreateNode {
    filesystem: ghost.clone(),
    parent: 1,
    name: String::from("ghost-folder"),
    kind: NodeKind::Folder,
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  // An archived filesystem takes no writes either: its nodes are
  // served by nothing, and the archive entry restores the tree as
  // it was. Folders (which never resolved the filesystem before)
  // included.
  let archived_fs = filesystem("copy-archived-fs").await;
  let stranded =
    node(&archived_fs.id, 1, "stranded", NodeKind::Folder).await;
  node(&archived_fs.id, stranded.inode, "leaf", NodeKind::File).await;
  query::filesystem::delete_filesystem(archived_fs.id.clone())
    .await
    .unwrap();
  for kind in [NodeKind::Folder, NodeKind::File] {
    let err = CreateNode {
      filesystem: archived_fs.id.clone(),
      parent: 1,
      name: format!("late-{kind:?}"),
      kind,
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND, "{kind:?}");
  }
  // Moving into its root, ...
  let err = MoveNode {
    id: a.id.clone(),
    filesystem: Some(archived_fs.id.clone()),
    parent: None,
    interpolated: None,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  // ... and relocating children inside it, are refused the same
  // way (the delete would otherwise reparent live rows there).
  let err = DeleteNode {
    id: stranded.id.clone(),
    move_children: Some(1),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  query::filesystem::delete_filesystem(archived_fs.id.clone())
    .await
    .unwrap();

  // ==== response settings are validated before the write ====

  // A client scoped to no environment naming one is a 403 — and
  // the write must not have happened, since the request reports
  // failure (the audit record and change events follow it).
  let scoped_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("copy-scoped-policy"),
    enabled: true,
    groups: Some(vec![String::from("copy-scoped-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::FileRead,
      Capability::FileCreate,
      Capability::FileUpdate,
      Capability::FileMove,
      Capability::FileDelete,
      Capability::FileRestore,
    ]),
    environments: None,
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let scoped = write_args(
    user_client(
      "copy-scoped",
      false,
      vec![String::from("copy-scoped-group")],
    )
    .await,
  );
  let interpolating = || (true, vec![String::from("copy-ungranted")]);
  let (interpolated, environments) = interpolating();
  let err = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("never-created.txt"),
    kind: NodeKind::File,
    data: Some(String::from("nope")),
    interpolated,
    environments,
    ..Default::default()
  }
  .resolve(&scoped)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    !children(&fs.id, 1)
      .await
      .iter()
      .any(|(name, ..)| name.as_str() == "never-created.txt"),
    "the refused create must not have landed"
  );
  let (interpolated, environments) = interpolating();
  let err = UpdateNodeData {
    id: a.id.clone(),
    data: String::from("overwritten"),
    interpolated,
    environments,
    ..Default::default()
  }
  .resolve(&scoped)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let (interpolated, environments) = interpolating();
  let err = UpdateNodeDataBytes {
    filesystem: fs.id.clone(),
    inode: a.inode,
    data: b"overwritten".to_vec(),
    offset: 0,
    interpolated,
    environments,
    ..Default::default()
  }
  .resolve(&scoped)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let unchanged = decrypt_node(
    query::node::get_node(&a.id.0).await.unwrap(),
    &Interpolation::Disabled,
  )
  .await
  .unwrap();
  assert_eq!(
    unchanged.data.as_deref(),
    Some("hello"),
    "the refused writes must not have landed"
  );
  query::policy::delete_policy(scoped_policy.id)
    .await
    .unwrap();

  // ==== a created file is never visible without its data ====

  // CreateNode and CopyNode insert the row with its data (and
  // checkpoint) in one transaction. Holding the key's row lock
  // stalls the write at the data's foreign key check (its
  // `FOR KEY SHARE` waits on the `FOR UPDATE`); a reader looking
  // meanwhile must find no row at all. A create committing the row
  // first and writing the data second shows the row without data.
  async fn write_while_key_locked<T: Send + 'static>(
    key: &cicada_client::entities::encryption_key::EncryptionKeyId,
    fs: &FilesystemId,
    name: &str,
    write: impl std::future::Future<Output = T> + Send + 'static,
  ) -> (T, Option<bool>) {
    let mut blocker = crate::db::pool().begin().await.unwrap();
    sqlx::query(
      "SELECT 1 FROM encryption_keys WHERE id = $1 FOR UPDATE",
    )
    .bind(crate::db::sql::id_uuid(key).unwrap())
    .execute(&mut *blocker)
    .await
    .unwrap();
    let write = tokio::spawn(write);
    assert_blocked(
      &write,
      &[backend_pid(&mut blocker).await],
      "the write under the locked key",
    )
    .await;
    // Some(false): the row without its data.
    let seen = sqlx::query_scalar::<_, bool>(
      "SELECT data_data IS NOT NULL FROM nodes
       WHERE filesystem = $1 AND name = $2 AND archived IS NULL",
    )
    .bind(crate::db::sql::id_uuid(fs).unwrap())
    .bind(name)
    .fetch_optional(crate::db::pool())
    .await
    .unwrap();
    blocker.rollback().await.unwrap();
    (write.await.unwrap(), seen)
  }
  let (created, seen) =
    write_while_key_locked(&key.id, &fs.id, "atomic.txt", {
      let (create, args) = (
        CreateNode {
          filesystem: fs.id.clone(),
          parent: 1,
          name: String::from("atomic.txt"),
          kind: NodeKind::File,
          data: Some(String::from("all at once")),
          ..Default::default()
        },
        write_args(admin_client.clone()),
      );
      async move { create.resolve(&args).await }
    })
    .await;
  assert_eq!(seen, None, "the file was visible before its data");
  let created = created.unwrap();
  assert_eq!(created.data.as_deref(), Some("all at once"));
  assert_eq!(
    query::node::get_node(&created.id.0).await.unwrap().size,
    "all at once".len() as u64
  );
  assert_eq!(
    query::checkpoint::current_version(&CheckpointTarget::Node(
      created.id.clone()
    ))
    .await
    .unwrap()
    .0,
    1
  );
  let (copied, seen) =
    write_while_key_locked(&key.id, &fs.id, "atomic-copy.txt", {
      let (copy, args) = (
        CopyNode {
          id: created.id.clone(),
          name: String::from("atomic-copy.txt"),
          parent: None,
        },
        write_args(admin_client.clone()),
      );
      async move { copy.resolve(&args).await }
    })
    .await;
  assert_eq!(seen, None, "the copy was visible before its data");
  assert_eq!(copied.unwrap().data.as_deref(), Some("all at once"));

  // ==== a byte write needs the contents it splices into ====

  // Under a key awaiting initialization (the Memory key dropped
  // from the process, as after a restart), the contents cannot be
  // read: the byte write refuses (409, like the strict reads)
  // rather than splicing into an empty file, which would replace
  // the contents should the key be initialized before it encrypts.
  let kept = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("kept.txt"),
    kind: NodeKind::File,
    data: Some(String::from("hello")),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  crate::encryption::encryption_keys().remove(&key.id.0);
  let err = UpdateNodeDataBytes {
    filesystem: fs.id.clone(),
    inode: kept.inode,
    data: b" world".to_vec(),
    offset: 5,
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  assert!(
    format!("{:#}", err.error).contains("is not initialized"),
    "{:#}",
    err.error
  );
  // Initialized again, the contents are as they were, and the
  // byte write lands on them.
  crate::encryption::encryption_keys()
    .insert(
      &key.id.0,
      mogh_encryption::Key::from_bytes(&mut [61; 32]),
      Default::default(),
    )
    .unwrap();
  let read = || async {
    decrypt_node(
      query::node::get_node(&kept.id.0).await.unwrap(),
      &Interpolation::Disabled,
    )
    .await
    .unwrap()
    .data
  };
  assert_eq!(read().await.as_deref(), Some("hello"));
  UpdateNodeDataBytes {
    filesystem: fs.id.clone(),
    inode: kept.inode,
    data: b" world".to_vec(),
    offset: 5,
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(read().await.as_deref(), Some("hello world"));

  // ==== concurrent byte writes both land ====

  // A byte write splices its chunk into the contents it read and
  // writes the whole file back. Another write committing in between
  // must not be dropped: here it commits while the byte write (which
  // has read and spliced by then) waits on the node's row lock, so
  // the byte write's compare-and-swap on the envelope it read fails,
  // and it reads and splices again.
  let mut blocker = crate::db::pool().begin().await.unwrap();
  sqlx::query("SELECT 1 FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
    .bind(crate::db::sql::id_uuid(&kept.id).unwrap())
    .execute(&mut *blocker)
    .await
    .unwrap();
  let write = {
    let (write, args) = (
      UpdateNodeDataBytes {
        filesystem: fs.id.clone(),
        inode: kept.inode,
        data: b"J".to_vec(),
        offset: 0,
        ..Default::default()
      },
      write_args(admin_client.clone()),
    );
    tokio::spawn(async move { write.resolve(&args).await })
  };
  assert_blocked(
    &write,
    &[backend_pid(&mut blocker).await],
    "the byte write",
  )
  .await;
  let appended = encrypt_data(&key.id.0, b"hello world!", &kept.id.0)
    .await
    .unwrap();
  query::node::update_node_data_on(
    &mut *blocker,
    kept.id.clone(),
    key.id.clone(),
    appended,
    12,
  )
  .await
  .unwrap();
  blocker.commit().await.unwrap();
  let written = write.await.unwrap();
  assert_eq!(written.unwrap().data.as_deref(), Some("Jello world!"));
  assert_eq!(read().await.as_deref(), Some("Jello world!"));

  purge_fs(&quiet_fs.id).await;
  purge_fs(&fs.id).await;
  purge_key(&key.id).await;
}

/// Node sizes: the `size` column follows the plaintext byte length
/// through every data write (create, update, byte-offset write,
/// copy), survives the envelope rotations unchanged (the plaintext
/// is), is 0 for folders, sorts the listing, and FindNodeMetadata
/// reports it — measured after interpolation when asked — without
/// returning contents.
pub(super) async fn node_size_suite() {
  use cicada_client::{
    api::{
      read::{FindNodeMetadata, FindNodeMetadataWithPath},
      write::{
        CopyNode, CreateNode, RotateNodeEnvelopeKey, UpdateNodeData,
        UpdateNodeDataBytes,
      },
    },
    entities::{InterpolationMode, node::NodeSortBy},
  };
  use mogh_resolver::Resolve as _;

  use crate::encryption::encrypt_data;

  let client = user_client("size-admin", true, Vec::new()).await;
  let admin = write_args(client.clone());
  let reader = read_args(client);
  let key = seeded_memory_key("size-key", 62).await;
  let fs = query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      interpolation: Some(InterpolationMode::Brackets),
      encryption_key: Some(key.id.clone()),
      ..filesystem_body("size-fs")
    },
  )
  .await
  .unwrap();
  let size_of = |id: NodeId| async move {
    query::node::get_node_list_item(id).await.unwrap().size
  };

  // Folders have no size.
  let folder = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("size-folder"),
    kind: NodeKind::Folder,
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(size_of(folder.id.clone()).await, 0);

  // A file's size is its plaintext byte length (bytes, not chars).
  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("size-a.txt"),
    kind: NodeKind::File,
    data: Some(String::from("héllo")),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(size_of(file.id.clone()).await, 6);

  // Rewriting the data updates it...
  UpdateNodeData {
    id: file.id.clone(),
    data: String::from("hello world"),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(size_of(file.id.clone()).await, 11);
  // ...as does a byte-offset write extending the file.
  UpdateNodeDataBytes {
    filesystem: fs.id.clone(),
    inode: file.inode,
    data: b" again!".to_vec(),
    offset: 11,
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(size_of(file.id.clone()).await, 18);

  // A copy re-encrypts the same plaintext: same size.
  let copy = CopyNode {
    id: file.id.clone(),
    name: String::from("size-b.txt"),
    parent: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(size_of(copy.id.clone()).await, 18);

  // Rotations re-wrap the envelope without touching the plaintext:
  // the size stays, through the envelope rotation api...
  let before = query::node::get_node(&file.id.0)
    .await
    .unwrap()
    .data
    .unwrap();
  RotateNodeEnvelopeKey {
    id: file.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let after = query::node::get_node(&file.id.0)
    .await
    .unwrap()
    .data
    .unwrap();
  assert_ne!(after.key, before.key, "envelope re-wrapped");
  assert_eq!(size_of(file.id.clone()).await, 18);
  // ...and the guarded write-back the key rotations use, which
  // moves the wrapped data key alone.
  let rewrapped = crate::encryption::rotate_encryption_key(
    &key.id.0,
    after.clone(),
    &file.id.0,
    &key.id.0,
  )
  .await
  .unwrap();
  assert!(
    query::data_key::rewrap_data_key_if(
      query::data_key::EnvelopeTable::Nodes,
      crate::db::sql::id_uuid(&file.id).unwrap(),
      &key.id,
      &rewrapped,
      &after.key
    )
    .await
    .unwrap()
  );
  assert_eq!(size_of(file.id.clone()).await, 18);
  // A synced write carries the size too.
  let synced = encrypt_data(&key.id.0, b"synced", &copy.id.0)
    .await
    .unwrap();
  query::node::update_node_from_sync(
    &fs.id,
    copy.id.clone(),
    key.id.clone(),
    synced,
    6,
    "size-oid",
  )
  .await
  .unwrap();
  assert_eq!(size_of(copy.id.clone()).await, 6);

  // The listing sorts by size, largest first by default, folders
  // still grouped first, equal sizes by name.
  let small = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("size-c.txt"),
    kind: NodeKind::File,
    data: Some(String::from("x")),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(size_of(small.id.clone()).await, 1);
  UpdateNodeData {
    id: copy.id.clone(),
    data: String::from("hello world again!"),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  let names = |desc: Option<bool>| {
    let fs = fs.id.clone();
    async move {
      query::node::list_child_nodes(
        fs,
        1,
        &[],
        Page::ALL,
        Sort::api(NodeSortBy::Size, desc),
      )
      .await
      .unwrap()
      .into_iter()
      .map(|n| (n.name, n.size))
      .collect::<Vec<_>>()
    }
  };
  let expected = |names: [(&str, u64); 4]| {
    names
      .into_iter()
      .map(|(n, s)| (n.to_string(), s))
      .collect::<Vec<_>>()
  };
  assert_eq!(
    names(None).await,
    expected([
      ("size-folder", 0),
      ("size-a.txt", 18),
      ("size-b.txt", 18),
      ("size-c.txt", 1),
    ])
  );
  assert_eq!(
    names(Some(false)).await,
    expected([
      ("size-folder", 0),
      ("size-c.txt", 1),
      ("size-a.txt", 18),
      ("size-b.txt", 18),
    ])
  );

  // FindNodeMetadata: the stored size, no contents; with
  // interpolation, the size of the interpolated contents.
  let env = environment("size-env").await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("size-secret"),
      environment: env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let value = encrypt_data(&key.id.0, b"0123456789", &secret.id.0)
    .await
    .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    key.id.clone(),
    value,
  )
  .await
  .unwrap();
  UpdateNodeData {
    id: file.id.clone(),
    data: String::from("v=[[size-secret]]"),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  let stored = FindNodeMetadata::with_inode(
    fs.id.clone(),
    file.inode,
    false,
    Vec::new(),
  )
  .resolve(&reader)
  .await
  .unwrap();
  assert_eq!(stored.id.0, file.id.0);
  assert_eq!(stored.size, 17);
  let interpolated = FindNodeMetadata::with_inode(
    fs.id.clone(),
    file.inode,
    true,
    vec![String::from("size-env")],
  )
  .resolve(&reader)
  .await
  .unwrap();
  assert_eq!(interpolated.size, "v=0123456789".len() as u64);
  // Folders measure 0 either way.
  let folder_meta = FindNodeMetadata::with_parent_name(
    fs.id.clone(),
    1,
    "size-folder",
    true,
    vec![String::from("size-env")],
  )
  .resolve(&reader)
  .await
  .unwrap();
  assert_eq!(folder_meta.kind, NodeKind::Folder);
  assert_eq!(folder_meta.size, 0);
  // By path: the same node, and the same sizes.
  let at =
    |path: &str, interpolated: bool| FindNodeMetadataWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from(path),
      interpolated,
      environments: if interpolated {
        vec![String::from("size-env")]
      } else {
        Vec::new()
      },
    };
  let stored_at =
    at("size-a.txt", false).resolve(&reader).await.unwrap();
  assert_eq!(
    serde_json::to_value(&stored_at).unwrap(),
    serde_json::to_value(&stored).unwrap()
  );
  let interpolated_at =
    at("/size-a.txt", true).resolve(&reader).await.unwrap();
  assert_eq!(interpolated_at.size, interpolated.size);
  let folder_at =
    at("size-folder", true).resolve(&reader).await.unwrap();
  assert_eq!(
    serde_json::to_value(&folder_at).unwrap(),
    serde_json::to_value(&folder_meta).unwrap()
  );

  purge_fs(&fs.id).await;
  purge_env(&env).await;
  purge_key(&key.id).await;
}

/// Interpolated reads keep a literal closing delimiter right after
/// a reference (`{"port": {{PORT}}}` stays valid JSON), in both
/// bracket modes, while the tripled escapes still unescape.
pub(super) async fn interpolation_delimiters_suite() {
  use cicada_client::{
    api::{
      read::FindNode,
      write::{CreateNode, CreateSecret},
    },
    entities::InterpolationMode,
  };
  use mogh_resolver::Resolve as _;

  let client = user_client("delim-admin", true, Vec::new()).await;
  let admin = write_args(client.clone());
  let reader = read_args(client);
  let key = seeded_memory_key("delim-key", 63).await;
  let fs = query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      interpolation: Some(InterpolationMode::CurlyBrackets),
      encryption_key: Some(key.id.clone()),
      ..filesystem_body("delim-fs")
    },
  )
  .await
  .unwrap();
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("delim-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id;
  CreateSecret {
    checkpoint_retention: None,
    name: String::from("PORT"),
    environment: env.clone(),
    description: String::new(),
    data: Some(String::from("5432")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&admin)
  .await
  .unwrap();

  let read = |name: &str, mode: InterpolationMode, data: &str| {
    let (fs, admin, reader) = (fs.id.clone(), &admin, &reader);
    let (name, data) = (name.to_string(), data.to_string());
    async move {
      let file = CreateNode {
        filesystem: fs.clone(),
        parent: 1,
        name,
        kind: NodeKind::File,
        interpolation: Some(mode),
        data: Some(data),
        ..Default::default()
      }
      .resolve(admin)
      .await
      .unwrap();
      FindNode::with_inode(
        fs,
        file.inode,
        true,
        vec![String::from("delim-env")],
      )
      .resolve(reader)
      .await
      .unwrap()
      .data
      .unwrap()
    }
  };

  assert_eq!(
    read(
      "delim.json",
      InterpolationMode::CurlyBrackets,
      r#"{"port": {{PORT}}, "lit": "{{{PORT}}}", "db": {"port": {{PORT}}}}"#,
    )
    .await,
    r#"{"port": 5432, "lit": "{{PORT}}", "db": {"port": 5432}}"#
  );
  assert_eq!(
    read(
      "delim.toml",
      InterpolationMode::Brackets,
      "ports = [1, [[PORT]]]\nlit = \"[[[PORT]]]\"\n",
    )
    .await,
    "ports = [1, 5432]\nlit = \"[[PORT]]\"\n"
  );

  // Contents that do not interpolate with the environments named
  // are the request's problem (400), never a server fault (500): a
  // missing secret, with or without a `:?` message, an invalid
  // missing behavior, a nested placeholder.
  for (name, data, expected) in [
    (
      "missing.toml",
      "a = [[DELIM_MISSING]]",
      "Missing secret 'DELIM_MISSING'",
    ),
    (
      "message.toml",
      "a = [[DELIM_MISSING:?set it]]",
      "with message: set it",
    ),
    (
      "behavior.toml",
      "a = [[DELIM_MISSING:!x]]",
      "invalid missing behavior",
    ),
    ("nested.toml", "a = [[x [[PORT]]]]", "Nested placeholder"),
  ] {
    let file = CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from(name),
      kind: NodeKind::File,
      interpolation: Some(InterpolationMode::Brackets),
      data: Some(String::from(data)),
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap();
    let err = FindNode::with_inode(
      fs.id.clone(),
      file.inode,
      true,
      vec![String::from("delim-env")],
    )
    .resolve(&reader)
    .await
    .unwrap_err();
    assert_eq!(
      err.status,
      mogh_error::StatusCode::BAD_REQUEST,
      "{name}: {:#}",
      err.error
    );
    let message = format!("{:#}", err.error);
    assert!(message.contains(expected), "{name}: {message}");
  }

  purge_fs(&fs.id).await;
  purge_env(&env).await;
  purge_key(&key.id).await;
}

/// A secret an interpolated read would use whose encryption key
/// awaits initialization fails the read with 409 naming the key:
/// never the inherited value of an ancestor, nor a `:-` default.
/// One a later environment outranks is not read, so it fails
/// nothing.
pub(super) async fn interpolation_uninitialized_key_suite() {
  use cicada_client::{
    api::{
      read::FindNode,
      write::{CreateNode, CreateSecret},
    },
    entities::InterpolationMode,
  };
  use mogh_resolver::Resolve as _;

  let client = user_client("pending-admin", true, Vec::new()).await;
  let admin = write_args(client.clone());
  let reader = read_args(client);
  let live = seeded_memory_key("pending-live", 64).await;
  let cold = seeded_memory_key("pending-cold", 65).await;
  let fs = query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      interpolation: Some(InterpolationMode::Brackets),
      encryption_key: Some(live.id.clone()),
      ..filesystem_body("pending-fs")
    },
  )
  .await
  .unwrap();
  let environment =
    |name: &str, parent: Option<EnvironmentId>, key| {
      let name = name.to_string();
      async move {
        query::environment::create_environment(CreateEnvironment {
          checkpoint_retention: None,
          parent,
          name,
          description: String::new(),
          encryption_key: Some(key),
        })
        .await
        .unwrap()
        .id
      }
    };
  let base = environment("pending-base", None, live.id.clone()).await;
  let prod =
    environment("pending-prod", Some(base.clone()), cold.id.clone())
      .await;
  let other =
    environment("pending-other", None, live.id.clone()).await;
  for (environment, name, data) in [
    (&base, "SHARED", "from-base"),
    (&base, "BASE_ONLY", "base-only"),
    (&prod, "SHARED", "from-prod"),
    (&prod, "PROD_ONLY", "prod-only"),
    (&prod, "OUTRANKED", "from-prod"),
    (&other, "OUTRANKED", "from-other"),
  ] {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment: environment.clone(),
      description: String::new(),
      data: Some(String::from(data)),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
  }

  let file = |name: &str, data: &str| {
    let (fs, admin) = (fs.id.clone(), &admin);
    let (name, data) = (name.to_string(), data.to_string());
    async move {
      CreateNode {
        filesystem: fs,
        parent: 1,
        name,
        kind: NodeKind::File,
        data: Some(data),
        ..Default::default()
      }
      .resolve(admin)
      .await
      .unwrap()
      .inode
    }
  };
  let shared = file("shared.env", "V=[[SHARED]]").await;
  let defaulted =
    file("default.env", "V=[[PROD_ONLY:-fallback]]").await;
  let unaffected =
    file("unaffected.env", "B=[[BASE_ONLY]]\nO=[[OUTRANKED]]").await;
  let read = |inode: u64, environments: &[&str]| {
    let (fs, reader) = (fs.id.clone(), &reader);
    let environments = environments
      .iter()
      .map(ToString::to_string)
      .collect::<Vec<_>>();
    async move {
      FindNode::with_inode(fs, inode, true, environments)
        .resolve(reader)
        .await
        .map(|node| node.data.unwrap())
    }
  };
  let prod_path = "pending-base/pending-prod";

  // Loaded: prod's values win over base's.
  assert_eq!(
    read(shared, &[prod_path]).await.unwrap(),
    "V=from-prod"
  );

  // Uninitialized: the read fails with 409 naming the key.
  assert!(crate::encryption::encryption_keys().remove(&cold.id.0));
  for inode in [shared, defaulted] {
    let error = read(inode, &[prod_path]).await.unwrap_err();
    assert_eq!(error.status, mogh_error::StatusCode::CONFLICT);
    let message = format!("{:#}", error.error);
    assert!(
      message.contains(
        "Encryption key 'pending-cold' awaits initialization"
      ) && message.contains(prod_path),
      "{message}"
    );
  }
  // What the cold secrets don't decide still reads: a name only
  // base holds, and one a later environment outranks.
  assert_eq!(
    read(unaffected, &[prod_path, "pending-other"])
      .await
      .unwrap(),
    "B=base-only\nO=from-other"
  );

  purge_fs(&fs.id).await;
  for environment in [&prod, &base, &other] {
    purge_env(environment).await;
  }
  purge_key(&cold.id).await;
  purge_key(&live.id).await;
}

/// A cross-filesystem move re-homes the subtree a layer at a time
/// (one inode range and one UPDATE per layer, db/query/node.rs
/// move_node): every node, archived descendants included, lands on
/// the target under its own re-homed parent, with a fresh inode
/// from the target's counter, distinct from every other.
pub(super) async fn cross_filesystem_move_suite() {
  use std::collections::{HashMap, HashSet};

  use crate::db::sql::id_uuid;

  let source = filesystem("move-layers-src").await;
  let target = filesystem("move-layers-dst").await;
  // The target's counter is already in use.
  node(&target.id, 1, "move-layers-existing", NodeKind::Folder).await;
  let top = node(&source.id, 1, "top", NodeKind::Folder).await;
  let a = node(&source.id, top.inode, "a", NodeKind::Folder).await;
  let b = node(&source.id, top.inode, "b", NodeKind::Folder).await;
  node(&source.id, top.inode, "c", NodeKind::Folder).await;
  node(&source.id, top.inode, "f.txt", NodeKind::File).await;
  node(&source.id, a.inode, "x.txt", NodeKind::File).await;
  let y = node(&source.id, a.inode, "y.txt", NodeKind::File).await;
  let z = node(&source.id, b.inode, "z", NodeKind::Folder).await;
  node(&source.id, z.inode, "w.txt", NodeKind::File).await;
  query::node::delete_node(y.id.clone(), &source.id, None)
    .await
    .unwrap();

  let moved = query::node::move_node(
    &top.id,
    &source.id,
    &target.id,
    query::node::ROOT_INODE,
  )
  .await
  .unwrap();
  assert_eq!(moved.filesystem.0, target.id.0);
  assert_eq!(moved.parent, 1);

  let rows: Vec<(String, i64, i64, bool)> = sqlx::query_as(
    "SELECT name, inode, parent, archived IS NOT NULL FROM nodes \
    WHERE filesystem = $1",
  )
  .bind(id_uuid(&target.id).unwrap())
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  let by_name = rows
    .iter()
    .map(|(name, inode, parent, archived)| {
      (name.as_str(), (*inode, *parent, *archived))
    })
    .collect::<HashMap<_, _>>();
  assert_eq!(by_name.len(), 10, "{rows:?}");
  let inode = |name: &str| by_name[name].0;
  assert_eq!(inode("top"), moved.inode as i64);
  for (child, parent) in [
    ("top", None),
    ("a", Some("top")),
    ("b", Some("top")),
    ("c", Some("top")),
    ("f.txt", Some("top")),
    ("x.txt", Some("a")),
    ("y.txt", Some("a")),
    ("z", Some("b")),
    ("w.txt", Some("z")),
  ] {
    assert_eq!(
      by_name[child].1,
      parent.map(inode).unwrap_or(1),
      "{child}'s parent"
    );
  }
  assert!(by_name["y.txt"].2, "the archived file moved archived");
  let inodes = rows.iter().map(|row| row.1).collect::<HashSet<_>>();
  assert_eq!(inodes.len(), rows.len(), "distinct inodes");
  let counter: i64 = sqlx::query_scalar(
    "SELECT last_inode FROM inode_counters WHERE filesystem = $1",
  )
  .bind(id_uuid(&target.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(Some(&counter), inodes.iter().max());
  let left: i64 = sqlx::query_scalar(
    "SELECT count(*) FROM nodes WHERE filesystem = $1",
  )
  .bind(id_uuid(&source.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(left, 0);

  purge_fs(&source.id).await;
  purge_fs(&target.id).await;
}

/// A node's path is at most `MAX_NODE_PATH_BYTES` (4096) bytes: a
/// create, a rename, a move (MoveNode and an UpdateNode reparent), a
/// copy, `move_children` and a restore landing a node beyond it are
/// refused (400, naming the limit), a folder by the deepest path of
/// its active subtree, and nothing lands; at the limit is fine. A
/// node stored beyond it before the rule keeps working: read,
/// written, moved to a shorter path, deleted. The folder sync
/// refuses a created path beyond it.
pub(super) async fn node_path_limit_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::{
      read::GetNode,
      write::{
        CopyNode, CreateNode, DeleteNode, MoveNode, RestoreNode,
        SyncFilesystemFile, SyncFilesystemFiles, UpdateNode,
        UpdateNodeData,
      },
    },
    entities::node::MAX_NODE_PATH_BYTES,
  };
  use mogh_resolver::Resolve as _;

  fn beyond<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must be refused"),
      Err(e) => {
        assert_eq!(
          e.status,
          StatusCode::BAD_REQUEST,
          "{what}: {:#}",
          e.error
        );
        assert!(
          format!("{:#}", e.error).contains("at most 4096 allowed"),
          "{what} names the limit: {:#}",
          e.error
        );
      }
    }
  }

  assert_eq!(MAX_NODE_PATH_BYTES, 4096);
  let admin =
    write_args(user_client("plim-admin", true, Vec::new()).await);
  let reader =
    read_args(user_client("plim-reader", true, Vec::new()).await);
  let key = seeded_memory_key("plim-key", 93).await;
  let fs = keyed_filesystem("plim-fs", &key.id).await;
  let name = |c: char, len: usize| c.to_string().repeat(len);
  // `deep`: 16 nested folders of 250 bytes each, its path 4015
  // bytes long. A name of 80 bytes below it is at the limit.
  let mut deep =
    node(&fs.id, 1, &name('a', 250), NodeKind::Folder).await;
  for _ in 1..16 {
    deep =
      node(&fs.id, deep.inode, &name('a', 250), NodeKind::Folder)
        .await;
  }
  assert_eq!(
    query::node::node_path(&fs.id, deep.inode)
      .await
      .unwrap()
      .len(),
    4015
  );
  let create =
    |parent: u64, name: String, kind: NodeKind| CreateNode {
      filesystem: fs.id.clone(),
      parent,
      name,
      kind,
      ..Default::default()
    };
  let children = |parent: u64| {
    let fs = fs.id.clone();
    async move {
      query::node::list_child_nodes(
        fs,
        parent,
        &[],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap()
      .into_iter()
      .map(|node| node.name)
      .collect::<Vec<_>>()
    }
  };

  // ==== create and rename ====
  let at_limit = create(deep.inode, name('f', 80), NodeKind::File)
    .resolve(&admin)
    .await
    .unwrap();
  beyond(
    create(deep.inode, name('g', 81), NodeKind::File)
      .resolve(&admin)
      .await,
    "a file created one byte beyond the limit",
  );
  beyond(
    create(deep.inode, name('g', 81), NodeKind::Folder)
      .resolve(&admin)
      .await,
    "a folder created one byte beyond the limit",
  );
  let rename = |id: &NodeId, name: String| UpdateNode {
    id: id.clone(),
    name: Some(name),
    ..Default::default()
  };
  beyond(
    rename(&at_limit.id, name('f', 81)).resolve(&admin).await,
    "a rename one byte beyond the limit",
  );
  rename(&at_limit.id, name('e', 80))
    .resolve(&admin)
    .await
    .unwrap();
  // A folder renamed: its deepest path counts. `g/<70>` below
  // `deep` is 4088 bytes; `g` may grow by 8 bytes, not 9.
  let g = node(&fs.id, deep.inode, "g", NodeKind::Folder).await;
  node(&fs.id, g.inode, &name('h', 70), NodeKind::File).await;
  beyond(
    rename(&g.id, name('g', 10)).resolve(&admin).await,
    "a folder's rename taking a path below it beyond the limit",
  );
  rename(&g.id, name('g', 9)).resolve(&admin).await.unwrap();

  // ==== a folder landing with its subtree ====
  // `src` holds `x/<250>`: 252 bytes below it. Landed in `deep` it
  // is 4019 bytes, its deepest path 4272.
  let src = node(&fs.id, 1, "src", NodeKind::Folder).await;
  let x = node(&fs.id, src.inode, "x", NodeKind::Folder).await;
  node(&fs.id, x.inode, &name('y', 250), NodeKind::File).await;
  assert_eq!(
    query::node::deepest_below(&fs.id, src.inode).await.unwrap(),
    252
  );
  beyond(
    MoveNode {
      id: src.id.clone(),
      filesystem: None,
      parent: Some(deep.inode),
      interpolated: None,
      environments: Vec::new(),
    }
    .resolve(&admin)
    .await,
    "a folder moved where its subtree goes beyond the limit",
  );
  beyond(
    UpdateNode {
      id: src.id.clone(),
      parent: Some(deep.inode),
      ..Default::default()
    }
    .resolve(&admin)
    .await,
    "a folder reparented where its subtree goes beyond the limit",
  );
  beyond(
    CopyNode {
      id: src.id.clone(),
      name: String::from("src"),
      parent: Some(deep.inode),
    }
    .resolve(&admin)
    .await,
    "a folder copied where its subtree goes beyond the limit",
  );
  // `move_children`: `holder`'s child `src2` lands in `deep` with
  // the same 252 bytes below it.
  let holder = node(&fs.id, 1, "holder", NodeKind::Folder).await;
  let src2 = node(&fs.id, holder.inode, "s2", NodeKind::Folder).await;
  node(&fs.id, src2.inode, &name('z', 250), NodeKind::File).await;
  beyond(
    DeleteNode {
      id: holder.id.clone(),
      move_children: Some(deep.inode),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&admin)
    .await,
    "move_children landing a subtree beyond the limit",
  );
  let mut held = children(deep.inode).await;
  held.sort();
  assert_eq!(held, [name('e', 80), name('g', 9)], "nothing landed");
  assert!(
    query::node::get_node(&holder.id.0)
      .await
      .unwrap()
      .archived
      .is_none()
  );
  // The same subtree fits one level up: the deepest path counts,
  // not the folder's own.
  let parent_of_deep =
    query::node::get_node(&deep.id.0).await.unwrap().parent;
  MoveNode {
    id: src.id.clone(),
    filesystem: None,
    parent: Some(parent_of_deep),
    interpolated: None,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();

  // ==== restore ====
  // The restored file takes a ` (restored)` name next to an active
  // sibling holding its own: 4107 bytes, refused, still archived.
  DeleteNode {
    id: at_limit.id.clone(),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  create(deep.inode, name('e', 80), NodeKind::File)
    .resolve(&admin)
    .await
    .unwrap();
  let restore = || RestoreNode {
    id: at_limit.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  };
  beyond(
    restore().resolve(&admin).await,
    "a restore under a ` (restored)` name beyond the limit",
  );
  let stored = query::node::get_node(&at_limit.id.0).await.unwrap();
  assert!(stored.archived.is_some(), "rolled back: still archived");
  assert_eq!(stored.name, name('e', 80));
  // Once the sibling is gone it comes back under its own name.
  let sibling = query::node::list_child_nodes(
    fs.id.clone(),
    deep.inode,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap()
  .into_iter()
  .find(|node| node.name == name('e', 80))
  .unwrap();
  DeleteNode {
    id: sibling.id.clone(),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  restore().resolve(&admin).await.unwrap();

  // ==== a node stored beyond the limit before the rule ====
  let legacy =
    node(&fs.id, deep.inode, &name('l', 200), NodeKind::File).await;
  UpdateNodeData {
    id: legacy.id.clone(),
    data: String::from("still written"),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  let read = GetNode {
    id: legacy.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&reader)
  .await
  .unwrap();
  assert_eq!(read.data.as_deref(), Some("still written"));
  beyond(
    rename(&legacy.id, name('l', 199)).resolve(&admin).await,
    "a rename of a node beyond the limit still beyond it",
  );
  let moved = MoveNode {
    id: legacy.id.clone(),
    filesystem: None,
    parent: Some(1),
    interpolated: None,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(moved.parent, 1, "moved to a shorter path");
  let legacy_too =
    node(&fs.id, deep.inode, &name('m', 200), NodeKind::File).await;
  DeleteNode {
    id: legacy_too.id.clone(),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();

  // ==== the folder sync ====
  let deep_path =
    query::node::node_path(&fs.id, deep.inode).await.unwrap();
  let sync = |files: &[&str]| SyncFilesystemFiles {
    filesystem: fs.id.clone(),
    path: deep_path.clone(),
    files: files
      .iter()
      .map(|path| SyncFilesystemFile {
        path: path.to_string(),
        data: String::from("synced"),
        perm: None,
        interpolation: None,
      })
      .collect(),
    delete_unlisted: false,
  };
  let at = format!("s/{}", name('s', 78));
  let past = format!("s/{}", name('t', 79));
  beyond(
    sync(&[&at, &past]).resolve(&admin).await,
    "a folder sync creating a path beyond the limit",
  );
  assert!(
    !children(deep.inode).await.contains(&String::from("s")),
    "nothing created"
  );
  let synced = sync(&[&at]).resolve(&admin).await.unwrap();
  assert_eq!(synced.created.len(), 1);

  purge_fs(&fs.id).await;
}
