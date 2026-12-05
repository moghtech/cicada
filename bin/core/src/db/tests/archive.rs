use super::*;

/// The batch restore APIs: per-id restores under the batch
/// permission conventions, and overlap tolerance for node
/// subtrees (a child restored along with its folder is skipped
/// when its own id comes up).
pub(super) async fn batch_restore_suite() {
  use cicada_client::{
    api::write::{
      BatchRestoreEnvironments, BatchRestoreFilesystems,
      BatchRestoreNodes, CreateEnvironment,
    },
    entities::node::{NodeId, NodeKind},
  };
  use mogh_resolver::Resolve as _;

  ensure_base_policy().await;
  let admin_args = write_args(
    user_client("batch-restore-admin", true, Vec::new()).await,
  );
  let user_args = write_args(
    user_client("batch-restore-user", false, Vec::new()).await,
  );

  let fs = filesystem("batch-restore-fs").await;
  let create = |parent: u64, name: &str, kind: NodeKind| {
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent,
      name: String::from(name),
      kind,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
  };
  let folder = create(1, "folder", NodeKind::Folder).await.unwrap();
  let file = create(folder.inode, "file.txt", NodeKind::File)
    .await
    .unwrap();
  let stray = create(1, "stray.txt", NodeKind::File).await.unwrap();
  query::node::delete_node(
    NodeId(folder.id.0.clone()),
    &folder.filesystem,
    None,
  )
  .await
  .unwrap();
  query::node::delete_node(
    NodeId(stray.id.0.clone()),
    &stray.filesystem,
    None,
  )
  .await
  .unwrap();

  // The unified archive listing: one request, sorted most
  // recently archived first, per-kind permissions intact.
  {
    use cicada_client::api::read::{ArchiveItem, ListArchive};

    let read = |client: crate::auth::middleware::Client| async {
      ListArchive {}.resolve(&read_args(client)).await.unwrap()
    };
    let items = read(admin_args.client.clone()).await;
    // The archived folder is a subtree root; the file inside it
    // is a descendant, not its own row. The owning filesystem's
    // name resolves server side.
    let root = items
      .iter()
      .find_map(|item| match item {
        ArchiveItem::Node(node) if node.node.id.0 == folder.id.0 => {
          Some(node)
        }
        _ => None,
      })
      .expect("archived folder listed");
    assert_eq!(root.filesystem_name, "batch-restore-fs");
    assert!(items.iter().all(|item| !matches!(
      item,
      ArchiveItem::Node(node) if node.node.id.0 == file.id.0
    )));
    let stamps = items
      .iter()
      .map(crate::api::read::archive::archived)
      .collect::<Vec<_>>();
    assert!(stamps.windows(2).all(|pair| pair[0] >= pair[1]));
    // A non-admin without policies sees none of these nodes.
    let items = read(user_args.client.clone()).await;
    assert!(items.iter().all(|item| !matches!(
      item,
      ArchiveItem::Node(node) if node.node.filesystem.0 == fs.id.0
    )));
    // Devices are rejected outright, like Search / GetCounts.
    let device = crate::auth::middleware::Client::Device(
      query::device::create_device(
        cicada_client::api::write::CreateDevice {
          name: String::from("batch-restore-device"),
          public_keys: vec![test_public_key(
            "batch-restore-device-pk",
          )],
          enabled: true,
          groups: Vec::new(),
          cidr_whitelist: Vec::new(),
          key_max_age_secs: 0,
          delete_after_disconnect_secs: 0,
        },
      )
      .await
      .unwrap(),
    );
    let err = ListArchive {}
      .resolve(&read_args(device))
      .await
      .unwrap_err();
    assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
  }

  // Overlapping selection: the file comes back with its folder's
  // subtree and its own id is then skipped, not an error.
  let restored = BatchRestoreNodes {
    ids: vec![
      NodeId(folder.id.0.clone()),
      NodeId(file.id.0.clone()),
      NodeId(stray.id.0.clone()),
    ],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin_args)
  .await
  .unwrap();
  assert_eq!(restored.len(), 3);
  for id in [&folder.id.0, &file.id.0, &stray.id.0] {
    assert!(
      query::node::get_node(id).await.unwrap().archived.is_none()
    );
  }

  // Filesystems: a client holding `filesystem:restore` nowhere is
  // refused (403), like the environments below; the admin
  // restores.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  let err = BatchRestoreFilesystems {
    ids: vec![fs.id.clone()],
  }
  .resolve(&user_args)
  .await
  .unwrap_err();
  assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
  let restored = BatchRestoreFilesystems {
    ids: vec![fs.id.clone()],
  }
  .resolve(&admin_args)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert!(restored[0].archived.is_none());

  // All or nothing: a batch failing on a later id (here: not
  // archived) rolls back the earlier restore. Then two archived
  // filesystems sharing a name restore in one batch under
  // distinct names — the second sees the first's restore within
  // the batch transaction.
  let twin_a = filesystem("batch-restore-twin").await;
  query::filesystem::delete_filesystem(twin_a.id.clone())
    .await
    .unwrap();
  let twin_b = filesystem("batch-restore-twin").await;
  query::filesystem::delete_filesystem(twin_b.id.clone())
    .await
    .unwrap();
  let err = BatchRestoreFilesystems {
    ids: vec![twin_a.id.clone(), fs.id.clone()],
  }
  .resolve(&admin_args)
  .await
  .unwrap_err();
  assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    query::filesystem::fetch_any(&twin_a.id)
      .await
      .unwrap()
      .archived
      .is_some()
  );
  let restored = BatchRestoreFilesystems {
    ids: vec![twin_a.id.clone(), twin_b.id.clone()],
  }
  .resolve(&admin_args)
  .await
  .unwrap();
  assert_eq!(
    restored.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
    ["batch-restore-twin", "batch-restore-twin (restored)"]
  );
  assert!(restored.iter().all(|f| f.archived.is_none()));
  purge_fs(&twin_a.id).await;
  purge_fs(&twin_b.id).await;

  // Environments: admin only.
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("batch-restore-env"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  let err = BatchRestoreEnvironments {
    ids: vec![env.id.clone()],
  }
  .resolve(&user_args)
  .await
  .unwrap_err();
  assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
  let restored = BatchRestoreEnvironments {
    ids: vec![env.id.clone()],
  }
  .resolve(&admin_args)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert!(restored[0].archived.is_none());

  // Cleanup.
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(env.id)
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

pub(super) async fn archive_suite() {
  use mogh_error::StatusCode;

  let create_node = |filesystem, parent, name: &str, kind| {
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem,
      parent,
      name: name.to_string(),
      kind,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
  };

  let fs = filesystem("archival").await;

  let docs = create_node(fs.id.clone(), 1, "docs", NodeKind::Folder)
    .await
    .unwrap();
  let notes = create_node(
    fs.id.clone(),
    docs.inode,
    "notes.txt",
    NodeKind::File,
  )
  .await
  .unwrap();
  let root_file =
    create_node(fs.id.clone(), 1, "root.txt", NodeKind::File)
      .await
      .unwrap();

  // Archiving a folder takes its subtree along, hiding it from
  // listings and path walks
  let archived = query::node::delete_node(
    NodeId(docs.id.0.clone()),
    &docs.filesystem,
    None,
  )
  .await
  .unwrap();
  assert_eq!(archived.len(), 2);
  let children = query::node::list_child_nodes(
    fs.id.clone(),
    1,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    children.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
    vec!["root.txt"],
  );
  let err = query::node::find_node_with_path(
    cicada_client::api::read::FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/docs/notes.txt"),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .expect_err("archived nodes should not resolve by path");
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let roots = query::node::list_archived_nodes(
    Some(vec![fs.id.clone()]),
    Vec::new(),
    &[],
    Page::ALL,
  )
  .await
  .unwrap();
  assert_eq!(roots.len(), 1);
  assert_eq!(roots[0].node.id.0, docs.id.0);
  assert_eq!(roots[0].folders, 0);
  assert_eq!(roots[0].files, 1);

  // The name is free again for a new active folder...
  create_node(fs.id.clone(), 1, "docs", NodeKind::Folder)
    .await
    .unwrap();
  // ...so the restored folder gets the ` (restored)` suffix, with
  // its subtree intact under the new name
  let restored = query::node::restore_node(
    NodeId(docs.id.0.clone()),
    &docs.filesystem,
  )
  .await
  .unwrap();
  assert_eq!(restored.len(), 2);
  assert!(restored.iter().all(|n| n.archived.is_none()));
  let restored_root =
    restored.iter().find(|n| n.id.0 == docs.id.0).unwrap();
  assert_eq!(restored_root.name, "docs (restored)");
  let by_path = query::node::find_node_with_path(
    cicada_client::api::read::FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/docs (restored)/notes.txt"),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(by_path.id.0, notes.id.0);

  // For files the ` (restored)` marker goes before the extension
  query::node::delete_node(
    NodeId(root_file.id.0.clone()),
    &root_file.filesystem,
    None,
  )
  .await
  .unwrap();
  create_node(fs.id.clone(), 1, "root.txt", NodeKind::File)
    .await
    .unwrap();
  let restored = query::node::restore_node(
    NodeId(root_file.id.0.clone()),
    &root_file.filesystem,
  )
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].name, "root (restored).txt");
  assert_eq!(restored[0].parent, 1);

  // The renamed node fits the cap of node names (a device could
  // never materialize a longer one): the stem shortens, the
  // extension stays.
  let long = format!("{}.yaml", "l".repeat(250));
  let long_file =
    create_node(fs.id.clone(), 1, &long, NodeKind::File)
      .await
      .unwrap();
  query::node::delete_node(
    NodeId(long_file.id.0.clone()),
    &long_file.filesystem,
    None,
  )
  .await
  .unwrap();
  let twin = create_node(fs.id.clone(), 1, &long, NodeKind::File)
    .await
    .unwrap();
  let restored = query::node::restore_node(
    NodeId(long_file.id.0.clone()),
    &long_file.filesystem,
  )
  .await
  .unwrap();
  assert_eq!(restored[0].name.len(), crate::names::MAX_NAME_BYTES);
  assert!(
    restored[0].name.ends_with("l (restored).yaml"),
    "{}",
    restored[0].name
  );
  // Purged again: the suite counts the filesystem's nodes.
  for id in [&long_file.id, &twin.id] {
    for _ in 0..2 {
      query::node::delete_node(NodeId(id.0.clone()), &fs.id, None)
        .await
        .unwrap();
    }
  }

  // A node archived on its own merges into the archive entry of a
  // folder archived later; restoring just the node reparents it to
  // the filesystem root (its parent is not active)
  let sub = create_node(fs.id.clone(), 1, "sub", NodeKind::Folder)
    .await
    .unwrap();
  let inner = create_node(
    fs.id.clone(),
    sub.inode,
    "inner.txt",
    NodeKind::File,
  )
  .await
  .unwrap();
  query::node::delete_node(
    NodeId(inner.id.0.clone()),
    &inner.filesystem,
    None,
  )
  .await
  .unwrap();
  let archived = query::node::delete_node(
    NodeId(sub.id.0.clone()),
    &sub.filesystem,
    None,
  )
  .await
  .unwrap();
  assert_eq!(archived.len(), 2, "re-stamps the archived file");
  let roots = query::node::list_archived_nodes(
    Some(vec![fs.id.clone()]),
    Vec::new(),
    &[],
    Page::ALL,
  )
  .await
  .unwrap();
  assert_eq!(roots.len(), 1);
  assert_eq!(roots[0].node.id.0, sub.id.0);
  assert_eq!(roots[0].folders, 0);
  assert_eq!(roots[0].files, 1);
  let restored = query::node::restore_node(
    NodeId(inner.id.0.clone()),
    &inner.filesystem,
  )
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].parent, 1, "restored to filesystem root");
  // Restoring the folder does not touch the already restored file
  let restored = query::node::restore_node(
    NodeId(sub.id.0.clone()),
    &sub.filesystem,
  )
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);

  // Batch delete: first call archives, second call purges
  let ids = vec![
    (NodeId(sub.id.0.clone()), sub.filesystem.clone()),
    (NodeId(inner.id.0.clone()), inner.filesystem.clone()),
  ];
  let affected =
    query::node::batch_delete_nodes(ids.clone()).await.unwrap();
  assert_eq!(affected.len(), 2);
  assert!(affected.iter().all(|n| n.archived.is_some()));
  let affected = query::node::batch_delete_nodes(ids).await.unwrap();
  assert_eq!(affected.len(), 2);
  let err = query::node::get_node(&sub.id.0)
    .await
    .expect_err("purged node should be gone");
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  // ==== SECRETS ====

  let archive_env = environment("archive-env").await;
  let unrelated_env = environment("unrelated-env").await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("api-key"),
      environment: archive_env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let archived_secret =
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
  assert!(archived_secret.archived.is_some());
  assert!(
    query::secret::list_secrets(
      std::slice::from_ref(&archive_env),
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .is_empty()
  );
  let err = query::secret::find_secret("api-key", &archive_env)
    .await
    .expect_err("archived secrets should not be findable");
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  assert_eq!(
    query::secret::list_archived_secrets(None, &[], Page::ALL)
      .await
      .unwrap()
      .len(),
    1,
  );
  assert!(
    query::secret::list_archived_secrets(
      Some(vec![crate::db::sql::id_uuid(&unrelated_env).unwrap()]),
      &[],
      Page::ALL,
    )
    .await
    .unwrap()
    .is_empty()
  );

  // The (name, environment) is free again, so restore renames
  query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("api-key"),
      environment: archive_env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let restored_secret =
    query::secret::restore_secret(secret.id.clone())
      .await
      .unwrap();
  assert_eq!(restored_secret.name, "api-key (restored)");
  assert!(restored_secret.archived.is_none());
  let err = query::secret::restore_secret(secret.id.clone())
    .await
    .expect_err("restoring an active secret should fail");
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("not archived"));

  // A secret named like a Vault path keeps its folders: the marker
  // goes into the last segment (never `v1 (restored).2/key`), and
  // the renamed secret fits the cap of secret names.
  let path_name = format!("{}/{}", "f".repeat(900), "k".repeat(123));
  for (name, expected) in [
    ("v1.2/key", String::from("v1.2/key (restored)")),
    (
      path_name.as_str(),
      format!("{}/{} (restored)", "f".repeat(900), "k".repeat(112)),
    ),
  ] {
    let create = || {
      query::secret::create_secret_without_data(
        query::secret::CreateSecretQuery {
          checkpoint_retention: None,
          name: String::from(name),
          environment: archive_env.clone(),
          description: String::new(),
        },
      )
    };
    let archived = create().await.unwrap();
    query::secret::delete_secret(archived.id.0.clone())
      .await
      .unwrap();
    let twin = create().await.unwrap();
    let restored = query::secret::restore_secret(archived.id.clone())
      .await
      .unwrap();
    assert_eq!(restored.name, expected);
    assert!(
      restored.name.len() <= crate::names::MAX_SECRET_NAME_BYTES
    );
    // Purged again: the suite counts the environment's secrets.
    for id in [&archived.id, &twin.id] {
      for _ in 0..2 {
        query::secret::delete_secret(id.0.clone()).await.unwrap();
      }
    }
  }

  // ==== ENCRYPTION KEYS ====

  let create_key = |name: &str| {
    query::encryption_key::create_encryption_key(
      query::encryption_key::CreateEncryptionKeyQuery {
        kms: false,
        name: String::from(name),
        kind: cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
        key: None,
        path: None,
        provider: None,
        key_id: None,
        verification: String::from("verification"),
        verification_encrypted: String::from("verification-encrypted"),
        verification_nonce: String::from("verification-nonce"),
        cipher: Default::default(),
      default: false,
      app: false,
      },
    )
  };

  let key = create_key("archive-key").await.unwrap();
  assert!(
    !query::encryption_key::encryption_key_in_use(
      crate::db::pool(),
      &key.id
    )
    .await
    .unwrap()
  );
  let archived_key =
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
  assert!(archived_key.archived.is_some());
  assert!(
    query::encryption_key::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      None,
      None
    )
    .await
    .unwrap()
    .iter()
    .all(|k| k.id.0 != key.id.0)
  );
  assert_eq!(
    query::encryption_key::list_archived_encryption_keys(
      &[],
      Page::ALL,
      None,
      None
    )
    .await
    .unwrap()
    .len(),
    1,
  );

  // The name is free again, so restore renames
  create_key("archive-key").await.unwrap();
  let restored_key =
    query::encryption_key::restore_encryption_key(key.id.clone())
      .await
      .unwrap();
  assert_eq!(restored_key.name, "archive-key (restored)");
  assert!(restored_key.archived.is_none());
  let err =
    query::encryption_key::restore_encryption_key(key.id.clone())
      .await
      .expect_err("restoring an active encryption key should fail");
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("not archived"));

  // A second delete of an archived key purges it for real
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  let err = query::encryption_key::get_encryption_key(&key.id.0)
    .await
    .expect_err("purged encryption key should be gone");
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  // ==== FILESYSTEMS ====

  // Leave an archived subtree on the filesystem to check archived
  // node listings track the filesystem's state.
  query::node::delete_node(
    NodeId(docs.id.0.clone()),
    &docs.filesystem,
    None,
  )
  .await
  .unwrap();

  let archived_fs =
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
  assert!(archived_fs.archived.is_some());
  assert!(
    !query::filesystem::list_all_filesystems(
      &[],
      Page::ALL,
      Default::default(),
      None
    )
    .await
    .unwrap()
    .iter()
    .any(|f| f.id.0 == fs.id.0)
  );
  let err =
    query::filesystem::get_filesystem(String::from("archival"))
      .await
      .expect_err("archived filesystems should not resolve by name");
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let archived_entry = query::filesystem::list_archived_filesystems(
    None,
    &[],
    Page::ALL,
  )
  .await
  .unwrap()
  .into_iter()
  .find(|f| f.filesystem.id.0 == fs.id.0)
  .expect("archived filesystem should be listed");
  // Counts cover all nodes on the filesystem, archived or not:
  // "docs (restored)" + new "docs" folders, and notes.txt,
  // root.txt, "root (restored).txt" files.
  assert_eq!(archived_entry.folders, 2);
  assert_eq!(archived_entry.files, 3);
  // Nodes on an archived filesystem leave the node archive (the
  // filesystem itself is the archive entry)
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

  // The name is free again, so restore renames
  let fs_new = filesystem("archival").await;
  let restored_fs =
    query::filesystem::restore_filesystem(fs.id.clone())
      .await
      .unwrap();
  assert_eq!(restored_fs.name, "archival (restored)");
  assert!(restored_fs.archived.is_none());
  // Its archived nodes are back in the node archive
  assert_eq!(
    query::node::list_archived_nodes(
      None,
      Vec::new(),
      &[],
      Page::ALL
    )
    .await
    .unwrap()
    .len(),
    1,
  );

  // Purging a filesystem (delete twice) cascades all its nodes,
  // archived ones included
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  let left: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM nodes WHERE filesystem = $1",
  )
  .bind(crate::db::sql::id_uuid(&fs.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(left, 0);

  // Batch delete: first call archives, second call purges
  let batch = query::filesystem::batch_delete_filesystems(vec![
    fs_new.id.clone(),
  ])
  .await
  .unwrap();
  assert!(batch[0].archived.is_some());
  query::filesystem::batch_delete_filesystems(vec![
    fs_new.id.clone(),
  ])
  .await
  .unwrap();
  assert!(
    query::filesystem::list_archived_filesystems(
      None,
      &[],
      Page::ALL
    )
    .await
    .unwrap()
    .is_empty()
  );

  // Clean up the archived secrets for later suites
  query::secret::batch_delete_secrets(vec![secret.id.clone()])
    .await
    .unwrap();
  query::secret::batch_delete_secrets(vec![secret.id.clone()])
    .await
    .unwrap();
}

/// Environments: name uniqueness among the living, the
/// archive-before-delete cycle (archived rows stop resolving by
/// name and hide their secrets), restore renaming, the purge
/// cascade onto secrets, and the derived unrotated_secrets count.
pub(super) async fn environments_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use cicada_client::api::write::UpdateEnvironment;

  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("env-suite"),
      description: String::from("environment suite"),
      encryption_key: None,
    })
    .await
    .unwrap();
  let duplicate =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("env-suite"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .expect_err("duplicate active environment name should fail");
  // The dispatcher maps unique violations to 409 CONFLICT.
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(duplicate).status,
    mogh_error::StatusCode::CONFLICT
  );
  // Unrelated errors pass through unchanged.
  let unrelated = query::environment::get_environment(
    "env_01K3W3PBM6XVN9V9NKFPYVJH5H",
  )
  .await
  .expect_err("missing environment should fail");
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(unrelated).status,
    mogh_error::StatusCode::NOT_FOUND
  );

  // A secret holding data under a key the environment does not
  // carry counts as unrotated.
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("env-suite-secret"),
      environment: env.id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("env-suite"),
  )
  .await
  .unwrap();
  assert_eq!(
    query::environment::get_environment(&env.id.0)
      .await
      .unwrap()
      .unrotated_secrets,
    1
  );
  assert_eq!(
    query::secret::list_unrotated_secrets(
      &env.id,
      &encryption_key.id
    )
    .await
    .unwrap()
    .len(),
    0,
    "secrets already on the target key are not in the rotation set",
  );
  // Adopting the key clears the count.
  query::environment::update_environment(&UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    parent: None,
    id: env.id.clone(),
    name: None,
    description: None,
    encryption_key: Some(encryption_key.id.clone()),
  })
  .await
  .unwrap();
  assert_eq!(
    query::environment::get_environment(&env.id.0)
      .await
      .unwrap()
      .unrotated_secrets,
    0
  );

  // Archiving stops name resolution and hides the secrets from
  // the active listings; the rows stay for restore.
  let archived =
    query::environment::delete_environment(env.id.clone())
      .await
      .unwrap();
  assert!(archived.archived.is_some());
  assert!(
    crate::db::tests::find_environment_by_path("env-suite")
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .iter()
    .all(|s| s.id.0 != secret.id.0)
  );
  let archive = query::environment::list_archived_environments(
    None,
    &[],
    Page::ALL,
  )
  .await
  .unwrap();
  assert_eq!(archive.len(), 1);
  assert_eq!(archive[0].secrets, 1);

  // An archived name never blocks a new environment; restore then
  // renames.
  let usurper =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("env-suite"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  let restored =
    query::environment::restore_environment(env.id.clone())
      .await
      .unwrap();
  assert_eq!(restored.name, "env-suite (restored)");
  assert!(
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .iter()
    .any(|s| s.id.0 == secret.id.0),
    "restoring the environment brings its secrets back",
  );

  // Purging cascades the environment's secrets.
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  assert_eq!(
    query::secret::get_secret(&secret.id.0)
      .await
      .unwrap_err()
      .status,
    axum::http::StatusCode::NOT_FOUND
  );
  query::environment::delete_environment(usurper.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(usurper.id.clone())
    .await
    .unwrap();
}

/// The batch restore resolvers of the remaining families. Secrets
/// follow the restore capability (403 when the client holds it
/// nowhere, the ids it cannot restore left out otherwise) and the
/// all or
/// nothing contract of `restore_all_in_tx` (a failing id rolls
/// back the earlier restores; siblings sharing a name restore
/// under distinct names); secret / filesystem / key providers and
/// encryption keys are admin only, keys refuse to come back under
/// an archived provider (rolling back the batch), and a restored
/// secret provider's mappings resolve again.
pub(super) async fn batch_restore_families_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::write::{
      BatchRestoreEncryptionKeys, BatchRestoreProviders,
      BatchRestoreSecrets,
    },
    entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderKind,
      secret::SecretId, secret_mapping::SecretMappingMode,
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::{
    query::{
      encryption_key as ek, provider as fp, provider as kp,
      provider as sp, secret_mapping as sm,
    },
    sql::{id_uuid, new_id},
  };

  let admin =
    write_args(user_client("brf-admin", true, Vec::new()).await);
  let writer = write_args(
    user_client(
      "brf-writer",
      false,
      vec![String::from("brf-writers")],
    )
    .await,
  );
  let reader = write_args(
    user_client(
      "brf-reader",
      false,
      vec![String::from("brf-readers")],
    )
    .await,
  );

  // ==== SECRETS ====
  // An environment on a seeded key, two secrets holding data.
  let key = seeded_memory_key("brf-key", 31).await;
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("brf-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let mut secrets = Vec::new();
  for (name, value) in [("brf-a", "alpha"), ("brf-b", "beta")] {
    let secret = query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from(name),
        environment: env.id.clone(),
        description: String::new(),
      },
    )
    .await
    .unwrap();
    let data = crate::encryption::encrypt_data(
      &key.id.0,
      value.as_bytes(),
      &secret.id.0,
    )
    .await
    .unwrap();
    query::secret::update_secret_data(
      secret.id.clone(),
      key.id.clone(),
      data,
    )
    .await
    .unwrap();
    secrets.push(secret);
  }
  for (name, group, write) in [
    ("brf-writers", "brf-writers", true),
    ("brf-readers", "brf-readers", false),
  ] {
    query::policy::create_policy(CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from(group)]),
      roles: Some(vec![String::from(if write {
        "writer"
      } else {
        "reader"
      })]),
      capabilities: None,
      environments: scope(Some(vec![env.id.clone()])),
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
  }
  let ids = || vec![secrets[0].id.clone(), secrets[1].id.clone()];
  let archived = |id: &SecretId| {
    let id = id.0.clone();
    async move {
      query::secret::get_secret(&id)
        .await
        .unwrap()
        .archived
        .is_some()
    }
  };
  for secret in &secrets {
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
  }

  // Read-only access: like the other batch writes, a client
  // holding `secret:restore` nowhere is refused (403), and nothing
  // moves. One holding it somewhere has the ids it cannot restore
  // filtered out instead (see the permission gate).
  let err = BatchRestoreSecrets { ids: ids() }
    .resolve(&reader)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(archived(&secrets[0].id).await);
  assert!(archived(&secrets[1].id).await);

  // Write access: both come back in request order, decrypted,
  // carrying the real environment name.
  let restored = BatchRestoreSecrets { ids: ids() }
    .resolve(&writer)
    .await
    .unwrap();
  assert_eq!(
    restored.iter().map(|s| s.id.0.as_str()).collect::<Vec<_>>(),
    [secrets[0].id.0.as_str(), secrets[1].id.0.as_str()]
  );
  assert!(restored.iter().all(|s| s.archived.is_none()));
  assert_eq!(restored[0].data.as_deref(), Some("alpha"));
  assert_eq!(restored[1].data.as_deref(), Some("beta"));
  assert!(restored.iter().all(|s| s.environment_name == "brf-env"));

  // All or nothing: [archived, active] restores the first, then
  // fails on the second (not archived) — and the failure rolls
  // the first restore back, so it is still archived.
  query::secret::delete_secret(secrets[0].id.0.clone())
    .await
    .unwrap();
  let err = BatchRestoreSecrets { ids: ids() }
    .resolve(&admin)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(archived(&secrets[0].id).await);
  assert!(!archived(&secrets[1].id).await);
  // [active, archived] fails at the first position: the archived
  // second is never restored either.
  query::secret::restore_secret(secrets[0].id.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secrets[1].id.0.clone())
    .await
    .unwrap();
  let err = BatchRestoreSecrets { ids: ids() }
    .resolve(&admin)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(!archived(&secrets[0].id).await);
  assert!(archived(&secrets[1].id).await);
  // An unknown id is a 404 (no silent skip), and rolls back the
  // archived id listed before it.
  let err = BatchRestoreSecrets {
    ids: vec![
      secrets[1].id.clone(),
      SecretId::from_u128(new_id().as_u128()),
    ],
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  assert!(archived(&secrets[1].id).await);

  // Two archived siblings sharing a name (the second created
  // once the first sat in the archive) restore in one batch under
  // distinct names: the second sees the first's restore within
  // the batch transaction and takes the next candidate.
  let mut twins = Vec::new();
  for _ in 0..2 {
    let twin = query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from("brf-twin"),
        environment: env.id.clone(),
        description: String::new(),
      },
    )
    .await
    .unwrap();
    query::secret::delete_secret(twin.id.0.clone())
      .await
      .unwrap();
    twins.push(twin);
  }
  let restored = BatchRestoreSecrets {
    ids: vec![twins[0].id.clone(), twins[1].id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    restored.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
    ["brf-twin", "brf-twin (restored)"]
  );
  assert_eq!(
    query::secret::get_secret(&twins[1].id.0)
      .await
      .unwrap()
      .name,
    "brf-twin (restored)"
  );

  // ==== SECRET PROVIDERS ====
  let sp_id = new_id();
  let provider = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: sp_id,
    name: String::from("brf-sp"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.example.com:8200"),
    auth_endpoint: None,
    credential_id: None,
    token_path: Some(String::from("/run/secrets/vault-token")),
    encryption_key: None,
    credential: None,
    cache_ttl_secs: 120,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  sm::create_secret_mapping(sm::CreateSecretMappingQuery {
    id: new_id(),
    name: String::from("brf-mapping"),
    environment: id_uuid(&env.id).unwrap(),
    provider: sp_id,
    position: 0,
    mode: SecretMappingMode::Map,
    path: String::from("secret/data/brf"),
    field: None,
  })
  .await
  .unwrap();
  let chain_len = || async {
    sm::mappings_for_environments(std::slice::from_ref(&env.id))
      .await
      .unwrap()
      .get(&env.id.0)
      .map(|chain| chain.len())
      .unwrap_or(0)
  };
  assert_eq!(chain_len().await, 1);
  // Archived: the mapping chain no longer resolves through it.
  sp::delete_provider(provider.id.0.clone()).await.unwrap();
  assert_eq!(chain_len().await, 0);
  let err = BatchRestoreProviders {
    ids: vec![provider.id.clone()],
  }
  .resolve(&writer)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    sp::get_provider(&provider.id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  );
  let restored = BatchRestoreProviders {
    ids: vec![provider.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].id.0, provider.id.0);
  assert!(restored[0].archived.is_none());
  assert_eq!(chain_len().await, 1);

  // ==== FILESYSTEM PROVIDERS ====
  let fs_provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("brf-fp"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://git.example.com"),
    poll_interval_secs: 60,
    token_path: Some(String::from("/run/secrets/git-token")),
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  fp::delete_provider(fs_provider.id.0.clone()).await.unwrap();
  let err = BatchRestoreProviders {
    ids: vec![fs_provider.id.clone()],
  }
  .resolve(&writer)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    fp::get_provider(&fs_provider.id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  );
  let restored = BatchRestoreProviders {
    ids: vec![fs_provider.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].id.0, fs_provider.id.0);
  assert!(restored[0].archived.is_none());

  // ==== KEY PROVIDERS + ENCRYPTION KEYS ====
  let key_provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("brf-kp"),
    kind: ProviderKind::Vault,
    endpoint: String::from("http://127.0.0.1:8200"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(String::from("/var/lib/cicada/vault-token")),
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: None,
    credential: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let mut remote_query = disk_key_query("brf-remote");
  remote_query.kind = EncryptionKeyKind::External;
  remote_query.path = None;
  remote_query.key = Some(String::from("secret/cicada/brf"));
  remote_query.provider = Some(id_uuid(&key_provider.id).unwrap());
  let remote = ek::create_encryption_key(remote_query).await.unwrap();
  let local = disk_key("brf-local").await;
  for key in [&remote, &local] {
    ek::delete_encryption_key(key.id.0.clone()).await.unwrap();
  }
  kp::delete_provider(key_provider.id.0.clone())
    .await
    .unwrap();
  let key_archived = |id: &str| {
    let id = String::from(id);
    async move {
      ek::get_encryption_key(&id)
        .await
        .unwrap()
        .archived
        .is_some()
    }
  };

  for err in [
    BatchRestoreProviders {
      ids: vec![key_provider.id.clone()],
    }
    .resolve(&writer)
    .await
    .unwrap_err(),
    BatchRestoreEncryptionKeys {
      ids: vec![local.id.clone()],
    }
    .resolve(&writer)
    .await
    .unwrap_err(),
  ] {
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  assert!(key_archived(&local.id.0).await);
  assert!(
    kp::get_provider(&key_provider.id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  );

  // The local key would restore, but the remote one refuses
  // while its provider sits in the archive — and that rolls the
  // local restore back too.
  let err = BatchRestoreEncryptionKeys {
    ids: vec![local.id.clone(), remote.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("brf-kp"),
    "{:#}",
    err.error
  );
  assert!(key_archived(&local.id.0).await);
  assert!(key_archived(&remote.id.0).await);
  // Provider back first, then both keys in one batch.
  let restored = BatchRestoreProviders {
    ids: vec![key_provider.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert!(restored[0].archived.is_none());
  // On a busy pool: the batch runs on its transaction's one
  // connection, and must not wait on a second one while holding it
  // (concurrent batches would each hold one and wait for another).
  let pool = crate::db::pool();
  let mut held = Vec::new();
  for _ in 1..pool.options().get_max_connections() {
    held.push(pool.acquire().await.unwrap());
  }
  let restored = tokio::time::timeout(
    std::time::Duration::from_secs(5),
    BatchRestoreEncryptionKeys {
      ids: vec![local.id.clone(), remote.id.clone()],
    }
    .resolve(&admin),
  )
  .await
  .expect("the batch restore waited on a second connection")
  .unwrap();
  drop(held);
  assert_eq!(
    restored.iter().map(|k| k.id.0.as_str()).collect::<Vec<_>>(),
    [local.id.0.as_str(), remote.id.0.as_str()]
  );
  assert!(restored.iter().all(|k| k.archived.is_none()));

  // Cleanup: keys before their provider (FK), everything two
  // stage. The environment purge cascades its secrets / mappings.
  purge_key(&remote.id).await;
  purge_key(&local.id).await;
  for _ in 0..2 {
    kp::delete_provider(key_provider.id.0.clone())
      .await
      .unwrap();
    sp::delete_provider(provider.id.0.clone()).await.unwrap();
    fp::delete_provider(fs_provider.id.0.clone()).await.unwrap();
  }
  purge_env(&env.id).await;
  purge_key(&key.id).await;
}

/// The non-admin batch node / filesystem contract after the
/// `the permission gate` convention: ids the client cannot write are
/// dropped silently (request order kept), while an unknown id
/// refuses the whole request before anything happens; the
/// interpolation settings are validated before any write, so a
/// bad environment name restores / deletes nothing; and filesystem
/// write responses carry the real `unrotated_nodes`.
pub(super) async fn batch_permission_filter_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::write::{
      BatchDeleteFilesystems, BatchDeleteNodes,
      BatchRestoreFilesystems, BatchRestoreNodes, DeleteNode,
      RestoreNode,
    },
    entities::filesystem::FilesystemId,
  };
  use mogh_resolver::Resolve as _;

  use crate::db::sql::new_id;

  let admin =
    write_args(user_client("bpf-admin", true, Vec::new()).await);
  let user = write_args(
    user_client("bpf-user", false, vec![String::from("bpf-group")])
      .await,
  );
  let granted = filesystem("bpf-granted").await;
  let denied = filesystem("bpf-denied").await;
  query::policy::create_policy(CreatePolicy {
    name: String::from("bpf-policy"),
    enabled: true,
    groups: Some(vec![String::from("bpf-group")]),
    // The reader role: what the naming rule takes for a
    // filesystem restore.
    roles: Some(vec![String::from("reader")]),
    capabilities: Some(vec![
      Capability::FileCreate,
      Capability::FileUpdate,
      Capability::FileMove,
      Capability::FileDelete,
      Capability::FileRestore,
      Capability::FilesystemRestore,
    ]),
    environments: None,
    filesystems: scope(Some(vec![granted.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let g1 = node(&granted.id, 1, "g1.txt", NodeKind::File).await;
  let g2 = node(&granted.id, 1, "g2.txt", NodeKind::File).await;
  let d1 = node(&denied.id, 1, "d1.txt", NodeKind::File).await;
  let unknown = NodeId::from_u128(new_id().as_u128());
  let node_archived = |id: &NodeId| {
    let id = id.0.clone();
    async move {
      query::node::get_node(&id).await.unwrap().archived.is_some()
    }
  };
  let bad_env = || vec![String::from("bpf-no-such-env")];

  // Delete: the ungranted id drops out, the rest go in order.
  let deleted = BatchDeleteNodes {
    ids: vec![d1.id.clone(), g1.id.clone(), g2.id.clone()],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&user)
  .await
  .unwrap();
  assert_eq!(
    deleted.iter().map(|n| n.id.0.as_str()).collect::<Vec<_>>(),
    [g1.id.0.as_str(), g2.id.0.as_str()]
  );
  assert!(deleted.iter().all(|n| n.archived.is_some()));
  assert!(!node_archived(&d1.id).await);

  // An unknown id fails the batch before anything happens.
  let err = BatchRestoreNodes {
    ids: vec![g1.id.clone(), unknown.clone()],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  assert!(node_archived(&g1.id).await);
  let err = BatchDeleteNodes {
    ids: vec![d1.id.clone(), unknown.clone()],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  assert!(!node_archived(&d1.id).await);

  // Interpolation is validated before the restore: an environment
  // no policy can grant fails the request and restores nothing —
  // batch and single.
  let err = BatchRestoreNodes {
    ids: vec![g1.id.clone(), g2.id.clone()],
    interpolated: true,
    environments: bad_env(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(node_archived(&g1.id).await);
  assert!(node_archived(&g2.id).await);
  let err = RestoreNode {
    id: g1.id.clone(),
    interpolated: true,
    environments: bad_env(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(node_archived(&g1.id).await);

  // The restore proper: the ungranted (active) id drops out.
  let restored = BatchRestoreNodes {
    ids: vec![d1.id.clone(), g1.id.clone(), g2.id.clone()],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&user)
  .await
  .unwrap();
  assert_eq!(
    restored.iter().map(|n| n.id.0.as_str()).collect::<Vec<_>>(),
    [g1.id.0.as_str(), g2.id.0.as_str()]
  );
  assert!(restored.iter().all(|n| n.archived.is_none()));

  // Deletes validate the same way: nothing archived.
  let err = DeleteNode {
    id: g1.id.clone(),
    move_children: None,
    interpolated: true,
    environments: bad_env(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(!node_archived(&g1.id).await);
  let err = BatchDeleteNodes {
    ids: vec![g1.id.clone()],
    interpolated: true,
    environments: bad_env(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(!node_archived(&g1.id).await);
  // For an admin an unknown name simply resolves to nothing.
  let deleted = DeleteNode {
    id: g2.id.clone(),
    move_children: None,
    interpolated: true,
    environments: bad_env(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);
  let restored = RestoreNode {
    id: g2.id.clone(),
    interpolated: true,
    environments: bad_env(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert!(!node_archived(&g2.id).await);

  // ==== FILESYSTEMS ====
  // A node holding data under another key than the filesystem's
  // (none) counts as unrotated: the write responses report it.
  let key = seeded_memory_key("bpf-key", 41).await;
  let data =
    crate::encryption::encrypt_data(&key.id.0, b"bpf-data", &g1.id.0)
      .await
      .unwrap();
  query::node::update_node_data_on(
    crate::db::pool(),
    g1.id.clone(),
    key.id.clone(),
    data,
    8,
  )
  .await
  .unwrap();
  let unknown_fs = FilesystemId::from_u128(new_id().as_u128());
  // A filesystem's own archive takes `filesystem:delete`, which the
  // member holds nowhere: 403, whatever its file capabilities.
  let err = BatchDeleteFilesystems {
    ids: vec![denied.id.clone(), granted.id.clone()],
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  for filesystem in [&denied, &granted] {
    assert!(
      query::filesystem::fetch_any(&filesystem.id)
        .await
        .unwrap()
        .archived
        .is_none()
    );
  }
  // The admin's batch: the write responses report the unrotated
  // node.
  let deleted = BatchDeleteFilesystems {
    ids: vec![granted.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);
  assert!(deleted[0].archived.is_some());
  assert_eq!(deleted[0].unrotated_nodes, 1);
  // The member holds `filesystem:restore` on the granted filesystem
  // alone: its batch skips the other ids, an unknown one included
  // (no grant covers it), and restores the granted one. For an
  // admin the restore itself reports the unknown one missing.
  let restored = BatchRestoreFilesystems {
    ids: vec![
      unknown_fs.clone(),
      denied.id.clone(),
      granted.id.clone(),
    ],
  }
  .resolve(&user)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].id, granted.id);
  assert!(restored[0].archived.is_none());
  assert_eq!(restored[0].unrotated_nodes, 1);
  let err = BatchRestoreFilesystems {
    ids: vec![unknown_fs],
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  // Cleanup.
  purge_fs(&granted.id).await;
  purge_fs(&denied.id).await;
  purge_key(&key.id).await;
}

/// The BatchDelete resolvers with no other coverage: admin only,
/// a happy path each, and the two stage archive / purge for the
/// archivable families (an in-use encryption key refuses the
/// archive, an admin never deletes itself). Key providers through
/// DeleteProvider as well: an active key on the provider
/// refuses the archive, an archived one the purge.
pub(super) async fn batch_delete_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::write::{
      BatchDeleteCheckpoints, BatchDeleteDevices,
      BatchDeleteEncryptionKeys, BatchDeleteEnvironments,
      BatchDeleteOnboardingKeys, BatchDeletePolicies,
      BatchDeleteProviders, BatchDeleteUsers, CreateDevice,
      DeleteProvider,
    },
    entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderId,
      provider::ProviderKind,
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::{
    query::{
      checkpoint as cp, encryption_key as ek, provider as fp,
      provider as kp, provider as sp,
    },
    sql::{id_uuid, new_id},
  };

  let admin_client = user_client("bd-admin", true, Vec::new()).await;
  let admin_id = match &admin_client {
    crate::auth::middleware::Client::User(user) => user.id.clone(),
    _ => unreachable!(),
  };
  let admin = write_args(admin_client);
  let user =
    write_args(user_client("bd-user", false, Vec::new()).await);

  // ==== USERS ==== (the requesting admin is never deleted)
  let mut users = Vec::new();
  for name in ["bd-u1", "bd-u2"] {
    users.push(
      query::user::create_user(CreateUser {
        username: String::from(name),
        password: None,
        avatar: None,
        enabled: true,
        groups: None,
        admin: None,
        cidr_whitelist: None,
      })
      .await
      .unwrap()
      .id,
    );
  }
  let err = BatchDeleteUsers { ids: users.clone() }
    .resolve(&user)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let deleted = BatchDeleteUsers {
    ids: vec![admin_id.clone(), users[0].clone(), users[1].clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    deleted.iter().map(|u| u.id.0.as_str()).collect::<Vec<_>>(),
    [users[0].0.as_str(), users[1].0.as_str()]
  );
  query::user::get_user(&admin_id.0).await.unwrap();
  assert_eq!(
    query::user::get_user(&users[0].0).await.unwrap_err().status,
    StatusCode::NOT_FOUND
  );

  // ==== DEVICES ====
  let mut devices = Vec::new();
  for name in ["bd-d1", "bd-d2"] {
    devices.push(
      query::device::create_device(CreateDevice {
        name: String::from(name),
        public_keys: vec![test_public_key(&format!("{name}-pk"))],
        enabled: true,
        groups: Vec::new(),
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      })
      .await
      .unwrap()
      .id,
    );
  }
  let err = BatchDeleteDevices {
    ids: devices.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let deleted = BatchDeleteDevices {
    ids: devices.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert_eq!(
    query::device::get_device(&devices[0].0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // ==== ONBOARDING KEYS ====
  let mut onboarding = Vec::new();
  for name in ["bd-ok1", "bd-ok2"] {
    onboarding.push(
      query::onboarding_key::create_onboarding_key(
        query::onboarding_key::CreateOnboardingKeyQuery {
          name: String::from(name),
          public_key: Some(format!("{name}-pk")),
          post_quantum: None,
          enabled: true,
          expires_at: None,
          groups: None,
          cidr_whitelist: Vec::new(),
          device_key_max_age_secs: 0,
          device_delete_after_disconnect_secs: 0,
          issuer_id: None,
          rule_id: None,
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  let err = BatchDeleteOnboardingKeys {
    ids: onboarding.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let deleted = BatchDeleteOnboardingKeys {
    ids: onboarding.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert_eq!(
    query::onboarding_key::get_onboarding_key(&onboarding[0].0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // ==== CHECKPOINTS ====
  let key = seeded_memory_key("bd-key", 51).await;
  let fs = filesystem("bd-fs").await;
  let file = node(&fs.id, 1, "bd.txt", NodeKind::File).await;
  // Real ciphertext: the delete response decrypts lossily, so a
  // row it cannot decrypt would silently drop out of it.
  let mut checkpoints = Vec::new();
  for tag in ["bd-cp1", "bd-cp2", "bd-cp3"] {
    let checkpoint = crate::encryption::encrypt_checkpoint(
      CheckpointTarget::Node(file.id.clone()),
      Some(String::from(tag)),
      None,
      key.id.clone(),
      tag.as_bytes(),
    )
    .await
    .unwrap();
    checkpoints.push(
      cp::create_checkpoint_on(
        &mut crate::db::pool().acquire().await.unwrap(),
        checkpoint,
      )
      .await
      .unwrap()
      .id,
    );
  }
  let err = BatchDeleteCheckpoints {
    ids: checkpoints.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // The file's newest checkpoint (bd-cp3, its current value) is
  // refused, and with it the whole batch.
  let err = BatchDeleteCheckpoints {
    ids: checkpoints.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("'bd-cp3'"));
  cp::get_checkpoint(&checkpoints[0].0).await.unwrap();
  let deleted = BatchDeleteCheckpoints {
    ids: checkpoints[..2].to_vec(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert_eq!(
    deleted
      .iter()
      .map(|c| c.data.as_deref())
      .collect::<Vec<_>>(),
    [Some("bd-cp1"), Some("bd-cp2")]
  );
  assert_eq!(
    cp::get_checkpoint(&checkpoints[0].0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // ==== POLICIES ====
  let mut policies = Vec::new();
  for name in ["bd-p1", "bd-p2"] {
    policies.push(
      query::policy::create_policy(CreatePolicy {
        name: String::from(name),
        enabled: true,
        groups: None,
        roles: None,
        capabilities: None,
        environments: None,
        filesystems: None,
        encryption_keys: None,
        providers: Default::default(),
        managed_groups: Default::default(),
      })
      .await
      .unwrap()
      .id,
    );
  }
  let err = BatchDeletePolicies {
    ids: policies.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let deleted = BatchDeletePolicies {
    ids: policies.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert_eq!(
    query::policy::get_policy(policies[0].0.clone())
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // ==== ENVIRONMENTS ==== (two stage)
  let envs =
    vec![environment("bd-env1").await, environment("bd-env2").await];
  let err = BatchDeleteEnvironments { ids: envs.clone() }
    .resolve(&user)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let archived = BatchDeleteEnvironments { ids: envs.clone() }
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(archived.len(), 2);
  assert!(archived.iter().all(|e| e.archived.is_some()));
  let purged = BatchDeleteEnvironments { ids: envs.clone() }
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(purged.len(), 2);
  assert!(
    crate::db::tests::find_environment_by_path("bd-env1")
      .await
      .unwrap()
      .is_none()
  );
  assert_eq!(
    query::environment::get_environment(&envs[0].0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // ==== SECRET PROVIDERS ==== (two stage)
  let mut providers = Vec::new();
  for name in ["bd-sp1", "bd-sp2"] {
    providers.push(
      sp::create_provider(sp::CreateProviderQuery {
        kms_id: None,
        certificate_path: None,
        certificate_key_path: None,
        poll_interval_secs: 300,
        id: new_id(),
        name: String::from(name),
        kind: ProviderKind::Vault,
        endpoint: String::from("https://vault.example.com:8200"),
        auth_endpoint: None,
        credential_id: None,
        token_path: Some(String::from("/run/secrets/vault-token")),
        encryption_key: None,
        credential: None,
        cache_ttl_secs: 120,
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        jwt_path: None,
      })
      .await
      .unwrap()
      .id,
    );
  }
  let err = BatchDeleteProviders {
    ids: providers.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let archived = BatchDeleteProviders {
    ids: providers.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(archived.len(), 2);
  assert!(archived.iter().all(|p| p.archived.is_some()));
  let purged = BatchDeleteProviders {
    ids: providers.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(purged.len(), 2);
  assert_eq!(
    sp::get_provider(&providers[0].0).await.unwrap_err().status,
    StatusCode::NOT_FOUND
  );

  // ==== FILESYSTEM PROVIDERS ==== (two stage)
  let mut fs_providers = Vec::new();
  for name in ["bd-fp1", "bd-fp2"] {
    fs_providers.push(
      fp::create_provider(fp::CreateProviderQuery {
        auth_endpoint: None,
        kms_id: None,
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        certificate_path: None,
        certificate_key_path: None,
        cache_ttl_secs: 120,
        credential_id: None,
        id: new_id(),
        name: String::from(name),
        kind: ProviderKind::Git,
        endpoint: String::from("https://git.example.com"),
        poll_interval_secs: 60,
        token_path: Some(String::from("/run/secrets/git-token")),
        encryption_key: None,
        credential: None,
        jwt_path: None,
      })
      .await
      .unwrap()
      .id,
    );
  }
  let err = BatchDeleteProviders {
    ids: fs_providers.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let archived = BatchDeleteProviders {
    ids: fs_providers.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(archived.len(), 2);
  assert!(archived.iter().all(|p| p.archived.is_some()));
  let purged = BatchDeleteProviders {
    ids: fs_providers.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(purged.len(), 2);
  assert_eq!(
    fp::get_provider(&fs_providers[0].0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // ==== KEY PROVIDERS ==== (two stage; keys on them refuse)
  let key_provider = async |name: &str| {
    kp::create_provider(kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: None,
      credential: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap()
    .id
  };
  // An External key on the provider (the KMS is not contacted at
  // the query layer).
  let remote_key = async |name: &str, provider: &ProviderId| {
    let mut query = disk_key_query(name);
    query.kind = EncryptionKeyKind::External;
    query.path = None;
    query.key = Some(format!("secret/cicada/{name}"));
    query.provider = Some(id_uuid(provider).unwrap());
    ek::create_encryption_key(query).await.unwrap().id
  };
  let provider_archived = async |id: &ProviderId| {
    kp::get_provider(&id.0).await.unwrap().archived.is_some()
  };
  let delete_provider = async |id: &ProviderId, args| {
    DeleteProvider { id: id.clone() }.resolve(args).await
  };

  // DeleteProvider: an active key refuses the archive...
  let pinned = key_provider("bd-kp-pinned").await;
  let pinned_key = remote_key("bd-kp-pinned-key", &pinned).await;
  let err = delete_provider(&pinned, &user).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = delete_provider(&pinned, &admin).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(!format!("{:#}", err.error).contains("(archived)"));
  assert!(!provider_archived(&pinned).await);
  // ...an archived one lets it archive, but refuses the purge...
  ek::delete_encryption_key(pinned_key.0.clone())
    .await
    .unwrap();
  let archived = delete_provider(&pinned, &admin).await.unwrap();
  assert!(archived.archived.is_some());
  let err = delete_provider(&pinned, &admin).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("(archived)"));
  assert!(provider_archived(&pinned).await);
  // ...until the key is purged too.
  ek::delete_encryption_key(pinned_key.0.clone())
    .await
    .unwrap();
  delete_provider(&pinned, &admin).await.unwrap();
  assert_eq!(
    kp::get_provider(&pinned.0).await.unwrap_err().status,
    StatusCode::NOT_FOUND
  );

  // BatchDeleteProviders: admin only, two stage.
  let mut key_providers = Vec::new();
  for name in ["bd-kp1", "bd-kp2"] {
    key_providers.push(key_provider(name).await);
  }
  let err = BatchDeleteProviders {
    ids: key_providers.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // One provider still holding an active key refuses the whole
  // batch, checked over every id before anything is deleted.
  let busy = key_provider("bd-kp-busy").await;
  let busy_key = remote_key("bd-kp-busy-key", &busy).await;
  let err = BatchDeleteProviders {
    ids: vec![key_providers[0].clone(), busy.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(!provider_archived(&key_providers[0]).await);
  assert!(!provider_archived(&busy).await);
  let archived = BatchDeleteProviders {
    ids: key_providers.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(archived.len(), 2);
  assert!(archived.iter().all(|p| p.archived.is_some()));
  let purged = BatchDeleteProviders {
    ids: key_providers.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(purged.len(), 2);
  assert_eq!(
    kp::get_provider(&key_providers[0].0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );
  // Cleanup: the busy provider goes once its key does.
  ek::delete_encryption_key(busy_key.0.clone()).await.unwrap();
  ek::delete_encryption_key(busy_key.0.clone()).await.unwrap();
  for _ in 0..2 {
    BatchDeleteProviders {
      ids: vec![busy.clone()],
    }
    .resolve(&admin)
    .await
    .unwrap();
  }

  // ==== ENCRYPTION KEYS ==== (two stage; in use refuses)
  let spare = disk_key("bd-spare").await;
  let err = BatchDeleteEncryptionKeys {
    ids: vec![spare.id.clone()],
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // `key` is in use through the remaining checkpoint of the active
  // file (bd-cp3), and through a filesystem.
  keyed_filesystem("bd-keyed-fs", &key.id).await;
  let err = BatchDeleteEncryptionKeys {
    ids: vec![spare.id.clone(), key.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // The in-use check runs over every id first: the spare stays
  // active too.
  assert!(
    ek::get_encryption_key(&spare.id.0)
      .await
      .unwrap()
      .archived
      .is_none()
  );
  let archived = BatchDeleteEncryptionKeys {
    ids: vec![spare.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(archived.len(), 1);
  assert!(archived[0].archived.is_some());
  let purged = BatchDeleteEncryptionKeys {
    ids: vec![spare.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(purged.len(), 1);
  assert_eq!(
    ek::get_encryption_key(&spare.id.0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // Cleanup.
  let keyed =
    query::filesystem::get_filesystem(String::from("bd-keyed-fs"))
      .await
      .unwrap();
  purge_fs(&keyed.id).await;
  purge_fs(&fs.id).await;
  purge_key(&key.id).await;
}

/// The archive listings by client: admins see the provider and
/// encryption key sections, other users get the same request
/// without them (not an error), and a policied user sees exactly
/// the archived filesystems / nodes / environments / secrets the
/// policies grant — through `ListArchive` and the per-kind
/// resolvers alike. And the nodes of an archived filesystem are
/// served by no node read until the filesystem is restored.
pub(super) async fn archive_visibility_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::read::{
      ArchiveItem, FindNode, FindNodeMetadata,
      FindNodeMetadataWithPath, FindNodeWithPath, GetFilesystemFiles,
      GetNode, ListArchive, ListArchivedEnvironments,
      ListArchivedFilesystems, ListArchivedNodes,
      ListArchivedProviders, ListArchivedSecrets, ListNodes,
    },
    entities::{filesystem::FilesystemId, provider::ProviderKind},
  };
  use mogh_resolver::Resolve as _;

  use crate::db::{
    query::{provider as fp, provider as kp, provider as sp},
    records::NodeRecord,
    sql::new_id,
  };

  ensure_base_policy().await;
  let admin =
    read_args(user_client("av-admin", true, Vec::new()).await);
  let outsider =
    read_args(user_client("av-outsider", false, Vec::new()).await);
  let member = read_args(
    user_client("av-member", false, vec![String::from("av-group")])
      .await,
  );
  // A non-admin granted everything (all_filesystems +
  // all_environments): unscoped on the content archives, still
  // shut out of the admin sections.
  let unscoped = read_args(
    user_client(
      "av-unscoped",
      false,
      vec![String::from("av-all-group")],
    )
    .await,
  );

  // Fixtures: a granted and an ungranted active filesystem (each
  // with an archived node — archived nodes only list on active
  // filesystems), a granted and an ungranted archived filesystem,
  // a granted and an ungranted environment (each with an archived
  // secret), an archived granted environment, and one archived
  // row of each admin family.
  let fs_g = filesystem("av-fs-granted").await;
  let fs_d = filesystem("av-fs-denied").await;
  let fs_xg = filesystem("av-fs-archived-granted").await;
  let fs_xd = filesystem("av-fs-archived-denied").await;
  let n_g = node(&fs_g.id, 1, "av-g.txt", NodeKind::File).await;
  let n_d = node(&fs_d.id, 1, "av-d.txt", NodeKind::File).await;
  // A tree on the granted filesystem that gets archived, for the
  // node reads.
  let xg_dir =
    node(&fs_xg.id, 1, "av-xg-dir", NodeKind::Folder).await;
  let xg_file =
    node(&fs_xg.id, xg_dir.inode, "av-xg.txt", NodeKind::File).await;
  let env_g = environment("av-env-granted").await;
  let env_d = environment("av-env-denied").await;
  let env_x = environment("av-env-archived").await;
  let mut secrets = Vec::new();
  for (name, env) in [("av-s-g", &env_g), ("av-s-d", &env_d)] {
    secrets.push(
      query::secret::create_secret_without_data(
        query::secret::CreateSecretQuery {
          checkpoint_retention: None,
          name: String::from(name),
          environment: env.clone(),
          description: String::new(),
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  query::policy::create_policy(CreatePolicy {
    name: String::from("av-policy"),
    enabled: true,
    groups: Some(vec![String::from("av-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretList,
      Capability::SecretRead,
      Capability::EnvironmentList,
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ]),
    environments: scope(Some(vec![env_g.clone(), env_x.clone()])),
    filesystems: scope(Some(vec![fs_g.id.clone(), fs_xg.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  query::policy::create_policy(CreatePolicy {
    name: String::from("av-all-policy"),
    enabled: true,
    groups: Some(vec![String::from("av-all-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretList,
      Capability::SecretRead,
      Capability::EnvironmentList,
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ]),
    environments: scope_all(),
    filesystems: scope_all(),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let secret_provider =
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("av-sp"),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap();
  let fs_provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("av-fp"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://git.example.com"),
    poll_interval_secs: 60,
    token_path: Some(String::from("/run/secrets/git-token")),
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let key_provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("av-kp"),
    kind: ProviderKind::Vault,
    endpoint: String::from("http://127.0.0.1:8200"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(String::from("/var/lib/cicada/vault-token")),
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: None,
    credential: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let key = disk_key("av-key").await;

  // Archive everything (first stage deletes).
  for n in [&n_g, &n_d] {
    query::node::delete_node(n.id.clone(), &n.filesystem, None)
      .await
      .unwrap();
  }
  for f in [&fs_xg, &fs_xd] {
    query::filesystem::delete_filesystem(f.id.clone())
      .await
      .unwrap();
  }
  for s in &secrets {
    query::secret::delete_secret(s.0.clone()).await.unwrap();
  }
  query::environment::delete_environment(env_x.clone())
    .await
    .unwrap();
  sp::delete_provider(secret_provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_provider(fs_provider.id.0.clone()).await.unwrap();
  kp::delete_provider(key_provider.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();

  // What each item is, as (kind, id) for set comparisons.
  fn tag(item: &ArchiveItem) -> (&'static str, String) {
    match item {
      ArchiveItem::Filesystem(i) => ("fs", i.filesystem.id.0.clone()),
      ArchiveItem::Node(i) => ("node", i.node.id.0.clone()),
      ArchiveItem::Environment(i) => {
        ("env", i.environment.id.0.clone())
      }
      ArchiveItem::Secret(i) => ("secret", i.id.0.clone()),
      ArchiveItem::Provider(i) => ("provider", i.id.0.clone()),
      ArchiveItem::EncryptionKey(i) => ("key", i.id.0.clone()),
    }
  }
  let list = |client: crate::auth::middleware::Client| async move {
    ListArchive {}
      .resolve(&read_args(client))
      .await
      .unwrap()
      .iter()
      .map(tag)
      .collect::<std::collections::HashSet<_>>()
  };
  let has =
    |set: &std::collections::HashSet<(&str, String)>,
     kind: &'static str,
     id: &str| set.contains(&(kind, String::from(id)));

  // Admin: every section.
  let items = list(admin.client.clone()).await;
  for (kind, id) in [
    ("fs", &fs_xg.id.0),
    ("fs", &fs_xd.id.0),
    ("node", &n_g.id.0),
    ("node", &n_d.id.0),
    ("env", &env_x.0),
    ("secret", &secrets[0].0),
    ("secret", &secrets[1].0),
    ("provider", &secret_provider.id.0),
    ("provider", &fs_provider.id.0),
    ("provider", &key_provider.id.0),
    ("key", &key.id.0),
  ] {
    assert!(has(&items, kind, id), "admin misses {kind} {id}");
  }
  // Outsider: Ok, none of it (the admin sections are simply
  // absent, the rest is ungranted).
  let items = list(outsider.client.clone()).await;
  assert!(
    !items.iter().any(|(kind, id)| {
      matches!(*kind, "provider" | "key")
        || [
          &fs_xg.id.0,
          &fs_xd.id.0,
          &n_g.id.0,
          &n_d.id.0,
          &env_x.0,
          &secrets[0].0,
          &secrets[1].0,
        ]
        .contains(&id)
    }),
    "{items:?}"
  );
  // Member: the granted filesystem (and its node), environment and
  // secret; nothing ungranted, no admin sections.
  let items = list(member.client.clone()).await;
  assert!(has(&items, "fs", &fs_xg.id.0));
  assert!(has(&items, "node", &n_g.id.0));
  assert!(has(&items, "env", &env_x.0));
  assert!(has(&items, "secret", &secrets[0].0));
  assert!(!has(&items, "fs", &fs_xd.id.0));
  assert!(!has(&items, "node", &n_d.id.0));
  assert!(!has(&items, "secret", &secrets[1].0));
  assert!(
    !items
      .iter()
      .any(|(kind, _)| matches!(*kind, "provider" | "key"))
  );

  // The per-kind resolvers narrow the same way.
  let listed = ListArchivedFilesystems {
    terms: vec![String::from("av-fs")],
    limit: Some(0),
    page: None,
  }
  .resolve(&member)
  .await
  .unwrap();
  assert_eq!(
    listed
      .iter()
      .map(|i| i.filesystem.id.0.as_str())
      .collect::<Vec<_>>(),
    [fs_xg.id.0.as_str()]
  );
  let listed = ListArchivedNodes {
    filesystem: None,
    terms: vec![String::from("av-")],
    limit: Some(0),
    page: None,
  }
  .resolve(&member)
  .await
  .unwrap();
  assert_eq!(
    listed
      .iter()
      .map(|i| i.node.id.0.as_str())
      .collect::<Vec<_>>(),
    [n_g.id.0.as_str()]
  );
  // Asking for the ungranted filesystem explicitly is refused.
  let err = ListArchivedNodes {
    filesystem: Some(fs_d.id.clone()),
    terms: Vec::new(),
    limit: Some(0),
    page: None,
  }
  .resolve(&member)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let listed = ListArchivedEnvironments {
    terms: vec![String::from("av-env")],
    limit: Some(0),
    page: None,
  }
  .resolve(&member)
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);
  assert_eq!(listed[0].environment.id.0, env_x.0);
  let capabilities = &listed[0].environment.capabilities;
  assert!(capabilities.contains(&Capability::SecretRead));
  assert!(!capabilities.contains(&Capability::SecretUpdate));
  let listed = ListArchivedSecrets {
    terms: vec![String::from("av-s")],
    limit: Some(0),
    page: None,
  }
  .resolve(&member)
  .await
  .unwrap();
  assert_eq!(
    listed.iter().map(|s| s.id.0.as_str()).collect::<Vec<_>>(),
    [secrets[0].0.as_str()]
  );
  let err = ListArchivedProviders {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
  }
  .resolve(&member)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // The archived containers follow the container lists, in
  // ListArchive as in the per-kind reads: a holder of
  // `environment:list` / `filesystem:list` alone (an
  // `environment-manager` restoring what it archived) sees them, a
  // holder of the content lists alone does not.
  for (group, capabilities) in [
    (
      "av-containers",
      [Capability::EnvironmentList, Capability::FilesystemList],
    ),
    (
      "av-contents",
      [Capability::SecretList, Capability::FileList],
    ),
  ] {
    query::policy::create_policy(CreatePolicy {
      name: format!("{group}-policy"),
      enabled: true,
      groups: Some(vec![String::from(group)]),
      roles: None,
      capabilities: Some(capabilities.to_vec()),
      environments: scope(Some(vec![env_x.clone()])),
      filesystems: scope(Some(vec![fs_xg.id.clone()])),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
  }
  for (group, sees) in
    [("av-containers", true), ("av-contents", false)]
  {
    let client = read_args(
      user_client(
        &format!("{group}-user"),
        false,
        vec![group.into()],
      )
      .await,
    );
    let items = list(client.client.clone()).await;
    assert_eq!(has(&items, "fs", &fs_xg.id.0), sees, "{group}");
    assert_eq!(has(&items, "env", &env_x.0), sees, "{group}");
    let filesystems = ListArchivedFilesystems {
      terms: vec![String::from("av-fs")],
      limit: Some(0),
      page: None,
    }
    .resolve(&client)
    .await
    .unwrap();
    assert_eq!(
      filesystems
        .iter()
        .any(|item| item.filesystem.id.0 == fs_xg.id.0),
      sees,
      "{group}"
    );
    let environments = ListArchivedEnvironments {
      terms: vec![String::from("av-env")],
      limit: Some(0),
      page: None,
    }
    .resolve(&client)
    .await
    .unwrap();
    assert_eq!(
      environments
        .iter()
        .any(|item| item.environment.id.0 == env_x.0),
      sees,
      "{group}"
    );
  }

  // Unscoped non-admin: every content section (granted and
  // "ungranted" alike — there is no list to be absent from), and
  // still none of the admin sections.
  let items = list(unscoped.client.clone()).await;
  for (kind, id) in [
    ("fs", &fs_xg.id.0),
    ("fs", &fs_xd.id.0),
    ("node", &n_g.id.0),
    ("node", &n_d.id.0),
    ("env", &env_x.0),
    ("secret", &secrets[0].0),
    ("secret", &secrets[1].0),
  ] {
    assert!(has(&items, kind, id), "unscoped misses {kind} {id}");
  }
  assert!(
    !items
      .iter()
      .any(|(kind, _)| matches!(*kind, "provider" | "key"))
  );
  // The per-kind resolvers go unscoped the same way (the terms
  // and page still apply), including the explicit filesystem the
  // list-scoped member is refused.
  let listed = ListArchivedFilesystems {
    terms: vec![String::from("av-fs")],
    limit: Some(0),
    page: None,
  }
  .resolve(&unscoped)
  .await
  .unwrap();
  let mut ids = listed
    .iter()
    .map(|i| i.filesystem.id.0.as_str())
    .collect::<Vec<_>>();
  ids.sort();
  let mut expected = [fs_xg.id.0.as_str(), fs_xd.id.0.as_str()];
  expected.sort();
  assert_eq!(ids, expected);
  let listed = ListArchivedNodes {
    filesystem: Some(fs_d.id.clone()),
    terms: Vec::new(),
    limit: Some(0),
    page: None,
  }
  .resolve(&unscoped)
  .await
  .unwrap();
  assert_eq!(
    listed
      .iter()
      .map(|i| i.node.id.0.as_str())
      .collect::<Vec<_>>(),
    [n_d.id.0.as_str()]
  );
  let listed = ListArchivedSecrets {
    terms: vec![String::from("av-s")],
    limit: Some(0),
    page: None,
  }
  .resolve(&unscoped)
  .await
  .unwrap();
  assert_eq!(listed.len(), 2);
  let err = ListArchivedProviders {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
  }
  .resolve(&unscoped)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // ==== an archived filesystem's nodes are served by nothing ====

  // Archiving a filesystem leaves its nodes' rows as they were (a
  // restore brings the tree back), so every node read checks the
  // filesystem itself: whether listed, found by inode, parent +
  // name or path, or fetched by id, the node of an archived
  // filesystem is a 404 (like GetFilesystem and GetFilesystemFiles)
  // to an admin and a granted client alike, until the filesystem
  // is restored.
  async fn node_reads(
    args: &crate::api::ReadArgs,
    filesystem: &FilesystemId,
    folder: &NodeRecord,
    file: &NodeRecord,
  ) -> Vec<(&'static str, StatusCode)> {
    fn status<T>(result: mogh_error::Result<T>) -> StatusCode {
      match result {
        Ok(_) => StatusCode::OK,
        Err(e) => e.status,
      }
    }
    let find = || FindNode {
      filesystem: filesystem.clone(),
      inode: Some(file.inode),
      parent: None,
      name: None,
      interpolated: false,
      environments: Vec::new(),
    };
    vec![
      (
        "ListNodes (root)",
        status(
          ListNodes::all(filesystem.clone(), 1).resolve(args).await,
        ),
      ),
      (
        "ListNodes (folder)",
        status(
          ListNodes::all(filesystem.clone(), folder.inode)
            .resolve(args)
            .await,
        ),
      ),
      (
        "GetNode",
        status(
          GetNode {
            id: file.id.clone(),
            interpolated: false,
            environments: Vec::new(),
          }
          .resolve(args)
          .await,
        ),
      ),
      ("FindNode (inode)", status(find().resolve(args).await)),
      (
        "FindNode (parent + name)",
        status(
          FindNode {
            inode: None,
            parent: Some(folder.inode),
            name: Some(file.name.clone()),
            ..find()
          }
          .resolve(args)
          .await,
        ),
      ),
      (
        "FindNodeMetadata",
        status(
          FindNodeMetadata::with_inode(
            filesystem.clone(),
            file.inode,
            false,
            Vec::new(),
          )
          .resolve(args)
          .await,
        ),
      ),
      (
        "FindNodeWithPath",
        status(
          FindNodeWithPath {
            filesystem: filesystem.clone(),
            path: format!("/{}/{}", folder.name, file.name).into(),
            interpolated: false,
            environments: Vec::new(),
          }
          .resolve(args)
          .await,
        ),
      ),
      (
        "FindNodeMetadataWithPath",
        status(
          FindNodeMetadataWithPath::new(
            filesystem.clone(),
            format!("/{}/{}", folder.name, file.name),
          )
          .resolve(args)
          .await,
        ),
      ),
    ]
  }
  for (label, args) in [
    ("admin", &admin),
    ("member", &member),
    ("unscoped", &unscoped),
  ] {
    let reads = node_reads(args, &fs_xg.id, &xg_dir, &xg_file).await;
    assert!(
      reads
        .iter()
        .all(|(_, status)| *status == StatusCode::NOT_FOUND),
      "{label}: {reads:?}"
    );
    let err = GetFilesystemFiles {
      filesystem: fs_xg.id.clone(),
      path: String::new(),
    }
    .resolve(args)
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND, "{label}");
  }
  query::filesystem::restore_filesystem(fs_xg.id.clone())
    .await
    .unwrap();
  for (label, args) in [
    ("admin", &admin),
    ("member", &member),
    ("unscoped", &unscoped),
  ] {
    let reads = node_reads(args, &fs_xg.id, &xg_dir, &xg_file).await;
    assert!(
      reads.iter().all(|(_, status)| *status == StatusCode::OK),
      "{label}: {reads:?}"
    );
  }
  query::filesystem::delete_filesystem(fs_xg.id.clone())
    .await
    .unwrap();

  // Cleanup: purge the archived rows, then the active fixtures.
  for f in [&fs_xg, &fs_xd] {
    query::filesystem::delete_filesystem(f.id.clone())
      .await
      .unwrap();
  }
  purge_fs(&fs_g.id).await;
  purge_fs(&fs_d.id).await;
  query::environment::delete_environment(env_x).await.unwrap();
  purge_env(&env_g).await;
  purge_env(&env_d).await;
  sp::delete_provider(secret_provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_provider(fs_provider.id.0.clone()).await.unwrap();
  kp::delete_provider(key_provider.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
}

/// A subtree layer wider than half the protocol's bind cap (65,535
/// parameters): the layer walk binds the folders as two arrays, so
/// archiving and purging a folder with 32,768 child folders works.
/// It bound two parameters per folder, and failed (500) as "too
/// many arguments" on the second layer's read.
pub(super) async fn wide_subtree_layer_suite() {
  const WIDTH: i64 = 32_768;
  let fs = filesystem("wide-layer-fs").await;
  let top = node(&fs.id, 1, "wide-top", NodeKind::Folder).await;
  // The children in one statement, on inodes past the counter,
  // which moves past them.
  sqlx::query(
    "WITH counter AS (\
      UPDATE inode_counters SET last_inode = last_inode + $3 \
      WHERE filesystem = $1 RETURNING last_inode - $3 AS base\
    ) \
    INSERT INTO nodes (id, filesystem, inode, parent, name, kind, \
      created_at, updated_at) \
    SELECT gen_random_uuid(), $1, base + i, $2, 'wide-' || i, \
      'Folder', now(), now() \
    FROM counter, generate_series(1, $3) AS i",
  )
  .bind(crate::db::sql::id_uuid(&fs.id).unwrap())
  .bind(top.inode as i64)
  .bind(WIDTH)
  .execute(crate::db::pool())
  .await
  .unwrap();

  let archived =
    query::node::delete_node(top.id.clone(), &fs.id, None)
      .await
      .unwrap();
  assert_eq!(archived.len() as i64, WIDTH + 1);
  assert!(archived.iter().all(|node| node.archived.is_some()));
  let purged = query::node::delete_node(top.id.clone(), &fs.id, None)
    .await
    .unwrap();
  assert_eq!(purged.len() as i64, WIDTH + 1);
  let left: i64 = sqlx::query_scalar(
    "SELECT count(*) FROM nodes WHERE filesystem = $1",
  )
  .bind(crate::db::sql::id_uuid(&fs.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(left, 0);
  purge_fs(&fs.id).await;
}

/// The node archive pages its roots before walking their subtrees
/// (db/query/node.rs list_archived_nodes): every page of one root
/// carries that root's own descendant counts, in the order of the
/// full listing, and the descendants are only walked from the
/// page's roots (the roots CTE ends in the page's LIMIT; it read
/// and counted every archived subtree before).
pub(super) async fn archived_node_pages_suite() {
  let fs = filesystem("archived-pages-fs").await;
  // pages-a: a folder holding a folder (with a file) and a file;
  // pages-b: a folder holding a file; pages-c.txt: a lone file.
  let a = node(&fs.id, 1, "pages-a", NodeKind::Folder).await;
  let a_sub = node(&fs.id, a.inode, "sub", NodeKind::Folder).await;
  node(&fs.id, a_sub.inode, "x.txt", NodeKind::File).await;
  node(&fs.id, a.inode, "y.txt", NodeKind::File).await;
  let b = node(&fs.id, 1, "pages-b", NodeKind::Folder).await;
  node(&fs.id, b.inode, "z.txt", NodeKind::File).await;
  let c = node(&fs.id, 1, "pages-c.txt", NodeKind::File).await;
  for root in [&a, &b, &c] {
    query::node::delete_node(root.id.clone(), &fs.id, None)
      .await
      .unwrap();
  }

  let only_fs = || Some(vec![fs.id.clone()]);
  let summary = |items: Vec<
    cicada_client::entities::node::ArchivedNodeListItem,
  >| {
    items
      .into_iter()
      .map(|item| (item.node.name, item.folders, item.files))
      .collect::<Vec<_>>()
  };
  // Newest archive first.
  let all = summary(
    query::node::list_archived_nodes(
      only_fs(),
      Vec::new(),
      &[],
      Page::ALL,
    )
    .await
    .unwrap(),
  );
  assert_eq!(
    all,
    vec![
      (String::from("pages-c.txt"), 0, 0),
      (String::from("pages-b"), 0, 1),
      (String::from("pages-a"), 1, 2),
    ]
  );
  for (page, expected) in all.iter().enumerate() {
    let listed = summary(
      query::node::list_archived_nodes(
        only_fs(),
        Vec::new(),
        &[],
        Page {
          limit: 1,
          page: page as u32,
        },
      )
      .await
      .unwrap(),
    );
    assert_eq!(listed, vec![expected.clone()], "page {page}");
  }
  assert!(
    query::node::list_archived_nodes(
      only_fs(),
      Vec::new(),
      &[],
      Page { limit: 1, page: 3 }
    )
    .await
    .unwrap()
    .is_empty()
  );
  // The terms narrow the roots before the page is cut.
  assert_eq!(
    summary(
      query::node::list_archived_nodes(
        only_fs(),
        Vec::new(),
        &[String::from("pages-a")],
        Page { limit: 1, page: 0 },
      )
      .await
      .unwrap()
    ),
    vec![(String::from("pages-a"), 1, 2)]
  );

  let plan = query::node::explain_list_archived_nodes(
    only_fs(),
    &[],
    Page { limit: 1, page: 0 },
  )
  .await
  .unwrap();
  let roots = plan
    .iter()
    .position(|line| line.trim() == "CTE roots")
    .expect("a roots CTE");
  assert!(
    plan[roots + 1].trim_start().starts_with("->  Limit"),
    "{}",
    plan.join("\n")
  );

  for root in [&a, &b, &c] {
    query::node::delete_node(root.id.clone(), &fs.id, None)
      .await
      .unwrap();
  }
  purge_fs(&fs.id).await;
}

/// Writes change active nodes and secrets only: an archived node or
/// secret, a node on an archived filesystem and a secret in an
/// archived environment answer every write but the restore and the
/// purge with a 400 asking to restore first, and keep their
/// contents. The resolvers refuse up front; the queries refuse on
/// the row they lock, which is what holds when the archive lands
/// between a resolver's read and its write.
pub(super) async fn archived_write_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::write::{
      CreateNode, CreateSecret, DeleteNode, RestoreNode,
      RestoreSecret, RotateNodeEnvelopeKey, RotateSecretEnvelopeKey,
      UpdateNode, UpdateNodeData, UpdateNodeDataBytes, UpdateSecret,
      UpdateSecretData,
    },
    entities::{
      CheckpointingMode, node::NodeEntity, secret::SecretEntity,
    },
  };
  use mogh_resolver::Resolve as _;

  let key = seeded_memory_key("awrite-key", 95).await;
  let admin =
    write_args(user_client("awrite-admin", true, Vec::new()).await);
  let environment = async |name: &str| {
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id
  };
  let file = async |filesystem: &cicada_client::entities::filesystem::FilesystemId,
                    name: &str| {
    CreateNode {
      filesystem: filesystem.clone(),
      parent: 1,
      name: String::from(name),
      kind: NodeKind::File,
      data: Some(String::from("kept")),
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap()
  };
  let secret = async |name: &str, environment: &EnvironmentId| {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment: environment.clone(),
      description: String::new(),
      data: Some(String::from("kept")),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&admin)
    .await
    .unwrap()
  };

  let fs = keyed_filesystem("awrite-fs", &key.id).await;
  let fs_x = keyed_filesystem("awrite-fs-archived", &key.id).await;
  let env = environment("awrite-env").await;
  let env_x = environment("awrite-env-archived").await;
  let f_arch: NodeEntity = file(&fs.id, "awrite-archived.txt").await;
  let f_carried: NodeEntity =
    file(&fs_x.id, "awrite-carried.txt").await;
  let s_arch: SecretEntity = secret("awrite-archived", &env).await;
  let s_carried: SecretEntity =
    secret("awrite-carried", &env_x).await;

  query::node::delete_node(f_arch.id.clone(), &fs.id, None)
    .await
    .unwrap();
  query::secret::delete_secret(s_arch.id.0.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs_x.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(env_x.clone())
    .await
    .unwrap();

  fn refused<T>(
    label: &str,
    result: mogh_error::Result<T>,
    first: &str,
  ) {
    let Err(e) = result else {
      panic!("{label}: the write went through");
    };
    assert_eq!(e.status, StatusCode::BAD_REQUEST, "{label}: {e:#?}");
    let message = format!("{:#}", e.error);
    assert!(
      message.contains(&format!("restore {first} first")),
      "{label}: {message}"
    );
  }

  // ==== the resolvers ====

  for (node, first) in
    [(&f_arch, "it"), (&f_carried, "the filesystem")]
  {
    refused(
      "UpdateNode (rename)",
      UpdateNode {
        id: node.id.clone(),
        name: Some(String::from("awrite-renamed.txt")),
        ..Default::default()
      }
      .resolve(&admin)
      .await,
      first,
    );
    refused(
      "UpdateNode (mode)",
      UpdateNode {
        id: node.id.clone(),
        checkpointing: Some(CheckpointingMode::Disabled),
        ..Default::default()
      }
      .resolve(&admin)
      .await,
      first,
    );
    refused(
      "UpdateNodeData",
      UpdateNodeData {
        id: node.id.clone(),
        data: String::from("changed"),
        ..Default::default()
      }
      .resolve(&admin)
      .await,
      first,
    );
    refused(
      "RotateNodeEnvelopeKey",
      RotateNodeEnvelopeKey {
        id: node.id.clone(),
        interpolated: false,
        environments: Vec::new(),
      }
      .resolve(&admin)
      .await,
      first,
    );
  }
  // The byte writes address active nodes by inode: an archived one
  // is not found there.
  let err = UpdateNodeDataBytes {
    filesystem: fs.id.clone(),
    inode: f_arch.inode,
    offset: 0,
    data: b"changed".to_vec(),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  for (secret, first) in
    [(&s_arch, "it"), (&s_carried, "the environment")]
  {
    refused(
      "UpdateSecret (rename)",
      UpdateSecret {
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
        id: secret.id.clone(),
        name: Some(String::from("awrite-renamed")),
        environment: None,
        description: None,
      }
      .resolve(&admin)
      .await,
      first,
    );
    refused(
      "UpdateSecret (description)",
      UpdateSecret {
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
        id: secret.id.clone(),
        name: None,
        environment: None,
        description: Some(String::from("changed")),
      }
      .resolve(&admin)
      .await,
      first,
    );
    refused(
      "UpdateSecretData",
      UpdateSecretData {
        id: secret.id.clone(),
        data: String::from("changed"),
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&admin)
      .await,
      first,
    );
    refused(
      "RotateSecretEnvelopeKey",
      RotateSecretEnvelopeKey {
        id: secret.id.clone(),
      }
      .resolve(&admin)
      .await,
      first,
    );
  }

  // ==== the queries, as when the archive lands after the read ====

  for (node, filesystem, first) in [
    (&f_arch, &fs.id, "it"),
    (&f_carried, &fs_x.id, "the filesystem"),
  ] {
    refused(
      "update_node",
      query::node::update_node(
        UpdateNode {
          id: node.id.clone(),
          perm: Some(0o600),
          ..Default::default()
        },
        filesystem,
      )
      .await,
      first,
    );
    refused(
      "update_node_data_checkpointed",
      query::node::update_node_data_checkpointed(
        node.id.clone(),
        filesystem,
        key.id.clone(),
        encrypted_data("awrite-node"),
        7,
        None,
      )
      .await,
      first,
    );
    refused(
      "update_node_envelope",
      query::node::update_node_envelope(
        node.id.clone(),
        key.id.clone(),
        encrypted_data("awrite-node-envelope"),
        "",
      )
      .await,
      first,
    );
  }
  for (secret, environment, first) in [
    (&s_arch, &env, "it"),
    (&s_carried, &env_x, "the environment"),
  ] {
    refused(
      "update_secret",
      query::secret::update_secret(
        UpdateSecret {
          checkpoint_retention: None,
          clear_checkpoint_retention: None,
          id: secret.id.clone(),
          name: None,
          environment: None,
          description: Some(String::from("changed")),
        },
        environment,
      )
      .await,
      first,
    );
    refused(
      "update_secret_data_checkpointed",
      query::secret::update_secret_data_checkpointed(
        secret.id.clone(),
        environment,
        key.id.clone(),
        encrypted_data("awrite-secret"),
        query::checkpoint::CreateCheckpointQuery {
          id: checkpoint_id(),
          target: CheckpointTarget::Secret(secret.id.clone()),
          name: None,
          description: None,
          encryption_key: key.id.clone(),
          data: encrypted_data("awrite-secret"),
        },
        None,
      )
      .await,
      first,
    );
    refused(
      "update_secret_envelope",
      query::secret::update_secret_envelope(
        secret.id.clone(),
        key.id.clone(),
        encrypted_data("awrite-secret-envelope"),
        "",
      )
      .await,
      first,
    );
  }

  // Nothing changed: the contents and names are the archived ones.
  for node in [&f_arch, &f_carried] {
    let stored = query::node::get_node(&node.id.0).await.unwrap();
    assert_eq!(stored.name, node.name);
    assert_eq!(
      crate::encryption::decrypt_node(
        stored,
        &crate::encryption::Interpolation::Disabled
      )
      .await
      .unwrap()
      .data
      .as_deref(),
      Some("kept")
    );
  }
  for secret in [&s_arch, &s_carried] {
    let stored =
      query::secret::get_secret(&secret.id.0).await.unwrap();
    assert_eq!(stored.name, secret.name);
    assert_eq!(stored.description, "");
    assert_eq!(
      crate::encryption::decrypt_secret(stored)
        .await
        .unwrap()
        .data
        .as_deref(),
      Some("kept")
    );
  }

  // ==== restored, they take writes again ====

  RestoreNode {
    id: f_arch.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let written = UpdateNodeData {
    id: f_arch.id.clone(),
    data: String::from("changed"),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(written.data.as_deref(), Some("changed"));
  RestoreSecret {
    id: s_arch.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let written = UpdateSecretData {
    id: s_arch.id.clone(),
    data: String::from("changed"),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(written.data.as_deref(), Some("changed"));

  // The purge stays open to an archived node of an archived
  // filesystem.
  DeleteNode {
    id: f_carried.id.clone(),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let purged = DeleteNode {
    id: f_carried.id.clone(),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(purged.len(), 1);
  assert_eq!(
    query::node::get_node(&f_carried.id.0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  purge_fs(&fs.id).await;
  query::filesystem::delete_filesystem(fs_x.id).await.unwrap();
  purge_env(&env).await;
  query::environment::delete_environment(env_x).await.unwrap();
  purge_key(&key.id).await;
}

/// Permanent deletes take the purge capability: a policy writer
/// (user or device) archives and restores files and secrets, but
/// its second delete of an archived one is a 403 (nothing purged),
/// and its batch deletes leave the archived ids out (the batch
/// filter contract), archiving the active ones. Granted
/// `secret:purge` / `file:purge`, it purges. A filesystem's own
/// archive and purge take the filesystem capabilities: refused to
/// the writer. An admin purges as before.
pub(super) async fn purge_gate_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::write::{
      BatchDeleteFilesystems, BatchDeleteNodes, BatchDeleteSecrets,
      CreateDevice, DeleteFilesystem, DeleteNode, DeleteSecret,
      RestoreFilesystem, RestoreNode, RestoreSecret,
    },
    entities::{node::NodeId, secret::SecretId},
  };
  use mogh_resolver::Resolve as _;

  let admin =
    write_args(user_client("pgate-admin", true, Vec::new()).await);
  let writer = write_args(
    user_client("pgate-writer", false, vec![String::from("pgate")])
      .await,
  );
  let device = write_args(crate::auth::middleware::Client::Device(
    query::device::create_device(CreateDevice {
      name: String::from("pgate-device"),
      public_keys: vec![test_public_key("pgate-device-pk")],
      enabled: true,
      groups: vec![String::from("pgate")],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
    .await
    .unwrap(),
  ));

  let fs = filesystem("pgate-fs").await;
  let fs_a = filesystem("pgate-fs-a").await;
  let fs_b = filesystem("pgate-fs-b").await;
  let env = environment("pgate-env").await;
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("pgate-policy"),
    enabled: true,
    groups: Some(vec![String::from("pgate")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::SecretCreate,
      Capability::SecretUpdate,
      Capability::SecretDelete,
      Capability::SecretRestore,
      Capability::FileRead,
      Capability::FileCreate,
      Capability::FileUpdate,
      Capability::FileMove,
      Capability::FileDelete,
      Capability::FileRestore,
    ]),
    environments: scope(Some(vec![env.clone()])),
    filesystems: scope(Some(vec![
      fs.id.clone(),
      fs_a.id.clone(),
      fs_b.id.clone(),
    ])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();

  let forbidden = |label: &str, status: Option<StatusCode>| {
    assert_eq!(status, Some(StatusCode::FORBIDDEN), "{label}");
  };
  let node_state = async |id: &NodeId| {
    query::node::get_node(&id.0)
      .await
      .ok()
      .map(|node| node.archived.is_some())
  };
  let secret_state = async |id: &SecretId| {
    query::secret::get_secret(&id.0)
      .await
      .ok()
      .map(|secret| secret.archived.is_some())
  };
  let delete_node = |id: &NodeId| DeleteNode {
    id: id.clone(),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  };

  // ==== files ====

  let n1 = node(&fs.id, 1, "pgate-1.txt", NodeKind::File).await;
  let n2 = node(&fs.id, 1, "pgate-2.txt", NodeKind::File).await;
  let n3 = node(&fs.id, 1, "pgate-3.txt", NodeKind::File).await;
  // Archive, refused purge (user and device), restore, archive.
  delete_node(&n1.id).resolve(&writer).await.unwrap();
  assert_eq!(node_state(&n1.id).await, Some(true));
  for (label, client) in [("writer", &writer), ("device", &device)] {
    forbidden(
      label,
      delete_node(&n1.id)
        .resolve(client)
        .await
        .err()
        .map(|e| e.status),
    );
  }
  assert_eq!(node_state(&n1.id).await, Some(true));
  RestoreNode {
    id: n1.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&writer)
  .await
  .unwrap();
  assert_eq!(node_state(&n1.id).await, Some(false));
  delete_node(&n1.id).resolve(&writer).await.unwrap();
  // A batch: the active id is archived, the archived one left out.
  delete_node(&n2.id).resolve(&writer).await.unwrap();
  let deleted = BatchDeleteNodes {
    ids: vec![n2.id.clone(), n3.id.clone()],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&writer)
  .await
  .unwrap();
  assert_eq!(
    deleted.iter().map(|n| n.id.0.as_str()).collect::<Vec<_>>(),
    [n3.id.0.as_str()]
  );
  for id in [&n1.id, &n2.id, &n3.id] {
    assert_eq!(node_state(id).await, Some(true));
  }
  // An admin purges, single and batch.
  delete_node(&n1.id).resolve(&admin).await.unwrap();
  BatchDeleteNodes {
    ids: vec![n2.id.clone(), n3.id.clone()],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  for id in [&n1.id, &n2.id, &n3.id] {
    assert_eq!(node_state(id).await, None);
  }

  // ==== secrets ====

  let secret = async |name: &str| {
    query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from(name),
        environment: env.clone(),
        description: String::new(),
      },
    )
    .await
    .unwrap()
    .id
  };
  let s1 = secret("pgate-1").await;
  let s2 = secret("pgate-2").await;
  let s3 = secret("pgate-3").await;
  DeleteSecret { id: s1.clone() }
    .resolve(&writer)
    .await
    .unwrap();
  forbidden(
    "secret purge",
    DeleteSecret { id: s1.clone() }
      .resolve(&writer)
      .await
      .err()
      .map(|e| e.status),
  );
  assert_eq!(secret_state(&s1).await, Some(true));
  RestoreSecret { id: s1.clone() }
    .resolve(&writer)
    .await
    .unwrap();
  assert_eq!(secret_state(&s1).await, Some(false));
  DeleteSecret { id: s2.clone() }
    .resolve(&writer)
    .await
    .unwrap();
  let deleted = BatchDeleteSecrets {
    ids: vec![s2.clone(), s3.clone()],
  }
  .resolve(&writer)
  .await
  .unwrap();
  assert_eq!(
    deleted.iter().map(|s| s.id.0.as_str()).collect::<Vec<_>>(),
    [s3.0.as_str()]
  );
  assert_eq!(secret_state(&s2).await, Some(true));
  assert_eq!(secret_state(&s3).await, Some(true));
  DeleteSecret { id: s2.clone() }
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(secret_state(&s2).await, None);

  // ==== purge capabilities ====
  // Granted the purges, the writer's second delete purges, and its
  // batch takes the archived ids along.
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: Some(vec![String::from("writer")]),
    capabilities: Some(vec![
      Capability::SecretPurge,
      Capability::FilePurge,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  DeleteSecret { id: s1.clone() }
    .resolve(&writer)
    .await
    .unwrap();
  DeleteSecret { id: s1.clone() }
    .resolve(&writer)
    .await
    .unwrap();
  assert_eq!(secret_state(&s1).await, None);
  let deleted = BatchDeleteSecrets {
    ids: vec![s3.clone()],
  }
  .resolve(&writer)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);
  assert_eq!(secret_state(&s3).await, None);

  // ==== purge alone ====
  // `:purge` alone purges what is archived and archives nothing: a
  // single delete of an active row is refused, a batch leaves it
  // out. Holding neither capability anywhere, a batch is a 403.
  let purger = write_args(
    user_client(
      "pgate-purger",
      false,
      vec![String::from("pgate-purge")],
    )
    .await,
  );
  let purge_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("pgate-purge-policy"),
    enabled: true,
    groups: Some(vec![String::from("pgate-purge")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretPurge,
      Capability::FilePurge,
    ]),
    environments: scope(Some(vec![env.clone()])),
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let s4 = secret("pgate-4").await;
  let s5 = secret("pgate-5").await;
  let s6 = secret("pgate-6").await;
  forbidden(
    "an archive with secret:purge alone",
    DeleteSecret { id: s4.clone() }
      .resolve(&purger)
      .await
      .err()
      .map(|e| e.status),
  );
  assert_eq!(secret_state(&s4).await, Some(false));
  DeleteSecret { id: s4.clone() }
    .resolve(&writer)
    .await
    .unwrap();
  DeleteSecret { id: s4.clone() }
    .resolve(&purger)
    .await
    .unwrap();
  assert_eq!(secret_state(&s4).await, None);
  DeleteSecret { id: s6.clone() }
    .resolve(&writer)
    .await
    .unwrap();
  let deleted = BatchDeleteSecrets {
    ids: vec![s5.clone(), s6.clone()],
  }
  .resolve(&purger)
  .await
  .unwrap();
  assert_eq!(
    deleted.iter().map(|s| s.id.0.as_str()).collect::<Vec<_>>(),
    [s6.0.as_str()]
  );
  assert_eq!(secret_state(&s5).await, Some(false));
  assert_eq!(secret_state(&s6).await, None);
  let n4 = node(&fs.id, 1, "pgate-4.txt", NodeKind::File).await;
  let n5 = node(&fs.id, 1, "pgate-5.txt", NodeKind::File).await;
  forbidden(
    "an archive with file:purge alone",
    delete_node(&n4.id)
      .resolve(&purger)
      .await
      .err()
      .map(|e| e.status),
  );
  assert_eq!(node_state(&n4.id).await, Some(false));
  delete_node(&n4.id).resolve(&writer).await.unwrap();
  let deleted = BatchDeleteNodes {
    ids: vec![n4.id.clone(), n5.id.clone()],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&purger)
  .await
  .unwrap();
  assert_eq!(
    deleted.iter().map(|n| n.id.0.as_str()).collect::<Vec<_>>(),
    [n4.id.0.as_str()]
  );
  assert_eq!(node_state(&n4.id).await, None);
  assert_eq!(node_state(&n5.id).await, Some(false));
  let bystander = write_args(
    user_client("pgate-bystander", false, Vec::new()).await,
  );
  forbidden(
    "a secret batch delete holding neither capability",
    BatchDeleteSecrets {
      ids: vec![s5.clone()],
    }
    .resolve(&bystander)
    .await
    .err()
    .map(|e| e.status),
  );
  forbidden(
    "a node batch delete holding neither capability",
    BatchDeleteNodes {
      ids: vec![n5.id.clone()],
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&bystander)
    .await
    .err()
    .map(|e| e.status),
  );
  query::policy::delete_policy(purge_policy.id).await.unwrap();

  // ==== filesystems ====

  let fs_state =
    async |id: &cicada_client::entities::filesystem::FilesystemId| {
      query::filesystem::fetch_any(id)
        .await
        .ok()
        .map(|filesystem| filesystem.archived.is_some())
    };
  forbidden(
    "filesystem archive",
    DeleteFilesystem {
      id: fs_a.id.clone(),
    }
    .resolve(&writer)
    .await
    .err()
    .map(|e| e.status),
  );
  assert_eq!(fs_state(&fs_a.id).await, Some(false));
  for id in [&fs_a.id, &fs_b.id] {
    DeleteFilesystem { id: id.clone() }
      .resolve(&admin)
      .await
      .unwrap();
  }
  forbidden(
    "filesystem purge",
    DeleteFilesystem {
      id: fs_a.id.clone(),
    }
    .resolve(&writer)
    .await
    .err()
    .map(|e| e.status),
  );
  forbidden(
    "filesystem restore",
    RestoreFilesystem {
      id: fs_a.id.clone(),
    }
    .resolve(&writer)
    .await
    .err()
    .map(|e| e.status),
  );
  forbidden(
    "filesystem batch purge",
    BatchDeleteFilesystems {
      ids: vec![fs_a.id.clone(), fs_b.id.clone()],
    }
    .resolve(&writer)
    .await
    .err()
    .map(|e| e.status),
  );
  assert_eq!(fs_state(&fs_a.id).await, Some(true));
  assert_eq!(fs_state(&fs_b.id).await, Some(true));
  BatchDeleteFilesystems {
    ids: vec![fs_a.id.clone(), fs_b.id.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(fs_state(&fs_a.id).await, None);
  assert_eq!(fs_state(&fs_b.id).await, None);

  query::policy::delete_policy(policy.id).await.unwrap();
  purge_fs(&fs.id).await;
  purge_env(&env).await;
}
