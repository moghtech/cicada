//! Path entries of the filesystem scope (`<fs id>/<path>`,
//! `<fs id>/<path>/*`): what they cover, how reads and writes decide
//! on a node's path, the rules every holder shares (a rename, a
//! move or a copy takes the read and the destination's create), the
//! subset rule over them, and how the inspection reads serve them.

use cicada_client::{
  api::{
    read::{
      ExplainAccess, FindNodeWithPath, GetEffectiveAccess,
      GetFilesystemFiles, GetMyAccess, GetNodeInfo,
      ListArchivedNodes, ListNodes,
    },
    write::{
      CopyNode, CreateNode, CreatePolicy, DeleteNode, MoveNode,
      UpdateFilesystem, UpdateNode,
    },
  },
  entities::{
    access::{AccessPrincipal, AccessTarget},
    capability::Capability,
    filesystem::FilesystemId,
    node::NodeKind,
  },
};
use mogh_resolver::Resolve as _;

use super::*;
use crate::permission::Access;

/// Path entries end to end: a policy write stores and reads them
/// back (and refuses what is no entry); a folder entry covers its
/// contents, a file added later included, never the folder, a
/// sibling with the same prefix or the rest of the filesystem; the
/// reads list the way down and nothing else; the writes decide on
/// the node's path, with the rules every holder shares; a renamed
/// folder leaves its entry and a new one at the path takes it; the
/// subset rule covers an entry by the filesystem, itself or a folder
/// entry above; and the inspection reads name the entries.
pub(super) async fn path_scopes_suite() {
  use axum::http::StatusCode;

  let admin = admin_client("pth-admin").await;
  let aargs = || write_args(admin.clone());
  // On a seeded key, so the files created below hold contents.
  let enc_key = seeded_memory_key("pth-key", 192).await;
  let fs = keyed_filesystem("pth-fs", &enc_key.id).await;
  let entry = |path: &str| format!("{}/{path}", fs.id.0);
  // certs/ca.pem, certs/sub/leaf.pem, creds/key.pem, certs2/x.pem,
  // readme at the root. The files through the api, so they hold
  // contents under the filesystem's key (the folder read decrypts
  // strictly).
  let file = |parent: u64, name: &str| {
    let request = CreateNode {
      filesystem: fs.id.clone(),
      parent,
      name: String::from(name),
      kind: NodeKind::File,
      data: Some(String::from(name)),
      ..Default::default()
    };
    let args = aargs();
    async move { request.resolve(&args).await.unwrap() }
  };
  let certs = node(&fs.id, 1, "certs", NodeKind::Folder).await;
  let ca = file(certs.inode, "ca.pem").await;
  let sub = node(&fs.id, certs.inode, "sub", NodeKind::Folder).await;
  let leaf = file(sub.inode, "leaf.pem").await;
  let creds = node(&fs.id, 1, "creds", NodeKind::Folder).await;
  let key = file(creds.inode, "key.pem").await;
  let certs2 = node(&fs.id, 1, "certs2", NodeKind::Folder).await;
  let x = file(certs2.inode, "x.pem").await;
  let readme = file(1, "readme").await;
  let policy =
    |name: &str,
     groups: &[&str],
     capabilities: &[Capability],
     filesystems: Vec<String>| CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(
        groups.iter().map(|group| group.to_string()).collect(),
      ),
      roles: None,
      capabilities: Some(capabilities.to_vec()),
      environments: None,
      filesystems: Some(filesystems),
      encryption_keys: None,
      providers: None,
      managed_groups: None,
    };
  fn forbidden<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must be refused"),
      Err(e) => assert_eq!(
        e.status,
        StatusCode::FORBIDDEN,
        "{what}: {:#}",
        e.error
      ),
    }
  }
  fn bad_request<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must be refused"),
      Err(e) => assert_eq!(
        e.status,
        StatusCode::BAD_REQUEST,
        "{what}: {:#}",
        e.error
      ),
    }
  }

  // ==== policy writes ====

  let readers = policy(
    "pth-readers",
    &["pth-readers"],
    &[
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ],
    vec![entry("certs/*")],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  assert_eq!(readers.filesystems, [entry("certs/*")]);
  assert_eq!(readers.filesystem_names, ["pth-fs/certs/*"]);
  let both = policy(
    "pth-both",
    &["pth-both"],
    &[Capability::FileRead],
    vec![entry("certs/*"), entry("certs"), fs.id.0.clone()],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  assert_eq!(
    both.filesystems,
    [fs.id.0.clone(), entry("certs"), entry("certs/*")]
  );
  assert_eq!(
    both.filesystem_names,
    ["pth-fs", "pth-fs/certs", "pth-fs/certs/*"]
  );
  query::policy::delete_policy(both.id).await.unwrap();
  // A path need not exist yet.
  let later = policy(
    "pth-later",
    &["pth-later"],
    &[Capability::FileRead],
    vec![entry("future/*")],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  assert_eq!(later.filesystem_names, ["pth-fs/future/*"]);
  query::policy::delete_policy(later.id).await.unwrap();
  let unknown = FilesystemId::from_u128(77);
  for (what, filesystems) in [
    ("the whole filesystem as a path", vec![entry("*")]),
    ("a trailing slash", vec![format!("{}/", fs.id.0)]),
    ("a `*` component", vec![entry("certs/*/x")]),
    ("a padded component", vec![entry("certs/ ca.pem")]),
    ("a `..` component", vec![entry("certs/../creds")]),
    (
      "an unknown filesystem",
      vec![format!("{}/certs/*", unknown.0)],
    ),
    (
      "`*` among entries",
      vec![String::from("*"), entry("certs/*")],
    ),
  ] {
    bad_request(
      policy(
        "pth-refused",
        &["pth-refused"],
        &[Capability::FileRead],
        filesystems,
      )
      .resolve(&aargs())
      .await,
      what,
    );
  }
  let env = environment("pth-env").await;
  bad_request(
    CreatePolicy {
      capabilities: Some(vec![Capability::SecretRead]),
      environments: Some(vec![format!("{}/certs/*", env.0)]),
      filesystems: None,
      ..policy("pth-refused", &["pth-refused"], &[], Vec::new())
    }
    .resolve(&aargs())
    .await,
    "a path on an environment",
  );
  purge_env(&env).await;
  // A node is never named `*`.
  bad_request(
    CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("*"),
      kind: NodeKind::Folder,
      ..Default::default()
    }
    .resolve(&aargs())
    .await,
    "a node named `*`",
  );

  // ==== reads ====

  let reader = user_client(
    "pth-reader",
    false,
    vec![String::from("pth-readers")],
  )
  .await;
  let reader_id = reader.as_user().unwrap().id.clone();
  let rargs = || read_args(reader.clone());
  let reads = async |path: &str| {
    Access::of(&reader).await.unwrap().allows_path(
      Capability::FileRead,
      &fs.id,
      path,
    )
  };
  assert!(
    reads("certs/ca.pem").await && reads("certs/sub/leaf.pem").await
  );
  assert!(!reads("certs").await, "the folder itself");
  assert!(!reads("certs2/x.pem").await, "a prefix sibling");
  assert!(!reads("creds/key.pem").await && !reads("readme").await);
  // Listings: the way down at the root, everything below the folder,
  // nothing where nothing is held.
  let listed = |parent: u64| {
    let request = ListNodes::all(fs.id.clone(), parent);
    let args = rargs();
    async move {
      request.resolve(&args).await.map(|nodes| {
        let mut names =
          nodes.into_iter().map(|node| node.name).collect::<Vec<_>>();
        names.sort();
        names
      })
    }
  };
  assert_eq!(listed(1).await.unwrap(), ["certs"]);
  assert_eq!(listed(certs.inode).await.unwrap(), ["ca.pem", "sub"]);
  assert_eq!(listed(sub.inode).await.unwrap(), ["leaf.pem"]);
  forbidden(
    listed(creds.inode).await,
    "listing a folder nothing is held in",
  );
  forbidden(listed(certs2.inode).await, "listing a prefix sibling");
  // By path: covered or a 403, whether or not the path exists.
  let find = |path: &str| FindNodeWithPath {
    filesystem: fs.id.clone(),
    path: std::path::PathBuf::from(path),
    interpolated: false,
    environments: Vec::new(),
  };
  find("certs/ca.pem").resolve(&rargs()).await.unwrap();
  forbidden(
    find("creds/key.pem").resolve(&rargs()).await,
    "an uncovered file",
  );
  forbidden(
    find("creds/none.pem").resolve(&rargs()).await,
    "an unknown uncovered path",
  );
  forbidden(
    find("certs").resolve(&rargs()).await,
    "the folder's contents",
  );
  // Metadata: the folder on the way down is seen, its sibling not.
  GetNodeInfo {
    id: certs.id.clone(),
  }
  .resolve(&rargs())
  .await
  .unwrap();
  forbidden(
    GetNodeInfo {
      id: creds.id.clone(),
    }
    .resolve(&rargs())
    .await,
    "the metadata of an uncovered folder",
  );
  // The folder read: the covered files alone.
  let files = GetFilesystemFiles {
    filesystem: fs.id.clone(),
    path: String::new(),
  }
  .resolve(&rargs())
  .await
  .unwrap()
  .into_iter()
  .map(|entry| entry.path)
  .collect::<Vec<_>>();
  assert_eq!(files, ["certs/ca.pem", "certs/sub/leaf.pem"]);
  // A file added later is covered at once.
  let added = CreateNode {
    filesystem: fs.id.clone(),
    parent: certs.inode,
    name: String::from("new.pem"),
    kind: NodeKind::File,
    data: Some(String::from("pem")),
    ..Default::default()
  }
  .resolve(&aargs())
  .await
  .unwrap();
  assert!(reads("certs/new.pem").await);
  // The filesystem is listed, and the archive shows the covered
  // nodes alone.
  assert!(
    Access::of(&reader)
      .await
      .unwrap()
      .allows(Capability::FilesystemList, &fs.id)
  );
  let delete =
    |id: &cicada_client::entities::node::NodeId| DeleteNode {
      id: id.clone(),
      move_children: None,
      interpolated: false,
      environments: Vec::new(),
    };
  delete(&added.id).resolve(&aargs()).await.unwrap();
  delete(&x.id).resolve(&aargs()).await.unwrap();
  let archived = ListArchivedNodes {
    filesystem: None,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
  }
  .resolve(&rargs())
  .await
  .unwrap()
  .into_iter()
  .map(|item| (item.node.name, item.path))
  .collect::<Vec<_>>();
  assert_eq!(
    archived,
    [(String::from("new.pem"), String::from("certs/new.pem"))]
  );

  // ==== writes ====

  let writers = policy(
    "pth-writers",
    &["pth-writers"],
    &[
      Capability::FileRead,
      Capability::FileCreate,
      Capability::FileUpdate,
      Capability::FileRename,
      Capability::FileMove,
      Capability::FileDelete,
    ],
    vec![entry("certs/*")],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  let writer = user_client(
    "pth-writer",
    false,
    vec![String::from("pth-writers")],
  )
  .await;
  let wargs = || write_args(writer.clone());
  let create = |parent: u64, name: &str| CreateNode {
    filesystem: fs.id.clone(),
    parent,
    name: String::from(name),
    kind: NodeKind::File,
    data: Some(String::from("x")),
    ..Default::default()
  };
  let created = create(certs.inode, "w.pem")
    .resolve(&wargs())
    .await
    .unwrap();
  assert_eq!(
    created.data.as_deref(),
    Some("x"),
    "answered with the contents it reads"
  );
  forbidden(
    create(creds.inode, "w.pem").resolve(&wargs()).await,
    "a create outside the folder",
  );
  forbidden(
    create(1, "w.pem").resolve(&wargs()).await,
    "a create at the root",
  );
  let update =
    |id: &cicada_client::entities::node::NodeId| UpdateNode {
      id: id.clone(),
      parent: None,
      name: None,
      perm: None,
      checkpointing: None,
      interpolation: None,
      interpolated: None,
      environments: Vec::new(),
    };
  // A rename inside the folder; the folder itself is not covered.
  UpdateNode {
    name: Some(String::from("ca2.pem")),
    ..update(&ca.id)
  }
  .resolve(&wargs())
  .await
  .unwrap();
  forbidden(
    UpdateNode {
      name: Some(String::from("certificates")),
      ..update(&certs.id)
    }
    .resolve(&wargs())
    .await,
    "renaming the folder itself",
  );
  forbidden(
    UpdateNode {
      perm: Some(0o640),
      ..update(&certs.id)
    }
    .resolve(&wargs())
    .await,
    "the folder's settings",
  );
  // A move out lands where the writer holds no create; a move of an
  // uncovered file in is not its to make.
  let moved = |id: &cicada_client::entities::node::NodeId,
               parent: u64| MoveNode {
    id: id.clone(),
    filesystem: None,
    parent: Some(parent),
    interpolated: None,
    environments: Vec::new(),
  };
  forbidden(
    moved(&ca.id, creds.inode).resolve(&wargs()).await,
    "a move out of the folder",
  );
  forbidden(
    moved(&key.id, certs.inode).resolve(&wargs()).await,
    "a move of an uncovered file in",
  );
  moved(&ca.id, sub.inode).resolve(&wargs()).await.unwrap();
  assert!(reads("certs/sub/ca2.pem").await);
  // A copy reads its source.
  let copy = |id: &cicada_client::entities::node::NodeId,
              parent: u64,
              name: &str| CopyNode {
    id: id.clone(),
    name: String::from(name),
    parent: Some(parent),
  };
  forbidden(
    copy(&key.id, certs.inode, "key.pem")
      .resolve(&wargs())
      .await,
    "a copy of an uncovered file",
  );
  copy(&leaf.id, certs.inode, "leaf-copy.pem")
    .resolve(&wargs())
    .await
    .unwrap();
  // A folder below the entry is deleted with its subtree; the
  // folder itself is not.
  delete(&sub.id).resolve(&wargs()).await.unwrap();
  forbidden(
    delete(&certs.id).resolve(&wargs()).await,
    "deleting the folder itself",
  );
  forbidden(
    delete(&key.id).resolve(&wargs()).await,
    "deleting an uncovered file",
  );

  // The rules every holder shares: a move or a rename takes the read
  // and the destination's create, a copy the read, `move_children`
  // the move, the read and the create.
  let movers = policy(
    "pth-movers",
    &["pth-movers"],
    &[
      Capability::FileMove,
      Capability::FileRename,
      Capability::FileCreate,
    ],
    vec![fs.id.0.clone()],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  let mover =
    user_client("pth-mover", false, vec![String::from("pth-movers")])
      .await;
  let margs = || write_args(mover.clone());
  forbidden(
    moved(&key.id, certs2.inode).resolve(&margs()).await,
    "a move without the read",
  );
  forbidden(
    UpdateNode {
      name: Some(String::from("key2.pem")),
      ..update(&key.id)
    }
    .resolve(&margs())
    .await,
    "a rename without the read",
  );
  forbidden(
    copy(&key.id, creds.inode, "key-copy.pem")
      .resolve(&margs())
      .await,
    "a copy without the read",
  );
  forbidden(
    DeleteNode {
      move_children: Some(1),
      ..delete(&creds.id)
    }
    .resolve(&margs())
    .await,
    "move_children without the read (and the delete)",
  );
  query::policy::update_policy(
    cicada_client::api::write::UpdatePolicy {
      id: movers.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: Some(vec![
        Capability::FileMove,
        Capability::FileRename,
        Capability::FileRead,
      ]),
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: None,
      managed_groups: None,
    },
  )
  .await
  .unwrap();
  forbidden(
    moved(&key.id, certs2.inode).resolve(&margs()).await,
    "a move without the destination's create",
  );
  forbidden(
    UpdateNode {
      name: Some(String::from("key2.pem")),
      ..update(&key.id)
    }
    .resolve(&margs())
    .await,
    "a rename without the create",
  );
  query::policy::update_policy(
    cicada_client::api::write::UpdatePolicy {
      id: movers.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: Some(vec![
        Capability::FileMove,
        Capability::FileRename,
        Capability::FileRead,
        Capability::FileCreate,
      ]),
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: None,
      managed_groups: None,
    },
  )
  .await
  .unwrap();
  moved(&key.id, certs2.inode)
    .resolve(&margs())
    .await
    .unwrap();
  UpdateNode {
    name: Some(String::from("key2.pem")),
    ..update(&key.id)
  }
  .resolve(&margs())
  .await
  .unwrap();
  copy(&key.id, creds.inode, "key-copy.pem")
    .resolve(&margs())
    .await
    .unwrap();
  query::policy::delete_policy(movers.id).await.unwrap();

  // ==== the path follows nothing: the folder does ====

  // Renamed, the folder leaves the entry; a new folder at the path
  // takes it. A filesystem rename changes nothing.
  UpdateNode {
    name: Some(String::from("certificates")),
    ..update(&certs.id)
  }
  .resolve(&aargs())
  .await
  .unwrap();
  assert!(!reads("certificates/leaf-copy.pem").await);
  let certs_again = node(&fs.id, 1, "certs", NodeKind::Folder).await;
  let fresh =
    node(&fs.id, certs_again.inode, "fresh.pem", NodeKind::File)
      .await;
  assert!(reads("certs/fresh.pem").await);
  UpdateFilesystem {
    source_environments: None,
    id: fs.id.clone(),
    name: Some(String::from("pth-fs-renamed")),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  }
  .resolve(&aargs())
  .await
  .unwrap();
  assert!(reads("certs/fresh.pem").await);
  let readers = query::policy::get_policy(readers.id.0.clone())
    .await
    .unwrap();
  assert_eq!(readers.filesystem_names, ["pth-fs-renamed/certs/*"]);

  // ==== the subset rule ====

  let leads = query::policy::create_policy(CreatePolicy {
    capabilities: Some(vec![
      Capability::FileRead,
      Capability::PolicyCreate,
    ]),
    managed_groups: Some(vec![String::from("pth-team")]),
    ..policy("pth-leads", &["pth-lead"], &[], vec![entry("certs/*")])
  })
  .await
  .unwrap();
  let lead = user_client(
    "pth-lead-user",
    false,
    vec![String::from("pth-lead")],
  )
  .await;
  let largs = || write_args(lead.clone());
  for (filesystems, allowed) in [
    (vec![entry("certs/*")], true),
    (vec![entry("certs/sub/*")], true),
    (vec![entry("certs/fresh.pem")], true),
    (vec![entry("certs")], false),
    (vec![entry("creds/*")], false),
    (vec![fs.id.0.clone()], false),
  ] {
    let result = policy(
      "pth-team-grant",
      &["pth-team"],
      &[Capability::FileRead],
      filesystems.clone(),
    )
    .resolve(&largs())
    .await;
    match (result, allowed) {
      (Ok(created), true) => {
        query::policy::delete_policy(created.id).await.unwrap();
      }
      (Err(e), false) => {
        assert_eq!(e.status, StatusCode::FORBIDDEN, "{filesystems:?}")
      }
      (Ok(_), false) => panic!("{filesystems:?} must be refused"),
      (Err(e), true) => panic!("{filesystems:?}: {:#}", e.error),
    }
  }
  query::policy::delete_policy(leads.id).await.unwrap();

  // ==== inspection ====

  let mine = GetMyAccess {}.resolve(&rargs()).await.unwrap();
  let grant = mine
    .grants
    .iter()
    .find(|grant| grant.capability == Capability::FileRead)
    .unwrap();
  assert!(grant.ids.is_empty());
  assert_eq!(grant.paths, [entry("certs/*")]);
  let listed = mine
    .grants
    .iter()
    .find(|grant| grant.capability == Capability::FilesystemList)
    .unwrap();
  assert!(listed.ids.contains(&fs.id.0));
  let effective = GetEffectiveAccess {
    principal: AccessPrincipal::User(reader_id.0.clone()),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  let capability = effective
    .capabilities
    .iter()
    .find(|capability| capability.capability == Capability::FileRead)
    .unwrap();
  assert_eq!(capability.paths, [entry("certs/*")]);
  assert_eq!(capability.path_names, ["pth-fs-renamed/certs/*"]);
  assert_eq!(
    capability.sources[0].path_names,
    ["pth-fs-renamed/certs/*"]
  );
  // Explained on a node: by its path. The folder itself and a file
  // off the entry are denied, the entry's source shown elsewhere.
  let explain = |target: AccessTarget| ExplainAccess {
    principal: AccessPrincipal::User(reader_id.0.clone()),
    capability: Capability::FileRead,
    target: Some(target),
  };
  let explained = explain(AccessTarget::Node(fresh.id.0.clone()))
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap();
  assert!(explained.allowed, "{explained:?}");
  assert_eq!(explained.matched.len(), 1);
  assert_eq!(
    explained.matched[0].path_names,
    ["pth-fs-renamed/certs/*"]
  );
  for (target, what) in [
    (
      AccessTarget::Node(certs_again.id.0.clone()),
      "the folder itself",
    ),
    (
      AccessTarget::Node(readme.id.0.clone()),
      "a file off the entry",
    ),
    (
      AccessTarget::Filesystem(fs.id.0.clone()),
      "the whole filesystem",
    ),
  ] {
    let explained = explain(target)
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap();
    assert!(!explained.allowed, "{what}: {explained:?}");
    assert!(explained.matched.is_empty(), "{what}");
    assert_eq!(explained.elsewhere.len(), 1, "{what}");
  }
  // The target must be in sight: the reader explains its own access
  // on a node it lists, not on one it does not.
  let err = explain(AccessTarget::Node(readme.id.0.clone()))
    .resolve(&rargs())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);

  // ==== cleanup ====

  for policy in [readers.id, writers.id] {
    query::policy::delete_policy(policy).await.unwrap();
  }
  purge_fs(&fs.id).await;
  purge_key(&enc_key.id).await;
}
