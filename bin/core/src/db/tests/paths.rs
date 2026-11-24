//! Path entries of the filesystem scope (`<fs id>/<path>`,
//! `<fs id>/<path>/*`): what they cover, how reads and writes decide
//! on a node's path, the rules every holder shares (a rename, a
//! move or a copy takes the read and the destination's create), the
//! subset rule over them, and how the inspection reads serve them.

use cicada_client::{
  api::{
    read::{
      ExplainAccess, FindNodeMetadataWithPath, FindNodeWithPath,
      GetEffectiveAccess, GetFilesystemFiles, GetMyAccess,
      GetNodeInfo, ListArchivedNodes, ListNodes,
    },
    write::{
      BatchRestoreNodes, CopyNode, CreateNode, CreatePolicy,
      DeleteNode, MoveNode, RestoreNode, UpdateFilesystem,
      UpdateNode,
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
  // The metadata by path, in one request: a node the client lists
  // (held, or on the way down to a held path: the folder a folder
  // entry is anchored at, which the content read above refuses) is
  // found, a path inside what is held and of no node is the
  // lookup's 404, and any other path is a 403 whether or not a node
  // is there. A path which is none (empty, with `..`) is a 400
  // before anything is looked up.
  let metadata_at = |client: &crate::auth::middleware::Client,
                     path: &str| {
    let request = FindNodeMetadataWithPath::new(fs.id.clone(), path);
    let args = read_args(client.clone());
    async move { request.resolve(&args).await }
  };
  for (path, expected) in [
    ("certs", Ok(&certs.id.0)),
    ("/certs/", Ok(&certs.id.0)),
    ("./certs/./ca.pem", Ok(&ca.id.0)),
    ("certs/sub", Ok(&sub.id.0)),
    ("certs/sub/leaf.pem", Ok(&leaf.id.0)),
    ("certs/none.pem", Err(StatusCode::NOT_FOUND)),
    ("certs/sub/none/deeper", Err(StatusCode::NOT_FOUND)),
    ("certs/ca.pem/below-a-file", Err(StatusCode::NOT_FOUND)),
    ("creds", Err(StatusCode::FORBIDDEN)),
    ("creds/key.pem", Err(StatusCode::FORBIDDEN)),
    ("creds/none.pem", Err(StatusCode::FORBIDDEN)),
    ("none", Err(StatusCode::FORBIDDEN)),
    ("certs2", Err(StatusCode::FORBIDDEN)),
    ("certs2/x.pem", Err(StatusCode::FORBIDDEN)),
    ("readme", Err(StatusCode::FORBIDDEN)),
    ("", Err(StatusCode::BAD_REQUEST)),
    ("/", Err(StatusCode::BAD_REQUEST)),
    ("certs/../creds/key.pem", Err(StatusCode::BAD_REQUEST)),
    ("certs/../none", Err(StatusCode::BAD_REQUEST)),
  ] {
    let found = metadata_at(&reader, path).await;
    match (found, expected) {
      (Ok(item), Ok(id)) => {
        assert_eq!(&item.id.0, id, "{path}");
        assert_eq!(item.filesystem, fs.id, "{path}");
      }
      (Err(e), Err(status)) => {
        assert_eq!(e.status, status, "{path}: {:#}", e.error)
      }
      (found, expected) => panic!(
        "FindNodeMetadataWithPath {path:?}: {:?}, expected {expected:?}",
        found.map(|item| item.id.0).map_err(|e| e.status),
      ),
    }
  }
  // A file entry: the file, and the folders on the way down to it.
  // Its siblings and the rest of the filesystem are a 403.
  let one_file = policy(
    "pth-one-file",
    &["pth-one-file"],
    &[Capability::FileList, Capability::FilesystemList],
    vec![entry("certs/sub/leaf.pem")],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  let lister = user_client(
    "pth-one-file",
    false,
    vec![String::from("pth-one-file")],
  )
  .await;
  for (path, expected) in [
    ("certs", Ok(&certs.id.0)),
    ("certs/sub", Ok(&sub.id.0)),
    ("certs/sub/leaf.pem", Ok(&leaf.id.0)),
    ("certs/ca.pem", Err(StatusCode::FORBIDDEN)),
    ("certs/sub/none.pem", Err(StatusCode::FORBIDDEN)),
    ("creds", Err(StatusCode::FORBIDDEN)),
  ] {
    let found = metadata_at(&lister, path).await;
    assert_eq!(
      found.map(|item| item.id.0).map_err(|e| e.status),
      expected.cloned(),
      "a file entry: {path}"
    );
  }
  // It lists, it does not read: the contents by the same path are a
  // 403, and so is the file's size after interpolation (a content
  // read, see interpolated_metadata_gate_suite).
  forbidden(
    FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("certs/sub/leaf.pem"),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&read_args(lister.clone()))
    .await,
    "the contents, to a client which lists the file",
  );
  query::policy::delete_policy(one_file.id).await.unwrap();
  // No capability implies a list: the holder of `file:read` alone
  // reads the file by its path, and does not find its metadata.
  let read_only = policy(
    "pth-read-only",
    &["pth-read-only"],
    &[Capability::FileRead, Capability::FilesystemList],
    vec![entry("certs/*")],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  let unlisted = user_client(
    "pth-read-only",
    false,
    vec![String::from("pth-read-only")],
  )
  .await;
  find("certs/ca.pem")
    .resolve(&read_args(unlisted.clone()))
    .await
    .unwrap();
  for path in ["certs/ca.pem", "certs", "creds"] {
    forbidden(
      metadata_at(&unlisted, path).await,
      "the metadata, to a client which does not list",
    );
  }
  query::policy::delete_policy(read_only.id).await.unwrap();
  // A client holding the filesystem whole finds every node, and
  // gets the lookup's 404 for a path of none.
  assert_eq!(
    metadata_at(&admin, "creds/key.pem").await.unwrap().id.0,
    key.id.0
  );
  assert_eq!(
    metadata_at(&admin, "creds/none.pem")
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );
  // By inode, or by parent and name, a node of no node is the same
  // 403 as one outside the entries (contents and metadata alike):
  // the inodes and names outside them are not mapped. A path the
  // entries cover keeps the lookup's 404, and so does every lookup
  // of a client holding the filesystem whole.
  let missing = 1_000_000;
  let by = |inode: Option<u64>, parent: Option<u64>, name: &str| {
    cicada_client::api::read::FindNode {
      filesystem: fs.id.clone(),
      inode,
      parent,
      name: (!name.is_empty()).then(|| String::from(name)),
      interpolated: false,
      environments: Vec::new(),
    }
  };
  let metadata = |request: cicada_client::api::read::FindNode| {
    cicada_client::api::read::FindNodeMetadata {
      filesystem: request.filesystem,
      inode: request.inode,
      parent: request.parent,
      name: request.name,
      interpolated: false,
      environments: Vec::new(),
    }
  };
  let status = |result: mogh_error::Result<_>| match result {
    Ok(_) => StatusCode::OK,
    Err(e) => e.status,
  };
  for (what, request, contents, listed) in [
    (
      "an uncovered inode",
      by(Some(key.inode), None, ""),
      StatusCode::FORBIDDEN,
      StatusCode::FORBIDDEN,
    ),
    (
      "an inode of no node",
      by(Some(missing), None, ""),
      StatusCode::FORBIDDEN,
      StatusCode::FORBIDDEN,
    ),
    (
      "an uncovered name",
      by(None, None, "creds"),
      StatusCode::FORBIDDEN,
      StatusCode::FORBIDDEN,
    ),
    (
      "a name of no node",
      by(None, None, "none"),
      StatusCode::FORBIDDEN,
      StatusCode::FORBIDDEN,
    ),
    (
      "a name in an uncovered folder",
      by(None, Some(creds.inode), "key.pem"),
      StatusCode::FORBIDDEN,
      StatusCode::FORBIDDEN,
    ),
    (
      "a name under a parent of no node",
      by(None, Some(missing), "key.pem"),
      StatusCode::FORBIDDEN,
      StatusCode::FORBIDDEN,
    ),
    (
      "a covered name of no node",
      by(None, Some(certs.inode), "none.pem"),
      StatusCode::NOT_FOUND,
      StatusCode::NOT_FOUND,
    ),
    (
      "the folder on the way, by name",
      by(None, None, "certs"),
      StatusCode::FORBIDDEN,
      StatusCode::OK,
    ),
    (
      "a covered file, by inode",
      by(Some(ca.inode), None, ""),
      StatusCode::OK,
      StatusCode::OK,
    ),
  ] {
    assert_eq!(
      status(request.clone().resolve(&rargs()).await.map(|_| ())),
      contents,
      "FindNode: {what}"
    );
    assert_eq!(
      status(metadata(request).resolve(&rargs()).await.map(|_| ())),
      listed,
      "FindNodeMetadata: {what}"
    );
  }
  assert_eq!(
    status(
      by(Some(missing), None, "")
        .resolve(&read_args(admin.clone()))
        .await
        .map(|_| ())
    ),
    StatusCode::NOT_FOUND,
    "an inode of no node, to an admin"
  );
  // Listing under a parent of no node: the 403 of a folder nothing
  // is held in (an empty listing to a client holding the filesystem
  // whole).
  forbidden(listed(missing).await, "listing a parent of no node");
  assert!(
    ListNodes::all(fs.id.clone(), missing)
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .is_empty()
  );
  // The folder read: a folder held, or on the way down to one, is
  // read whether or not it exists; any other is a 403, existing or
  // not, a folder or a file.
  let folder = |path: &str| {
    let request = GetFilesystemFiles {
      filesystem: fs.id.clone(),
      path: String::from(path),
    };
    let args = rargs();
    async move { status(request.resolve(&args).await.map(|_| ())) }
  };
  for path in ["creds", "none", "readme", "certs2"] {
    assert_eq!(folder(path).await, StatusCode::FORBIDDEN, "{path}");
  }
  assert_eq!(folder("certs").await, StatusCode::OK);
  assert_eq!(folder("certs/sub").await, StatusCode::OK);
  assert_eq!(folder("certs/none").await, StatusCode::NOT_FOUND);
  assert_eq!(folder("certs/ca.pem").await, StatusCode::NOT_FOUND);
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
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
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
  // A move naming no parent lands at the root: the create is checked
  // there, where the writer holds none, not at the node's folder.
  forbidden(
    MoveNode {
      parent: None,
      ..moved(&ca.id, certs.inode)
    }
    .resolve(&wargs())
    .await,
    "a move to the root (no parent named)",
  );
  // Across filesystems too: the node lands at the other filesystem's
  // root, whatever folder there has the inode of its own folder here.
  let fs2 = keyed_filesystem("pth-fs2", &enc_key.id).await;
  let inbox = node(&fs2.id, 1, "inbox", NodeKind::Folder).await;
  assert_eq!(
    inbox.inode, certs.inode,
    "the setup: the source folder's inode names a folder the writer \
     may create in on the other filesystem"
  );
  let inbox_writers = policy(
    "pth-inbox-writers",
    &["pth-writers"],
    &[Capability::FileCreate, Capability::FileRead],
    vec![format!("{}/inbox/*", fs2.id.0)],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  let across = |id: &cicada_client::entities::node::NodeId,
                parent: Option<u64>| MoveNode {
    id: id.clone(),
    filesystem: Some(fs2.id.clone()),
    parent,
    interpolated: None,
    environments: Vec::new(),
  };
  forbidden(
    across(&ca.id, None).resolve(&wargs()).await,
    "a move to the other filesystem's root (no parent named)",
  );
  let landed = across(&created.id, Some(inbox.inode))
    .resolve(&wargs())
    .await
    .unwrap();
  assert_eq!(
    (landed.filesystem.0.as_str(), landed.parent),
    (fs2.id.0.as_str(), inbox.inode)
  );
  assert_eq!(
    landed.data.as_deref(),
    Some("x"),
    "answered with the contents it reads where it landed"
  );
  query::policy::delete_policy(inbox_writers.id)
    .await
    .unwrap();
  purge_fs(&fs2.id).await;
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

  // A parent of no node is refused before anything is checked on its
  // path: the 403 of a parent outside the entries to a holder of path
  // entries alone (read as the root's path, a root-level entry let
  // the write go on to its own 404, telling a missing parent apart),
  // a 404 to a holder of the filesystem whole. Nothing changes.
  {
    let fs3 = keyed_filesystem("pth-fs3", &enc_key.id).await;
    let at = |path: &str| format!("{}/{path}", fs3.id.0);
    let rooted = node(&fs3.id, 1, "rooted", NodeKind::File).await;
    let lone = node(&fs3.id, 1, "lone", NodeKind::Folder).await;
    let child =
      node(&fs3.id, lone.inode, "child", NodeKind::File).await;
    let rooters = policy(
      "pth-rooters",
      &["pth-rooters"],
      &[
        Capability::FileRead,
        Capability::FileCreate,
        Capability::FileMove,
        Capability::FileDelete,
      ],
      vec![
        at("rooted"),
        at("lone"),
        at("lone/*"),
        at("child"),
        at("fresh"),
      ],
    )
    .resolve(&aargs())
    .await
    .unwrap();
    let rooter = user_client(
      "pth-rooter",
      false,
      vec![String::from("pth-rooters")],
    )
    .await;
    // Where a missing parent's nodes used to be checked, the rooter
    // is covered: only the parent refuses.
    let access = Access::of(&rooter).await.unwrap();
    for path in ["rooted", "child", "fresh"] {
      assert!(
        access.allows_path(Capability::FileCreate, &fs3.id, path),
        "the setup: {path} at the root is the rooter's to create"
      );
    }
    let missing = 999_999;
    let writes = |args: crate::api::write::WriteArgs| {
      let fs3 = fs3.id.clone();
      let (rooted, lone) = (rooted.id.clone(), lone.id.clone());
      async move {
        [
          (
            "CreateNode",
            CreateNode {
              filesystem: fs3,
              parent: missing,
              name: String::from("fresh"),
              kind: NodeKind::File,
              ..Default::default()
            }
            .resolve(&args)
            .await
            .map(drop),
          ),
          (
            "UpdateNode",
            UpdateNode {
              checkpoint_retention: None,
              clear_checkpoint_retention: None,
              id: rooted.clone(),
              parent: Some(missing),
              name: None,
              perm: None,
              checkpointing: None,
              interpolation: None,
              interpolated: None,
              environments: Vec::new(),
            }
            .resolve(&args)
            .await
            .map(drop),
          ),
          (
            "MoveNode",
            MoveNode {
              id: rooted.clone(),
              filesystem: None,
              parent: Some(missing),
              interpolated: None,
              environments: Vec::new(),
            }
            .resolve(&args)
            .await
            .map(drop),
          ),
          (
            "CopyNode",
            CopyNode {
              id: rooted,
              name: String::from("fresh"),
              parent: Some(missing),
            }
            .resolve(&args)
            .await
            .map(drop),
          ),
          (
            "DeleteNode move_children",
            DeleteNode {
              id: lone,
              move_children: Some(missing),
              interpolated: false,
              environments: Vec::new(),
            }
            .resolve(&args)
            .await
            .map(drop),
          ),
        ]
      }
    };
    for (write, result) in writes(write_args(rooter.clone())).await {
      forbidden(result, &format!("{write} to a parent of no node"));
    }
    for (write, result) in writes(aargs()).await {
      match result {
        Ok(()) => panic!("{write} to a parent of no node must fail"),
        Err(e) => assert_eq!(
          e.status,
          StatusCode::NOT_FOUND,
          "{write} to a parent of no node, to an admin: {:#}",
          e.error
        ),
      }
    }
    for (node, parent) in
      [(&rooted, 1), (&lone, 1), (&child, lone.inode)]
    {
      let stored = query::node::get_node(&node.id.0).await.unwrap();
      assert_eq!(
        (stored.parent, stored.archived.is_none()),
        (parent, true),
        "{} stays where it was",
        node.name
      );
    }
    assert!(
      query::node::list_child_nodes(
        fs3.id.clone(),
        1,
        &[],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap()
      .iter()
      .all(|node| node.name != "fresh"),
      "nothing created or copied"
    );
    query::policy::delete_policy(rooters.id).await.unwrap();
    purge_fs(&fs3.id).await;
  }

  // A folder lands with its subtree: a copy, a move, a reparent, a
  // rename and `move_children` take `file:create` on the whole tree
  // they bring, as the source side is checked. An entry naming the
  // landing folder alone (no `/*`) covers that folder created empty
  // and nothing below it: refused, and nothing lands. A file is all
  // it brings, so the entry naming its landing path takes it.
  {
    let fs4 = keyed_filesystem("pth-fs4", &enc_key.id).await;
    let at = |path: &str| format!("{}/{path}", fs4.id.0);
    let src = node(&fs4.id, 1, "src", NodeKind::Folder).await;
    node(&fs4.id, src.inode, "inner", NodeKind::File).await;
    let shared = node(&fs4.id, 1, "shared", NodeKind::Folder).await;
    let holder = node(&fs4.id, 1, "holder", NodeKind::Folder).await;
    let kid =
      node(&fs4.id, holder.inode, "kid", NodeKind::Folder).await;
    node(&fs4.id, kid.inode, "deep", NodeKind::File).await;
    let lone = node(&fs4.id, 1, "lone", NodeKind::File).await;
    let movers = policy(
      "pth-landers-tree",
      &["pth-landers"],
      &[
        Capability::FileRead,
        Capability::FileMove,
        Capability::FileRename,
        Capability::FileDelete,
      ],
      vec![fs4.id.0.clone()],
    )
    .resolve(&aargs())
    .await
    .unwrap();
    let creators = policy(
      "pth-landers-create",
      &["pth-landers"],
      &[Capability::FileCreate],
      vec![
        at("shared/inbox"),
        at("shared/src"),
        at("renamed"),
        at("shared/kid"),
        at("shared/lone"),
      ],
    )
    .resolve(&aargs())
    .await
    .unwrap();
    let lander = user_client(
      "pth-lander",
      false,
      vec![String::from("pth-landers")],
    )
    .await;
    let largs = || write_args(lander.clone());
    let reparent = |parent: u64| UpdateNode {
      parent: Some(parent),
      ..update(&src.id)
    };
    forbidden(
      CopyNode {
        id: src.id.clone(),
        name: String::from("inbox"),
        parent: Some(shared.inode),
      }
      .resolve(&largs())
      .await,
      "a folder's copy onto an entry naming the landing folder alone",
    );
    forbidden(
      moved(&src.id, shared.inode).resolve(&largs()).await,
      "a folder's move onto an entry naming the landing folder alone",
    );
    forbidden(
      reparent(shared.inode).resolve(&largs()).await,
      "a folder's reparent onto an entry naming the landing folder \
       alone",
    );
    forbidden(
      UpdateNode {
        name: Some(String::from("renamed")),
        ..update(&src.id)
      }
      .resolve(&largs())
      .await,
      "a folder's rename onto an entry naming the new path alone",
    );
    forbidden(
      DeleteNode {
        move_children: Some(shared.inode),
        ..delete(&holder.id)
      }
      .resolve(&largs())
      .await,
      "move_children landing a child folder on an entry naming it \
       alone",
    );
    let in_shared = || async {
      query::node::list_child_nodes(
        fs4.id.clone(),
        shared.inode,
        &[],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap()
      .into_iter()
      .map(|node| node.name)
      .collect::<Vec<_>>()
    };
    assert!(in_shared().await.is_empty(), "nothing landed");
    let stored = query::node::get_node(&src.id.0).await.unwrap();
    assert_eq!((stored.parent, stored.name.as_str()), (1, "src"));
    let stored = query::node::get_node(&kid.id.0).await.unwrap();
    assert_eq!(
      (stored.parent, stored.archived.is_none()),
      (holder.inode, true),
      "the child folder stays where it was"
    );
    // A file lands alone: the entry naming its landing path covers it.
    moved(&lone.id, shared.inode)
      .resolve(&largs())
      .await
      .unwrap();
    // With the folder entries covering what lands below them, the
    // same writes go through.
    query::policy::update_policy(
      cicada_client::api::write::UpdatePolicy {
        id: creators.id.clone(),
        name: None,
        enabled: None,
        groups: None,
        roles: None,
        capabilities: None,
        environments: None,
        filesystems: Some(vec![
          at("shared/*"),
          at("renamed"),
          at("renamed/*"),
        ]),
        encryption_keys: None,
        providers: None,
        managed_groups: None,
      },
    )
    .await
    .unwrap();
    CopyNode {
      id: src.id.clone(),
      name: String::from("inbox"),
      parent: Some(shared.inode),
    }
    .resolve(&largs())
    .await
    .unwrap();
    UpdateNode {
      name: Some(String::from("renamed")),
      ..update(&src.id)
    }
    .resolve(&largs())
    .await
    .unwrap();
    moved(&src.id, shared.inode)
      .resolve(&largs())
      .await
      .unwrap();
    DeleteNode {
      move_children: Some(shared.inode),
      ..delete(&holder.id)
    }
    .resolve(&largs())
    .await
    .unwrap();
    let mut landed = in_shared().await;
    landed.sort();
    assert_eq!(landed, ["inbox", "kid", "lone", "renamed"]);
    query::policy::delete_policy(movers.id).await.unwrap();
    query::policy::delete_policy(creators.id).await.unwrap();
    purge_fs(&fs4.id).await;
  }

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
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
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

  // ==== restores: checked where the node comes back ====

  // `rst/x` archived, then its folder (whose archive takes it
  // along): restored alone, `x` comes back at the root.
  let rst = node(&fs.id, 1, "rst", NodeKind::Folder).await;
  let rx = node(&fs.id, rst.inode, "x", NodeKind::File).await;
  delete(&rx.id).resolve(&aargs()).await.unwrap();
  delete(&rst.id).resolve(&aargs()).await.unwrap();
  let restorers = policy(
    "pth-restorers",
    &["pth-restorers"],
    &[Capability::FileRead, Capability::FileRestore],
    vec![entry("rst/*")],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  let restorer = user_client(
    "pth-restorer",
    false,
    vec![String::from("pth-restorers")],
  )
  .await;
  let sargs = || write_args(restorer.clone());
  let restore =
    |id: &cicada_client::entities::node::NodeId| RestoreNode {
      id: id.clone(),
      interpolated: false,
      environments: Vec::new(),
    };
  let batch_restore =
    |id: &cicada_client::entities::node::NodeId| BatchRestoreNodes {
      ids: vec![id.clone()],
      interpolated: false,
      environments: Vec::new(),
    };
  let archived =
    async |id: &cicada_client::entities::node::NodeId| {
      query::node::get_node(&id.0)
        .await
        .unwrap()
        .archived
        .is_some()
    };
  forbidden(
    restore(&rx.id).resolve(&sargs()).await,
    "a restore landing at the root (its folder archived)",
  );
  assert!(archived(&rx.id).await);
  let restored =
    batch_restore(&rx.id).resolve(&sargs()).await.unwrap();
  assert!(restored.is_empty(), "left out of the batch: {restored:?}");
  assert!(archived(&rx.id).await);
  // A node that is not archived is checked where it is: 403 off the
  // entry, the 400 on it.
  forbidden(
    restore(&readme.id).resolve(&sargs()).await,
    "restoring an active node off the entry",
  );
  // With its folder back, it comes back in it.
  restore(&rst.id).resolve(&aargs()).await.unwrap();
  bad_request(
    restore(&rx.id).resolve(&sargs()).await,
    "restoring an active node on the entry",
  );
  delete(&rx.id).resolve(&aargs()).await.unwrap();
  let restored = restore(&rx.id).resolve(&sargs()).await.unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].parent, rst.inode);
  delete(&rx.id).resolve(&aargs()).await.unwrap();
  let restored =
    batch_restore(&rx.id).resolve(&sargs()).await.unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].parent, rst.inode);
  // A sibling took its name: it comes back as `y (restored)`, which
  // an exact entry on `rst/y` does not cover, the folder entry does.
  let ry = node(&fs.id, rst.inode, "y", NodeKind::File).await;
  delete(&ry.id).resolve(&aargs()).await.unwrap();
  node(&fs.id, rst.inode, "y", NodeKind::File).await;
  let exact = policy(
    "pth-exact-restorers",
    &["pth-exact-restorers"],
    &[Capability::FileRead, Capability::FileRestore],
    vec![entry("rst/y")],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  let exact_restorer = user_client(
    "pth-exact-restorer",
    false,
    vec![String::from("pth-exact-restorers")],
  )
  .await;
  forbidden(
    restore(&ry.id)
      .resolve(&write_args(exact_restorer.clone()))
      .await,
    "a restore renamed off its exact entry",
  );
  assert!(
    batch_restore(&ry.id)
      .resolve(&write_args(exact_restorer.clone()))
      .await
      .unwrap()
      .is_empty()
  );
  let restored = restore(&ry.id).resolve(&sargs()).await.unwrap();
  assert_eq!(restored[0].name, "y (restored)");
  for policy in [restorers.id, exact.id] {
    query::policy::delete_policy(policy).await.unwrap();
  }

  // ==== the walk below the entries ====

  // The listings (Search, GetCounts, the archive) take the nodes
  // path entries cover from a walk that descends only where the
  // entries lead: the way down, the entry, what is below a folder
  // entry (archived nodes included), never a large tree beside it.
  let walk_fs = filesystem("pth-walk-fs").await;
  let folder = async |parent: u64, name: &str| {
    node(&walk_fs.id, parent, name, NodeKind::Folder).await
  };
  let leaf = async |parent: u64, name: &str| {
    node(&walk_fs.id, parent, name, NodeKind::File).await
  };
  let certs = folder(1, "certs").await;
  let ca = leaf(certs.inode, "ca.pem").await;
  let sub = folder(certs.inode, "sub").await;
  let deep = leaf(sub.inode, "leaf.pem").await;
  let old = leaf(certs.inode, "old.pem").await;
  query::node::delete_node(old.id.clone(), &walk_fs.id, None)
    .await
    .unwrap();
  let creds = folder(1, "creds").await;
  leaf(creds.inode, "key.pem").await;
  let certs2 = folder(1, "certs2").await;
  leaf(certs2.inode, "x.pem").await;
  let bulk = folder(1, "bulk").await;
  for i in 0..50 {
    let inner = folder(bulk.inode, &format!("d{i}")).await;
    leaf(inner.inode, "f.txt").await;
  }
  let walked = async |entries: &[(&str, bool)]| {
    let entries = entries
      .iter()
      .map(|(path, descendants)| (path.to_string(), *descendants))
      .collect::<Vec<_>>();
    let mut paths =
      query::node::node_paths_under(&walk_fs.id, &entries)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, path)| path)
        .collect::<Vec<_>>();
    paths.sort();
    paths
  };
  assert_eq!(
    walked(&[("certs", true)]).await,
    [
      "certs",
      "certs/ca.pem",
      "certs/old.pem",
      "certs/sub",
      "certs/sub/leaf.pem"
    ]
  );
  assert_eq!(
    walked(&[("certs/sub/leaf.pem", false), ("creds/none", false)])
      .await,
    ["certs", "certs/sub", "certs/sub/leaf.pem", "creds"]
  );
  assert!(walked(&[("nothing", true)]).await.is_empty());
  // What a reader of `certs/*` and of `creds/key.pem` covers.
  let scope = crate::permission::FileScope {
    filesystems: Some(Vec::new()),
    paths: std::collections::HashMap::from([(
      walk_fs.id.clone(),
      vec![
        (String::from("certs"), true),
        (String::from("creds/key.pem"), false),
      ],
    )]),
  };
  let mut covered = scope.covered_nodes().await.unwrap();
  covered.sort();
  let key_pem = query::node::find_node_list_item(
    cicada_client::api::read::FindNode {
      filesystem: walk_fs.id.clone(),
      inode: None,
      parent: Some(creds.inode),
      name: Some(String::from("key.pem")),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .unwrap();
  let mut expected =
    [&ca.id, &sub.id, &deep.id, &old.id, &key_pem.id]
      .into_iter()
      .map(|id| crate::db::sql::id_uuid(id).unwrap())
      .collect::<Vec<_>>();
  expected.sort();
  assert_eq!(covered, expected);
  purge_fs(&walk_fs.id).await;

  // ==== cleanup ====

  for policy in [readers.id, writers.id] {
    query::policy::delete_policy(policy).await.unwrap();
  }
  purge_fs(&fs.id).await;
  purge_key(&enc_key.id).await;
}
