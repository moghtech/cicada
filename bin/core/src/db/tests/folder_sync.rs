use axum::http::StatusCode;
use cicada_client::{
  api::{
    read::GetFilesystemFiles,
    write::{SyncFilesystemFile, SyncFilesystemFiles},
  },
  entities::{InterpolationMode, log::LogOperation},
};
use mogh_resolver::Resolve as _;

use super::*;

/// The folder sync round trip: `SyncFilesystemFiles` reconciles a
/// filesystem folder against a declared file set — creates,
/// updates and archives only what changed (folders created along
/// the way, one audit row per node actually touched, none for a
/// no-op), and `GetFilesystemFiles` reads the subtree back with
/// contents. Both follow the filesystem permissions; malformed
/// paths are a 400.
pub(super) async fn folder_sync_suite() {
  let admin = user_client("foldersync-admin", true, Vec::new()).await;
  let user = user_client("foldersync-user", false, Vec::new()).await;
  let key = seeded_memory_key("foldersync-key", 73).await;
  let fs = keyed_filesystem("foldersync-fs", &key.id).await;

  let file =
    |path: &str, data: &str, perm: Option<u16>| SyncFilesystemFile {
      path: String::from(path),
      data: String::from(data),
      perm,
      interpolation: None,
    };
  let sync = |client: crate::auth::middleware::Client,
              path: &str,
              files: Vec<SyncFilesystemFile>,
              delete_unlisted: bool| {
    let filesystem = fs.id.clone();
    let path = String::from(path);
    async move {
      SyncFilesystemFiles {
        filesystem,
        path,
        files,
        delete_unlisted,
      }
      .resolve(&write_args(client))
      .await
    }
  };
  // The subtree as (path, data, perm, interpolation) tuples, in
  // the served (path) order.
  let read = |client: crate::auth::middleware::Client, path: &str| {
    let filesystem = fs.id.clone();
    let path = String::from(path);
    async move {
      GetFilesystemFiles { filesystem, path }
        .resolve(&read_args(client))
        .await
        .map(|entries| {
          entries
            .into_iter()
            .map(|e| (e.path, e.data, e.perm, e.interpolation))
            .collect::<Vec<_>>()
        })
    }
  };
  let inherit = InterpolationMode::Inherit;

  // A fresh sync creates the files and their folders. Only files
  // show in the response; the audit trail records every created
  // node (2 folders + 3 files).
  let res = sync(
    admin.clone(),
    "",
    vec![
      file("a.txt", "A", None),
      file("conf/app.toml", "T", Some(0o600)),
      file("conf/sub/deep.txt", "D", None),
    ],
    false,
  )
  .await
  .unwrap();
  assert_eq!(
    res.created,
    ["a.txt", "conf/app.toml", "conf/sub/deep.txt"]
  );
  assert!(res.updated.is_empty());
  assert!(res.deleted.is_empty());
  assert!(res.unchanged.is_empty());
  assert_eq!(
    read(admin.clone(), "").await.unwrap(),
    [
      ("a.txt".into(), "A".into(), None, inherit),
      ("conf/app.toml".into(), "T".into(), Some(0o600), inherit),
      ("conf/sub/deep.txt".into(), "D".into(), None, inherit),
    ]
  );
  let mut expected_logs = 5;
  let logs = wait_logs("SyncFilesystemFiles", expected_logs).await;
  assert_eq!(logs.len(), expected_logs);
  assert!(logs.iter().all(|l| l.operation == LogOperation::Create));

  // Feeding the read back is a no-op: nothing written, nothing
  // audited.
  let res = sync(
    admin.clone(),
    "",
    vec![
      file("a.txt", "A", None),
      file("conf/app.toml", "T", Some(0o600)),
      file("conf/sub/deep.txt", "D", None),
    ],
    true,
  )
  .await
  .unwrap();
  assert!(res.created.is_empty() && res.updated.is_empty());
  assert!(res.deleted.is_empty());
  assert_eq!(res.unchanged.len(), 3);

  // Contents, perm and interpolation mode changes update — and
  // only them. Leaving `perm` off an entry clears an explicit one.
  let res = sync(
    admin.clone(),
    "",
    vec![
      file("a.txt", "A2", None),
      file("conf/app.toml", "T", None),
      SyncFilesystemFile {
        path: String::from("conf/sub/deep.txt"),
        data: String::from("D"),
        perm: None,
        interpolation: Some(InterpolationMode::Disabled),
      },
    ],
    false,
  )
  .await
  .unwrap();
  assert!(res.created.is_empty() && res.deleted.is_empty());
  assert_eq!(
    res.updated,
    ["a.txt", "conf/app.toml", "conf/sub/deep.txt"]
  );
  assert_eq!(
    read(admin.clone(), "").await.unwrap(),
    [
      ("a.txt".into(), "A2".into(), None, inherit),
      ("conf/app.toml".into(), "T".into(), None, inherit),
      (
        "conf/sub/deep.txt".into(),
        "D".into(),
        None,
        InterpolationMode::Disabled
      ),
    ]
  );
  expected_logs += 3;
  let logs = wait_logs("SyncFilesystemFiles", expected_logs).await;
  assert_eq!(logs.len(), expected_logs);

  // Without `delete_unlisted`, a partial declaration leaves the
  // other nodes alone; with it, the topmost unlisted node is
  // archived (its subtree along) and refined to Archive on the
  // trail.
  let res =
    sync(admin.clone(), "", vec![file("a.txt", "A2", None)], false)
      .await
      .unwrap();
  assert_eq!(res.unchanged, ["a.txt"]);
  assert!(res.deleted.is_empty());
  assert_eq!(read(admin.clone(), "").await.unwrap().len(), 3);
  let res = sync(
    admin.clone(),
    "",
    vec![file("a.txt", "A2", None), file("conf/app.toml", "T", None)],
    true,
  )
  .await
  .unwrap();
  assert_eq!(res.deleted, ["conf/sub"]);
  assert_eq!(res.unchanged.len(), 2);
  assert_eq!(
    read(admin.clone(), "").await.unwrap(),
    [
      ("a.txt".into(), "A2".into(), None, inherit),
      ("conf/app.toml".into(), "T".into(), None, inherit),
    ]
  );
  expected_logs += 1;
  let logs = wait_logs("SyncFilesystemFiles", expected_logs).await;
  assert_eq!(logs.len(), expected_logs);
  assert_eq!(
    logs
      .iter()
      .filter(|l| l.operation == LogOperation::Archive)
      .count(),
    1
  );

  // A node in the way of a declared path under the other kind is
  // archived and replaced, even without `delete_unlisted` — here
  // the `conf` folder (its subtree along) making room for a file.
  let res = sync(
    admin.clone(),
    "",
    vec![file("a.txt", "A2", None), file("conf", "F", None)],
    false,
  )
  .await
  .unwrap();
  assert_eq!(res.created, ["conf"]);
  assert_eq!(res.deleted, ["conf"]);
  assert_eq!(res.unchanged, ["a.txt"]);
  assert_eq!(
    read(admin.clone(), "").await.unwrap(),
    [
      ("a.txt".into(), "A2".into(), None, inherit),
      ("conf".into(), "F".into(), None, inherit),
    ]
  );

  // A subtree sync scopes everything to its folder, creating the
  // chain when missing: declared paths, archives and the read are
  // all relative to it, and nodes outside stay untouched.
  let res = sync(
    admin.clone(),
    "apps/one",
    vec![file("x/y.txt", "Y", None)],
    true,
  )
  .await
  .unwrap();
  assert_eq!(res.created, ["x/y.txt"]);
  assert!(res.deleted.is_empty());
  assert_eq!(
    read(admin.clone(), "apps/one").await.unwrap(),
    [("x/y.txt".into(), "Y".into(), None, inherit)]
  );
  assert_eq!(
    read(admin.clone(), "").await.unwrap().len(),
    3 // a.txt, conf, apps/one/x/y.txt
  );
  // An empty authoritative declaration empties the folder — never
  // the folder itself, nor anything outside it.
  let res = sync(admin.clone(), "apps/one", Vec::new(), true)
    .await
    .unwrap();
  assert_eq!(res.deleted, ["x"]);
  assert_eq!(read(admin.clone(), "apps/one").await.unwrap(), []);
  assert_eq!(read(admin.clone(), "").await.unwrap().len(), 2);

  // Malformed declarations are refused up front, nothing written:
  // duplicate paths, a path doubling as a file and a folder,
  // components the node name rule refuses (or would trim), and a
  // target folder path crossing a file.
  for (path, files) in [
    ("", vec![file("dup", "1", None), file("dup", "2", None)]),
    ("", vec![file("x", "1", None), file("x/y", "2", None)]),
    ("", vec![file("", "1", None)]),
    ("", vec![file("x//y", "1", None)]),
    ("", vec![file("x/../y", "1", None)]),
    ("", vec![file(" x", "1", None)]),
    ("", vec![file("x ", "1", None)]),
    ("a/ b", vec![file("x", "1", None)]),
    ("a.txt/sub", vec![file("x", "1", None)]),
  ] {
    let err = sync(admin.clone(), path, files.clone(), false)
      .await
      .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "path {path:?}, files {files:?}"
    );
  }
  assert_eq!(read(admin.clone(), "").await.unwrap().len(), 2);

  // The read 404s on a missing folder, and on a path naming a
  // file.
  for path in ["missing", "a.txt"] {
    let err = read(admin.clone(), path).await.unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND, "{path}");
  }

  // Both sides follow the filesystem permissions: a user granted
  // nothing gets a 403.
  let err =
    sync(user.clone(), "", Vec::new(), false).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = read(user.clone(), "").await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // A sync declaring no files still owes the target folder its
  // existence: the chain is created (and audited), the read then
  // finds it empty. Repeating it is a full no-op.
  let res = sync(admin.clone(), "seed/target", Vec::new(), false)
    .await
    .unwrap();
  assert!(res.created.is_empty() && res.deleted.is_empty());
  assert_eq!(read(admin.clone(), "seed/target").await.unwrap(), []);
  let res = sync(admin.clone(), "seed/target", Vec::new(), false)
    .await
    .unwrap();
  assert!(res.created.is_empty() && res.deleted.is_empty());

  // The reconciler's metadata write is fenced on the filesystem it
  // was authorized on: a node moved off it concurrently is a
  // conflict, never a write under the wrong filesystem's
  // permissions.
  let a = query::node::find_node(
    cicada_client::api::read::FindNode::with_parent_name(
      fs.id.clone(),
      1,
      "a.txt",
      false,
      Vec::new(),
    ),
  )
  .await
  .unwrap();
  let other = filesystem("foldersync-other").await;
  let err = query::node::update_node_meta_from_sync(
    a.id,
    &other.id,
    Some(0o600),
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);

  // No stray records landed along the way — the no-op syncs and
  // the refused requests audit nothing here (reads record through
  // the request dispatch, not the resolver). The counted rows:
  // the kind-conflict sync (conf archive + conf file create), the
  // subtree sync (apps + apps/one chain + x folder + x/y.txt
  // create), the emptying sync (x archive) and the seed/target
  // chain (2 folders).
  expected_logs += 9;
  let logs = wait_logs("SyncFilesystemFiles", expected_logs).await;
  assert_eq!(logs.len(), expected_logs);

  // A missing filesystem is a 404, never an empty listing — and an
  // archived one serves nothing either: its nodes' rows are not
  // archived with it, so the read checks the filesystem itself.
  let err = GetFilesystemFiles {
    filesystem:
      cicada_client::entities::filesystem::FilesystemId::from_u128(1),
    path: String::new(),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  let err = read(admin.clone(), "").await.unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
}
