//! The db-backed suites of the read api, run from
//! `crate::db::tests`' `full_db_suite` (the queries run on the
//! process-global pool that suite installs). They go through the
//! read [dispatch], the one entry of the HTTP handler and the device
//! websocket.

use axum::http::StatusCode;
use cicada_client::{
  api::{
    read::{
      EnvironmentSecretEntry, FindNode, FindNodeMetadata,
      FindNodeMetadataWithPath, FindNodeWithPath, GetCounts,
      GetEncryptionKeyUsage, GetEncryptionKeyUsageResponse,
      GetEnvironmentEnvFile, GetEnvironmentSecrets,
      GetEnvironmentsFingerprint, GetHealth, GetNode, ListArchive,
      ListSecrets, ListUsers, Search,
    },
    write::{
      CreateEnvironment, CreateFilesystem, CreatePolicy,
      CreateSecret, CreateUser,
    },
  },
  entities::{
    capability::Capability,
    encryption_key::EncryptionKeyRecord,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    log::LogRecord,
    node::{NodeId, NodeKind},
    typeid::{ResourceId as _, decode_any},
  },
};
use mogh_resolver::Resolve as _;

use crate::{
  api::write::WriteArgs,
  auth::middleware::Client,
  db::{
    query::{self, log::LogFilters},
    records::NodeRecord,
    sql::{
      MAX_FILTER_GROUPS, MAX_SEARCH_TERM_CHARS, MAX_SEARCH_TERMS,
      Page,
    },
    tests::{TEST_IP, scope},
  },
};

use super::{
  MAX_ENVIRONMENT_REFERENCE_BYTES, MAX_REQUEST_ENVIRONMENTS,
  ReadRequest, dispatch,
};

/// A freshly created user client (usernames are unique across the
/// suites).
async fn user_client(
  username: &str,
  admin: bool,
  groups: Vec<String>,
) -> Client {
  let user = query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(groups),
    admin: Some(admin),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  Client::User(query::user::get_user_entity(user.id.0).await.unwrap())
}

fn write_args(client: &Client) -> WriteArgs {
  WriteArgs {
    client: client.clone(),
    ip: TEST_IP,
    api_key: None,
    token: None,
    device_key: None,
    authenticated_at: None,
  }
}

/// A Memory encryption key whose material is seeded straight into
/// the process key map.
async fn seeded_memory_key(
  name: &str,
  byte: u8,
) -> EncryptionKeyRecord {
  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from(name),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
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
  .await
  .unwrap();
  crate::encryption::encryption_keys()
    .insert(
      &key.id.0,
      mogh_encryption::Key::from_bytes(&mut [byte; 32]),
      Default::default(),
    )
    .unwrap();
  key
}

/// A root environment under the key holding the given secrets.
async fn environment_with(
  admin: &Client,
  key: &EncryptionKeyRecord,
  name: &str,
  secrets: &[(&str, &str)],
) -> EnvironmentId {
  let environment =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id;
  for (name, value) in secrets {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(*name),
      environment: environment.clone(),
      description: String::new(),
      data: Some(String::from(*value)),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&write_args(admin))
    .await
    .unwrap();
  }
  environment
}

/// The actor's audit records of the method, as they are now.
async fn logs_of(actor: &Client, method: &str) -> Vec<LogRecord> {
  let actor = uuid::Uuid::from_u128(
    decode_any(&actor.as_user().unwrap().id.0).unwrap(),
  );
  query::log::list_logs(
    LogFilters {
      actors: vec![actor],
      methods: vec![String::from(method)],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap()
}

/// [logs_of] once at least `count` records landed (recording runs
/// on a spawned task), and a moment longer, so a record too many
/// would be seen too.
async fn wait_logs_of(
  actor: &Client,
  method: &str,
  count: usize,
) -> Vec<LogRecord> {
  for _ in 0..250 {
    if logs_of(actor, method).await.len() >= count {
      tokio::time::sleep(std::time::Duration::from_millis(100)).await;
      return logs_of(actor, method).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for {count} {method} record(s)");
}

/// The request through the read dispatch, as `client`.
async fn read(
  request: ReadRequest,
  client: &Client,
) -> mogh_error::Result<axum::response::Response> {
  dispatch(request, client.clone(), TEST_IP, None, None).await
}

fn list_users(terms: Vec<String>) -> ReadRequest {
  ReadRequest::ListUsers(ListUsers {
    terms,
    groups: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  })
}

/// ListUsers of the users in any of `groups`.
fn users_in(groups: Vec<String>) -> ReadRequest {
  ReadRequest::ListUsers(ListUsers {
    terms: Vec::new(),
    groups,
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  })
}

fn list_secrets(terms: Vec<String>) -> ReadRequest {
  ReadRequest::ListSecrets(ListSecrets {
    environments: Vec::new(),
    terms,
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    // The stored secrets alone: a listing of every environment
    // would read the other suites' secret mappings too.
    local_only: true,
  })
}

/// The read dispatch refuses search input past its bounds (400)
/// before the request resolves, for every client: more than
/// MAX_SEARCH_TERMS listing terms, a term or a Search keyword
/// longer than MAX_SEARCH_TERM_CHARS characters (a 2 MB keyword
/// once cost Postgres ~140 ms per compared row), and more than
/// MAX_FILTER_GROUPS groups to filter a listing by, or one longer
/// than a term. At the caps, the reads are served.
pub(crate) async fn read_bounds_suite() {
  let admin = user_client("rbounds-admin", true, Vec::new()).await;
  let user = user_client("rbounds-user", false, Vec::new()).await;

  let longest = "é".repeat(MAX_SEARCH_TERM_CHARS);
  let too_long = format!("{longest}x");
  read(list_users(vec![longest.clone(); MAX_SEARCH_TERMS]), &admin)
    .await
    .unwrap();
  read(list_secrets(vec![longest.clone(); MAX_SEARCH_TERMS]), &user)
    .await
    .unwrap();
  read(users_in(vec![longest.clone(); MAX_FILTER_GROUPS]), &admin)
    .await
    .unwrap();
  read(
    ReadRequest::Search(Search {
      keyword: longest.clone(),
    }),
    &user,
  )
  .await
  .unwrap();

  for (request, client) in [
    (
      list_users(vec![String::from("rbounds"); MAX_SEARCH_TERMS + 1]),
      &admin,
    ),
    (list_users(vec![too_long.clone()]), &admin),
    (
      list_secrets(vec![String::from("x"); MAX_SEARCH_TERMS + 1]),
      &user,
    ),
    (list_secrets(vec![too_long.clone()]), &user),
    (
      users_in(vec![String::from("rbounds"); MAX_FILTER_GROUPS + 1]),
      &admin,
    ),
    (users_in(vec![too_long.clone()]), &admin),
    (
      ReadRequest::Search(Search {
        keyword: too_long.clone(),
      }),
      &user,
    ),
    (
      ReadRequest::Search(Search {
        keyword: "rbounds ".repeat(250_000),
      }),
      &admin,
    ),
  ] {
    let method = super::ReadRequestMethod::from(&request);
    let e = read(request, client).await.unwrap_err();
    assert_eq!(e.status, StatusCode::BAD_REQUEST, "{method}");
  }
}

fn env_file(
  environments: Vec<String>,
  local_only: bool,
) -> ReadRequest {
  ReadRequest::GetEnvironmentEnvFile(GetEnvironmentEnvFile {
    environments,
    local_only,
  })
}

fn env_secrets(
  environments: Vec<String>,
  local_only: bool,
) -> ReadRequest {
  ReadRequest::GetEnvironmentSecrets(GetEnvironmentSecrets {
    environments,
    local_only,
  })
}

/// The environment lists of the reads naming environments are
/// bounded before they resolve, and the records of a refused
/// export never repeat the refusal's list (a 2 MiB body naming
/// 220,817 made up environments once had the audit task write a
/// record per name, each carrying a 1.9 MB error naming them all):
///
/// - MAX_REQUEST_ENVIRONMENTS references are served, one more (or
///   one reference longer than MAX_ENVIRONMENT_REFERENCE_BYTES) is
///   a 400 for each of the seven reads, recorded nowhere;
/// - an environment named again serves nothing new: it is read and
///   recorded once, and counts at its first place, `local_only` or
///   not (`local_only` filters what is read, never the order);
/// - a refused export answers the refused references once each,
///   and records one record per environment named: a refused one's
///   names its own refusal, the others' that another one was
///   refused, none the list.
pub(crate) async fn environment_list_suite() {
  let key = seeded_memory_key("rlist-key", 67).await;
  let admin = user_client("rlist-admin", true, Vec::new()).await;
  let env_a = environment_with(
    &admin,
    &key,
    "rlist-a",
    &[("A_ONLY", "a"), ("SHARED", "from-a")],
  )
  .await;
  let env_b = environment_with(
    &admin,
    &key,
    "rlist-b",
    &[("SHARED", "from-b")],
  )
  .await;
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("rlist-scoped"),
    enabled: true,
    groups: Some(vec![String::from("rlist-scoped")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretRead]),
    environments: scope(Some(vec![env_a.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let scoped = user_client(
    "rlist-scoped",
    false,
    vec![String::from("rlist-scoped")],
  )
  .await;

  // At the cap: served, the one environment named 64 times read
  // and recorded once.
  let same = |count: usize| vec![String::from("rlist-a"); count];
  read(env_file(same(MAX_REQUEST_ENVIRONMENTS), true), &scoped)
    .await
    .unwrap();
  let logs = wait_logs_of(&scoped, "GetEnvironmentEnvFile", 1).await;
  assert_eq!(logs.len(), 1, "{logs:?}");
  assert_eq!(logs[0].count, 1);
  assert!(logs[0].error.is_none(), "{:?}", logs[0].error);

  // Past it, or with an over-long reference: 400 for every read
  // naming environments, before anything resolves or is recorded
  // (the node reads' ids are made up: nothing is looked up).
  let fs = FilesystemId::from_u128(7);
  let node_reads = |environments: Vec<String>| {
    vec![
      env_file(environments.clone(), false),
      env_secrets(environments.clone(), true),
      ReadRequest::GetEnvironmentsFingerprint(
        GetEnvironmentsFingerprint {
          environments: environments.clone(),
        },
      ),
      ReadRequest::GetNode(GetNode {
        id: NodeId::from_u128(7),
        interpolated: true,
        environments: environments.clone(),
      }),
      ReadRequest::FindNode(FindNode {
        filesystem: fs.clone(),
        inode: Some(2),
        parent: None,
        name: None,
        interpolated: true,
        environments: environments.clone(),
      }),
      ReadRequest::FindNodeMetadata(FindNodeMetadata {
        filesystem: fs.clone(),
        inode: Some(2),
        parent: None,
        name: None,
        interpolated: true,
        environments: environments.clone(),
      }),
      ReadRequest::FindNodeWithPath(FindNodeWithPath {
        filesystem: fs.clone(),
        path: std::path::PathBuf::from("/app.env"),
        interpolated: true,
        environments: environments.clone(),
      }),
      ReadRequest::FindNodeMetadataWithPath(
        FindNodeMetadataWithPath {
          filesystem: fs.clone(),
          path: std::path::PathBuf::from("/app.env"),
          interpolated: true,
          environments,
        },
      ),
    ]
  };
  let too_long = vec![format!(
    "rlist-{}",
    "a".repeat(MAX_ENVIRONMENT_REFERENCE_BYTES)
  )];
  for request in node_reads(same(MAX_REQUEST_ENVIRONMENTS + 1))
    .into_iter()
    .chain(node_reads(too_long))
  {
    let method = super::ReadRequestMethod::from(&request);
    let e = read(request, &scoped).await.unwrap_err();
    assert_eq!(e.status, StatusCode::BAD_REQUEST, "{method}");
  }
  for method in [
    "GetEnvironmentEnvFile",
    "GetEnvironmentSecrets",
    "GetNode",
    "FindNode",
    "FindNodeWithPath",
  ] {
    let expected = usize::from(method == "GetEnvironmentEnvFile");
    assert_eq!(
      logs_of(&scoped, method).await.len(),
      expected,
      "{method}: nothing recorded for the refused requests"
    );
  }

  // A refused export: the refused references named once each (a
  // repeated made up one included), the granted one not at all.
  let named = [
    "rlist-a",
    "rlist-nope-1",
    "rlist-nope-2",
    "rlist-nope-1",
    "rlist-b",
  ]
  .map(String::from)
  .to_vec();
  let e = read(env_secrets(named, false), &scoped).await.unwrap_err();
  assert_eq!(e.status, StatusCode::FORBIDDEN);
  let message = format!("{:#}", e.error);
  assert_eq!(
    message,
    "Permission denied for secret read in environments: \
    rlist-nope-1, rlist-nope-2, rlist-b"
  );
  // One record per environment named, each with its own error.
  let logs = wait_logs_of(&scoped, "GetEnvironmentSecrets", 4).await;
  assert_eq!(logs.len(), 4, "{logs:?}");
  let a_id = uuid::Uuid::from_u128(env_a.to_u128().unwrap());
  for log in &logs {
    let target = log.target.as_ref().unwrap();
    let error = log.error.as_deref().unwrap();
    assert!(!error.contains("rlist-"), "{error}");
    let is_a = target.id.as_ref().is_some_and(|id| {
      uuid::Uuid::from_u128(decode_any(id).unwrap()) == a_id
    }) || target.name.as_deref() == Some("rlist-a");
    if is_a {
      assert_eq!(
        error,
        "Not read: another environment of the request was refused"
      );
    } else {
      assert_eq!(error, "Permission denied for secret read");
    }
  }
  let mut names = logs
    .iter()
    .filter_map(|log| log.target.as_ref()?.name.clone())
    .collect::<Vec<_>>();
  names.sort();
  assert_eq!(
    names,
    ["rlist-a", "rlist-b", "rlist-nope-1", "rlist-nope-2"]
  );

  // An unscoped client: the first missing reference is the 404,
  // recorded on its own; the others are not read.
  let e = read(
    env_file(
      ["rlist-a", "rlist-missing", "rlist-b"]
        .map(String::from)
        .to_vec(),
      true,
    ),
    &admin,
  )
  .await
  .unwrap_err();
  assert_eq!(e.status, StatusCode::NOT_FOUND);
  assert_eq!(
    format!("{:#}", e.error),
    "Failed to find environment 'rlist-missing'"
  );
  let logs = wait_logs_of(&admin, "GetEnvironmentEnvFile", 3).await;
  assert_eq!(logs.len(), 3, "{logs:?}");
  for log in &logs {
    let missing = log.target.as_ref().unwrap().name.as_deref()
      == Some("rlist-missing");
    assert_eq!(
      log.error.as_deref(),
      Some(if missing {
        "Failed to find environment"
      } else {
        "Not read: another environment of the request was not found"
      }),
    );
  }

  // A repeated environment is read and recorded once, and counts
  // at its first place: `rlist-a, rlist-b, rlist-a` serves SHARED
  // from `rlist-b`, `local_only` or not, as the docs of both
  // requests say (`local_only` once kept it at its last place, so
  // SHARED from `rlist-a`).
  for (local_only, shared) in [(true, "from-b"), (false, "from-b")] {
    let reader = user_client(
      &format!("rlist-reader-{local_only}"),
      true,
      Vec::new(),
    )
    .await;
    let response = read(
      env_secrets(
        ["rlist-a", "rlist-b", "rlist-a"].map(String::from).to_vec(),
        local_only,
      ),
      &reader,
    )
    .await
    .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
      .await
      .unwrap();
    let entries =
      serde_json::from_slice::<Vec<EnvironmentSecretEntry>>(&body)
        .unwrap();
    let values = entries
      .iter()
      .map(|entry| (entry.name.as_str(), entry.value.as_str()))
      .collect::<Vec<_>>();
    assert_eq!(
      values,
      [("A_ONLY", "a"), ("SHARED", shared)],
      "local_only {local_only}"
    );
    let logs =
      wait_logs_of(&reader, "GetEnvironmentSecrets", 2).await;
    assert_eq!(logs.len(), 2, "{logs:?}");
    assert!(logs.iter().all(|log| log.count == 1), "{logs:?}");
  }

  // The key's usage lists its environments with the per client
  // flags every environment serving read fills: to its admin
  // caller, readable and writable.
  let response = read(
    ReadRequest::GetEncryptionKeyUsage(GetEncryptionKeyUsage {
      id: key.id.clone(),
    }),
    &admin,
  )
  .await
  .unwrap();
  let body = axum::body::to_bytes(response.into_body(), usize::MAX)
    .await
    .unwrap();
  let usage =
    serde_json::from_slice::<GetEncryptionKeyUsageResponse>(&body)
      .unwrap();
  assert_eq!(usage.environments.len(), 2);
  for environment in &usage.environments {
    assert!(
      environment.capabilities.contains(&Capability::SecretRead)
        && environment
          .capabilities
          .contains(&Capability::SecretUpdate),
      "{environment:?}"
    );
  }

  query::policy::delete_policy(policy.id).await.unwrap();
  for environment in [env_a, env_b] {
    query::environment::delete_environment(environment.clone())
      .await
      .unwrap();
    query::environment::delete_environment(environment)
      .await
      .unwrap();
  }
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  crate::encryption::encryption_keys().remove(&key.id.0);
}

/// A node created straight through the query layer (no contents).
async fn node(
  filesystem: &FilesystemId,
  parent: u64,
  name: &str,
  kind: NodeKind,
) -> NodeRecord {
  query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: filesystem.clone(),
    parent,
    name: String::from(name),
    kind,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap()
}

/// The two node lookups by inode / name run one statement: the
/// narrow one (FindNodeMetadata without interpolation, the audit
/// record of a failed read, never the data envelope) finds exactly
/// the node the content lookup finds, with the same columns, and
/// fails the same way, on every case: by inode, by name under the
/// root or a parent, mismatched parameters, archived nodes, an
/// archived filesystem, nothing to look up by (400). The two path
/// walks likewise.
pub(crate) async fn node_lookup_suite() {
  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    checkpoint_retention: None,
    source_environments: None,
    name: String::from("rlookup-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();
  let folder = node(&fs.id, 1, "docs", NodeKind::Folder).await;
  let file =
    node(&fs.id, folder.inode, "readme.md", NodeKind::File).await;
  let top = node(&fs.id, 1, "top.env", NodeKind::File).await;
  let old = node(&fs.id, 1, "old.txt", NodeKind::File).await;
  query::node::delete_node(old.id.clone(), &fs.id, None)
    .await
    .unwrap();

  let find =
    |inode: Option<u64>, parent: Option<u64>, name: Option<&str>| {
      FindNode {
        filesystem: fs.id.clone(),
        inode,
        parent,
        name: name.map(String::from),
        interpolated: false,
        environments: Vec::new(),
      }
    };
  let cases = [
    (find(Some(file.inode), None, None), Some(&file)),
    (find(Some(folder.inode), None, None), Some(&folder)),
    (find(None, None, Some("top.env")), Some(&top)),
    (
      find(None, Some(folder.inode), Some("readme.md")),
      Some(&file),
    ),
    (
      find(Some(file.inode), Some(folder.inode), None),
      Some(&file),
    ),
    (find(Some(file.inode), Some(1), None), None),
    (find(Some(file.inode), None, Some("top.env")), None),
    (find(None, None, Some("readme.md")), None),
    (find(Some(9_999), None, None), None),
    (find(Some(old.inode), None, None), None),
    (find(None, None, Some("old.txt")), None),
    (find(None, Some(folder.inode), None), None),
  ];
  let same = async |case: FindNode, expected: Option<&NodeRecord>| {
    let full = query::node::find_node(case.clone()).await;
    let narrow = query::node::find_node_list_item(case.clone()).await;
    match (full, narrow, expected) {
      (Ok(full), Ok(narrow), Some(expected)) => {
        assert_eq!(full.id.0, expected.id.0, "{case:?}");
        assert_eq!(
          serde_json::to_value(full.to_list_item()).unwrap(),
          serde_json::to_value(narrow).unwrap(),
          "{case:?}"
        );
      }
      (Err(full), Err(narrow), None) => {
        assert_eq!(full.status, narrow.status, "{case:?}");
        assert_eq!(
          format!("{:#}", full.error),
          format!("{:#}", narrow.error),
          "{case:?}"
        );
      }
      (full, narrow, expected) => panic!(
        "{case:?}: full {:?}, narrow {:?}, expected {:?}",
        full.map(|node| node.id),
        narrow.map(|node| node.id),
        expected.map(|node| &node.id),
      ),
    }
  };
  for (case, expected) in cases.clone() {
    same(case, expected).await;
  }
  // The path walk the same: the narrow lookup (the audit record of
  // a failed path read) finds what the content lookup finds.
  let at = |path: &str| FindNodeWithPath {
    filesystem: fs.id.clone(),
    path: std::path::PathBuf::from(path),
    interpolated: false,
    environments: Vec::new(),
  };
  let paths = [
    (at("/docs/readme.md"), Some(&file)),
    (at("docs/readme.md"), Some(&file)),
    (at("/docs"), Some(&folder)),
    (at("/top.env"), Some(&top)),
    (at("/docs/nope"), None),
    (at("/nope/readme.md"), None),
    (at("/old.txt"), None),
    (at("/top.env/x"), None),
  ];
  let same_at =
    async |case: FindNodeWithPath, expected: Option<&NodeRecord>| {
      let full = query::node::find_node_with_path(case.clone()).await;
      let narrow =
        query::node::find_node_list_item_with_path(case.clone())
          .await;
      match (full, narrow, expected) {
        (Ok(full), Ok(narrow), Some(expected)) => {
          assert_eq!(full.id.0, expected.id.0, "{case:?}");
          assert_eq!(
            serde_json::to_value(full.to_list_item()).unwrap(),
            serde_json::to_value(narrow).unwrap(),
            "{case:?}"
          );
        }
        (Err(full), Err(narrow), None) => {
          assert_eq!(full.status, narrow.status, "{case:?}");
        }
        (full, narrow, expected) => panic!(
          "{case:?}: full {:?}, narrow {:?}, expected {:?}",
          full.map(|node| node.id),
          narrow.map(|node| node.id),
          expected.map(|node| &node.id),
        ),
      }
    };
  for (case, expected) in paths.clone() {
    same_at(case, expected).await;
  }
  // `.` and a leading `/` mean nothing; a `..` is refused (400)
  // rather than dropped, which read `docs/../top.env` as
  // `docs/top.env`, by both walks.
  same_at(at("./docs/./readme.md"), Some(&file)).await;
  for path in ["docs/../top.env", "../top.env", "/docs/readme.md/.."]
  {
    for status in [
      query::node::find_node_with_path(at(path))
        .await
        .map(|_| ())
        .unwrap_err()
        .status,
      query::node::find_node_list_item_with_path(at(path))
        .await
        .map(|_| ())
        .unwrap_err()
        .status,
    ] {
      assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
  }
  // Nothing to look up by: the same 400 from both.
  for lookup in [
    query::node::find_node(find(None, None, None))
      .await
      .map(|_| ()),
    query::node::find_node_list_item(find(None, None, None))
      .await
      .map(|_| ()),
  ] {
    assert_eq!(lookup.unwrap_err().status, StatusCode::BAD_REQUEST);
  }
  // An archived filesystem serves nothing to either.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  for (case, _) in cases {
    same(case, None).await;
  }
  for (case, _) in paths {
    same_at(case, None).await;
  }
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

/// The reads needing both of a client's accesses resolve its grants
/// once (one policy query, see `permission::client_access`): the
/// node content reads interpolating (a mount's every `lookup`,
/// `getattr` and `open`), Search, GetCounts, GetHealth and
/// ListArchive.
/// Counted by the resolutions the request's own task makes.
pub(crate) async fn grant_resolution_suite() {
  use crate::permission::GRANT_RESOLUTIONS;

  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    checkpoint_retention: None,
    source_environments: None,
    name: String::from("rgrants-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();
  let file = node(&fs.id, 1, "app.env", NodeKind::File).await;
  let environment =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("rgrants-env"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("rgrants"),
    enabled: true,
    groups: Some(vec![String::from("rgrants")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretList,
      Capability::SecretRead,
      Capability::EnvironmentList,
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ]),
    environments: scope(Some(vec![environment.id.clone()])),
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let client =
    user_client("rgrants-user", false, vec![String::from("rgrants")])
      .await;

  let environments = vec![String::from("rgrants-env")];
  let requests = [
    ReadRequest::FindNode(FindNode {
      filesystem: fs.id.clone(),
      inode: Some(file.inode),
      parent: None,
      name: None,
      interpolated: true,
      environments: environments.clone(),
    }),
    ReadRequest::FindNodeMetadata(FindNodeMetadata {
      filesystem: fs.id.clone(),
      inode: Some(file.inode),
      parent: None,
      name: None,
      interpolated: true,
      environments: environments.clone(),
    }),
    ReadRequest::FindNodeWithPath(FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/app.env"),
      interpolated: true,
      environments: environments.clone(),
    }),
    ReadRequest::FindNodeMetadataWithPath(FindNodeMetadataWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/app.env"),
      interpolated: true,
      environments: environments.clone(),
    }),
    ReadRequest::GetNode(GetNode {
      id: file.id.clone(),
      interpolated: true,
      environments,
    }),
    ReadRequest::Search(Search {
      keyword: String::from("rgrants"),
    }),
    ReadRequest::GetCounts(GetCounts {}),
    ReadRequest::GetHealth(GetHealth {}),
    ReadRequest::ListArchive(ListArchive {}),
  ];
  for request in requests {
    let method = super::ReadRequestMethod::from(&request);
    let resolutions = GRANT_RESOLUTIONS
      .scope(std::cell::Cell::new(0), async {
        read(request, &client).await.unwrap();
        GRANT_RESOLUTIONS.with(|count| count.get())
      })
      .await;
    assert_eq!(resolutions, 1, "{method}");
  }

  query::policy::delete_policy(policy.id).await.unwrap();
  for _ in 0..2 {
    query::environment::delete_environment(environment.id.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
  }
}

/// GetNodeInfo serves a node's list info by id without its contents,
/// gated by the filesystem grant like FindNodeMetadata (403 outside
/// it, 404 for an unknown id), unaudited, an archived node to admins
/// only and a node of an archived filesystem to nobody, as GetNode.
pub(crate) async fn node_info_suite() {
  use cicada_client::api::{read::GetNodeInfo, write::CreateNode};

  let admin = user_client("rinfo-admin", true, Vec::new()).await;
  let key = seeded_memory_key("rinfo-key", 211).await;
  let fs = CreateFilesystem {
    checkpoint_retention: None,
    source_environments: None,
    name: String::from("rinfo-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: Some(key.id.clone()),
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  }
  .resolve(&write_args(&admin))
  .await
  .unwrap();
  let file = CreateNode {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("rinfo.txt"),
    perm: None,
    kind: NodeKind::File,
    checkpointing: None,
    interpolation: None,
    data: Some(String::from("rinfo contents")),
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&write_args(&admin))
  .await
  .unwrap();
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("rinfo"),
    enabled: true,
    groups: Some(vec![String::from("rinfo")]),
    roles: None,
    capabilities: Some(vec![
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ]),
    environments: None,
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let reader =
    user_client("rinfo-reader", false, vec![String::from("rinfo")])
      .await;
  let outsider =
    user_client("rinfo-outsider", false, Vec::new()).await;

  let info = |id: &NodeId| {
    ReadRequest::GetNodeInfo(GetNodeInfo { id: id.clone() })
  };
  let served = async |id: &NodeId, client: &Client| {
    let response = read(info(id), client).await.unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
      .await
      .unwrap();
    serde_json::from_slice::<serde_json::Value>(&body).unwrap()
  };
  let refused = async |id: &NodeId, client: &Client| {
    read(info(id), client).await.unwrap_err().status
  };

  let item = served(&file.id, &reader).await;
  assert_eq!(item["id"], file.id.0.as_str());
  assert_eq!(item["filesystem"], fs.id.0.as_str());
  assert_eq!(item["name"], "rinfo.txt");
  assert_eq!(item["kind"], "File");
  assert_eq!(item["size"], "rinfo contents".len());
  assert!(item.get("data").is_none(), "{item}");
  assert_eq!(
    refused(&file.id, &outsider).await,
    StatusCode::FORBIDDEN
  );
  let unknown = NodeId::from_u128(crate::db::sql::new_id().as_u128());
  assert_eq!(refused(&unknown, &reader).await, StatusCode::NOT_FOUND);

  // Unaudited, where the content read leaves its record.
  let content = ReadRequest::GetNode(GetNode {
    id: file.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  });
  read(content, &reader).await.unwrap();
  wait_logs_of(&reader, "GetNode", 1).await;
  assert!(logs_of(&reader, "GetNodeInfo").await.is_empty());

  // Archived: admins only, then nobody once the filesystem is.
  query::node::delete_node(file.id.clone(), &fs.id, None)
    .await
    .unwrap();
  assert_eq!(refused(&file.id, &reader).await, StatusCode::NOT_FOUND);
  assert!(served(&file.id, &admin).await["archived"].is_string());
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  assert_eq!(refused(&file.id, &admin).await, StatusCode::NOT_FOUND);

  query::policy::delete_policy(policy.id).await.unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  for _ in 0..2 {
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
  }
  crate::encryption::encryption_keys().remove(&key.id.0);
}
