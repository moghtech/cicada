//! The KV handler tests: [vault_kv_suite], db-backed and called
//! from `crate::db::tests`' `full_db_suite` (the query layer runs
//! on the process-global pool that suite installs; it lives here
//! because the `kv` module is private to `api::vault`), and the
//! unit tests of the path helpers.

use axum::{body::to_bytes, http::HeaderMap};
use cicada_client::{
  api::write::{
    CreateEnvironment, CreatePolicy, CreateSecret, CreateUser,
    UpdatePolicy,
  },
  entities::{
    capability::Capability,
    log::{LogRecord, LogTargetKind},
    typeid::decode_any,
  },
};
use mogh_resolver::Resolve as _;
use serde_json::Value;

use crate::db::{query::log::LogFilters, sql::Page, tests::TEST_IP};

use super::*;

/// A non admin user in the given group, for the policy-scoped
/// checks.
async fn grouped_client(username: &str, group: &str) -> Client {
  let user = query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(vec![String::from(group)]),
    admin: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  Client::User(query::user::get_user_entity(user.id.0).await.unwrap())
}

async fn client(username: &str, admin: bool) -> Client {
  let user = query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(admin),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  Client::User(query::user::get_user_entity(user.id.0).await.unwrap())
}

/// [VaultError] carries no Debug: unwrap the handler results by
/// hand.
fn ok(res: Result<Response, VaultError>) -> Response {
  match res {
    Ok(res) => res,
    Err(e) => {
      panic!("expected success, got {} {:?}", e.status, e.errors)
    }
  }
}

fn err_status(res: Result<Response, VaultError>) -> StatusCode {
  match res {
    Ok(res) => panic!("expected error, got {}", res.status()),
    Err(e) => e.status,
  }
}

async fn response_json(res: Response) -> Value {
  let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
  serde_json::from_slice(&bytes).unwrap()
}

async fn body_json(res: Result<Response, VaultError>) -> Value {
  response_json(ok(res)).await
}

fn write_body(value: &str) -> Bytes {
  Bytes::from(json!({"data": {"value": value}}).to_string())
}

fn cas_body(value: &str, cas: i64) -> Bytes {
  Bytes::from(
    json!({"data": {"value": value}, "options": {"cas": cas}})
      .to_string(),
  )
}

async fn write(
  method: Method,
  client: &Client,
  path: &str,
  body: Bytes,
) -> Result<Response, VaultError> {
  data(
    method,
    Extension(client.clone()),
    RequestIp(TEST_IP),
    VaultPath(String::from(path)),
    VaultQuery(KvQuery::default()),
    body,
  )
  .await
}

async fn put(
  client: &Client,
  path: &str,
  body: Bytes,
) -> Result<Response, VaultError> {
  write(Method::PUT, client, path, body).await
}

async fn get(
  client: &Client,
  path: &str,
  version: Option<i64>,
) -> Result<Response, VaultError> {
  data(
    Method::GET,
    Extension(client.clone()),
    RequestIp(TEST_IP),
    VaultPath(String::from(path)),
    VaultQuery(KvQuery {
      version,
      list: None,
    }),
    Bytes::new(),
  )
  .await
}

async fn delete(
  client: &Client,
  path: &str,
) -> Result<Response, VaultError> {
  data(
    Method::DELETE,
    Extension(client.clone()),
    RequestIp(TEST_IP),
    VaultPath(String::from(path)),
    VaultQuery(KvQuery::default()),
    Bytes::new(),
  )
  .await
}

async fn get_metadata(
  client: &Client,
  path: &str,
) -> Result<Response, VaultError> {
  metadata(
    Method::GET,
    Extension(client.clone()),
    RequestIp(TEST_IP),
    VaultPath(String::from(path)),
    VaultQuery(KvQuery::default()),
  )
  .await
}

async fn delete_metadata(
  client: &Client,
  path: &str,
) -> Result<Response, VaultError> {
  metadata(
    Method::DELETE,
    Extension(client.clone()),
    RequestIp(TEST_IP),
    VaultPath(String::from(path)),
    VaultQuery(KvQuery::default()),
  )
  .await
}

async fn list(
  client: &Client,
  path: &str,
) -> Result<Response, VaultError> {
  metadata(
    Method::from_bytes(b"LIST").unwrap(),
    Extension(client.clone()),
    RequestIp(TEST_IP),
    VaultPath(String::from(path)),
    VaultQuery(KvQuery::default()),
  )
  .await
}

async fn undelete_path(
  client: &Client,
  path: &str,
) -> Result<Response, VaultError> {
  undelete(
    Extension(client.clone()),
    RequestIp(TEST_IP),
    VaultPath(String::from(path)),
  )
  .await
}

/// The uuid a typed id is stored as in the logs.
fn uuid_of(id: &str) -> uuid::Uuid {
  uuid::Uuid::from_u128(decode_any(id).unwrap())
}

/// The `VaultKvRead` records matching the target filter, once one
/// matching `found` landed (`audit::record` spawns its writes).
async fn wait_reads(
  targets: Vec<uuid::Uuid>,
  found: impl Fn(&LogRecord) -> bool,
) -> LogRecord {
  for _ in 0..250 {
    let logs = query::log::list_logs(
      LogFilters {
        targets: targets.clone(),
        ..Default::default()
      },
      &[String::from("VaultKvRead")],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    if let Some(log) = logs.into_iter().find(&found) {
      return log;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for a VaultKvRead audit log");
}

/// The KV v2 surface end to end over the db: versioned writes,
/// CAS, version reads, LIST folding, the archive / undelete /
/// two-stage-metadata-delete flow, unknown environments never
/// created implicitly, the environment tree for admin and scoped
/// clients, the audit records of the reads — and the permission
/// check hoisted before every secret lookup and every look at the
/// request (no existence oracle for ungranted clients, whether
/// the name or the environment is the missing part).
pub(crate) async fn vault_kv_suite() {
  // A Memory key seeded straight into the process key map, and
  // the environment carrying it.
  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from("kv-key"),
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
      mogh_encryption::Key::from_bytes(&mut [77; 32]),
      Default::default(),
    )
    .unwrap();
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("kv-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let admin = client("kv-admin", true).await;
  // No policies grant the outsider anything.
  let outsider = client("kv-outsider", false).await;

  // Write → version 1 (the secret's first checkpoint), rewrite
  // → version 2.
  let body =
    body_json(put(&admin, "kv-env/app/db", write_body("one")).await)
      .await;
  assert_eq!(body["data"]["version"], 1);
  let body =
    body_json(put(&admin, "kv-env/app/db", write_body("two")).await)
      .await;
  assert_eq!(body["data"]["version"], 2);

  // The current read carries the value and version metadata;
  // `?version=1` reads the old value from the checkpoint chain,
  // and `?version=0` is the current version, like on Vault.
  let body =
    body_json(get(&admin, "kv-env/app/db", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "two");
  assert_eq!(body["data"]["metadata"]["version"], 2);
  let body =
    body_json(get(&admin, "kv-env/app/db", Some(1)).await).await;
  assert_eq!(body["data"]["data"]["value"], "one");
  assert_eq!(body["data"]["metadata"]["version"], 1);
  let body =
    body_json(get(&admin, "kv-env/app/db", Some(0)).await).await;
  assert_eq!(body["data"]["data"]["value"], "two");
  assert_eq!(body["data"]["metadata"]["version"], 2);
  // A destroyed / never-written / negative version is a 404.
  for version in [9, -1] {
    assert_eq!(
      err_status(get(&admin, "kv-env/app/db", Some(version)).await),
      StatusCode::NOT_FOUND,
      "{version}",
    );
  }

  // CAS: a mismatch is 400, and cas=0 means "only create" — 400
  // on an existing secret. A matching cas writes.
  assert_eq!(
    err_status(
      put(&admin, "kv-env/app/db", cas_body("three", 5)).await
    ),
    StatusCode::BAD_REQUEST,
  );
  assert_eq!(
    err_status(
      put(&admin, "kv-env/app/db", cas_body("three", 0)).await
    ),
    StatusCode::BAD_REQUEST,
  );
  let body = body_json(
    put(&admin, "kv-env/app/db", cas_body("three", 2)).await,
  )
  .await;
  assert_eq!(body["data"]["version"], 3);

  // Cicada secrets hold one value: multi entry maps are refused,
  // `value` among them or not (never a 200 dropping the other
  // fields), and the refused write stores nothing.
  for data in [json!({"a": 1, "b": 2}), json!({"value": "x", "b": 2})]
  {
    assert_eq!(
      err_status(
        put(
          &admin,
          "kv-env/app/db",
          Bytes::from(json!({ "data": data }).to_string()),
        )
        .await,
      ),
      StatusCode::BAD_REQUEST,
      "{data}",
    );
  }
  let body =
    body_json(get(&admin, "kv-env/app/db", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "three");
  assert_eq!(body["data"]["metadata"]["version"], 3);

  // PATCH writes like PUT (a merge of a single value is a write);
  // so does POST.
  let body = body_json(
    write(
      Method::PATCH,
      &admin,
      "kv-env/app/patched",
      write_body("p1"),
    )
    .await,
  )
  .await;
  assert_eq!(body["data"]["version"], 1);
  let body = body_json(
    write(
      Method::POST,
      &admin,
      "kv-env/app/patched",
      write_body("p2"),
    )
    .await,
  )
  .await;
  assert_eq!(body["data"]["version"], 2);
  let body =
    body_json(get(&admin, "kv-env/app/patched", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "p2");
  ok(delete_metadata(&admin, "kv-env/app/patched").await);
  ok(delete_metadata(&admin, "kv-env/app/patched").await);

  // Unknown environments 404 and are never created implicitly.
  assert_eq!(
    err_status(put(&admin, "kv-nope/app/db", write_body("x")).await),
    StatusCode::NOT_FOUND,
  );
  assert_eq!(
    err_status(get(&admin, "kv-nope/app/db", None).await),
    StatusCode::NOT_FOUND,
  );
  assert!(
    crate::db::tests::find_environment_by_path("kv-nope")
      .await
      .unwrap()
      .is_none(),
    "the Vault surface must not create environments",
  );

  // The path is bounded before anything is looked up (400 above
  // MAX_PATH_BYTES), whoever asks and whatever the route: its
  // resolution looks up every prefix of the path, and a 60 KB
  // request target of slashes once had Core build gigabytes of
  // candidate prefixes. Under the bound, a run of empty segments
  // resolves at the environment before the first one, the rest
  // being the name.
  let slashes = format!("kv-env/{}x", "/".repeat(60_000));
  for client in [&admin, &outsider] {
    assert_eq!(
      err_status(get(client, &slashes, None).await),
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      err_status(put(client, &slashes, write_body("x")).await),
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      err_status(list(client, &slashes).await),
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      err_status(get_metadata(client, &slashes).await),
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      err_status(undelete_path(client, &slashes).await),
      StatusCode::BAD_REQUEST
    );
  }
  assert_eq!(
    err_status(
      get(&admin, &format!("kv-env/{}x", "/".repeat(4_000)), None)
        .await
    ),
    StatusCode::NOT_FOUND
  );

  // A name with surrounding whitespace is a 400 for every method
  // addressing one secret (names are stored trimmed: none has one,
  // and a write would store the trimmed name). The existing `db`
  // stays untouched. To a client not granted the environment the
  // permission check answers first (403), so a path ending in
  // whitespace tells nothing about where the environment ends.
  for path in ["kv-env/app/db ", "kv-env/ app/db", "kv-env/app/db\t"]
  {
    assert_eq!(
      err_status(put(&admin, path, write_body("x")).await),
      StatusCode::BAD_REQUEST,
      "{path:?}"
    );
    assert_eq!(
      err_status(get(&admin, path, Some(1)).await),
      StatusCode::BAD_REQUEST,
      "{path:?}"
    );
    assert_eq!(
      err_status(get_metadata(&admin, path).await),
      StatusCode::BAD_REQUEST,
      "{path:?}"
    );
    assert_eq!(
      err_status(delete(&admin, path).await),
      StatusCode::BAD_REQUEST,
      "{path:?}"
    );
    assert_eq!(
      err_status(undelete_path(&admin, path).await),
      StatusCode::BAD_REQUEST,
      "{path:?}"
    );
    for res in [
      put(&outsider, path, write_body("x")).await,
      get(&outsider, path, Some(1)).await,
      get_metadata(&outsider, path).await,
    ] {
      assert_eq!(err_status(res), StatusCode::FORBIDDEN, "{path:?}");
    }
  }
  let body =
    body_json(get(&admin, "kv-env/app/db", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "three");

  // An extractor's rejection answers in the Vault dialect
  // (`{"errors": [...]}` with 400) rather than axum's plain text: an
  // unparseable `?version=`, and a path that isn't UTF-8 once
  // percent-decoded. The message names the parameter, never the
  // value sent.
  {
    use tower::ServiceExt as _;
    let app = axum::Router::new()
      .route("/secret/data/{*path}", axum::routing::any(data))
      .route("/secret/metadata/{*path}", axum::routing::any(metadata))
      .route("/secret/metadata", axum::routing::any(metadata_root))
      .layer(Extension(admin.clone()));
    for (uri, named) in [
      ("/secret/data/kv-env/app/db?version=abc", "version"),
      ("/secret/metadata/kv-env/app/db?version=1.5", "version"),
      ("/secret/metadata?version=nope&list=true", "version"),
      ("/secret/data/kv-env/%FF", "path"),
    ] {
      let mut request = axum::http::Request::get(uri)
        .body(axum::body::Body::empty())
        .unwrap();
      request.extensions_mut().insert(axum::extract::ConnectInfo(
        std::net::SocketAddr::new(TEST_IP, 12345),
      ));
      let response = app.clone().oneshot(request).await.unwrap();
      assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
      let body = response_json(response).await;
      let error = body["errors"][0].as_str().unwrap_or_default();
      assert!(error.contains(named), "{uri}: {body}");
      assert!(!error.contains("abc") && !error.contains("nope"));
    }
    // A `%00` decodes to a NUL, which no text column holds: a Vault
    // 400 for every method, before the path is looked up. (The
    // lookup's failure mapped to a 400 too, but it carried the
    // database's error and left one in the server's log.)
    for (method, uri) in [
      ("GET", "/secret/data/kv-env/app/a%00b"),
      ("PUT", "/secret/data/kv-env/app/a%00b"),
      ("DELETE", "/secret/data/kv-env%00/db"),
      ("GET", "/secret/metadata/%00?list=true"),
      ("LIST", "/secret/metadata/kv-env/%00"),
    ] {
      let mut request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(r#"{"data": {"value": "x"}}"#))
        .unwrap();
      request.extensions_mut().insert(axum::extract::ConnectInfo(
        std::net::SocketAddr::new(TEST_IP, 12345),
      ));
      let response = app.clone().oneshot(request).await.unwrap();
      assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "{method} {uri}"
      );
      let body = response_json(response).await;
      let error = body["errors"][0].as_str().unwrap_or_default();
      assert!(error.contains("NUL"), "{method} {uri}: {body}");
      assert!(!error.contains("database"), "{method} {uri}: {body}");
    }
  }

  // LIST folds names at '/' the way Vault lists folders, both as
  // the custom LIST method and as GET ?list=true.
  let body = body_json(list(&admin, "kv-env").await).await;
  assert_eq!(body["data"]["keys"], json!(["app/"]));
  let body = body_json(
    metadata(
      Method::GET,
      Extension(admin.clone()),
      RequestIp(TEST_IP),
      VaultPath(String::from("kv-env/app")),
      VaultQuery(KvQuery {
        version: None,
        list: Some(String::from("true")),
      }),
    )
    .await,
  )
  .await;
  assert_eq!(body["data"]["keys"], json!(["db"]));
  // The metadata is read only: `vault kv metadata put` is refused.
  assert_eq!(
    err_status(
      metadata(
        Method::POST,
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        VaultPath(String::from("kv-env/app/db")),
        VaultQuery(KvQuery::default()),
      )
      .await
    ),
    StatusCode::METHOD_NOT_ALLOWED,
  );

  // The environment tree. A child environment lists as a folder
  // beside the parent's own names (never at the mount root), a
  // read through the child serves the parent's secret (nearest
  // wins, versions included), a write through the child creates
  // the child's own override, and a delete through the child
  // never reaches the parent's secret.
  let child =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(env.id.clone()),
      name: String::from("child"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  ok(put(&admin, "kv-env/shared", write_body("parent")).await);
  let body = body_json(list(&admin, "kv-env").await).await;
  assert_eq!(
    body["data"]["keys"],
    json!(["app/", "child/", "shared"])
  );
  // The child holds nothing of its own yet: nothing to list.
  assert_eq!(
    err_status(list(&admin, "kv-env/child").await),
    StatusCode::NOT_FOUND
  );
  let body =
    body_json(get(&admin, "kv-env/child/shared", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "parent");
  let body =
    body_json(get(&admin, "kv-env/child/shared", Some(1)).await)
      .await;
  assert_eq!(body["data"]["data"]["value"], "parent");
  let body =
    body_json(get_metadata(&admin, "kv-env/child/shared").await)
      .await;
  assert_eq!(body["data"]["current_version"], 1);
  // The map view of the child is its effective view.
  let body = body_json(get(&admin, "kv-env/child", None).await).await;
  assert_eq!(body["data"]["data"]["shared"], "parent");
  // Deleting the inherited name through the child: not there.
  assert_eq!(
    err_status(delete(&admin, "kv-env/child/shared").await),
    StatusCode::NOT_FOUND
  );
  // `cas` through the child compares against the version the path
  // reads (and its metadata reports): the inherited one. So
  // `cas=0` ("only create") is refused on a path that reads as
  // existing, and `cas=1` creates the child's own override, whose
  // versions start at 1.
  assert_eq!(
    err_status(
      put(&admin, "kv-env/child/shared", cas_body("child", 0)).await
    ),
    StatusCode::BAD_REQUEST
  );
  let body = body_json(
    put(&admin, "kv-env/child/shared", cas_body("child", 1)).await,
  )
  .await;
  assert_eq!(body["data"]["version"], 1);
  // The child's own override wins, and its delete uncovers the
  // parent's value again.
  let body =
    body_json(get(&admin, "kv-env/child/shared", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "child");
  let body = body_json(list(&admin, "kv-env/child").await).await;
  assert_eq!(body["data"]["keys"], json!(["shared"]));
  ok(delete(&admin, "kv-env/child/shared").await);
  let body =
    body_json(get(&admin, "kv-env/child/shared", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "parent");
  // The outsider is refused on the child like on the parent.
  assert_eq!(
    err_status(get(&outsider, "kv-env/child/shared", None).await),
    StatusCode::FORBIDDEN
  );

  // The reads are audited like the native ones, by id, so they
  // show on the secret's, the environment's and the logs page's
  // environment filter. A read through the child of the parent's
  // secret records that secret (and its own environment, the
  // parent); the map read records the environment; a read failing
  // before it found a secret records the name in the addressed
  // environment.
  let shared = query::secret::find_active_secret(&env.id, "shared")
    .await
    .unwrap()
    .unwrap();
  let log = wait_reads(vec![uuid_of(&env.id.0)], |log| {
    log.target.as_ref().and_then(|target| target.id.as_deref())
      == Some(shared.id.0.as_str())
  })
  .await;
  let target = log.target.unwrap();
  assert_eq!(target.kind, LogTargetKind::Secret);
  assert_eq!(target.name.as_deref(), Some("shared"));
  assert_eq!(
    target.environments[0].id.as_ref().map(|id| id.0.as_str()),
    Some(env.id.0.as_str())
  );
  wait_reads(vec![uuid_of(&shared.id.0)], |_| true).await;
  let log = wait_reads(vec![uuid_of(&child.id.0)], |log| {
    log
      .target
      .as_ref()
      .is_some_and(|target| target.kind == LogTargetKind::Environment)
  })
  .await;
  assert_eq!(
    log.target.unwrap().name.as_deref(),
    Some("kv-env/child")
  );
  // The map carries what the child inherits: the record lands on
  // the parent's trail too.
  let log = wait_reads(vec![uuid_of(&env.id.0)], |log| {
    log.target.as_ref().is_some_and(|target| {
      target.kind == LogTargetKind::Environment
        && target.id.as_deref() == Some(child.id.0.as_str())
    })
  })
  .await;
  assert_eq!(
    log
      .target
      .unwrap()
      .environments
      .into_iter()
      .map(|environment| environment.id)
      .collect::<Vec<_>>(),
    [Some(env.id.clone())]
  );
  assert_eq!(
    err_status(
      get(&admin, "kv-env/child/kv-audit-missing", None).await
    ),
    StatusCode::NOT_FOUND
  );
  let log = wait_reads(vec![uuid_of(&child.id.0)], |log| {
    log
      .target
      .as_ref()
      .and_then(|target| target.name.as_deref())
      == Some("kv-audit-missing")
  })
  .await;
  assert!(log.error.is_some());
  let target = log.target.unwrap();
  assert_eq!(target.kind, LogTargetKind::Secret);
  assert!(target.id.is_none());
  assert_eq!(
    target.environments[0].id.as_ref().map(|id| id.0.as_str()),
    Some(child.id.0.as_str())
  );

  // Scoped clients. Granted the child alone, the root LIST still
  // shows the way down (`kv-env/`, then `child/` only), the
  // parent's own names and other children stay hidden, and the
  // child's inherited read works.
  let policy = |name: &str,
                environments: Vec<EnvironmentId>,
                secret_write: bool| {
    query::policy::create_policy(CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from(name)]),
      roles: Some(vec![String::from(if secret_write {
        "writer"
      } else {
        "reader"
      })]),
      capabilities: None,
      environments: crate::db::tests::scope(Some(environments)),
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
  };
  let nested = grouped_client("kv-nested", "kv-nested").await;
  let nested_policy =
    policy("kv-nested", vec![child.id.clone()], false)
      .await
      .unwrap();
  let body = body_json(
    metadata_root(
      Method::from_bytes(b"LIST").unwrap(),
      Extension(nested.clone()),
      VaultQuery(KvQuery::default()),
    )
    .await,
  )
  .await;
  assert_eq!(body["data"]["keys"], json!(["kv-env/"]));
  let body = body_json(list(&nested, "kv-env").await).await;
  assert_eq!(body["data"]["keys"], json!(["child/"]));
  assert_eq!(
    err_status(list(&nested, "kv-env/app").await),
    StatusCode::FORBIDDEN
  );
  let body =
    body_json(get(&nested, "kv-env/child/shared", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "parent");
  assert_eq!(
    err_status(get(&nested, "kv-env/app/db", None).await),
    StatusCode::FORBIDDEN
  );
  // The map read of the child is its effective view: everything
  // the parent holds is inherited (the child's own override is
  // soft deleted), and nothing else.
  let body =
    body_json(get(&nested, "kv-env/child", None).await).await;
  assert_eq!(
    body["data"]["data"],
    json!({"app/db": "three", "shared": "parent"})
  );
  // Nothing is served from an archived ancestor secret; its
  // undelete serves it again.
  ok(delete(&admin, "kv-env/shared").await);
  assert_eq!(
    err_status(get(&nested, "kv-env/child/shared", None).await),
    StatusCode::NOT_FOUND
  );
  assert_eq!(
    ok(undelete_path(&admin, "kv-env/shared").await).status(),
    StatusCode::NO_CONTENT
  );
  let body =
    body_json(get(&nested, "kv-env/child/shared", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "parent");
  // The child's own override is soft deleted meanwhile: the active
  // ancestor beats it, versions and metadata included. To a client
  // granted the child alone that is the current version only, the
  // native rule: an inherited secret's history is the ancestor's,
  // which GetCheckpoint / ListCheckpoints gate on the secret's own
  // environment. Version 1 is the parent secret's current one.
  let body =
    body_json(get(&nested, "kv-env/child/shared", Some(1)).await)
      .await;
  assert_eq!(body["data"]["data"]["value"], "parent");
  // A two version parent secret: through the child, the child-only
  // reader gets the current value, by version too, and Vault's 404
  // for the old one (a mapped value's answer); the metadata shows
  // the one current version.
  ok(put(&admin, "kv-env/rotated", write_body("leaked")).await);
  ok(put(&admin, "kv-env/rotated", write_body("current")).await);
  let body =
    body_json(get(&nested, "kv-env/child/rotated", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "current");
  assert_eq!(body["data"]["metadata"]["version"], 2);
  let body =
    body_json(get(&nested, "kv-env/child/rotated", Some(2)).await)
      .await;
  assert_eq!(body["data"]["data"]["value"], "current");
  assert_eq!(
    err_status(get(&nested, "kv-env/child/rotated", Some(1)).await),
    StatusCode::NOT_FOUND
  );
  let body =
    body_json(get_metadata(&nested, "kv-env/child/rotated").await)
      .await;
  assert_eq!(body["data"]["current_version"], 2);
  assert_eq!(body["data"]["oldest_version"], 2);
  assert_eq!(
    body["data"]["versions"]
      .as_object()
      .unwrap()
      .keys()
      .collect::<Vec<_>>(),
    ["2"]
  );
  // The holder of the read (and the list) on the parent itself gets
  // the history through the child too, as it would natively.
  let both = grouped_client("kv-both", "kv-both").await;
  let both_policy =
    policy("kv-both", vec![env.id.clone(), child.id.clone()], false)
      .await
      .unwrap();
  let body =
    body_json(get(&both, "kv-env/child/rotated", Some(1)).await)
      .await;
  assert_eq!(body["data"]["data"]["value"], "leaked");
  let body =
    body_json(get_metadata(&both, "kv-env/child/rotated").await)
      .await;
  assert_eq!(body["data"]["current_version"], 2);
  assert_eq!(body["data"]["oldest_version"], 1);
  query::policy::delete_policy(both_policy.id).await.unwrap();
  ok(delete_metadata(&admin, "kv-env/rotated").await);
  ok(delete_metadata(&admin, "kv-env/rotated").await);
  // Only active secrets are inherited: a secret soft deleted in
  // the parent (`gone`, two versions) shows neither its versions
  // nor its metadata through the child, to the child-only client
  // or anyone, and the path reads as missing to `cas` (0)...
  ok(put(&admin, "kv-env/gone", write_body("old")).await);
  ok(put(&admin, "kv-env/gone", write_body("new")).await);
  ok(delete(&admin, "kv-env/gone").await);
  for client in [&nested, &admin] {
    assert_eq!(
      err_status(get(client, "kv-env/child/gone", Some(1)).await),
      StatusCode::NOT_FOUND
    );
    assert_eq!(
      err_status(get_metadata(client, "kv-env/child/gone").await),
      StatusCode::NOT_FOUND
    );
  }
  assert_eq!(
    err_status(
      put(&admin, "kv-env/child/gone", cas_body("x", 2)).await
    ),
    StatusCode::BAD_REQUEST
  );
  // ...while the parent's own path still serves them.
  let body =
    body_json(get(&admin, "kv-env/gone", Some(1)).await).await;
  assert_eq!(body["data"]["data"]["value"], "old");
  let body =
    body_json(get_metadata(&admin, "kv-env/gone").await).await;
  assert_eq!(body["data"]["current_version"], 2);
  ok(delete_metadata(&admin, "kv-env/gone").await);
  // The child's own soft deleted secret stays reachable through
  // the child, versions and metadata alike, for an admin. To
  // everyone else it is the archive's, as its checkpoints are on
  // the native api: the 404 of a missing secret (Vault's, no
  // errors, no metadata), for every version and the metadata, and
  // the refused read is recorded on the secret. Its undelete
  // serves it to them again.
  ok(put(&admin, "kv-env/child/own", write_body("a")).await);
  ok(put(&admin, "kv-env/child/own", write_body("b")).await);
  ok(delete(&admin, "kv-env/child/own").await);
  let body =
    body_json(get(&admin, "kv-env/child/own", Some(1)).await).await;
  assert_eq!(body["data"]["data"]["value"], "a");
  let body =
    body_json(get_metadata(&admin, "kv-env/child/own").await).await;
  assert_eq!(body["data"]["current_version"], 2);
  assert_ne!(body["data"]["versions"]["2"]["deletion_time"], "");
  for version in [1, 2] {
    match get(&nested, "kv-env/child/own", Some(version)).await {
      Ok(res) => panic!(
        "version {version} of an archived secret was served to a \
        non-admin: {}",
        res.status()
      ),
      Err(e) => {
        assert_eq!(e.status, StatusCode::NOT_FOUND, "{version}");
        assert!(e.errors.is_empty(), "{version}: {:?}", e.errors);
      }
    }
  }
  match get_metadata(&nested, "kv-env/child/own").await {
    Ok(res) => panic!(
      "an archived secret's metadata was served to a non-admin: {}",
      res.status()
    ),
    Err(e) => {
      assert_eq!(e.status, StatusCode::NOT_FOUND);
      assert!(e.errors.is_empty(), "{:?}", e.errors);
    }
  }
  let own = query::secret::find_secret_any(&child.id, "own")
    .await
    .unwrap()
    .unwrap();
  let refused = wait_reads(vec![uuid_of(&own.id.0)], |log| {
    log.actor.name == "kv-nested" && log.error.is_some()
  })
  .await;
  assert_eq!(refused.target.unwrap().kind, LogTargetKind::Secret);
  ok(undelete_path(&admin, "kv-env/child/own").await);
  let body =
    body_json(get(&nested, "kv-env/child/own", Some(1)).await).await;
  assert_eq!(body["data"]["data"]["value"], "a");
  ok(delete_metadata(&admin, "kv-env/child/own").await);
  ok(delete_metadata(&admin, "kv-env/child/own").await);
  // Read only on the child: its writes are refused.
  assert_eq!(
    err_status(put(&nested, "kv-env/child/x", write_body("x")).await),
    StatusCode::FORBIDDEN
  );
  // Granted the parent alone, the child is invisible: its folder
  // is not listed, and a path through it resolves to the parent,
  // where such a name cannot exist (404, like an unknown folder).
  let parent_only =
    grouped_client("kv-parent-only", "kv-parent-only").await;
  let parent_policy =
    policy("kv-parent-only", vec![env.id.clone()], true)
      .await
      .unwrap();
  let body = body_json(list(&parent_only, "kv-env").await).await;
  assert_eq!(body["data"]["keys"], json!(["app/", "shared"]));
  assert_eq!(
    err_status(get(&parent_only, "kv-env/child/shared", None).await),
    StatusCode::NOT_FOUND
  );
  assert_eq!(
    err_status(get(&parent_only, "kv-env/nope/shared", None).await),
    StatusCode::NOT_FOUND
  );
  // Its writes land on the parent: a name the child environment
  // would shadow is refused (never created where the path could
  // not reach it again), any other is written.
  assert_eq!(
    err_status(
      put(&parent_only, "kv-env/child/x", write_body("x")).await
    ),
    StatusCode::BAD_REQUEST
  );
  assert!(
    query::secret::find_secret_any(&env.id, "child/x")
      .await
      .unwrap()
      .is_none(),
    "the refused write must not create the secret",
  );
  let body = body_json(
    put(&parent_only, "kv-env/app/scoped", write_body("s")).await,
  )
  .await;
  assert_eq!(body["data"]["version"], 1);
  // The scoped writer soft deletes, but the permanent second delete
  // takes an admin.
  ok(delete_metadata(&parent_only, "kv-env/app/scoped").await);
  assert_eq!(
    err_status(
      delete_metadata(&parent_only, "kv-env/app/scoped").await
    ),
    StatusCode::FORBIDDEN
  );
  ok(delete_metadata(&admin, "kv-env/app/scoped").await);
  assert!(
    query::secret::find_secret_any(&env.id, "app/scoped")
      .await
      .unwrap()
      .is_none(),
  );
  // Destroying a version removes its data for good, which takes
  // `checkpoint:delete` (the native gate), which the `writer` role
  // lacks: the scoped writer gets Vault's 403 and the data stays,
  // while its soft delete and undelete work as before.
  for value in ["d1", "d2"] {
    body_json(
      put(&parent_only, "kv-env/app/destroyed", write_body(value))
        .await,
    )
    .await;
  }
  let destroy_first = |client: &Client| {
    destroy(
      Method::POST,
      Extension(client.clone()),
      RequestIp(TEST_IP),
      VaultPath(String::from("kv-env/app/destroyed")),
      Bytes::from(r#"{"versions": ["1"]}"#),
    )
  };
  match destroy_first(&parent_only).await {
    Ok(res) => {
      panic!("a secret writer destroyed a version: {}", res.status())
    }
    Err(e) => {
      assert_eq!(e.status, StatusCode::FORBIDDEN);
      assert!(
        e.errors[0].starts_with("permission denied"),
        "{:?}",
        e.errors
      );
    }
  }
  let body = body_json(
    get(&parent_only, "kv-env/app/destroyed", Some(1)).await,
  )
  .await;
  assert_eq!(body["data"]["data"]["value"], "d1");
  ok(
    delete_versions(
      Extension(parent_only.clone()),
      RequestIp(TEST_IP),
      VaultPath(String::from("kv-env/app/destroyed")),
      Bytes::from(r#"{"versions": [2]}"#),
    )
    .await,
  );
  ok(undelete_path(&parent_only, "kv-env/app/destroyed").await);
  let res = ok(destroy_first(&admin).await);
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  let body = body_json(
    get_metadata(&parent_only, "kv-env/app/destroyed").await,
  )
  .await;
  assert_eq!(body["data"]["versions"]["1"]["destroyed"], true);
  assert_eq!(body["data"]["versions"]["2"]["destroyed"], false);
  ok(delete_metadata(&admin, "kv-env/app/destroyed").await);
  ok(delete_metadata(&admin, "kv-env/app/destroyed").await);

  // A grandchild. Granted it alone, the LISTs lead down to it
  // (`child/`, then `leaf/`); granted the root and the grandchild
  // but not the child between them, `LIST kv-env/child` still
  // lists `leaf/` (the path stops at the child, which it browses
  // through, rather than at the readable root, where no such
  // folder can exist). Both read the root's secret through the
  // grandchild.
  let leaf =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(child.id.clone()),
      name: String::from("leaf"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let leaf_only =
    grouped_client("kv-leaf-only", "kv-leaf-only").await;
  let leaf_policy =
    policy("kv-leaf-only", vec![leaf.id.clone()], false)
      .await
      .unwrap();
  let around = grouped_client("kv-around", "kv-around").await;
  let around_policy =
    policy("kv-around", vec![env.id.clone(), leaf.id.clone()], false)
      .await
      .unwrap();
  let body = body_json(list(&leaf_only, "kv-env").await).await;
  assert_eq!(body["data"]["keys"], json!(["child/"]));
  let body = body_json(list(&leaf_only, "kv-env/child").await).await;
  assert_eq!(body["data"]["keys"], json!(["leaf/"]));
  assert_eq!(
    err_status(list(&leaf_only, "kv-env/child/nope").await),
    StatusCode::FORBIDDEN
  );
  let body = body_json(list(&around, "kv-env").await).await;
  assert_eq!(
    body["data"]["keys"],
    json!(["app/", "child/", "shared"])
  );
  let body = body_json(list(&around, "kv-env/child").await).await;
  assert_eq!(body["data"]["keys"], json!(["leaf/"]));
  for client in [&leaf_only, &around] {
    let body =
      body_json(get(client, "kv-env/child/leaf/shared", None).await)
        .await;
    assert_eq!(body["data"]["data"]["value"], "parent");
  }

  // No existence oracle for scoped clients: a path under no
  // environment is refused exactly like one under an environment
  // the client is not granted (an admin sees a 404, it can see
  // every environment anyway), and an ungranted environment is
  // refused before the rest of the request is looked at (no 400
  // for a missing name, no 405).
  for client in [&outsider, &nested] {
    for path in
      ["kv-env/app/db", "kv-env", "kv-nope/app/db", "kv-nope"]
    {
      assert_eq!(
        err_status(get(client, path, None).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(put(client, path, write_body("x")).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(delete(client, path).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(get_metadata(client, path).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(
          write(Method::HEAD, client, path, Bytes::new()).await
        ),
        StatusCode::FORBIDDEN,
        "{path}"
      );
    }
  }
  for path in ["kv-env", "kv-nope", "kv-nope/app"] {
    assert_eq!(
      err_status(list(&outsider, path).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
  }
  assert_eq!(
    err_status(delete(&admin, "kv-env").await),
    StatusCode::BAD_REQUEST
  );
  assert_eq!(
    err_status(list(&admin, "kv-nope").await),
    StatusCode::NOT_FOUND
  );
  for granted in
    [nested_policy, parent_policy, leaf_policy, around_policy]
  {
    query::policy::delete_policy(granted.id).await.unwrap();
  }

  // A secret folder may not share a child environment's name:
  // `child/x` in the parent could never be addressed, since the
  // path `kv-env/child/x` resolves to the child.
  let err = CreateSecret {
    checkpoint_retention: None,
    name: String::from("child/x"),
    environment: env.id.clone(),
    description: String::new(),
    data: Some(String::from("x")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&write_args(&admin, TEST_IP))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // Two stage delete of the parent's shared secret (the child's
  // override is archived: purge it too) so the rest of the suite
  // sees the environment as before.
  ok(delete_metadata(&admin, "kv-env/child/shared").await);
  ok(delete_metadata(&admin, "kv-env/shared").await);
  ok(delete_metadata(&admin, "kv-env/shared").await);

  // The write permission check runs before the secret lookup: an
  // ungranted client gets 403 for existing and missing names
  // alike (no existence oracle), on every content path.
  for path in ["kv-env/app/db", "kv-env/no-such-secret"] {
    assert_eq!(
      err_status(put(&outsider, path, write_body("x")).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(delete(&outsider, path).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(
        delete_versions(
          Extension(outsider.clone()),
          RequestIp(TEST_IP),
          VaultPath(String::from(path)),
          Bytes::from(r#"{"versions": ["1"]}"#),
        )
        .await,
      ),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(undelete_path(&outsider, path).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(
        destroy(
          Method::POST,
          Extension(outsider.clone()),
          RequestIp(TEST_IP),
          VaultPath(String::from(path)),
          Bytes::from(r#"{"versions": ["1"]}"#),
        )
        .await,
      ),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(delete_metadata(&outsider, path).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(get_metadata(&outsider, path).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(get(&outsider, path, None).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
    assert_eq!(
      err_status(get(&outsider, path, Some(1)).await),
      StatusCode::FORBIDDEN,
      "{path}"
    );
  }
  // For the granted (admin) client a missing name is an honest
  // 404.
  assert_eq!(
    err_status(delete(&admin, "kv-env/no-such-secret").await),
    StatusCode::NOT_FOUND,
  );

  // DELETE data/ archives, restorable via undelete.
  let res = ok(delete(&admin, "kv-env/app/db").await);
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  // The plain read, and `?version=0` (the current version), answer
  // the soft deleted version: a 404 carrying its metadata and no
  // data, as Vault answers a deleted secret.
  for version in [None, Some(0)] {
    let res = ok(get(&admin, "kv-env/app/db", version).await);
    assert_eq!(res.status(), StatusCode::NOT_FOUND, "{version:?}");
    let body = response_json(res).await;
    assert_eq!(body["data"]["data"], Value::Null, "{version:?}");
    assert_eq!(body["data"]["metadata"]["version"], 3, "{version:?}");
    assert!(
      !body["data"]["metadata"]["deletion_time"]
        .as_str()
        .unwrap_or_default()
        .is_empty(),
      "{body}"
    );
  }
  // Old versions of the archived secret stay readable, like on
  // Vault...
  let body =
    body_json(get(&admin, "kv-env/app/db", Some(1)).await).await;
  assert_eq!(body["data"]["data"]["value"], "one");
  // ...the current one is the soft deleted version: a 404 with its
  // metadata and no data, as its metadata reports it.
  let res = ok(get(&admin, "kv-env/app/db", Some(3)).await);
  assert_eq!(res.status(), StatusCode::NOT_FOUND);
  let body = response_json(res).await;
  assert_eq!(body["data"]["data"], Value::Null);
  assert_eq!(body["data"]["metadata"]["version"], 3);
  let deletion_time =
    body["data"]["metadata"]["deletion_time"].clone();
  assert!(!deletion_time.as_str().unwrap().is_empty(), "{body}");
  let body =
    body_json(get_metadata(&admin, "kv-env/app/db").await).await;
  assert_eq!(body["data"]["current_version"], 3);
  assert_eq!(
    body["data"]["versions"]["3"]["deletion_time"],
    deletion_time
  );
  assert_eq!(body["data"]["versions"]["2"]["deletion_time"], "");
  // The soft deleted path still reads as existing to `cas`.
  assert_eq!(
    err_status(put(&admin, "kv-env/app/db", cas_body("x", 0)).await),
    StatusCode::BAD_REQUEST,
  );
  let res = ok(undelete_path(&admin, "kv-env/app/db").await);
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  let body =
    body_json(get(&admin, "kv-env/app/db", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "three");

  // DELETE metadata/ twice completes the two stage delete: the
  // first call archives, the second removes for real.
  let res = ok(delete_metadata(&admin, "kv-env/app/db").await);
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  let res = ok(delete_metadata(&admin, "kv-env/app/db").await);
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  assert!(
    query::secret::find_secret_any(&env.id, "app/db")
      .await
      .unwrap()
      .is_none(),
    "the second metadata delete must purge the secret",
  );
  assert_eq!(
    err_status(delete_metadata(&admin, "kv-env/app/db").await),
    StatusCode::NOT_FOUND,
  );

  // A write after a soft delete: `cas` names the deleted version,
  // and the write starts a new secret at version 1. Undeleting the
  // old one then restores it under a new name, reported as a
  // Vault warning.
  for value in ["r1", "r2"] {
    ok(put(&admin, "kv-env/app/renamed", write_body(value)).await);
  }
  ok(delete(&admin, "kv-env/app/renamed").await);
  let body = body_json(
    put(&admin, "kv-env/app/renamed", cas_body("n1", 2)).await,
  )
  .await;
  assert_eq!(body["data"]["version"], 1);
  let body =
    body_json(undelete_path(&admin, "kv-env/app/renamed").await)
      .await;
  let warning = body["warnings"][0].as_str().unwrap().to_string();
  assert!(
    warning.starts_with("restored as 'app/renamed (restored)'"),
    "{warning}"
  );
  let body = body_json(
    get(&admin, "kv-env/app/renamed (restored)", None).await,
  )
  .await;
  assert_eq!(body["data"]["data"]["value"], "r2");
  let body =
    body_json(get(&admin, "kv-env/app/renamed", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "n1");
  for path in ["kv-env/app/renamed", "kv-env/app/renamed (restored)"]
  {
    ok(delete_metadata(&admin, path).await);
    ok(delete_metadata(&admin, path).await);
  }

  // delete/ (soft delete) only accepts the current version — an
  // old version is refused — and archives the whole secret;
  // destroy/ removes old versions' data permanently, keeping them
  // listed as destroyed like Vault, and refuses the current one.
  for value in ["v1", "v2", "v3"] {
    body_json(
      put(&admin, "kv-env/app/token", write_body(value)).await,
    )
    .await;
  }
  let versions = |versions: &str| {
    Bytes::from(format!(r#"{{"versions": {versions}}}"#))
  };
  assert_eq!(
    err_status(
      delete_versions(
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        VaultPath(String::from("kv-env/app/token")),
        versions("[1]"),
      )
      .await,
    ),
    StatusCode::BAD_REQUEST,
  );
  assert_eq!(
    err_status(
      destroy(
        Method::POST,
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        VaultPath(String::from("kv-env/app/token")),
        versions("[3]"),
      )
      .await,
    ),
    StatusCode::BAD_REQUEST,
  );
  let res = ok(
    destroy(
      Method::POST,
      Extension(admin.clone()),
      RequestIp(TEST_IP),
      VaultPath(String::from("kv-env/app/token")),
      versions(r#"[1, "2"]"#),
    )
    .await,
  );
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  // A destroyed version reads back the way Vault answers one: a
  // 404 with its metadata, `destroyed`, and no data...
  let destroyed_version = async |version: i64| {
    let res =
      ok(get(&admin, "kv-env/app/token", Some(version)).await);
    assert_eq!(
      res.status(),
      StatusCode::NOT_FOUND,
      "destroyed version {version}"
    );
    let body = response_json(res).await;
    assert_eq!(body["data"]["data"], Value::Null);
    assert_eq!(body["data"]["metadata"]["version"], version);
    assert_eq!(body["data"]["metadata"]["destroyed"], true);
    assert_eq!(body["data"]["metadata"]["deletion_time"], "");
  };
  for version in [1, 2] {
    destroyed_version(version).await;
  }
  // ...the metadata keeps listing it...
  let body =
    body_json(get_metadata(&admin, "kv-env/app/token").await).await;
  for (version, destroyed) in [("1", true), ("2", true), ("3", false)]
  {
    assert_eq!(
      body["data"]["versions"][version]["destroyed"], destroyed,
      "{version}"
    );
  }
  assert_eq!(body["data"]["oldest_version"], 1);
  assert_eq!(body["data"]["current_version"], 3);
  // ...and destroying it again is a no-op, like on Vault.
  let res = ok(
    destroy(
      Method::POST,
      Extension(admin.clone()),
      RequestIp(TEST_IP),
      VaultPath(String::from("kv-env/app/token")),
      versions("[1]"),
    )
    .await,
  );
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  let body =
    body_json(get(&admin, "kv-env/app/token", Some(3)).await).await;
  assert_eq!(body["data"]["data"]["value"], "v3");
  let res = ok(
    delete_versions(
      Extension(admin.clone()),
      RequestIp(TEST_IP),
      VaultPath(String::from("kv-env/app/token")),
      versions(r#"["3"]"#),
    )
    .await,
  );
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  // Soft deleted: the plain read answers the deleted current
  // version's metadata-carrying 404.
  let res = ok(get(&admin, "kv-env/app/token", None).await);
  assert_eq!(res.status(), StatusCode::NOT_FOUND);
  let body = response_json(res).await;
  assert_eq!(body["data"]["data"], Value::Null);
  assert_eq!(body["data"]["metadata"]["version"], 3);
  assert_ne!(body["data"]["metadata"]["deletion_time"], "");
  assert!(
    query::secret::find_secret_any(&env.id, "app/token")
      .await
      .unwrap()
      .unwrap()
      .archived
      .is_some(),
    "delete/ archives the secret",
  );
  // Undelete restores the secret, never destroyed data.
  ok(undelete_path(&admin, "kv-env/app/token").await);
  let body =
    body_json(get(&admin, "kv-env/app/token", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "v3");
  for version in [1, 2] {
    destroyed_version(version).await;
  }

  // Concurrent `cas` writers of one secret are serialized inside
  // Core: two `cas=0` ("only create") writes cannot both pass
  // the version check, so exactly one lands and the loser gets
  // Vault's check-and-set message (not a 409 from the unique
  // index, and never two versions).
  let (first, second) = tokio::join!(
    put(&admin, "kv-env/app/cas-race", cas_body("one", 0)),
    put(&admin, "kv-env/app/cas-race", cas_body("two", 0)),
  );
  let (landed, refused) = match (first, second) {
    (Ok(landed), Err(refused)) | (Err(refused), Ok(landed)) => {
      (landed, refused)
    }
    (Ok(_), Ok(_)) => {
      panic!("both cas=0 creates landed")
    }
    (Err(a), Err(b)) => {
      panic!(
        "both cas=0 creates failed: {:?} / {:?}",
        a.errors, b.errors
      )
    }
  };
  assert_eq!(landed.status(), StatusCode::OK);
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  assert!(
    refused
      .errors
      .iter()
      .any(|error| error
        .contains("check-and-set parameter did not match")),
    "{:?}",
    refused.errors,
  );
  let body =
    body_json(get(&admin, "kv-env/app/cas-race", None).await).await;
  assert_eq!(body["data"]["metadata"]["version"], 1);
  // Two stage delete, so the race secret leaves no trace.
  ok(delete_metadata(&admin, "kv-env/app/cas-race").await);
  ok(delete_metadata(&admin, "kv-env/app/cas-race").await);

  // `cas` holds against the native writers of the secret too,
  // which never take this module's lock: a value update in flight
  // (the secret's row held, its next version inserted) when the
  // Vault write checks the version makes the write fail once it
  // commits, as the check would have, rather than land over a
  // version the client never saw.
  ok(put(&admin, "kv-env/app/cas-native", write_body("v1")).await);
  let secret =
    query::secret::find_active_secret(&env.id, "app/cas-native")
      .await
      .unwrap()
      .unwrap();
  let mut native = crate::db::pool().begin().await.unwrap();
  let value = crate::encryption::encrypt_data(
    &key.id.0,
    b"native",
    &secret.id.0,
  )
  .await
  .unwrap();
  query::secret::update_secret_data_on(
    &mut *native,
    secret.id.clone(),
    key.id.clone(),
    value,
  )
  .await
  .unwrap();
  query::checkpoint::create_checkpoint_on(
    &mut native,
    crate::encryption::encrypt_checkpoint(
      cicada_client::entities::checkpoint::CheckpointTarget::Secret(
        secret.id.clone(),
      ),
      None,
      None,
      key.id.clone(),
      b"native",
    )
    .await
    .unwrap(),
  )
  .await
  .unwrap();
  let vault = {
    let admin = admin.clone();
    tokio::spawn(async move {
      put(&admin, "kv-env/app/cas-native", cas_body("vault", 1)).await
    })
  };
  crate::db::tests::assert_blocked(
    &vault,
    &[crate::db::tests::backend_pid(&mut native).await],
    "the Vault cas write",
  )
  .await;
  native.commit().await.unwrap();
  let refused = match vault.await.unwrap() {
    Ok(res) => panic!("the cas write landed: {}", res.status()),
    Err(refused) => refused,
  };
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  assert!(
    refused
      .errors
      .iter()
      .any(|error| error
        .contains("check-and-set parameter did not match")),
    "{:?}",
    refused.errors,
  );
  let body =
    body_json(get(&admin, "kv-env/app/cas-native", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "native");
  assert_eq!(body["data"]["metadata"]["version"], 2);
  // Naming the version it now reads, the write lands.
  let body = body_json(
    put(&admin, "kv-env/app/cas-native", cas_body("vault", 2)).await,
  )
  .await;
  assert_eq!(body["data"]["version"], 3);
  ok(delete_metadata(&admin, "kv-env/app/cas-native").await);
  ok(delete_metadata(&admin, "kv-env/app/cas-native").await);

  // So are plain writes, which are upserts: two first writes of
  // one name both land (the second as version 2) instead of one
  // failing on the unique index with a 409.
  let (first, second) = tokio::join!(
    put(&admin, "kv-env/app/put-race", write_body("one")),
    put(&admin, "kv-env/app/put-race", write_body("two")),
  );
  let mut versions = [first, second]
    .into_iter()
    .map(|res| match res {
      Ok(res) => res,
      Err(e) => {
        panic!("a plain write failed: {} {:?}", e.status, e.errors)
      }
    })
    .collect::<Vec<_>>();
  let mut written = Vec::new();
  for res in versions.drain(..) {
    written.push(response_json(res).await["data"]["version"].clone());
  }
  written.sort_by_key(|version| version.as_i64());
  assert_eq!(written, [json!(1), json!(2)]);
  let body =
    body_json(get(&admin, "kv-env/app/put-race", None).await).await;
  assert_eq!(body["data"]["metadata"]["version"], 2);
  ok(delete_metadata(&admin, "kv-env/app/put-race").await);
  ok(delete_metadata(&admin, "kv-env/app/put-race").await);

  // The mount root lists the environments the client can read,
  // as folders; nothing readable is a 404, like an empty folder.
  let root = |client: &Client| {
    metadata_root(
      Method::from_bytes(b"LIST").unwrap(),
      Extension(client.clone()),
      VaultQuery(KvQuery::default()),
    )
  };
  let body = body_json(root(&admin).await).await;
  assert!(
    body["data"]["keys"]
      .as_array()
      .unwrap()
      .contains(&json!("kv-env/")),
    "{body}",
  );
  assert_eq!(
    err_status(root(&outsider).await),
    StatusCode::NOT_FOUND
  );
  assert_eq!(
    err_status(
      metadata_root(
        Method::GET,
        Extension(admin.clone()),
        VaultQuery(KvQuery::default()),
      )
      .await,
    ),
    StatusCode::METHOD_NOT_ALLOWED,
  );

  // Token self ops. A short lived token (AppRole login mints
  // one from an api key; the mint is exercised here directly, the
  // login handler in the auth suite) reports its ttl and renews /
  // revokes itself; static api key credentials report a
  // non-expiring token and have no lease to renew or revoke.
  let admin_user = match &admin {
    Client::User(user) => user.clone(),
    _ => unreachable!(),
  };
  let api_key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: admin_user.id.clone(),
      name: String::from("kv-key"),
      key: String::from("K_kv_key_K"),
      secret: bcrypt::hash("kv-secret", 4).unwrap(),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let minted = crate::auth::token::mint_api_token(
    api_key.key.clone(),
    String::from("kv-secret"),
    TEST_IP,
    String::from("approle login"),
    None,
  )
  .await
  .unwrap();
  let (token_client, session) =
    crate::auth::token::resolve_api_token(
      &minted.token,
      TEST_IP,
      true,
    )
    .await
    .unwrap();
  let mut headers = HeaderMap::new();
  headers.insert("x-vault-token", minted.token.parse().unwrap());
  let body = body_json(
    crate::api::vault::lookup_self(
      Extension(token_client.clone()),
      Extension(crate::api::vault::VaultSession::ApiToken(
        session.clone(),
      )),
      headers.clone(),
    )
    .await,
  )
  .await;
  assert_eq!(body["data"]["id"], minted.token);
  assert_eq!(body["data"]["renewable"], true);
  assert_eq!(body["data"]["entity_id"], admin_user.id.0);
  assert!(body["data"]["ttl"].as_i64().unwrap() > 0, "{body}");
  let body = body_json(
    crate::api::vault::lookup_self(
      Extension(admin.clone()),
      Extension(crate::api::vault::VaultSession::Static),
      HeaderMap::new(),
    )
    .await,
  )
  .await;
  assert_eq!(body["data"]["id"], "");
  assert_eq!(body["data"]["renewable"], false);
  assert_eq!(body["data"]["ttl"], 0);
  assert_eq!(body["data"]["expire_time"], Value::Null);
  // Renew with a Go style increment; the lease reports the new
  // ttl and the token keeps resolving.
  let body = body_json(
    crate::api::vault::renew_self(
      Extension(token_client.clone()),
      Extension(crate::api::vault::VaultSession::ApiToken(
        session.clone(),
      )),
      RequestIp(TEST_IP),
      headers.clone(),
      Bytes::from(r#"{"increment": "90m"}"#),
    )
    .await,
  )
  .await;
  assert_eq!(body["auth"]["client_token"], minted.token);
  let lease = body["auth"]["lease_duration"].as_i64().unwrap();
  assert!((5300..=5400).contains(&lease), "{lease}");
  assert_eq!(
    err_status(
      crate::api::vault::renew_self(
        Extension(admin.clone()),
        Extension(crate::api::vault::VaultSession::Static),
        RequestIp(TEST_IP),
        HeaderMap::new(),
        Bytes::new()
      )
      .await
    ),
    StatusCode::BAD_REQUEST,
  );
  assert_eq!(
    err_status(
      crate::api::vault::revoke_self(
        Extension(admin.clone()),
        Extension(crate::api::vault::VaultSession::Static),
        RequestIp(TEST_IP),
      )
      .await
    ),
    StatusCode::BAD_REQUEST,
  );
  let res = ok(
    crate::api::vault::revoke_self(
      Extension(token_client.clone()),
      Extension(crate::api::vault::VaultSession::ApiToken(session)),
      RequestIp(TEST_IP),
    )
    .await,
  );
  assert_eq!(res.status(), StatusCode::NO_CONTENT);
  assert!(
    crate::auth::token::resolve_api_token(
      &minted.token,
      TEST_IP,
      true
    )
    .await
    .is_err(),
    "a revoked token must not resolve",
  );
  query::api_key::delete_api_key_with_key(api_key.key.clone())
    .await
    .unwrap();

  // Secret mappings. The reads serve what the environment's env
  // file export resolves: a value one of its mappings resolves
  // outranks a parent's stored secret of the name and is outranked
  // by its own, and shows in the map, in the Path mode read (as one
  // version, derived from the mapping's remote state), in the
  // metadata and in the LIST. A `cas` write compares against that
  // version, and the deletes, local to the environment, never find
  // it. The environment itself reports one version, derived from
  // its fingerprint, in its map read and at its metadata path.
  let vault = crate::db::tests::vault_mock::MockVault::start().await;
  vault.put(
    "kv/mapped",
    json!({
      "MAPPED": "from-vault",
      "SHARED": "mapped-shared",
      "DUP": "map-dup",
      "nested/name": "nested",
      "bad=name": "unrepresentable",
    }),
  );
  vault.put("kv/path/PATHED", json!({ "value": "pathed" }));
  vault.put("kv/path/DUP", json!({ "value": "path-dup" }));
  vault.put("kv/path/nested/deep", json!({ "value": "deep" }));
  vault.put(
    "kv/root",
    json!({
      "ROOT_MAPPED": "root-mapped",
      "child": "collides",
      "child/x": "collides-too",
    }),
  );
  let token = std::env::temp_dir().join(format!(
    "cicada-test-{}-kv-vault-token",
    crate::db::sql::new_id()
  ));
  std::fs::write(&token, "test-token").unwrap();
  let provider = async |name: &str, endpoint: String| {
    query::provider::create_provider(
      query::provider::CreateProviderQuery {
        kms_id: None,
        certificate_path: None,
        certificate_key_path: None,
        poll_interval_secs: 300,
        id: crate::db::sql::new_id(),
        name: String::from(name),
        kind: cicada_client::entities::provider::ProviderKind::Vault,
        endpoint,
        auth_endpoint: None,
        credential_id: None,
        token_path: Some(token.to_string_lossy().to_string()),
        encryption_key: None,
        credential: None,
        cache_ttl_secs: 60,
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        jwt_path: None,
      },
    )
    .await
    .unwrap()
  };
  let vault_provider = provider("kv-vault", vault.endpoint()).await;
  let map_root =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("kv-map"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let map_child =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(map_root.id.clone()),
      name: String::from("child"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  // Nothing serves the environments yet: no metadata, like no map.
  assert_eq!(
    err_status(get_metadata(&admin, "kv-map/child").await),
    StatusCode::NOT_FOUND
  );
  ok(put(&admin, "kv-map/SHARED", write_body("parent")).await);
  ok(
    put(&admin, "kv-map/PARENT_ONLY", write_body("parent-only"))
      .await,
  );
  let mapping = async |name: &str,
                       environment: &EnvironmentId,
                       provider: &str,
                       position: i64,
                       mode,
                       path: &str| {
    query::secret_mapping::create_secret_mapping(
      query::secret_mapping::CreateSecretMappingQuery {
        id: crate::db::sql::new_id(),
        name: String::from(name),
        environment: crate::db::sql::id_uuid(environment).unwrap(),
        provider: uuid_of(provider),
        position,
        mode,
        path: String::from(path),
        field: None,
      },
    )
    .await
    .unwrap()
  };
  use cicada_client::entities::secret_mapping::SecretMappingMode;
  // Created first but second in position: the chain is ordered by
  // position, not creation.
  mapping(
    "kv-path-mapping",
    &map_child.id,
    &vault_provider.id.0,
    1,
    SecretMappingMode::Path,
    "kv/path",
  )
  .await;
  let map_mapping = mapping(
    "kv-mapping",
    &map_child.id,
    &vault_provider.id.0,
    0,
    SecretMappingMode::Map,
    "kv/mapped",
  )
  .await;

  // The map: the mappings' values over the parent's stored secret
  // of the same name, beside what the child inherits, the lowest
  // position winning a name both mappings hold; a name env syntax
  // cannot carry is left out, as the export leaves it, and so is
  // a Path mode mapping's nested name, which the enumeration does
  // not list. The parent's own map stays its stored secrets.
  let body = body_json(get(&admin, "kv-map/child", None).await).await;
  assert_eq!(
    body["data"]["data"],
    json!({
      "DUP": "map-dup",
      "MAPPED": "from-vault",
      "nested/name": "nested",
      "PARENT_ONLY": "parent-only",
      "PATHED": "pathed",
      "SHARED": "mapped-shared",
    })
  );
  let body = body_json(get(&admin, "kv-map", None).await).await;
  assert_eq!(
    body["data"]["data"],
    json!({ "PARENT_ONLY": "parent-only", "SHARED": "parent" })
  );

  // Path mode: a mapped value reads as the one version its
  // metadata reports, derived from the mapping's remote state, and
  // nothing else; the parent's path reads the parent's own secret.
  // The name the map leaves out is not served either, while a Path
  // mode mapping's nested name reads like an interpolation
  // placeholder does.
  let body =
    body_json(get_metadata(&admin, "kv-map/child/MAPPED").await)
      .await;
  let mapped_version =
    body["data"]["current_version"].as_i64().unwrap();
  assert!(mapped_version > 0);
  assert_eq!(body["data"]["oldest_version"], mapped_version);
  assert_eq!(
    body["data"]["versions"][mapped_version.to_string()]["destroyed"],
    false
  );
  let body =
    body_json(get(&admin, "kv-map/child/SHARED", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "mapped-shared");
  assert_eq!(body["data"]["metadata"]["version"], mapped_version);
  let body = body_json(
    get(&admin, "kv-map/child/MAPPED", Some(mapped_version)).await,
  )
  .await;
  assert_eq!(body["data"]["data"]["value"], "from-vault");
  assert_eq!(
    err_status(
      get(&admin, "kv-map/child/MAPPED", Some(mapped_version + 1))
        .await
    ),
    StatusCode::NOT_FOUND
  );
  let body =
    body_json(get(&admin, "kv-map/SHARED", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "parent");
  assert_eq!(
    err_status(get(&admin, "kv-map/child/bad=name", None).await),
    StatusCode::NOT_FOUND
  );
  let body =
    body_json(get(&admin, "kv-map/child/DUP", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "map-dup");
  let body =
    body_json(get(&admin, "kv-map/child/nested/deep", None).await)
      .await;
  assert_eq!(body["data"]["data"]["value"], "deep");
  // The Path mode mapping's own state versions its values apart
  // from the Map mode mapping's.
  let body =
    body_json(get(&admin, "kv-map/child/PATHED", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "pathed");
  let pathed_version = body["data"]["metadata"]["version"].clone();
  assert_ne!(pathed_version, mapped_version);

  // The environment's own version, derived from its fingerprint:
  // the map read's metadata and `metadata/<environment>` agree,
  // and it moves when a stored secret is written and when the
  // remote store's state moves (here seen once the cached state
  // expires, forced by an invalidation).
  let body = body_json(get(&admin, "kv-map/child", None).await).await;
  let environment_version =
    body["data"]["metadata"]["version"].clone();
  let body =
    body_json(get_metadata(&admin, "kv-map/child").await).await;
  assert_eq!(body["data"]["current_version"], environment_version);
  assert_eq!(body["data"]["oldest_version"], environment_version);
  ok(put(&admin, "kv-map/child/BUMP", write_body("bump")).await);
  let body =
    body_json(get_metadata(&admin, "kv-map/child").await).await;
  assert_ne!(body["data"]["current_version"], environment_version);
  let environment_version = body["data"]["current_version"].clone();
  vault.put(
    "kv/mapped",
    json!({
      "MAPPED": "rotated",
      "SHARED": "mapped-shared",
      "DUP": "map-dup",
      "nested/name": "nested",
    }),
  );
  crate::secret_providers::provider_cache()
    .invalidate(&map_mapping.id.0);
  let body =
    body_json(get_metadata(&admin, "kv-map/child").await).await;
  assert_ne!(body["data"]["current_version"], environment_version);
  let body =
    body_json(get(&admin, "kv-map/child/MAPPED", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "rotated");
  assert_ne!(body["data"]["metadata"]["version"], mapped_version);
  let mapped_version =
    body["data"]["metadata"]["version"].as_i64().unwrap();

  // LIST: the mappings' names beside the environment's own, folded
  // like them, a Path mode mapping's direct names only; inherited
  // names stay unlisted.
  let body = body_json(list(&admin, "kv-map/child").await).await;
  assert_eq!(
    body["data"]["keys"],
    json!(["BUMP", "DUP", "MAPPED", "PATHED", "SHARED", "nested/"])
  );
  let body =
    body_json(list(&admin, "kv-map/child/nested").await).await;
  assert_eq!(body["data"]["keys"], json!(["name"]));

  // A read a mapping serves is recorded by name in the addressed
  // environment, like a read that found no secret: there is no
  // secret to record.
  let log = wait_reads(vec![uuid_of(&map_child.id.0)], |log| {
    log
      .target
      .as_ref()
      .and_then(|target| target.name.as_deref())
      == Some("SHARED")
      && log.error.is_none()
  })
  .await;
  let target = log.target.unwrap();
  assert_eq!(target.kind, LogTargetKind::Secret);
  assert!(target.id.is_none());

  // A `cas` write compares against what the path reads: a mapped
  // value's one version, so `cas=0` (create only) is refused and
  // the mapped version creates the environment's own secret, which
  // outranks the mapping from then on, at a version 1 of its own.
  assert_eq!(
    err_status(
      put(&admin, "kv-map/child/MAPPED", cas_body("own", 0)).await
    ),
    StatusCode::BAD_REQUEST
  );
  let body = body_json(
    put(
      &admin,
      "kv-map/child/MAPPED",
      cas_body("own", mapped_version),
    )
    .await,
  )
  .await;
  assert_eq!(body["data"]["version"], 1);
  let body =
    body_json(get(&admin, "kv-map/child/MAPPED", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "own");
  let body = body_json(get(&admin, "kv-map/child", None).await).await;
  assert_eq!(body["data"]["data"]["MAPPED"], "own");

  // The deletes are local to the environment: a mapped name it
  // holds no secret of is not found. Deleting the own override
  // reads the mapping again, at its one version: the archived
  // secret is not what the path reads.
  assert_eq!(
    err_status(delete(&admin, "kv-map/child/SHARED").await),
    StatusCode::NOT_FOUND
  );
  assert_eq!(
    err_status(delete_metadata(&admin, "kv-map/child/SHARED").await),
    StatusCode::NOT_FOUND
  );
  ok(delete(&admin, "kv-map/child/MAPPED").await);
  let body =
    body_json(get(&admin, "kv-map/child/MAPPED", None).await).await;
  assert_eq!(body["data"]["data"]["value"], "rotated");
  let body = body_json(
    get(&admin, "kv-map/child/MAPPED", Some(mapped_version)).await,
  )
  .await;
  assert_eq!(body["data"]["data"]["value"], "rotated");
  assert_eq!(
    err_status(get(&admin, "kv-map/child/MAPPED", Some(1)).await),
    StatusCode::NOT_FOUND
  );

  // An ancestor's mapping serves through the child like an
  // inherited secret, unlisted there; the parent lists it beside
  // its own names, but not a mapped name a child the client reads
  // shadows (`child`, `child/x`: their paths read the child), which
  // the map still carries.
  mapping(
    "kv-root-mapping",
    &map_root.id,
    &vault_provider.id.0,
    0,
    SecretMappingMode::Map,
    "kv/root",
  )
  .await;
  let body =
    body_json(get(&admin, "kv-map/child/ROOT_MAPPED", None).await)
      .await;
  assert_eq!(body["data"]["data"]["value"], "root-mapped");
  let body = body_json(list(&admin, "kv-map/child").await).await;
  assert!(
    !body["data"]["keys"]
      .as_array()
      .unwrap()
      .iter()
      .any(|key| key == "ROOT_MAPPED")
  );
  let body = body_json(list(&admin, "kv-map").await).await;
  assert_eq!(
    body["data"]["keys"],
    json!(["PARENT_ONLY", "ROOT_MAPPED", "SHARED", "child/"])
  );
  let body = body_json(get(&admin, "kv-map", None).await).await;
  assert_eq!(body["data"]["data"]["child"], "collides");
  assert_eq!(body["data"]["data"]["child/x"], "collides-too");
  assert_eq!(
    err_status(get(&admin, "kv-map/child/x", None).await),
    StatusCode::NOT_FOUND
  );

  // A failure of the chain's hop limit somewhere past a store (a
  // Core answering 508) comes back typed, so the read answers 508
  // as the native reads do.
  let core = crate::db::tests::cicada_mock::MockCore::start().await;
  let looping = provider("kv-looping", core.endpoint()).await;
  let loop_env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(map_root.id.clone()),
      name: String::from("loop"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  mapping(
    "kv-looping-mapping",
    &loop_env.id,
    &looping.id.0,
    0,
    SecretMappingMode::Map,
    "secret/loop",
  )
  .await;
  core.script(
    "/v1/secret/data/loop",
    StatusCode::LOOP_DETECTED,
    r#"{"errors":["Cicada provider chain exceeds 3 hops"]}"#,
  );
  assert_eq!(
    err_status(get(&admin, "kv-map/loop", None).await),
    StatusCode::LOOP_DETECTED
  );

  // A mapping that cannot resolve fails the reads that consult it
  // (never a 200 short of its values), with the failure: here an
  // unreachable store on the parent. A name a stored secret below
  // resolves never consults it; the map, the LIST of its
  // environment, a name nothing stores and a `cas` write of such a
  // name do, while a plain write of it does not.
  let broken =
    provider("kv-broken", String::from("http://127.0.0.1:1")).await;
  let broken_mapping = mapping(
    "kv-broken-mapping",
    &map_root.id,
    &broken.id.0,
    1,
    SecretMappingMode::Map,
    "kv/mapped",
  )
  .await;
  let body =
    body_json(get(&admin, "kv-map/child/PARENT_ONLY", None).await)
      .await;
  assert_eq!(body["data"]["data"]["value"], "parent-only");
  for path in ["kv-map/child", "kv-map", "kv-map/child/NOWHERE"] {
    assert_eq!(
      err_status(get(&admin, path, None).await),
      StatusCode::INTERNAL_SERVER_ERROR,
      "{path}"
    );
  }
  assert_eq!(
    err_status(list(&admin, "kv-map").await),
    StatusCode::INTERNAL_SERVER_ERROR
  );
  assert_eq!(
    err_status(
      put(&admin, "kv-map/child/NOWHERE", cas_body("new", 0)).await
    ),
    StatusCode::INTERNAL_SERVER_ERROR
  );
  ok(put(&admin, "kv-map/child/NOWHERE", write_body("new")).await);
  query::secret_mapping::delete_secret_mapping(broken_mapping.id.0)
    .await
    .unwrap();
  let body = body_json(get(&admin, "kv-map/child", None).await).await;
  assert_eq!(body["data"]["data"]["SHARED"], "mapped-shared");
  for provider in [vault_provider.id.0, broken.id.0, looping.id.0] {
    // Archive, then purge (the mappings cascade).
    query::provider::delete_provider(provider.clone())
      .await
      .unwrap();
    query::provider::delete_provider(provider).await.unwrap();
  }
  std::fs::remove_file(&token).ok();

  // Purge the fixtures so nothing leaks out of the suite (children
  // before their parents: a parent with children is not purged).
  for environment in [
    leaf.id,
    child.id,
    env.id,
    loop_env.id,
    map_child.id,
    map_root.id,
  ] {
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

fn segments(path: &str) -> Vec<&str> {
  path_segments(path).map_err(|e| e.status).unwrap()
}

#[test]
fn paths_split_into_segments() {
  assert_eq!(segments("prod"), ["prod"]);
  // Surrounding slashes are trimmed.
  assert_eq!(segments("/prod/"), ["prod"]);
  assert_eq!(segments("prod/db"), ["prod", "db"]);
  // The environment prefix and the name (which may itself
  // contain '/') are told apart against the database, see
  // [resolve_path]; the split itself keeps every segment.
  assert_eq!(
    segments("app/prod/db/password"),
    ["app", "prod", "db", "password"]
  );
  assert!(path_segments("").is_err());
  assert!(path_segments("///").is_err());
  // The path is bounded before it is split or looked up: at most
  // MAX_PATH_BYTES, surrounding slashes included.
  let longest = format!("app/{}", "x".repeat(MAX_PATH_BYTES - 4));
  assert_eq!(segments(&longest).len(), 2);
  for path in [
    format!("{longest}y"),
    format!("{longest}/"),
    format!("app/{}x", "/".repeat(60_000)),
  ] {
    match path_segments(&path) {
      Ok(_) => panic!("a {} byte path must be refused", path.len()),
      Err(e) => assert_eq!(e.status, StatusCode::BAD_REQUEST),
    }
  }
  // A NUL anywhere (no text column can hold one).
  for path in ["app/a\0b", "\0", "app\0/db", "/app/db\0/"] {
    match path_segments(path) {
      Ok(_) => panic!("{path:?} must be refused"),
      Err(e) => assert_eq!(e.status, StatusCode::BAD_REQUEST),
    }
  }
}

#[test]
fn list_requests_by_method_or_query() {
  let query = |list: &str| KvQuery {
    version: None,
    list: Some(String::from(list)),
  };
  assert!(is_list(
    &Method::from_bytes(b"LIST").unwrap(),
    &KvQuery::default(),
  ));
  assert!(is_list(&Method::GET, &query("true")));
  assert!(!is_list(&Method::GET, &query("false")));
  assert!(!is_list(&Method::GET, &KvQuery::default()));
  assert!(!is_list(&Method::DELETE, &KvQuery::default()));
}

#[test]
fn folders_lead_down_to_granted_environments() {
  let granted = Some(vec![
    String::from("app"),
    String::from("app/prod/x"),
    String::from("app/prod/y/z"),
    String::from("apps/other"),
  ]);
  let folders = |path: &str| {
    folders_below(&granted, path)
      .into_iter()
      .collect::<Vec<_>>()
  };
  assert_eq!(folders("app"), ["prod"]);
  assert_eq!(folders("app/prod"), ["x", "y"]);
  assert_eq!(folders("app/prod/y"), ["z"]);
  // A sibling sharing the prefix is not below.
  assert!(folders("ap").is_empty());
  assert!(folders("app/prod/x").is_empty());
  // Unscoped: nothing to lead to, every child is readable.
  assert!(folders_below(&None, "app").is_empty());
}

/// The Vault API on the secret capabilities, one at a time: LIST
/// and the metadata reads need `secret:list`, the reads
/// `secret:read`, a write of a new name `secret:create` and of an
/// existing one `secret:update`, delete `secret:delete`, undelete
/// `secret:restore`, destroy `checkpoint:delete` (the native removal
/// of checkpoints, refused on an archived secret like it).
pub(crate) async fn vault_capability_suite() {
  let admin = client("kv-cap-admin", true).await;
  // A group named otherwise than the environment: implied access
  // would read it.
  let user = grouped_client("kv-cap-user", "kv-cap-group").await;
  let key =
    crate::db::tests::seeded_memory_key("kv-cap-key", 132).await;
  let environment =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("kv-cap"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  ok(put(&admin, "kv-cap/a", write_body("a1")).await);
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("kv-cap-policy"),
    enabled: true,
    groups: Some(vec![String::from("kv-cap-group")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretList]),
    environments: Some(vec![environment.id.0.clone()]),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let set = async |capabilities: &[Capability]| {
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: Some(capabilities.to_vec()),
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
  };
  let forbidden = StatusCode::FORBIDDEN;

  // `secret:list`: the names and the metadata, never a value or a
  // write.
  let listed = body_json(list(&user, "kv-cap").await).await;
  assert_eq!(listed["data"]["keys"], json!(["a"]));
  ok(get_metadata(&user, "kv-cap/a").await);
  assert_eq!(
    err_status(get(&user, "kv-cap/a", None).await),
    forbidden
  );
  assert_eq!(
    err_status(put(&user, "kv-cap/b", write_body("b1")).await),
    forbidden
  );

  // `secret:read`: the values, without the listing.
  set(&[Capability::SecretRead]).await;
  let read = body_json(get(&user, "kv-cap/a", None).await).await;
  assert_eq!(read["data"]["data"]["value"], "a1");

  // `secret:create`: a new name, never an existing one's update.
  set(&[Capability::SecretCreate]).await;
  ok(put(&user, "kv-cap/b", write_body("b1")).await);
  assert_eq!(
    err_status(put(&user, "kv-cap/a", write_body("a2")).await),
    forbidden
  );
  // `secret:update`: the other way round.
  set(&[Capability::SecretUpdate]).await;
  ok(put(&user, "kv-cap/a", write_body("a2")).await);
  assert_eq!(
    err_status(put(&user, "kv-cap/c", write_body("c1")).await),
    forbidden
  );

  // `secret:delete` archives; `secret:restore` brings it back.
  set(&[Capability::SecretDelete]).await;
  ok(delete(&user, "kv-cap/a").await);
  assert_eq!(
    err_status(undelete_path(&user, "kv-cap/a").await),
    forbidden
  );
  set(&[Capability::SecretRestore]).await;
  ok(undelete_path(&user, "kv-cap/a").await);

  // Destroying versions removes their data for good, as the native
  // DeleteCheckpoint does: `checkpoint:delete` does it (with the
  // secret capability every Vault path takes to be seen, here
  // `secret:list`, as the built-in `checkpoint-manager` holds).
  // `secret:purge` (purging archived secrets) is not it.
  let destroy_v1 = async |client: &Client| {
    super::delete::destroy(
      Method::POST,
      Extension(client.clone()),
      RequestIp(TEST_IP),
      VaultPath(String::from("kv-cap/a")),
      Bytes::from(json!({"versions": [1]}).to_string()),
    )
    .await
  };
  set(&[Capability::SecretDelete, Capability::SecretRestore]).await;
  assert_eq!(err_status(destroy_v1(&user).await), forbidden);
  set(&[Capability::SecretPurge]).await;
  assert_eq!(err_status(destroy_v1(&user).await), forbidden);
  set(&[Capability::SecretList, Capability::CheckpointDelete]).await;
  ok(destroy_v1(&user).await);
  // An archived secret's checkpoints are the archive's, as natively:
  // Vault's 404 to the holder, and "restore it first" (400) to an
  // admin.
  set(&[
    Capability::SecretList,
    Capability::CheckpointDelete,
    Capability::SecretDelete,
  ])
  .await;
  ok(delete(&user, "kv-cap/a").await);
  assert_eq!(
    err_status(destroy_v1(&user).await),
    StatusCode::NOT_FOUND
  );
  assert_eq!(
    err_status(destroy_v1(&admin).await),
    StatusCode::BAD_REQUEST
  );

  query::policy::delete_policy(policy.id).await.unwrap();
  for _ in 0..2 {
    query::environment::delete_environment(environment.id.clone())
      .await
      .unwrap();
  }
  crate::db::tests::purge_key(&key.id).await;
}

/// Checkpoint retention on the Vault surface (D-C10): the metadata
/// reports the secret's resolved retention as `max_versions` (the
/// secret's own, else its environment's, else Cicada's default, 0
/// for every version kept); a write prunes the versions beyond it,
/// and a pruned version reads as a version deleted through the
/// native API. The environment level keeps its fixed 0.
pub(crate) async fn vault_retention_suite() {
  use cicada_client::api::write::{UpdateEnvironment, UpdateSecret};

  let key =
    crate::db::tests::seeded_memory_key("kv-ret-key", 133).await;
  let environment =
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from("kv-ret"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
      checkpoint_retention: Some(3),
    })
    .await
    .unwrap();
  let admin = client("kv-keep-operator", true).await;
  for value in ["one", "two", "three", "four", "five", "six"] {
    ok(put(&admin, "kv-ret/db", write_body(value)).await);
  }
  let metadata =
    async || body_json(get_metadata(&admin, "kv-ret/db").await).await;
  let body = metadata().await;
  assert_eq!(body["data"]["max_versions"], 3);
  assert_eq!(body["data"]["current_version"], 6);
  // The create's checkpoint is unnamed (a Vault write names none):
  // it counts, and went with the others beyond the newest 3.
  let listed = body["data"]["versions"]
    .as_object()
    .unwrap()
    .keys()
    .cloned()
    .collect::<Vec<_>>();
  assert_eq!(listed, ["4", "5", "6"]);

  // A pruned version (2) answers as one deleted through the native
  // API (5).
  let deleted = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT c.id FROM checkpoints c JOIN secrets s \
    ON s.id = c.secret_id \
    WHERE s.environment = $1 AND s.name = 'db' AND c.version = 5",
  )
  .bind(crate::db::sql::id_uuid(&environment.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  query::checkpoint::delete_checkpoint(
    <cicada_client::entities::checkpoint::CheckpointId as
      cicada_client::entities::typeid::ResourceId>::from_u128(
      deleted.as_u128(),
    )
    .0,
  )
  .await
  .unwrap();
  let answer = |res: Result<Response, VaultError>| match res {
    Ok(res) => panic!("expected an error, got {}", res.status()),
    Err(e) => (e.status, e.errors),
  };
  let pruned = answer(get(&admin, "kv-ret/db", Some(2)).await);
  assert_eq!(pruned.0, StatusCode::NOT_FOUND);
  assert_eq!(pruned, answer(get(&admin, "kv-ret/db", Some(5)).await));

  // The secret's own value wins, cleared it falls back to the
  // environment's, then to Cicada's default.
  let secret = query::secret::find_secret("db", &environment.id)
    .await
    .unwrap();
  let update =
    |retention: Option<u32>, clear: Option<bool>| UpdateSecret {
      id: secret.id.clone(),
      name: None,
      environment: None,
      description: None,
      checkpoint_retention: retention,
      clear_checkpoint_retention: clear,
    };
  query::secret::update_secret(
    update(Some(0), None),
    &environment.id,
  )
  .await
  .unwrap();
  assert_eq!(metadata().await["data"]["max_versions"], 0);
  query::secret::update_secret(
    update(None, Some(true)),
    &environment.id,
  )
  .await
  .unwrap();
  assert_eq!(metadata().await["data"]["max_versions"], 3);
  query::environment::update_environment(&UpdateEnvironment {
    id: environment.id.clone(),
    name: None,
    parent: None,
    description: None,
    encryption_key: None,
    checkpoint_retention: None,
    clear_checkpoint_retention: Some(true),
  })
  .await
  .unwrap();
  assert_eq!(
    metadata().await["data"]["max_versions"],
    crate::config::core_config().default_checkpoint_retention
  );
  // The environment level is no secret: its fixed 0.
  let body = body_json(get_metadata(&admin, "kv-ret").await).await;
  assert_eq!(body["data"]["max_versions"], 0);

  for _ in 0..2 {
    query::environment::delete_environment(environment.id.clone())
      .await
      .unwrap();
  }
  crate::db::tests::purge_key(&key.id).await;
}
