use super::*;

use std::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  sync::atomic::{AtomicU32, Ordering},
};

use axum::{
  Router,
  body::Body,
  extract::ConnectInfo,
  http::{Method, StatusCode},
};
use cicada_client::{
  api::{
    read::ListSigningKeys,
    write::{BatchDeleteSigningKeys, UpdateSigningKey},
  },
  entities::{
    log::{LogOperation, LogTargetKind},
    signing_key::SigningKeyRecord,
  },
};
use mogh_pki::{EncodedKeyPair, PkiKind};
use mogh_resolver::Resolve as _;
use tower::ServiceExt as _;

use crate::{
  auth::{CicadaAuthImpl, post_quantum::ENROLL_METHOD},
  db::query::log::LogFilters,
};

mod post_quantum;
mod tokens;
pub(super) use post_quantum::post_quantum_suite;
pub(super) use tokens::signing_key_tokens_suite;

/// A fresh client ip per request: the refusals below count against
/// the auth rate limiter, per ip. In 10.77/16, which the whitelists
/// under test name.
fn next_ip() -> IpAddr {
  static NEXT: AtomicU32 = AtomicU32::new(1);
  let n = NEXT.fetch_add(1, Ordering::Relaxed);
  IpAddr::V4(Ipv4Addr::new(10, 77, (n >> 8) as u8, n as u8))
}

fn now_ms() -> i64 {
  chrono::Utc::now().timestamp_millis()
}

/// The headers of the request signature a client makes
/// (cicada_client / mogh_auth_client alike), for the host this Core
/// is configured as: with both keys of `signed`'s private key, with
/// its Ed25519 key alone, or (`post_quantum_of`) its Ed25519 key with
/// the ML-DSA-65 key of another one, as whoever holds the Ed25519
/// key alone signs with both.
fn sign(
  signed: &Signed<'_>,
  method: &Method,
  path: &str,
  timestamp: i64,
  body: &[u8],
) -> Vec<(&'static str, String)> {
  let keys = EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    signed.private_key,
  )
  .unwrap();
  let host =
    cicada_client::url_host(&crate::config::core_config().host)
      .unwrap();
  let nonce = mogh_auth_server::rand::random_string(32);
  let request = cicada_client::SignedRequest {
    host: &host,
    method: method.as_str(),
    path_and_query: path,
    timestamp,
    nonce: &nonce,
    body,
  };
  let (post_quantum, signature) =
    match (signed.hybrid, signed.post_quantum_of) {
      (_, Some(other)) => {
        use data_encoding::BASE64;
        let other =
          EncodedKeyPair::from_private_key(PkiKind::Signature, other)
            .unwrap();
        let signer = mogh_pki::signature::hybrid::HybridSigner::new(
          &other.private,
        )
        .unwrap();
        let post_quantum = signer.post_quantum_public_key();
        let message = request.hybrid_message(
          keys.public.as_str(),
          post_quantum.fingerprint().as_str(),
        );
        let mut signature = BASE64
          .decode(
            mogh_pki::signature::sign(
              &keys.private,
              message.as_bytes(),
            )
            .unwrap()
            .as_bytes(),
          )
          .unwrap();
        let theirs = BASE64
          .decode(signer.sign(message.as_bytes()).unwrap().as_bytes())
          .unwrap();
        signature.extend_from_slice(&theirs[64..]);
        (
          Some(post_quantum.as_str().to_string()),
          BASE64.encode(&signature),
        )
      }
      (true, None) => {
        let signed =
          mogh_auth_client::signature::sign_request_hybrid(
            &keys, &request,
          )
          .unwrap();
        (Some(signed.post_quantum_public_key), signed.signature)
      }
      (false, None) => {
        let message = request.message();
        (
          None,
          mogh_pki::signature::sign(
            &keys.private,
            message.as_bytes(),
          )
          .unwrap(),
        )
      }
    };
  let mut headers = vec![(
    cicada_client::API_PUBLIC_KEY_HEADER,
    keys.public.into_inner(),
  )];
  if let Some(post_quantum) = post_quantum {
    headers
      .push((cicada_client::API_PQ_PUBLIC_KEY_HEADER, post_quantum));
  }
  headers.extend([
    (cicada_client::API_HOST_HEADER, host),
    (cicada_client::API_TIMESTAMP_HEADER, timestamp.to_string()),
    (cicada_client::API_NONCE_HEADER, nonce),
    (cicada_client::API_SIGNATURE_HEADER, signature),
  ]);
  headers
}

/// How a test request presents itself.
struct Signed<'a> {
  private_key: &'a str,
  /// `X-API-TYPE`, None to send none.
  api_type: Option<&'a str>,
  /// The timestamp signed (and sent), `now` by default.
  timestamp: Option<i64>,
  ip: Option<IpAddr>,
  /// Signed with both keys, as Cicada's clients sign (the default),
  /// or with the Ed25519 key alone.
  hybrid: bool,
  /// Signed with the ML-DSA-65 key of this private key in place of
  /// the key's own.
  post_quantum_of: Option<&'a str>,
}

impl<'a> Signed<'a> {
  fn user(private_key: &'a str) -> Self {
    Signed {
      private_key,
      api_type: Some("User"),
      timestamp: None,
      ip: None,
      hybrid: true,
      post_quantum_of: None,
    }
  }

  /// With the Ed25519 key alone.
  fn ed25519(self) -> Self {
    Signed {
      hybrid: false,
      ..self
    }
  }
}

fn signed_request(
  signed: &Signed<'_>,
  method: Method,
  path: &str,
  body: &[u8],
) -> axum::http::Request<Body> {
  let timestamp = signed.timestamp.unwrap_or_else(now_ms);
  let headers = sign(signed, &method, path, timestamp, body);
  let mut request = axum::http::Request::builder()
    .method(method)
    .uri(path)
    .header("content-type", "application/json");
  for (header, value) in headers {
    request = request.header(header, value);
  }
  if let Some(api_type) = signed.api_type {
    request = request.header("x-api-type", api_type);
  }
  let mut request = request.body(Body::from(body.to_vec())).unwrap();
  request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
    signed.ip.unwrap_or_else(next_ip),
    12345,
  )));
  request
}

async fn send(
  app: &Router,
  request: axum::http::Request<Body>,
) -> (StatusCode, serde_json::Value) {
  let response = app.clone().oneshot(request).await.unwrap();
  let status = response.status();
  let body = axum::body::to_bytes(response.into_body(), usize::MAX)
    .await
    .unwrap();
  let body = serde_json::from_slice(&body).unwrap_or_else(|_| {
    serde_json::Value::String(String::from_utf8_lossy(&body).into())
  });
  (status, body)
}

/// A signed `/read/GetVersion` (the cheapest authenticated request).
async fn get_version(
  app: &Router,
  signed: &Signed<'_>,
) -> (StatusCode, serde_json::Value) {
  send(
    app,
    signed_request(
      signed,
      Method::POST,
      "/read/GetVersion",
      br#"{"type":"GetVersion","params":{}}"#,
    ),
  )
  .await
}

/// A request of the auth management api with a session jwt.
fn session_request(
  jwt: &str,
  variant: &str,
  params: serde_json::Value,
) -> axum::http::Request<Body> {
  let mut request =
    axum::http::Request::post(format!("/auth/manage/{variant}"))
      .header("content-type", "application/json")
      .header("authorization", format!("Bearer {jwt}"))
      .body(Body::from(params.to_string()))
      .unwrap();
  request
    .extensions_mut()
    .insert(ConnectInfo(SocketAddr::new(next_ip(), 12345)));
  request
}

/// A request of the auth management api signed with a signing key.
fn manage_request(
  private_key: &str,
  variant: &str,
  params: serde_json::Value,
) -> axum::http::Request<Body> {
  signed_request(
    &Signed::user(private_key),
    Method::POST,
    &format!("/auth/manage/{variant}"),
    params.to_string().as_bytes(),
  )
}

fn jwt_of(user: &crate::db::records::UserRecord) -> String {
  use mogh_auth_server::AuthImpl as _;
  CicadaAuthImpl
    .jwt_provider()
    .encode_sub(&user.id.0)
    .unwrap()
    .jwt
}

async fn create_user(
  username: &str,
  admin: bool,
) -> crate::db::records::UserRecord {
  query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(admin),
    cidr_whitelist: None,
  })
  .await
  .unwrap()
}

async fn keys_of(
  user: &crate::db::records::UserRecord,
) -> Vec<SigningKeyRecord> {
  query::signing_key::list_signing_keys(
    user.id.clone(),
    &[],
    Page::ALL,
    Sort::default(),
  )
  .await
  .unwrap()
}

/// The audit rows targeting `target`, once at least `count` landed
/// (recording runs on a spawned task). The rows do not include the
/// record of an enrollment ([ENROLL_METHOD]). The first request
/// with the two signatures of a key that is not enrolled writes
/// this record, and the post-quantum suite examines it.
async fn wait_target_logs(
  target: uuid::Uuid,
  count: usize,
) -> Vec<cicada_client::entities::log::LogRecord> {
  for _ in 0..250 {
    let mut logs = query::log::list_logs(
      LogFilters {
        targets: vec![target],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    // With it, the count can be reached before the record that the
    // caller expects lands (a key enrolled by one of its requests
    // has one more row).
    logs.retain(|log| log.method != ENROLL_METHOD);
    if logs.len() >= count {
      return logs;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for {count} audit log(s) of {target}");
}

fn key_uuid(key: &SigningKeyRecord) -> uuid::Uuid {
  crate::db::sql::id_uuid(&key.id).unwrap()
}

/// Users' signing keys (the auth server's `CreateSigningKey`,
/// enabled by `signing_keys_enabled`): created over the auth api with a
/// session, then signing requests to every surface Core serves them
/// on, `/read`, `/write`, `/user` and `/auth/manage`, checked like
/// api keys (status, whitelists, the user), managed like api keys
/// (owner or admin, an admin's re-armed only by an
/// admin), audited, and kept apart from device keys by the
/// credential_public_keys registry. Served by Core's own router.
pub(super) async fn signing_keys_suite() {
  let app = crate::api::app();

  let owner = create_user("sigkey-owner", false).await;
  let other = create_user("sigkey-other", false).await;
  // A manager: every capability (another user's keys among them),
  // none of the root powers. An admin's keys are an admin's.
  let admin = manager_user("sigkey-admin").await;
  let root = create_user("sigkey-root", true).await;
  let owner_jwt = jwt_of(&owner);

  // ==== create over the auth api, with a session ====

  // No public key: a generated pair, the private key returned once.
  let (status, body) = send(
    &app,
    session_request(
      &owner_jwt,
      "CreateSigningKey",
      serde_json::json!({ "name": "sigkey-generated" }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let generated_private =
    body["private_key"].as_str().unwrap().to_string();
  let generated_public = EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    &generated_private,
  )
  .unwrap()
  .public
  .as_str()
  .to_string();
  let keys = keys_of(&owner).await;
  assert_eq!(keys.len(), 1);
  let generated = keys[0].clone();
  assert_eq!(generated.name, "sigkey-generated");
  // Stored as a signed request names the signer: canonical spki.
  assert_eq!(generated.public_key, generated_public);
  assert!(generated.enabled && generated.expires_at.is_none());
  // The create is a record of the owner, targeting the key.
  let logs = wait_target_logs(key_uuid(&generated), 1).await;
  assert_eq!(logs[0].operation, LogOperation::Create);
  assert_eq!(logs[0].method, "CreateSigningKey");
  assert_eq!(logs[0].actor.id, owner.id.0);
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::SigningKey);
  assert_eq!(target.name.as_deref(), Some("sigkey-generated"));

  // A supplied key, as pem: stored as base64 spki, no private key
  // in the response.
  let supplied =
    EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let (status, body) = send(
    &app,
    session_request(
      &owner_jwt,
      "CreateSigningKey",
      serde_json::json!({
        "name": "sigkey-supplied",
        "public_key": supplied.public.as_pem(),
        "cidr_whitelist": [" 10.77.0.0/16 "],
      }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert!(body["private_key"].is_null(), "{body}");
  let supplied_key = keys_of(&owner)
    .await
    .into_iter()
    .find(|key| key.name == "sigkey-supplied")
    .unwrap();
  assert_eq!(supplied_key.public_key, supplied.public.as_str());
  assert_eq!(supplied_key.cidr_whitelist, ["10.77.0.0/16"]);

  // A device's key.
  let device_keys =
    EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let device = query::device::create_device(
    cicada_client::api::write::CreateDevice {
      name: String::from("sigkey-device"),
      public_keys: vec![device_keys.public.as_str().to_string()],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    },
  )
  .await
  .unwrap();

  // Refused: a key in use (as a signing key, anyone's, or a
  // device's: the registry) 409, an X25519 key (as every signing
  // key was before they were Ed25519 keys) and anything but a
  // public key 400.
  for (label, public_key, expected) in [
    (
      "duplicate",
      supplied.public.as_str().to_string(),
      StatusCode::CONFLICT,
    ),
    (
      "device key",
      device_keys.public.as_str().to_string(),
      StatusCode::CONFLICT,
    ),
    (
      "x25519 key",
      test_x25519_public_key(),
      StatusCode::BAD_REQUEST,
    ),
    (
      "not a key",
      String::from("not a key"),
      StatusCode::BAD_REQUEST,
    ),
  ] {
    let (status, body) = send(
      &app,
      session_request(
        &jwt_of(&other),
        "CreateSigningKey",
        serde_json::json!({
          "name": format!("sigkey-refused-{label}"),
          "public_key": public_key,
        }),
      ),
    )
    .await;
    assert_eq!(status, expected, "{label}: {body}");
  }
  assert!(keys_of(&other).await.is_empty());
  // The registry holds both ways: a device can't take a signing
  // key's public key either.
  let err = query::device::add_device_public_key(
    &device.id,
    supplied.public.as_str(),
  )
  .await
  .map_err(crate::db::sql::conflict_on_unique_violation)
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert!(
    format!("{:#}", err.error).contains("already in use"),
    "{:#}",
    err.error
  );
  let err = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("sigkey-onboarding"),
      public_key: Some(generated_public.clone()),
      post_quantum: None,
      enabled: true,
      groups: None,
      expires_at: None,
      cidr_whitelist: Vec::new(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .map_err(crate::db::sql::conflict_on_unique_violation)
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);

  // ==== signed requests ====

  // X-API-TYPE: User, or none (generic mogh clients send none).
  for api_type in [Some("User"), None] {
    let (status, body) = get_version(
      &app,
      &Signed {
        api_type,
        ..Signed::user(&generated_private)
      },
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{api_type:?}: {body}");
  }
  // Relabelled as another credential kind, the key is nobody's
  // there (the registry keeps one key to one credential); a type
  // which is none, 401 (not the 500 of a parse failure).
  for api_type in [
    "Device",
    "OnboardingKey",
    "RecoveryKey",
    "System",
    "nonsense",
  ] {
    let (status, body) = get_version(
      &app,
      &Signed {
        api_type: Some(api_type),
        ..Signed::user(&generated_private)
      },
    )
    .await;
    assert_eq!(
      status,
      StatusCode::UNAUTHORIZED,
      "{api_type}: {body}"
    );
  }
  // And the other way: a device's key is no user.
  let (status, _) =
    get_version(&app, &Signed::user(device_keys.private.as_str()))
      .await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "device key as user");
  // A key nobody has, a stale or future timestamp.
  let stranger =
    EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let (status, _) =
    get_version(&app, &Signed::user(stranger.private.as_str())).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "unknown key");
  // 5 seconds out of the tolerance window, at each side of it.
  let outside = i64::try_from(
    crate::config::core_config()
      .signed_request_timestamp_tolerance_ms,
  )
  .unwrap()
    + 5_000;
  for offset in [-outside, outside] {
    let (status, _) = get_version(
      &app,
      &Signed {
        timestamp: Some(now_ms() + offset),
        ..Signed::user(&generated_private)
      },
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{offset}ms");
  }

  // The exact same request a second time is a replay.
  let replayed = || {
    signed_request(
      &Signed::user(&generated_private),
      Method::POST,
      "/read/GetVersion",
      br#"{"type":"GetVersion","params":{}}"#,
    )
  };
  let first = replayed();
  let mut second = axum::http::Request::post("/read/GetVersion")
    .body(Body::from(r#"{"type":"GetVersion","params":{}}"#))
    .unwrap();
  *second.headers_mut() = first.headers().clone();
  second
    .extensions_mut()
    .insert(ConnectInfo(SocketAddr::new(next_ip(), 12345)));
  assert_eq!(send(&app, first).await.0, StatusCode::OK);
  assert_eq!(send(&app, second).await.0, StatusCode::UNAUTHORIZED);

  // The user it signs for, on every request surface: a read, the
  // own-key listing, `/user`, and a write (the key renames itself),
  // recorded as the user.
  let (status, body) = send(
    &app,
    signed_request(
      &Signed::user(&generated_private),
      Method::POST,
      "/read/ListSigningKeys",
      br#"{"type":"ListSigningKeys","params":{}}"#,
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(body.as_array().unwrap().len(), 2, "{body}");
  let (status, body) = send(
    &app,
    signed_request(
      &Signed::user(&generated_private),
      Method::GET,
      "/user",
      b"",
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(body["username"], "sigkey-owner");
  // Authentication reads the user's row alone; `/user` hands the
  // caller's external logins out with it all the same.
  assert_eq!(body["external_logins"], serde_json::json!([]));
  query::user::link_external_login(
    owner.id.clone(),
    query::user::ExternalLoginLink {
      provider_id: String::from("oidc"),
      kind: ExternalLoginKind::Oidc,
      external_id: String::from("sigkey-owner-sub"),
      report: Default::default(),
      stored_provider: false,
    },
  )
  .await
  .unwrap();
  let (status, body) = send(
    &app,
    signed_request(
      &Signed::user(&generated_private),
      Method::GET,
      "/user",
      b"",
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    body["external_logins"][0]["provider_id"], "oidc",
    "{body}"
  );
  let rename = serde_json::json!({
    "type": "UpdateSigningKey",
    "params": { "id": generated.id.0, "name": "sigkey-renamed" },
  })
  .to_string();
  let (status, body) = send(
    &app,
    signed_request(
      &Signed::user(&generated_private),
      Method::POST,
      "/write",
      rename.as_bytes(),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(body["name"], "sigkey-renamed");
  let logs = wait_target_logs(key_uuid(&generated), 2).await;
  let update = logs
    .iter()
    .find(|log| log.method == "UpdateSigningKey")
    .unwrap();
  assert_eq!(update.operation, LogOperation::Update);
  assert_eq!(update.actor.id, owner.id.0);
  assert_eq!(update.actor.name, "sigkey-owner");
  // A signing key makes api tokens too (signing_key_tokens_suite
  // tests them).
  let (status, body) = send(
    &app,
    signed_request(
      &Signed::user(&generated_private),
      Method::POST,
      "/write/CreateApiToken",
      br#"{}"#,
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert!(
    body["token"].as_str().unwrap().starts_with("T_"),
    "{body}"
  );

  // The key's whitelist: inside 10.77/16 fine, outside 403.
  let (status, _) = get_version(
    &app,
    &Signed {
      ip: Some(IpAddr::V4(Ipv4Addr::new(10, 78, 0, 1))),
      ..Signed::user(supplied.private.as_str())
    },
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN, "key whitelist");
  let (status, _) =
    get_version(&app, &Signed::user(supplied.private.as_str())).await;
  assert_eq!(status, StatusCode::OK, "inside the key whitelist");
  // The user's whitelist too.
  query::user::update_user(UpdateUser {
    id: owner.id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: Some(vec![String::from("10.77.200.0/24")]),
  })
  .await
  .unwrap();
  let (status, _) =
    get_version(&app, &Signed::user(&generated_private)).await;
  assert_eq!(status, StatusCode::FORBIDDEN, "user whitelist");
  let (status, _) = get_version(
    &app,
    &Signed {
      ip: Some(IpAddr::V4(Ipv4Addr::new(10, 77, 200, 7))),
      ..Signed::user(&generated_private)
    },
  )
  .await;
  assert_eq!(status, StatusCode::OK, "inside the user whitelist");
  query::user::update_user(UpdateUser {
    id: owner.id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: Some(Vec::new()),
  })
  .await
  .unwrap();

  // A disabled or expired key: 401.
  query::signing_key::update_signing_key(UpdateSigningKey {
    id: supplied_key.id.clone(),
    name: None,
    enabled: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let (status, _) =
    get_version(&app, &Signed::user(supplied.private.as_str())).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "disabled key");
  query::signing_key::update_signing_key(UpdateSigningKey {
    id: supplied_key.id.clone(),
    name: None,
    enabled: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  sqlx::query(
    "UPDATE signing_keys SET expires_at = now() - interval '1 minute' \
    WHERE id = $1",
  )
  .bind(key_uuid(&supplied_key))
  .execute(crate::db::pool())
  .await
  .unwrap();
  let (status, _) =
    get_version(&app, &Signed::user(supplied.private.as_str())).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "expired key");

  // A disabled user: refused where an enabled user is required, let
  // through on `/user` (like an api key, for the UI of a user
  // waiting to be enabled).
  let set_enabled = |enabled: bool| {
    query::user::update_user(UpdateUser {
      id: owner.id.clone(),
      username: None,
      enabled: Some(enabled),
      groups: None,
      admin: None,
      cidr_whitelist: None,
    })
  };
  set_enabled(false).await.unwrap();
  let (status, _) =
    get_version(&app, &Signed::user(&generated_private)).await;
  assert_eq!(status, StatusCode::FORBIDDEN, "disabled user");
  let (status, body) = send(
    &app,
    signed_request(
      &Signed::user(&generated_private),
      Method::GET,
      "/user",
      b"",
    ),
  )
  .await;
  assert_eq!(
    status,
    StatusCode::OK,
    "disabled user on /user: {body}"
  );
  assert_eq!(body["enabled"], false);
  set_enabled(true).await.unwrap();

  // ==== the auth management api ====

  // The caller's id, and deleting a key: no login needed.
  let (status, body) = send(
    &app,
    manage_request(
      &generated_private,
      "GetUserId",
      serde_json::json!({}),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(body["id"], owner.id.0);
  // The account requests need a session's recent login.
  for (variant, params) in [
    (
      "CreateSigningKey",
      serde_json::json!({ "name": "sigkey-minted" }),
    ),
    (
      "CreateApiKey",
      serde_json::json!({ "name": "sigkey-minted" }),
    ),
    (
      "UpdatePassword",
      serde_json::json!({ "password": "hunter2hunter2" }),
    ),
  ] {
    let (status, body) =
      send(&app, manage_request(&generated_private, variant, params))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{variant}: {body}");
  }
  // A replayed manage request is refused too.
  let first = manage_request(
    &generated_private,
    "GetUserId",
    serde_json::json!({}),
  );
  let mut second =
    axum::http::Request::post("/auth/manage/GetUserId")
      .body(Body::from("{}"))
      .unwrap();
  *second.headers_mut() = first.headers().clone();
  second
    .extensions_mut()
    .insert(ConnectInfo(SocketAddr::new(next_ip(), 12345)));
  assert_eq!(send(&app, first).await.0, StatusCode::OK);
  assert_eq!(
    send(&app, second).await.0,
    StatusCode::UNAUTHORIZED,
    "manage replay"
  );
  // So is one of the supporter api, authenticated the same way.
  let first = signed_request(
    &Signed::user(&generated_private),
    Method::POST,
    "/supporter/read/GetSupporterKey",
    serde_json::json!({ "nonce": mogh_supporter::fixture::NONCE })
      .to_string()
      .as_bytes(),
  );
  let (parts, body) = first.into_parts();
  let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
  let first = axum::http::Request::from_parts(
    parts.clone(),
    Body::from(body.clone()),
  );
  let mut second =
    axum::http::Request::from_parts(parts, Body::from(body));
  second
    .extensions_mut()
    .insert(ConnectInfo(SocketAddr::new(next_ip(), 12345)));
  let (status, body) = send(&app, first).await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    send(&app, second).await.0,
    StatusCode::UNAUTHORIZED,
    "supporter replay"
  );
  // The check is the auth server's own hook, which every one of its
  // middlewares calls: the routers mounted without any of Core's
  // layers on them (but the session the auth server needs) refuse
  // a replay just the same, they can't let one through.
  {
    let bare = Router::new()
      .nest(
        "/auth",
        mogh_auth_server::api::router::<CicadaAuthImpl>(),
      )
      .nest(
        "/supporter",
        mogh_supporter::server::router::<CicadaAuthImpl>(),
      )
      .layer(mogh_server::session::memory_session_layer(
        crate::config::core_config(),
      ));
    let first = manage_request(
      &generated_private,
      "GetUserId",
      serde_json::json!({}),
    );
    let mut second =
      axum::http::Request::post("/auth/manage/GetUserId")
        .body(Body::from("{}"))
        .unwrap();
    *second.headers_mut() = first.headers().clone();
    second
      .extensions_mut()
      .insert(ConnectInfo(SocketAddr::new(next_ip(), 12345)));
    let (status, body) = send(&bare, first).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
      send(&bare, second).await.0,
      StatusCode::UNAUTHORIZED,
      "bare manage replay"
    );
    let body =
      serde_json::json!({ "nonce": mogh_supporter::fixture::NONCE })
        .to_string();
    let first = signed_request(
      &Signed::user(&generated_private),
      Method::POST,
      "/supporter/read/GetSupporterKey",
      body.as_bytes(),
    );
    let mut second =
      axum::http::Request::post("/supporter/read/GetSupporterKey")
        .body(Body::from(body.clone()))
        .unwrap();
    *second.headers_mut() = first.headers().clone();
    second
      .extensions_mut()
      .insert(ConnectInfo(SocketAddr::new(next_ip(), 12345)));
    assert_eq!(send(&bare, first).await.0, StatusCode::OK);
    assert_eq!(
      send(&bare, second).await.0,
      StatusCode::UNAUTHORIZED,
      "bare supporter replay"
    );
  }
  // A device's key: a credential, not for this.
  let (status, body) = send(
    &app,
    manage_request(
      device_keys.private.as_str(),
      "GetUserId",
      serde_json::json!({}),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN, "device key: {body}");

  // An admin's signing key manages trusted issuers (as their
  // api key does, for Terraform); a plain admin's is refused.
  let (status, body) = send(
    &app,
    session_request(
      &jwt_of(&root),
      "CreateSigningKey",
      serde_json::json!({ "name": "sigkey-super" }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let super_private =
    body["private_key"].as_str().unwrap().to_string();
  let (status, body) = send(
    &app,
    session_request(
      &jwt_of(&admin),
      "CreateSigningKey",
      serde_json::json!({ "name": "sigkey-admin" }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let admin_private =
    body["private_key"].as_str().unwrap().to_string();
  let issuer = serde_json::json!({
    "name": "Signed CI",
    "enabled": true,
    "issuer": "https://signed-ci.example.com",
    "audiences": ["cicada"],
  });
  let (status, body) = send(
    &app,
    manage_request(
      &admin_private,
      "CreateTrustedIssuer",
      issuer.clone(),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN, "plain admin: {body}");
  let (status, body) = send(
    &app,
    manage_request(&super_private, "CreateTrustedIssuer", issuer),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "admin: {body}");
  let issuer_id = body["issuer"]["id"].as_str().unwrap().to_string();
  // Recorded as the admin.
  let stored =
    query::trusted_issuer::find_trusted_issuer_id(&issuer_id)
      .await
      .unwrap()
      .unwrap();
  let logs =
    wait_target_logs(crate::db::sql::id_uuid(&stored).unwrap(), 1)
      .await;
  assert_eq!(logs[0].actor.id, root.id.0);
  let (status, body) = send(
    &app,
    manage_request(
      &super_private,
      "DeleteTrustedIssuer",
      serde_json::json!({ "id": issuer_id }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");

  // DeleteSigningKey: the owner's own key (by any credential of
  // theirs, the key itself included), recorded; another's 403.
  let (status, body) = send(
    &app,
    manage_request(
      &admin_private,
      "DeleteSigningKey",
      serde_json::json!({ "public_key": generated_public }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN, "another's key: {body}");
  let (status, body) = send(
    &app,
    manage_request(
      &generated_private,
      "DeleteSigningKey",
      serde_json::json!({ "public_key": generated_public }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let logs = wait_target_logs(key_uuid(&generated), 3).await;
  let delete = logs
    .iter()
    .find(|log| log.method == "DeleteSigningKey")
    .unwrap();
  assert_eq!(delete.operation, LogOperation::Delete);
  assert_eq!(delete.actor.id, owner.id.0);
  assert_eq!(
    delete.target.as_ref().unwrap().name.as_deref(),
    Some("sigkey-renamed")
  );
  let (status, _) =
    get_version(&app, &Signed::user(&generated_private)).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "deleted key");

  // ==== management over /write: owner or admin ====

  let owner_client = crate::auth::middleware::Client::User(
    query::user::get_user_entity(owner.id.0.clone())
      .await
      .unwrap(),
  );
  let other_client = crate::auth::middleware::Client::User(
    query::user::get_user_entity(other.id.0.clone())
      .await
      .unwrap(),
  );
  let admin_client = crate::auth::middleware::Client::User(
    query::user::get_user_entity(admin.id.0.clone())
      .await
      .unwrap(),
  );
  let super_client = crate::auth::middleware::Client::User(
    query::user::get_user_entity(root.id.0.clone())
      .await
      .unwrap(),
  );
  let super_key = keys_of(&root).await.remove(0);
  let update =
    |id: &SigningKeyRecord,
     name: Option<&str>,
     enabled: Option<bool>| UpdateSigningKey {
      id: id.id.clone(),
      name: name.map(String::from),
      enabled,
      cidr_whitelist: None,
    };
  // Another user's key: 403, whether or not the id exists.
  let err = update(&supplied_key, Some("sigkey-taken"), None)
    .resolve(&write_args(other_client.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error)
      .contains("This signing key belongs to another user"),
    "{:#}",
    err.error
  );
  // The owner, and an admin on a plain user's key.
  update(&supplied_key, Some("sigkey-supplied-2"), None)
    .resolve(&write_args(owner_client.clone()))
    .await
    .unwrap();
  update(&supplied_key, None, Some(false))
    .resolve(&write_args(admin_client.clone()))
    .await
    .unwrap();
  // Name rules as at create: empty 400, taken (per owner) 409.
  let err = update(&supplied_key, Some("  "), None)
    .resolve(&write_args(owner_client.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // An invalid whitelist 400.
  let err = UpdateSigningKey {
    cidr_whitelist: Some(vec![String::from("nope")]),
    ..update(&supplied_key, None, None)
  }
  .resolve(&write_args(owner_client.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // An admin's key: a plain admin manages none of it, not
  // even disabling it.
  let err = update(&super_key, None, Some(false))
    .resolve(&write_args(admin_client.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "disable");
  assert!(
    format!("{:#}", err.error).contains(
      "Only an admin can manage another admin's signing key"
    ),
    "{:#}",
    err.error
  );
  let err = update(&super_key, Some("sigkey-super-renamed"), None)
    .resolve(&write_args(admin_client.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "rename");
  // An admin manages every key.
  let disabled = update(&super_key, None, Some(false))
    .resolve(&write_args(super_client.clone()))
    .await
    .unwrap();
  assert!(!disabled.enabled);
  let enabled = update(&super_key, None, Some(true))
    .resolve(&write_args(super_client.clone()))
    .await
    .unwrap();
  assert!(enabled.enabled);
  // ListTrustedIssuers is an admin's, like ListLoginProviders
  // (the records carry the issuers' configuration).
  let err = cicada_client::api::read::ListTrustedIssuers {}
    .resolve(&read_args(admin_client.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "ListTrustedIssuers");
  cicada_client::api::read::ListTrustedIssuers {}
    .resolve(&read_args(super_client.clone()))
    .await
    .unwrap();
  // Listing is the caller's own keys.
  let listed = ListSigningKeys {
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&read_args(admin_client.clone()))
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);
  assert_eq!(listed[0].name, "sigkey-admin");
  // Batch delete: keys the caller may not manage are dropped.
  let deleted = BatchDeleteSigningKeys {
    ids: vec![super_key.id.clone(), supplied_key.id.clone()],
  }
  .resolve(&write_args(other_client.clone()))
  .await
  .unwrap();
  assert!(deleted.is_empty());
  // Through the write api, signed: a plain admin's batch drops the
  // admin's key, and the admin's own deletes it
  // (recorded).
  let batch = serde_json::json!({
    "type": "BatchDeleteSigningKeys",
    "params": { "ids": [super_key.id.0] },
  })
  .to_string();
  let delete_as = async |private_key: &str| {
    send(
      &app,
      signed_request(
        &Signed::user(private_key),
        Method::POST,
        "/write",
        batch.as_bytes(),
      ),
    )
    .await
  };
  let (status, body) = delete_as(&admin_private).await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert!(body.as_array().unwrap().is_empty(), "{body}");
  assert_eq!(keys_of(&root).await.len(), 1);
  let (status, body) = delete_as(&super_private).await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(body.as_array().unwrap().len(), 1, "{body}");
  let logs = wait_target_logs(key_uuid(&super_key), 3).await;
  let batch = logs
    .iter()
    .find(|log| {
      log.method == "BatchDeleteSigningKeys"
        && log.actor.id == root.id.0
    })
    .unwrap();
  assert_eq!(batch.operation, LogOperation::Delete);

  // ==== workload users and deleted users ====

  // A workload user holds no credentials: the hook refuses it even
  // past the auth server.
  let (workload, _) = crate::db::tests::orphan_workload_user(
    "sigkeyIssuer0001",
    "sigkeyRule000001",
    "Sigkey",
    &[],
    "repo:sigkey",
  )
  .await;
  {
    use mogh_auth_server::AuthImpl as _;
    let err = CicadaAuthImpl
      .create_signing_key(
        workload.id.0.clone(),
        mogh_auth_client::api::manage::CreateApiKey {
          name: String::from("sigkey-workload"),
          expires: 0,
          cidr_whitelist: Vec::new(),
        },
        EncodedKeyPair::generate(PkiKind::Signature)
          .unwrap()
          .public
          .as_str()
          .to_string(),
        None,
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  query::user::delete_user(workload.id.clone()).await.unwrap();

  // A deleted user's keys go with it, the registry entries too.
  let supplied_public = supplied.public.as_str().to_string();
  let registered = |public_key: String| async move {
    query::signing_key::find_credential_public_key_kind(&public_key)
      .await
      .unwrap()
  };
  assert_eq!(
    registered(supplied_public.clone()).await.as_deref(),
    Some("SigningKey")
  );
  assert_eq!(
    registered(generated_public.clone()).await,
    None,
    "deleted key released"
  );
  query::user::delete_user(owner.id.clone()).await.unwrap();
  assert!(
    query::signing_key::find_signing_key(&supplied_public)
      .await
      .unwrap()
      .is_none()
  );
  assert_eq!(registered(supplied_public).await, None);

  // Tidy: the device (its key leaves the registry with it).
  query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    registered(device_keys.public.as_str().to_string()).await,
    None
  );

  unusable_public_keys(&other).await;
}

/// What Core warns of at startup: stored public keys which are no
/// Ed25519 keys (as every key was while requests were signed with a
/// Noise message), of credentials which could authenticate
/// otherwise. The write layer stores none of them anymore: here
/// they are rows from before.
async fn unusable_public_keys(user: &crate::db::records::UserRecord) {
  let count = || async {
    query::signing_key::count_unusable_public_keys()
      .await
      .unwrap()
  };
  let before = count().await;
  let of = |counts: &[(String, i64)], kind: &str| {
    counts
      .iter()
      .find(|(counted, _)| counted == kind)
      .map(|(_, count)| *count)
      .unwrap_or_default()
  };
  // Ed25519 keys are not counted, whatever credential they are of.
  let device = query::device::create_device(
    cicada_client::api::write::CreateDevice {
      name: String::from("sigkey-legacy-device"),
      public_keys: vec![test_public_key("sigkey-legacy-device-pk")],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    },
  )
  .await
  .unwrap();
  assert_eq!(count().await, before);

  let pool = crate::db::pool();
  // The ids as the tables hold them.
  let device_id: uuid::Uuid = sqlx::query_scalar(
    "SELECT id FROM devices WHERE name = 'sigkey-legacy-device'",
  )
  .fetch_one(pool)
  .await
  .unwrap();
  let user_id: uuid::Uuid =
    sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
      .bind(&user.username)
      .fetch_one(pool)
      .await
      .unwrap();

  // A device key from before.
  sqlx::query(
    "INSERT INTO device_public_keys (public_key, device_id, created_at)
    VALUES ($1, $2, now())",
  )
  .bind(test_x25519_public_key())
  .bind(device_id)
  .execute(pool)
  .await
  .unwrap();
  // Recovery keys from before: one unused, one used up, one expired.
  // The column takes none without a fingerprint.
  for (consumed, expired) in
    [(false, false), (true, false), (false, true)]
  {
    sqlx::query(
      "INSERT INTO recovery_keys
        (id, device_id, public_key, post_quantum, expires_at,
          consumed_at, created_at, updated_at)
      VALUES ($1, $2, $3, 'legacy-fingerprint',
        CASE WHEN $5 THEN now() - interval '1 hour' END,
        CASE WHEN $4 THEN now() END, now(), now())",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(device_id)
    .bind(test_x25519_public_key())
    .bind(consumed)
    .bind(expired)
    .execute(pool)
    .await
    .unwrap();
  }
  // Onboarding and signing keys from before: one in use, one
  // disabled, one expired.
  for (n, (enabled, expired)) in
    [(true, false), (false, false), (true, true)]
      .into_iter()
      .enumerate()
  {
    sqlx::query(
      "INSERT INTO onboarding_keys
        (id, name, public_key, enabled, expires_at, created_at,
          updated_at)
      VALUES ($1, $2, $3, $4,
        CASE WHEN $5 THEN now() - interval '1 hour' END, now(), now())",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(format!("sigkey-legacy-onboarding-{n}"))
    .bind(test_x25519_public_key())
    .bind(enabled)
    .bind(expired)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
      "INSERT INTO signing_keys
        (id, user_id, name, public_key, enabled, expires_at,
          created_at, updated_at)
      VALUES ($1, $2, $3, $4, $5,
        CASE WHEN $6 THEN now() - interval '1 hour' END, now(), now())",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(user_id)
    .bind(format!("sigkey-legacy-{n}"))
    .bind(test_x25519_public_key())
    .bind(enabled)
    .bind(expired)
    .execute(pool)
    .await
    .unwrap();
  }

  // One of each kind is a credential somebody may be waiting on.
  let after = count().await;
  for kind in ["Device", "OnboardingKey", "RecoveryKey", "SigningKey"]
  {
    assert_eq!(
      of(&after, kind),
      of(&before, kind) + 1,
      "{kind}: {after:?}"
    );
  }

  // Tidy: the rows from before leave with their device and user,
  // the onboarding keys by name.
  query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  sqlx::query(
    "DELETE FROM onboarding_keys
    WHERE name LIKE 'sigkey-legacy-onboarding-%'",
  )
  .execute(pool)
  .await
  .unwrap();
  sqlx::query(
    "DELETE FROM signing_keys WHERE name LIKE 'sigkey-legacy-%'",
  )
  .execute(pool)
  .await
  .unwrap();
  assert_eq!(count().await, before);
}
