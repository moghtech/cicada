//! Post-quantum signatures for every credential which signs requests
//! (`signed_request_post_quantum_signatures`, `auth::post_quantum`):
//! users' signing keys over Core's own router, with real signatures;
//! device, onboarding and recovery keys through
//! `get_client_from_auth` with the keys a verified signature proved
//! (the auth server hands nothing else); and a device onboarding,
//! rotating its key and recovering with the real Rust client against
//! this Core over http.
//!
//! For each kind: a key registered with its fingerprint (or made by
//! Core) is enrolled from the start, one registered without it is
//! enrolled by its first request signed with both keys which is
//! taken (one refused for the state of the key or of its owner
//! enrolls nothing, on any route); an enrolled key's request
//! signed with the Ed25519 key alone is refused under `enrolled`
//! and taken under `optional`, one signed with another post-quantum
//! key always refused, both before anything is said of the key's
//! state; `required` refuses a key without a fingerprint, and its
//! registration. The writes which name a key
//! again keep its enrollment, and refuse another fingerprint (409).
//! Of two first requests arriving together, signed with different
//! post-quantum keys, one enrolls the key and the other is refused.

use super::*;

use std::{future::Future, sync::Arc};

use axum::http::{HeaderMap, HeaderValue};
use cicada_client::{
  POST_QUANTUM_SIGNATURE_REQUIRED,
  api::write::{
    CreateDevice, CreateOnboardingKey, CreateRecoveryKey,
    RecoverDevice, UpdateDevice, UpdateOnboardingKey,
  },
  entities::{
    ClientType,
    device::{
      DEVICE_ADDRESS_NOT_ALLOWED, DEVICE_DISABLED,
      DEVICE_KEY_EXPIRED, DeviceId, DeviceRecord,
    },
    log::LogRecord,
    onboarding_key::{OnboardingKeyId, OnboardingKeyRecord},
  },
};
use mogh_auth_client::config::PostQuantumSignatures::{
  self, Optional, Required,
};
use mogh_auth_server::{
  AuthImpl as _, RequestAuthentication, SignedBy,
  middleware::POST_QUANTUM_KEY_NOT_REGISTERED,
};

use crate::{
  auth::{
    SIGNING_KEY_PATH_NOT_IN_USE,
    middleware::{Authenticated, Client, get_client_from_auth},
    post_quantum::{
      self, ENROLL_METHOD, Enrolled, FINGERPRINT_REQUIRED,
      TEST_POLICY,
    },
  },
  db::{
    query::device::{INVALID_FINGERPRINT, POST_QUANTUM_KEY_CONFLICT},
    tests::logged::Logged,
  },
};

/// What the refusal of a request signed with another post-quantum
/// key than the credential's says.
const ANOTHER_KEY: &str =
  cicada_client::SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY;

fn pair() -> EncodedKeyPair {
  EncodedKeyPair::generate(PkiKind::Signature).unwrap()
}

fn fingerprint(keys: &EncodedKeyPair) -> String {
  keys
    .hybrid_public_key(PkiKind::Signature)
    .unwrap()
    .post_quantum
    .unwrap()
    .into_inner()
}

/// `<public key>.<fingerprint>`, as Cicada's clients register a key.
fn hybrid(keys: &EncodedKeyPair) -> String {
  keys
    .hybrid_public_key(PkiKind::Signature)
    .unwrap()
    .to_string()
}

fn public(keys: &EncodedKeyPair) -> String {
  keys.public.as_str().to_string()
}

/// A request signed with both keys of `keys`.
fn proved(keys: &EncodedKeyPair) -> SignedBy {
  SignedBy::new(public(keys), Some(fingerprint(keys)))
}

/// A request signed with the Ed25519 key of `keys` alone.
fn classical(keys: &EncodedKeyPair) -> SignedBy {
  SignedBy::ed25519(public(keys))
}

/// A request signed with the Ed25519 key of `keys` and the ML-DSA-65
/// key of `other`: whoever holds the Ed25519 key alone.
fn forged(keys: &EncodedKeyPair, other: &EncodedKeyPair) -> SignedBy {
  SignedBy::new(public(keys), Some(fingerprint(other)))
}

/// Runs `run` under the `signed_request_post_quantum_signatures` of
/// `policy`.
async fn under<T>(
  policy: PostQuantumSignatures,
  run: impl Future<Output = T>,
) -> T {
  TEST_POLICY.scope(policy, run).await
}

/// The credential of `kind` (`X-API-TYPE`) a request signed with
/// `signed_by` authenticates as, as the auth server's middleware
/// asks Core.
async fn authenticate(
  kind: &'static str,
  signed_by: SignedBy,
) -> mogh_error::Result<Authenticated> {
  let mut headers = HeaderMap::new();
  headers.insert("x-api-type", HeaderValue::from_static(kind));
  get_client_from_auth(
    RequestAuthentication::PublicKey(signed_by),
    TEST_IP,
    true,
    &headers,
  )
  .await
}

/// Refused by the post-quantum check: 401, uncounted (the Ed25519
/// signature verified), saying `says`.
#[track_caller]
fn refused<T>(result: mogh_error::Result<T>, says: &str) {
  let Err(e) = result else {
    panic!("must be refused: {says}");
  };
  let message = format!("{:#}", e.error);
  assert_eq!(e.status, StatusCode::UNAUTHORIZED, "{message}");
  assert!(e.is_uncounted(), "{message}");
  assert!(message.contains(says), "{says}: {message}");
}

/// Refused with `status`, saying `says`.
#[track_caller]
fn failed<T>(
  result: mogh_error::Result<T>,
  status: StatusCode,
  says: &str,
) {
  let Err(e) = result else {
    panic!("must be refused ({status}): {says}");
  };
  let message = format!("{:#}", e.error);
  assert_eq!(e.status, status, "{message}");
  assert!(message.contains(says), "{says}: {message}");
}

async fn stored_signing_key(keys: &EncodedKeyPair) -> Option<String> {
  query::signing_key::find_signing_key(keys.public.as_str())
    .await
    .unwrap()
    .expect("the signing key")
    .post_quantum
}

async fn device_of(id: &DeviceId) -> DeviceRecord {
  query::device::find_device(id).await.unwrap().unwrap()
}

/// The fingerprint the device keeps for `keys`' public key.
async fn stored_device_key(
  id: &DeviceId,
  keys: &EncodedKeyPair,
) -> Option<String> {
  device_of(id)
    .await
    .public_keys
    .into_iter()
    .find(|key| key.public_key == keys.public.as_str())
    .expect("a key of the device")
    .post_quantum
}

async fn stored_onboarding_key(
  keys: &EncodedKeyPair,
) -> Option<String> {
  query::onboarding_key::find_onboarding_key_with_public_key(public(
    keys,
  ))
  .await
  .unwrap()
  .expect("the onboarding key")
  .post_quantum
}

async fn stored_recovery_key(keys: &EncodedKeyPair) -> String {
  query::recovery_key::find_recovery_key_with_public_key(public(keys))
    .await
    .unwrap()
    .expect("the recovery key")
    .post_quantum
}

async fn create_signing_key(
  app: &Router,
  jwt: &str,
  name: &str,
  public_key: Option<&str>,
) -> (StatusCode, serde_json::Value) {
  let mut params = serde_json::json!({ "name": name });
  if let Some(public_key) = public_key {
    params["public_key"] = public_key.into();
  }
  send(app, session_request(jwt, "CreateSigningKey", params)).await
}

fn update_device(
  id: &DeviceId,
  public_keys: Vec<String>,
) -> UpdateDevice {
  UpdateDevice {
    id: id.clone(),
    name: None,
    public_keys: Some(public_keys),
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  }
}

fn enable_device(id: &DeviceId, enabled: bool) -> UpdateDevice {
  UpdateDevice {
    public_keys: None,
    enabled: Some(enabled),
    ..update_device(id, Vec::new())
  }
}

fn create_device(
  name: &str,
  public_keys: Vec<String>,
) -> CreateDevice {
  CreateDevice {
    name: String::from(name),
    enabled: true,
    public_keys,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  }
}

fn onboarding_key(
  name: &str,
  private_key: Option<&str>,
) -> CreateOnboardingKey {
  CreateOnboardingKey {
    name: String::from(name),
    private_key: private_key.map(String::from),
    enabled: true,
    expires: 0,
    device_key_max_age_secs: 0,
    groups: None,
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  }
}

fn update_onboarding_key(
  id: &cicada_client::entities::onboarding_key::OnboardingKeyId,
) -> UpdateOnboardingKey {
  UpdateOnboardingKey {
    id: id.clone(),
    name: None,
    public_key: None,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  }
}

/// The table holding the credentials of `kind`, by public key.
fn table(kind: ClientType) -> &'static str {
  match kind {
    ClientType::User => "signing_keys",
    ClientType::Device => "device_public_keys",
    ClientType::OnboardingKey => "onboarding_keys",
    ClientType::RecoveryKey => "recovery_keys",
    ClientType::System => unreachable!("no credential"),
  }
}

/// The `X-API-TYPE` of `kind`.
fn api_type(kind: ClientType) -> &'static str {
  match kind {
    ClientType::User => "User",
    ClientType::Device => "Device",
    ClientType::OnboardingKey => "OnboardingKey",
    ClientType::RecoveryKey => "RecoveryKey",
    ClientType::System => unreachable!("no credential"),
  }
}

/// The fingerprint the credential of `kind` with `keys`' public key
/// keeps, as its table holds it.
async fn stored(
  kind: ClientType,
  keys: &EncodedKeyPair,
) -> Option<String> {
  sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
    "SELECT post_quantum FROM {} WHERE public_key = $1",
    table(kind)
  )))
  .bind(public(keys))
  .fetch_one(crate::db::pool())
  .await
  .unwrap()
}

/// Enrolls the credential of `kind` that has the public key of
/// `keys`. Gets its fingerprint, and TRUE if the enrollment set it.
async fn pin(
  kind: ClientType,
  keys: &EncodedKeyPair,
  fingerprint: &str,
) -> Option<(String, bool)> {
  query::signing_key::enroll_post_quantum(
    kind,
    &public(keys),
    fingerprint,
  )
  .await
  .unwrap()
  .map(|enrollment| (enrollment.post_quantum, enrollment.new))
}

/// A credential of each kind that a request can enroll: a signing
/// key of a user, a key of a device, and an onboarding key. Each one
/// is not enrolled, and has its keys. A recovery key is not one of
/// them, because Core makes each recovery key with its fingerprint.
struct Unenrolled {
  user: crate::db::records::UserRecord,
  device: DeviceId,
  onboarding: OnboardingKeyId,
  keys: [(ClientType, EncodedKeyPair); 3],
}

impl Unenrolled {
  /// Names (of the user, the device and the keys) start with
  /// `pq-{label}`.
  async fn create(label: &str) -> Unenrolled {
    let keys = [
      ClientType::User,
      ClientType::Device,
      ClientType::OnboardingKey,
    ]
    .map(|kind| (kind, pair()));
    let [signing, device_key, onboarding] =
      [0, 1, 2].map(|kind| public(&keys[kind].1));
    let user = create_user(&format!("pq-{label}-user"), false).await;
    query::signing_key::create_signing_key(
      query::signing_key::CreateSigningKeyQuery {
        user: user.id.clone(),
        name: format!("pq-{label}"),
        public_key: signing,
        post_quantum: None,
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap();
    let device = query::device::create_device(create_device(
      &format!("pq-{label}-device"),
      vec![device_key],
    ))
    .await
    .unwrap()
    .id;
    let onboarding = query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: format!("pq-{label}-onboarding"),
        public_key: Some(onboarding),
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
    .unwrap()
    .id;
    Unenrolled {
      user,
      device,
      onboarding,
      keys,
    }
  }

  /// The stored credentials, as their enrollment names them.
  async fn records(&self) -> Records {
    let [(_, signing), _, (_, onboarding)] = &self.keys;
    Records {
      signing_key: query::signing_key::find_signing_key(
        signing.public.as_str(),
      )
      .await
      .unwrap()
      .expect("the signing key"),
      username: self.user.username.clone(),
      device: device_of(&self.device).await,
      onboarding_key:
        query::onboarding_key::find_onboarding_key_with_public_key(
          public(onboarding),
        )
        .await
        .unwrap()
        .expect("the onboarding key"),
    }
  }

  /// Deletes what is left of the credentials, and their owners.
  async fn delete(self) {
    query::user::delete_user(self.user.id).await.unwrap();
    query::device::delete_device(self.device.0).await.unwrap();
    sqlx::query("DELETE FROM onboarding_keys WHERE id = $1")
      .bind(crate::db::sql::id_uuid(&self.onboarding).unwrap())
      .execute(crate::db::pool())
      .await
      .unwrap();
  }
}

/// What the audit record of an enrollment names: the actor (kind,
/// id, name), and the target (kind, id, name).
type Named = (
  (ClientType, String, String),
  (LogTargetKind, String, String),
);

/// The credentials of an [Unenrolled], as stored.
struct Records {
  signing_key: SigningKeyRecord,
  username: String,
  device: DeviceRecord,
  onboarding_key: OnboardingKeyRecord,
}

impl Records {
  /// The credential of `kind`, for its enrollment.
  fn enrolled(&self, kind: ClientType) -> Enrolled<'_> {
    match kind {
      ClientType::User => {
        Enrolled::SigningKey(&self.signing_key, &self.username)
      }
      ClientType::Device => Enrolled::Device(&self.device),
      ClientType::OnboardingKey => {
        Enrolled::OnboardingKey(&self.onboarding_key)
      }
      ClientType::RecoveryKey | ClientType::System => {
        unreachable!("no request enrolls it")
      }
    }
  }

  /// What the audit record of the enrollment of the credential of
  /// `kind` names.
  fn named(&self, kind: ClientType) -> Named {
    match kind {
      ClientType::User => (
        (
          ClientType::User,
          self.signing_key.user.0.clone(),
          self.username.clone(),
        ),
        (
          LogTargetKind::SigningKey,
          self.signing_key.id.0.clone(),
          self.signing_key.name.clone(),
        ),
      ),
      ClientType::Device => {
        let device =
          (self.device.id.0.clone(), self.device.name.clone());
        (
          (ClientType::Device, device.0.clone(), device.1.clone()),
          (LogTargetKind::Device, device.0, device.1),
        )
      }
      ClientType::OnboardingKey => {
        let key = (
          self.onboarding_key.id.0.clone(),
          self.onboarding_key.name.clone(),
        );
        (
          (ClientType::OnboardingKey, key.0.clone(), key.1.clone()),
          (LogTargetKind::OnboardingKey, key.0, key.1),
        )
      }
      ClientType::RecoveryKey | ClientType::System => {
        unreachable!("no request enrolls it")
      }
    }
  }
}

/// The audit records of the enrollments of the credential with the
/// id `target`, when `count` of them are written (a spawned task
/// writes each one).
async fn enrollment_records(
  target: &str,
  count: usize,
) -> Vec<LogRecord> {
  let target = uuid::Uuid::from_u128(
    cicada_client::entities::typeid::decode_any(target).unwrap(),
  );
  for _ in 0..250 {
    let records = query::log::list_logs(
      LogFilters {
        methods: vec![String::from(ENROLL_METHOD)],
        targets: vec![target],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    if records.len() >= count {
      return records;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for {count} enrollment record(s)");
}

/// The audit records of the enrollments of the credential with the
/// id `target`, after the tasks that write them had the time to.
async fn settled_enrollment_records(target: &str) -> Vec<LogRecord> {
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  enrollment_records(target, 0).await
}

/// Asserts that `records` is the one record of an enrollment that
/// `named` gives ([Records::named]), from `ip`.
#[track_caller]
fn assert_enrollment_record(
  records: &[LogRecord],
  named: &Named,
  ip: IpAddr,
) {
  let ((actor_kind, actor_id, actor_name), (kind, id, name)) = named;
  assert_eq!(records.len(), 1, "{records:?}");
  let record = &records[0];
  assert_eq!(record.operation, LogOperation::Update, "{record:?}");
  assert_eq!(record.method, ENROLL_METHOD, "{record:?}");
  assert_eq!(
    (&record.actor.kind, &record.actor.id, &record.actor.name),
    (actor_kind, actor_id, actor_name),
    "{record:?}"
  );
  let target = record.target.as_ref().expect("a target");
  assert_eq!(
    (&target.kind, target.id.as_ref(), target.name.as_ref()),
    (kind, Some(id), Some(name)),
    "{record:?}"
  );
  assert_eq!(record.ip, ip.to_string(), "{record:?}");
  assert_eq!(record.error, None, "{record:?}");
}

pub(in crate::db::tests) async fn post_quantum_suite() {
  signing_keys().await;
  device_keys().await;
  onboarding_keys().await;
  recovery_keys().await;
  signing_key_state().await;
  refused_requests_enroll_nothing().await;
  concurrent_enrollments().await;
  enrollment_audit_records().await;
  default_signing_key_path().await;
  startup_log().await;
  device_flow().await;
}

/// At startup, the log gets a line for the stored public keys that
/// have no post-quantum key. It is a warning if Core rejects these
/// keys, and an info line if their first request enrolls them. There
/// is no line if Core accepts an Ed25519 signature without a
/// post-quantum key.
async fn startup_log() {
  let logged = Logged::start();
  let lines = async |policy| {
    under(policy, post_quantum::log_keys_without_post_quantum())
      .await;
    logged.take()
  };
  // Other suites leave such keys behind.
  let counts = async || -> Vec<(String, i64)> {
    query::signing_key::public_keys_without_post_quantum()
      .await
      .unwrap()
      .into_iter()
      .map(|(kind, count, _)| (kind, count))
      .collect()
  };
  let before = counts().await;

  let fixture = Unenrolled::create("startup").await;
  let [(_, signing), (_, device), (_, onboarding)] = &fixture.keys;
  // Their names come first in the lines.
  for (sql, keys) in [
    (
      "UPDATE users SET username = '0-user' FROM signing_keys k
       WHERE k.user_id = users.id AND k.public_key = $1",
      signing,
    ),
    (
      "UPDATE devices SET name = '0-device' FROM device_public_keys k
       WHERE k.device_id = devices.id AND k.public_key = $1",
      device,
    ),
    (
      "UPDATE onboarding_keys SET name = '0-onboarding'
       WHERE public_key = $1",
      onboarding,
    ),
  ] {
    set(sql, keys).await;
  }
  // One line for each kind, except recovery keys.
  let expected = [
    ("Device", "0-device"),
    ("OnboardingKey", "0-onboarding"),
    ("SigningKey", "0-user: pq-startup"),
  ]
  .map(|(kind, name)| {
    let before = before
      .iter()
      .find(|(counted, _)| counted == kind)
      .map_or(0, |(_, count)| *count);
    (format!("{} stored {kind} public key(s)", before + 1), name)
  });
  for (policy, level, says) in [
    (
      PostQuantumSignatures::Enrolled,
      "INFO",
      "have no post-quantum key yet",
    ),
    (Required, "WARN", "can not authenticate"),
  ] {
    let lines = lines(policy).await;
    assert_eq!(lines.len(), expected.len(), "{lines:?}");
    for (line, (keys, name)) in lines.iter().zip(&expected) {
      assert!(
        line.starts_with(&format!("{level} {keys}"))
          && line.contains(says)
          && line.contains(&format!("| [\"{name}\"")),
        "{keys} {name}: {line}"
      );
    }
  }
  assert_eq!(lines(Optional).await, Vec::<String>::new());

  // Not the keys which can't authenticate for another reason, nor
  // one which is enrolled.
  set(
    "UPDATE devices SET enabled = FALSE FROM device_public_keys k
     WHERE k.device_id = devices.id AND k.public_key = $1",
    device,
  )
  .await;
  set(
    "UPDATE onboarding_keys SET expires_at = now() WHERE public_key = $1",
    onboarding,
  )
  .await;
  pin(ClientType::User, signing, &fingerprint(signing)).await;
  assert_eq!(counts().await, before);
  drop(logged);
  fixture.delete().await;
}

/// What a request api and the auth management api answer the
/// request `signed` makes (one for each: a signature is taken once).
async fn on_both<'a>(
  app: &Router,
  signed: impl Fn() -> Signed<'a>,
) -> [(StatusCode, serde_json::Value); 2] {
  let read = get_version(app, &signed()).await;
  let manage = send(
    app,
    signed_request(
      &signed(),
      Method::POST,
      "/auth/manage/GetUserId",
      b"{}",
    ),
  )
  .await;
  [read, manage]
}

/// A signing key's post-quantum key is checked before its state is
/// told, as for the other kinds: a request whose signature doesn't
/// count (the Ed25519 key alone, or another post-quantum key) is
/// answered the same for a disabled or expired key as for a usable
/// one, on the request apis and the auth management api.
async fn signing_key_state() {
  let app = crate::api::app();
  let user = create_user("pq-state-user", false).await;
  let (keys, plain, other) = (pair(), pair(), pair());
  let private = keys.private.as_str();
  let create = |name: &str, keys: &EncodedKeyPair, enrolled: bool| {
    query::signing_key::create_signing_key(
      query::signing_key::CreateSigningKeyQuery {
        user: user.id.clone(),
        name: String::from(name),
        public_key: public(keys),
        post_quantum: enrolled.then(|| fingerprint(keys)),
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
  };
  let enable = |key: &SigningKeyRecord, enabled: bool| {
    query::signing_key::update_signing_key(UpdateSigningKey {
      id: key.id.clone(),
      name: None,
      enabled: Some(enabled),
      cidr_whitelist: None,
    })
  };
  let key = create("pq-state", &keys, true).await.unwrap();
  // The requests whose signature doesn't count: signed with the
  // Ed25519 key alone, and with another post-quantum key.
  let alone = || Signed::user(private).ed25519();
  let another = || Signed {
    post_quantum_of: Some(other.private.as_str()),
    ..Signed::user(private)
  };
  let own = || Signed::user(private);
  let uncounted = async || {
    [on_both(&app, alone).await, on_both(&app, another).await]
      .concat()
  };
  let usable = uncounted().await;
  for (n, (status, body)) in usable.iter().enumerate() {
    assert_eq!(*status, StatusCode::UNAUTHORIZED, "{body}");
    let says = if n < 2 {
      POST_QUANTUM_SIGNATURE_REQUIRED
    } else {
      ANOTHER_KEY
    };
    assert!(body.to_string().contains(says), "{n}: {body}");
  }
  // Signed with both of its keys, a request learns the state.
  let state = async |what: &str| {
    for (status, body) in on_both(&app, own).await {
      assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {body}");
      assert!(
        body.to_string().contains("Invalid client credentials"),
        "{what}: {body}"
      );
    }
  };

  enable(&key, false).await.unwrap();
  assert_eq!(uncounted().await, usable, "disabled");
  state("disabled").await;
  enable(&key, true).await.unwrap();
  set(
    "UPDATE signing_keys SET expires_at = now() - interval '1 minute'
     WHERE public_key = $1",
    &keys,
  )
  .await;
  assert_eq!(uncounted().await, usable, "expired");
  state("expired").await;
  set(
    "UPDATE signing_keys SET expires_at = NULL WHERE public_key = $1",
    &keys,
  )
  .await;
  for (status, body) in on_both(&app, own).await {
    assert_eq!(status, StatusCode::OK, "{body}");
  }

  // A disabled key which is not enrolled, where only enrolled keys
  // are taken: answered as a usable one is.
  let plain_key =
    create("pq-state-plain", &plain, false).await.unwrap();
  enable(&plain_key, false).await.unwrap();
  let plain_private = plain.private.as_str();
  for (signed, says) in [
    (Signed::user(plain_private), POST_QUANTUM_KEY_NOT_REGISTERED),
    (
      Signed::user(plain_private).ed25519(),
      POST_QUANTUM_SIGNATURE_REQUIRED,
    ),
  ] {
    let (status, body) =
      under(Required, get_version(&app, &signed)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.to_string().contains(says), "{body}");
  }
  assert_eq!(stored_signing_key(&plain).await, None);
  query::user::delete_user(user.id.clone()).await.unwrap();
}

/// A request signed with both keys of `private_key` to each surface
/// a signing key signs for (a request api, `/user` and the auth
/// management api), from `ip` or an address of its own: what each
/// answers.
async fn on_every_surface(
  app: &Router,
  private_key: &str,
  ip: Option<IpAddr>,
) -> [(&'static str, StatusCode, serde_json::Value); 3] {
  let signed = || Signed {
    ip,
    ..Signed::user(private_key)
  };
  let read = get_version(app, &signed()).await;
  let user =
    send(app, signed_request(&signed(), Method::GET, "/user", b""))
      .await;
  let manage = send(
    app,
    signed_request(
      &signed(),
      Method::POST,
      "/auth/manage/GetUserId",
      b"{}",
    ),
  )
  .await;
  [
    ("/read", read.0, read.1),
    ("/user", user.0, user.1),
    ("/auth/manage", manage.0, manage.1),
  ]
}

/// Runs `sql` on the row with `keys`' public key (`$1`).
async fn set(sql: &'static str, keys: &EncodedKeyPair) {
  sqlx::query(sql)
    .bind(public(keys))
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// A request refused for the state of its key or of the key's owner
/// (disabled, expired, outside a whitelist, a workload user) enrolls
/// nothing, on any route, and neither does a disabled user's request
/// to `/user`, which is answered: whoever holds the Ed25519 key alone
/// enrolls no post-quantum key of their own through it.
async fn refused_requests_enroll_nothing() {
  let app = crate::api::app();

  // ==== a user's signing key ====

  let user = create_user("pq-refused-user", false).await;
  let keys = pair();
  let private = keys.private.as_str();
  let signing_key = |user: &UserId, keys: &EncodedKeyPair| {
    query::signing_key::create_signing_key(
      query::signing_key::CreateSigningKeyQuery {
        user: user.clone(),
        name: String::from("pq-refused"),
        public_key: public(keys),
        post_quantum: None,
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
  };
  let key = signing_key(&user.id, &keys).await.unwrap();
  let update_user =
    |enabled: Option<bool>, cidr_whitelist: Option<Vec<String>>| {
      query::user::update_user(UpdateUser {
        id: user.id.clone(),
        username: None,
        enabled,
        groups: None,
        admin: None,
        cidr_whitelist,
      })
    };
  let enable_key = |enabled: bool| {
    query::signing_key::update_signing_key(UpdateSigningKey {
      id: key.id.clone(),
      name: None,
      enabled: Some(enabled),
      cidr_whitelist: None,
    })
  };
  // Every surface answers `status`, and the key is left as it was.
  let refused_everywhere =
    async |private_key: &str, status: StatusCode, what: &str| {
      for (surface, answered, body) in
        on_every_surface(&app, private_key, None).await
      {
        assert_eq!(answered, status, "{what}, {surface}: {body}");
      }
    };

  // The user disabled: `/user` answers all the same, the others
  // refuse.
  update_user(Some(false), None).await.unwrap();
  for (surface, status, body) in
    on_every_surface(&app, private, None).await
  {
    let expected = match surface {
      "/user" => StatusCode::OK,
      _ => StatusCode::FORBIDDEN,
    };
    assert_eq!(status, expected, "disabled user, {surface}: {body}");
    if surface == "/user" {
      assert_eq!(body["username"], "pq-refused-user");
      assert_eq!(body["enabled"], false);
    }
  }
  assert_eq!(stored_signing_key(&keys).await, None);
  update_user(Some(true), None).await.unwrap();

  // The key disabled, then expired.
  enable_key(false).await.unwrap();
  refused_everywhere(
    private,
    StatusCode::UNAUTHORIZED,
    "disabled key",
  )
  .await;
  assert_eq!(stored_signing_key(&keys).await, None);
  enable_key(true).await.unwrap();
  set(
    "UPDATE signing_keys SET expires_at = now() - interval '1 minute'
     WHERE public_key = $1",
    &keys,
  )
  .await;
  refused_everywhere(
    private,
    StatusCode::UNAUTHORIZED,
    "expired key",
  )
  .await;
  assert_eq!(stored_signing_key(&keys).await, None);
  set(
    "UPDATE signing_keys SET expires_at = NULL WHERE public_key = $1",
    &keys,
  )
  .await;

  // Outside the user's own whitelist.
  update_user(None, Some(vec![String::from("10.77.200.0/24")]))
    .await
    .unwrap();
  refused_everywhere(
    private,
    StatusCode::FORBIDDEN,
    "user whitelist",
  )
  .await;
  assert_eq!(stored_signing_key(&keys).await, None);
  update_user(None, Some(Vec::new())).await.unwrap();

  // A workload user's key (they hold none: the api stores none for
  // them).
  let (workload, _) = crate::db::tests::orphan_workload_user(
    "pqauthIssuer0001",
    "pqauthRule000001",
    "PqAuth",
    &[],
    "repo:pq-auth",
  )
  .await;
  let workload_keys = pair();
  signing_key(&workload.id, &workload_keys).await.unwrap();
  refused_everywhere(
    workload_keys.private.as_str(),
    StatusCode::UNAUTHORIZED,
    "workload user",
  )
  .await;
  assert_eq!(stored_signing_key(&workload_keys).await, None);
  query::user::delete_user(workload.id.clone()).await.unwrap();

  // Nothing refuses it any more: its request enrolls it, the one to
  // `/user` too.
  let (status, body) = send(
    &app,
    signed_request(&Signed::user(private), Method::GET, "/user", b""),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    stored_signing_key(&keys).await,
    Some(fingerprint(&keys))
  );
  query::user::delete_user(user.id.clone()).await.unwrap();

  // ==== a device's key ====

  let (device_key, onboarding) = (pair(), pair());
  let device = query::device::create_device(CreateDevice {
    key_max_age_secs: 3600,
    ..create_device("pq-refused-device", vec![public(&device_key)])
  })
  .await
  .unwrap();
  let id = &device.id;
  let whitelist = |cidr_whitelist: &[&str]| {
    query::device::update_device(UpdateDevice {
      public_keys: None,
      cidr_whitelist: Some(
        cidr_whitelist.iter().map(|cidr| cidr.to_string()).collect(),
      ),
      ..update_device(id, Vec::new())
    })
  };
  // Not the address the requests come from.
  let elsewhere = ["10.9.0.0/16"];

  // Outside the device's whitelist.
  whitelist(&elsewhere).await.unwrap();
  failed(
    authenticate("Device", proved(&device_key)).await,
    StatusCode::FORBIDDEN,
    DEVICE_ADDRESS_NOT_ALLOWED,
  );
  assert_eq!(stored_device_key(id, &device_key).await, None);
  whitelist(&[]).await.unwrap();
  // The key expired: its hour, counted from the later of its
  // creation and the last change of the max age.
  set(
    "UPDATE device_public_keys
     SET created_at = now() - interval '2 hours' WHERE public_key = $1",
    &device_key,
  )
  .await;
  set(
    "UPDATE devices SET key_max_age_set_at = now() - interval '2 hours'
     WHERE id = (SELECT device_id FROM device_public_keys
                 WHERE public_key = $1)",
    &device_key,
  )
  .await;
  failed(
    authenticate("Device", proved(&device_key)).await,
    StatusCode::FORBIDDEN,
    DEVICE_KEY_EXPIRED,
  );
  assert_eq!(stored_device_key(id, &device_key).await, None);
  set(
    "UPDATE device_public_keys SET created_at = now()
     WHERE public_key = $1",
    &device_key,
  )
  .await;
  authenticate("Device", proved(&device_key)).await.unwrap();
  assert_eq!(
    stored_device_key(id, &device_key).await,
    Some(fingerprint(&device_key))
  );
  query::device::delete_device(id.0.clone()).await.unwrap();

  // ==== an onboarding key ====

  let created = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("pq-refused-onboarding"),
      public_key: Some(public(&onboarding)),
      post_quantum: None,
      enabled: true,
      groups: None,
      expires_at: None,
      cidr_whitelist: elsewhere.map(String::from).to_vec(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .unwrap();
  // Outside its whitelist.
  failed(
    authenticate("OnboardingKey", proved(&onboarding)).await,
    StatusCode::FORBIDDEN,
    "is not in the CIDR whitelist",
  );
  assert_eq!(stored_onboarding_key(&onboarding).await, None);
  query::onboarding_key::update_onboarding_key(UpdateOnboardingKey {
    cidr_whitelist: Some(Vec::new()),
    ..update_onboarding_key(&created.id)
  })
  .await
  .unwrap();
  // Expired.
  set(
    "UPDATE onboarding_keys SET expires_at = now() - interval '1 minute'
     WHERE public_key = $1",
    &onboarding,
  )
  .await;
  failed(
    authenticate("OnboardingKey", proved(&onboarding)).await,
    StatusCode::UNAUTHORIZED,
    "Invalid client credentials",
  );
  assert_eq!(stored_onboarding_key(&onboarding).await, None);
  set(
    "UPDATE onboarding_keys SET expires_at = NULL
     WHERE public_key = $1",
    &onboarding,
  )
  .await;
  authenticate("OnboardingKey", proved(&onboarding))
    .await
    .unwrap();
  assert_eq!(
    stored_onboarding_key(&onboarding).await,
    Some(fingerprint(&onboarding))
  );
  query::onboarding_key::delete_onboarding_key(created.id.0.clone())
    .await
    .unwrap();
}

/// Two first requests of one credential signed with different
/// post-quantum keys: one enrolls it, the other is refused, for
/// every kind of credential a request enrolls.
async fn concurrent_enrollments() {
  let other = pair();

  // ==== the statements: the fingerprint the credential has after ====

  let fixture = Unenrolled::create("pin").await;
  let (first, second) = (fingerprint(&pair()), fingerprint(&pair()));
  for (kind, keys) in &fixture.keys {
    let kind = *kind;
    assert_eq!(stored(kind, keys).await, None, "{kind}");
    // The first one enrolls, the second finds the first kept.
    for (fingerprint, new) in
      [(&first, true), (&second, false), (&first, false)]
    {
      assert_eq!(
        pin(kind, keys, fingerprint).await,
        Some((first.clone(), new)),
        "{kind}"
      );
    }
    assert_eq!(
      stored(kind, keys).await.as_ref(),
      Some(&first),
      "{kind}"
    );
    // No credential of the kind has the public key.
    assert_eq!(pin(kind, &other, &first).await, None, "{kind}");
  }
  fixture.delete().await;

  // ==== an enrollment after another request's ====

  let fixture = Unenrolled::create("stale").await;
  let records = fixture.records().await;
  let logged = Logged::start();
  for (kind, keys) in &fixture.keys {
    let kind = *kind;
    let enrolled = || records.enrolled(kind);
    let named = records.named(kind);
    let (_, (_, target, _)) = &named;
    // Requests which all found the credential not enrolled: the
    // check passes each of them.
    let not_enrolled = |signed_by: SignedBy| {
      post_quantum::check(kind, "owner", None, &signed_by, TEST_IP)
        .unwrap()
    };
    let own = not_enrolled(proved(keys));
    let theirs = not_enrolled(forged(keys, &other));
    let again = not_enrolled(proved(keys));
    let late = not_enrolled(proved(keys));
    assert_eq!(
      own.enroll(enrolled()).await.unwrap(),
      Some(fingerprint(keys)),
      "{kind}"
    );
    // Logged, with the address it was enrolled from.
    let lines = logged.take();
    assert!(
      lines.len() == 1
        && lines[0].starts_with("INFO The ")
        && lines[0].contains(&format!(
          "enrolled with post-quantum key {} public_key=\"{}\" \
          owner=\"owner\" ip={TEST_IP}",
          fingerprint(keys),
          public(keys)
        )),
      "{kind}: {lines:?}"
    );
    // And an audit record, of the credential and its owner.
    assert_enrollment_record(
      &enrollment_records(target, 1).await,
      &named,
      TEST_IP,
    );
    // Enrolled with another key by now: refused, as from its next
    // request on, and logged like that.
    refused(theirs.enroll(enrolled()).await, ANOTHER_KEY);
    let lines = logged.take();
    assert!(
      lines.len() == 1
        && lines[0].starts_with("WARN Request of an enrolled")
        && lines[0].contains("with another post-quantum key"),
      "{kind}: {lines:?}"
    );
    // Signed with the key it is enrolled with: taken, and not
    // logged or recorded as another enrollment.
    assert_eq!(
      again.enroll(enrolled()).await.unwrap(),
      Some(fingerprint(keys)),
      "{kind}"
    );
    assert_eq!(logged.take(), Vec::<String>::new(), "{kind}");
    assert_enrollment_record(
      &settled_enrollment_records(target).await,
      &named,
      TEST_IP,
    );
    assert_eq!(
      stored(kind, keys).await,
      Some(fingerprint(keys)),
      "{kind}"
    );
    // The credential deleted since it was found: refused as one
    // Core doesn't know.
    sqlx::query(sqlx::AssertSqlSafe(format!(
      "DELETE FROM {} WHERE public_key = $1",
      table(kind)
    )))
    .bind(public(keys))
    .execute(crate::db::pool())
    .await
    .unwrap();
    failed(
      late.enroll(enrolled()).await,
      StatusCode::UNAUTHORIZED,
      "Invalid client credentials",
    );
  }
  drop(logged);
  fixture.delete().await;

  // ==== two first requests arriving together ====

  // The credential's row is held while both requests authenticate:
  // each finds it not enrolled, and waits at its enrollment.
  let fixture = Unenrolled::create("race").await;
  let records = fixture.records().await;
  for (kind, keys) in &fixture.keys {
    let kind = *kind;
    let mut holder = crate::db::pool().begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
      "SELECT FROM {} WHERE public_key = $1 FOR UPDATE",
      table(kind)
    )))
    .bind(public(keys))
    .execute(&mut *holder)
    .await
    .unwrap();
    let holder_pid = backend_pid(&mut holder).await;
    let first =
      tokio::spawn(authenticate(api_type(kind), proved(keys)));
    assert_all_blocked(
      &[first.abort_handle()],
      &[holder_pid],
      "the first enrollment",
    )
    .await;
    let second = tokio::spawn(authenticate(
      api_type(kind),
      forged(keys, &other),
    ));
    assert_all_blocked(
      &[first.abort_handle(), second.abort_handle()],
      &[holder_pid],
      "both enrollments",
    )
    .await;
    holder.commit().await.unwrap();
    if let Err(e) = first.await.unwrap() {
      panic!("{kind}: the first request: {:#}", e.error);
    }
    refused(second.await.unwrap(), ANOTHER_KEY);
    assert_eq!(
      stored(kind, keys).await,
      Some(fingerprint(keys)),
      "{kind}"
    );
    // One audit record, of the request that enrolled it.
    let named = records.named(kind);
    let (_, (_, target, _)) = &named;
    enrollment_records(target, 1).await;
    assert_enrollment_record(
      &settled_enrollment_records(target).await,
      &named,
      TEST_IP,
    );
  }

  // ==== over http, with real signatures ====

  // A signing key's first two requests, the second one to the auth
  // management api.
  let app = crate::api::app();
  let keys = pair();
  query::signing_key::create_signing_key(
    query::signing_key::CreateSigningKeyQuery {
      user: fixture.user.id.clone(),
      name: String::from("pq-race-http"),
      public_key: public(&keys),
      post_quantum: None,
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let request = |signed: &Signed<'_>, path: &str, body: &[u8]| {
    let request = signed_request(signed, Method::POST, path, body);
    let app = app.clone();
    tokio::spawn(async move { send(&app, request).await })
  };
  let mut holder = crate::db::pool().begin().await.unwrap();
  sqlx::query(
    "SELECT FROM signing_keys WHERE public_key = $1 FOR UPDATE",
  )
  .bind(public(&keys))
  .execute(&mut *holder)
  .await
  .unwrap();
  let holder_pid = backend_pid(&mut holder).await;
  let private = keys.private.as_str();
  let first = request(
    &Signed::user(private),
    "/read/GetVersion",
    br#"{"type":"GetVersion","params":{}}"#,
  );
  assert_all_blocked(
    &[first.abort_handle()],
    &[holder_pid],
    "the first request's enrollment",
  )
  .await;
  let second = request(
    &Signed {
      post_quantum_of: Some(other.private.as_str()),
      ..Signed::user(private)
    },
    "/auth/manage/GetUserId",
    b"{}",
  );
  assert_all_blocked(
    &[first.abort_handle(), second.abort_handle()],
    &[holder_pid],
    "both requests' enrollments",
  )
  .await;
  holder.commit().await.unwrap();
  let (status, body) = first.await.unwrap();
  assert_eq!(status, StatusCode::OK, "{body}");
  let (status, body) = second.await.unwrap();
  assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
  assert!(body.to_string().contains(ANOTHER_KEY), "{body}");
  assert_eq!(
    stored_signing_key(&keys).await,
    Some(fingerprint(&keys))
  );
  fixture.delete().await;
}

/// The request that enrolls a credential writes an audit record,
/// beside the log line: an `Update` of the credential
/// ([ENROLL_METHOD]) by the owner of the credential, from the address
/// of the request. A request after the enrollment writes no record.
/// The same is true for a signing key that the auth management API
/// enrolls.
async fn enrollment_audit_records() {
  let app = crate::api::app();
  let fixture = Unenrolled::create("records").await;
  let records = fixture.records().await;
  for (kind, keys) in &fixture.keys {
    let kind = *kind;
    let named = records.named(kind);
    let (_, (_, target, _)) = &named;
    let none = settled_enrollment_records(target).await;
    assert!(none.is_empty(), "{kind}: {none:?}");
    // The first request enrolls the credential.
    authenticate(api_type(kind), proved(keys)).await.unwrap();
    assert_eq!(stored(kind, keys).await, Some(fingerprint(keys)));
    assert_enrollment_record(
      &enrollment_records(target, 1).await,
      &named,
      TEST_IP,
    );
    // The next one finds it enrolled.
    authenticate(api_type(kind), proved(keys)).await.unwrap();
    assert_enrollment_record(
      &settled_enrollment_records(target).await,
      &named,
      TEST_IP,
    );
  }

  // A signing key that the auth management api enrolls, from the
  // address of its request.
  let keys = pair();
  let key = query::signing_key::create_signing_key(
    query::signing_key::CreateSigningKeyQuery {
      user: fixture.user.id.clone(),
      name: String::from("pq-records-manage"),
      public_key: public(&keys),
      post_quantum: None,
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let ip = IpAddr::V4(Ipv4Addr::new(10, 77, 250, 1));
  let manage = || {
    send(
      &app,
      signed_request(
        &Signed {
          ip: Some(ip),
          ..Signed::user(keys.private.as_str())
        },
        Method::POST,
        "/auth/manage/GetUserId",
        b"{}",
      ),
    )
  };
  let named = (
    (
      ClientType::User,
      fixture.user.id.0.clone(),
      fixture.user.username.clone(),
    ),
    (
      LogTargetKind::SigningKey,
      key.id.0.clone(),
      key.name.clone(),
    ),
  );
  // The first request enrolls the key, the next one finds it
  // enrolled.
  for first in [true, false] {
    let (status, body) = manage().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let written = if first {
      enrollment_records(&key.id.0, 1).await
    } else {
      settled_enrollment_records(&key.id.0).await
    };
    assert_enrollment_record(&written, &named, ip);
  }
  assert_eq!(
    stored_signing_key(&keys).await,
    Some(fingerprint(&keys))
  );
  fixture.delete().await;
}

/// Core authenticates signing keys, and enrolls them with one
/// function, which writes the log line and the audit record
/// ([enrollment_audit_records]). Core rejects the default signing
/// key path of the auth server (500). The two functions of the path
/// write an error to the log, and the key does not change. A
/// subsequent request enrolls the key with the function of Core.
async fn default_signing_key_path() {
  let fixture = Unenrolled::create("default-path").await;
  let records = fixture.records().await;
  let [(_, keys), _, _] = &fixture.keys;
  let target = &records.signing_key.id.0;
  let logged = Logged::start();
  failed(
    CicadaAuthImpl.get_signing_key(proved(keys)).await,
    StatusCode::INTERNAL_SERVER_ERROR,
    SIGNING_KEY_PATH_NOT_IN_USE,
  );
  failed(
    CicadaAuthImpl
      .pin_signing_key_post_quantum(public(keys), fingerprint(keys))
      .await,
    StatusCode::INTERNAL_SERVER_ERROR,
    SIGNING_KEY_PATH_NOT_IN_USE,
  );
  let lines = logged.take();
  drop(logged);
  assert_eq!(lines.len(), 2, "{lines:?}");
  assert!(
    lines.iter().all(|line| line.starts_with("ERROR ")),
    "{lines:?}"
  );
  assert_eq!(stored_signing_key(keys).await, None);
  assert!(settled_enrollment_records(target).await.is_empty());
  // The request apis enroll the key, with its audit record.
  authenticate(api_type(ClientType::User), proved(keys))
    .await
    .unwrap();
  assert_eq!(stored_signing_key(keys).await, Some(fingerprint(keys)));
  assert_enrollment_record(
    &enrollment_records(target, 1).await,
    &records.named(ClientType::User),
    TEST_IP,
  );
  fixture.delete().await;
}

/// Users' signing keys, over Core's router with real signatures (the
/// request apis and the auth management api).
async fn signing_keys() {
  let app = crate::api::app();
  let owner = create_user("pq-sigkey-owner", false).await;
  let jwt = jwt_of(&owner);

  // ==== registered with its fingerprint: enrolled ====

  let registered = pair();
  let private = registered.private.as_str();
  let (status, body) = create_signing_key(
    &app,
    &jwt,
    "pq-registered",
    Some(&hybrid(&registered)),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    stored_signing_key(&registered).await,
    Some(fingerprint(&registered))
  );
  let (status, body) =
    get_version(&app, &Signed::user(private)).await;
  assert_eq!(status, StatusCode::OK, "{body}");
  // The Ed25519 signature alone: refused, saying why.
  let (status, body) =
    get_version(&app, &Signed::user(private).ed25519()).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
  assert!(
    body.to_string().contains(POST_QUANTUM_SIGNATURE_REQUIRED),
    "{body}"
  );
  // Taken where Core takes it.
  let (status, body) = under(
    Optional,
    get_version(&app, &Signed::user(private).ed25519()),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  // Signed with another ML-DSA-65 key: refused, whatever the policy.
  let other = pair();
  for policy in [Optional, PostQuantumSignatures::Enrolled, Required]
  {
    let (status, body) = under(
      policy,
      get_version(
        &app,
        &Signed {
          post_quantum_of: Some(other.private.as_str()),
          ..Signed::user(private)
        },
      ),
    )
    .await;
    assert_eq!(
      status,
      StatusCode::UNAUTHORIZED,
      "{policy:?}: {body}"
    );
    assert!(body.to_string().contains(ANOTHER_KEY), "{body}");
  }
  let (status, _) =
    under(Required, get_version(&app, &Signed::user(private))).await;
  assert_eq!(status, StatusCode::OK);
  // The auth management api checks it the same.
  let (status, body) = send(
    &app,
    signed_request(
      &Signed::user(private).ed25519(),
      Method::POST,
      "/auth/manage/GetUserId",
      b"{}",
    ),
  )
  .await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
  let (status, body) = send(
    &app,
    manage_request(private, "GetUserId", serde_json::json!({})),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    stored_signing_key(&registered).await,
    Some(fingerprint(&registered))
  );

  // ==== registered without it: enrolled by its first request ====

  let plain = pair();
  let private = plain.private.as_str();
  let (status, body) = create_signing_key(
    &app,
    &jwt,
    "pq-plain",
    Some(plain.public.as_str()),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(stored_signing_key(&plain).await, None);
  // Not enrolled: the Ed25519 signature alone is taken, and enrolls
  // nothing.
  let (status, _) =
    get_version(&app, &Signed::user(private).ed25519()).await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(stored_signing_key(&plain).await, None);
  // Only enrolled keys taken: refused either way, enrolling nothing.
  for signed in
    [Signed::user(private), Signed::user(private).ed25519()]
  {
    let (status, body) =
      under(Required, get_version(&app, &signed)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
  }
  let (_, body) =
    under(Required, get_version(&app, &Signed::user(private))).await;
  assert!(
    body.to_string().contains(POST_QUANTUM_KEY_NOT_REGISTERED),
    "{body}"
  );
  assert_eq!(stored_signing_key(&plain).await, None);
  // The first request signed with both enrolls it.
  let (status, _) = get_version(&app, &Signed::user(private)).await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(
    stored_signing_key(&plain).await,
    Some(fingerprint(&plain))
  );
  let (status, _) =
    get_version(&app, &Signed::user(private).ed25519()).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  let (status, _) = under(
    Optional,
    get_version(&app, &Signed::user(private).ed25519()),
  )
  .await;
  assert_eq!(status, StatusCode::OK);

  // ==== a refused request enrolls nothing ====

  // Outside the key's whitelist: whoever holds a leaked Ed25519 key
  // there can't enroll a post-quantum key of their own.
  let whitelisted = pair();
  let private = whitelisted.private.as_str();
  let (status, body) = send(
    &app,
    session_request(
      &jwt,
      "CreateSigningKey",
      serde_json::json!({
        "name": "pq-whitelisted",
        "public_key": whitelisted.public.as_str(),
        "cidr_whitelist": ["10.77.0.0/16"],
      }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let outside = IpAddr::V4(Ipv4Addr::new(10, 78, 0, 9));
  let (status, _) = get_version(
    &app,
    &Signed {
      ip: Some(outside),
      post_quantum_of: Some(other.private.as_str()),
      ..Signed::user(private)
    },
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN);
  assert_eq!(stored_signing_key(&whitelisted).await, None);
  // The auth management api too.
  let (status, _) = send(
    &app,
    signed_request(
      &Signed {
        ip: Some(outside),
        ..Signed::user(private)
      },
      Method::POST,
      "/auth/manage/GetUserId",
      b"{}",
    ),
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN);
  assert_eq!(stored_signing_key(&whitelisted).await, None);
  // From inside, through the auth management api: enrolled.
  let (status, body) = send(
    &app,
    manage_request(private, "GetUserId", serde_json::json!({})),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    stored_signing_key(&whitelisted).await,
    Some(fingerprint(&whitelisted))
  );

  // ==== generated keys, and `required` ====

  // Generated by the auth server: enrolled from the start, under
  // every policy (it knows the post-quantum key of the private key
  // it made). Its request signed with the Ed25519 key alone is
  // refused, and one signed with both keys taken.
  for (policy, name) in [
    (Optional, "pq-generated-optional"),
    (PostQuantumSignatures::Enrolled, "pq-generated"),
    (Required, "pq-generated-required"),
  ] {
    let (status, body) =
      under(policy, create_signing_key(&app, &jwt, name, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let private = body["private_key"].as_str().unwrap();
    let generated =
      EncodedKeyPair::from_private_key(PkiKind::Signature, private)
        .unwrap();
    assert_eq!(
      stored_signing_key(&generated).await,
      Some(fingerprint(&generated)),
      "{name}"
    );
    let (status, body) =
      get_version(&app, &Signed::user(private).ed25519()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
    assert!(
      body.to_string().contains(POST_QUANTUM_SIGNATURE_REQUIRED),
      "{name}: {body}"
    );
    let (status, body) =
      get_version(&app, &Signed::user(private)).await;
    assert_eq!(status, StatusCode::OK, "{name}: {body}");
  }
  // A key without its fingerprint is refused, with it registered.
  let late = pair();
  let (status, body) = under(
    Required,
    create_signing_key(
      &app,
      &jwt,
      "pq-late",
      Some(late.public.as_str()),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
  let (status, body) = under(
    Required,
    create_signing_key(&app, &jwt, "pq-late", Some(&hybrid(&late))),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    stored_signing_key(&late).await,
    Some(fingerprint(&late))
  );
  // A malformed fingerprint: 400.
  let (status, body) = create_signing_key(
    &app,
    &jwt,
    "pq-malformed",
    Some(&format!("{}.not-a-fingerprint", pair().public.as_str())),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// Device keys.
async fn device_keys() {
  let (k1, k2, other) = (pair(), pair(), pair());
  let device = query::device::create_device(create_device(
    "pq-device",
    vec![public(&k1), hybrid(&k2)],
  ))
  .await
  .unwrap();
  let id = &device.id;
  // Registered with its fingerprint: enrolled.
  assert_eq!(
    stored_device_key(id, &k2).await,
    Some(fingerprint(&k2))
  );
  assert_eq!(stored_device_key(id, &k1).await, None);

  // ==== an enrolled key ====

  let session = authenticate("Device", proved(&k2)).await.unwrap();
  let session = session.device_key.unwrap();
  assert_eq!(session.public_key, public(&k2));
  assert_eq!(session.post_quantum, Some(fingerprint(&k2)));
  refused(
    authenticate("Device", classical(&k2)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  let taken = under(Optional, authenticate("Device", classical(&k2)))
    .await
    .unwrap();
  assert_eq!(taken.device_key.unwrap().post_quantum, None);
  for policy in [Optional, PostQuantumSignatures::Enrolled, Required]
  {
    refused(
      under(policy, authenticate("Device", forged(&k2, &other)))
        .await,
      ANOTHER_KEY,
    );
  }
  // Refused before anything else is said of the device: disabled,
  // it answers this the same.
  query::device::update_device(enable_device(id, false))
    .await
    .unwrap();
  refused(
    authenticate("Device", classical(&k2)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );

  // ==== a key enrolled by its first request taken ====

  // Disabled: refused, nothing enrolled.
  failed(
    authenticate("Device", proved(&k1)).await,
    StatusCode::FORBIDDEN,
    DEVICE_DISABLED,
  );
  assert_eq!(stored_device_key(id, &k1).await, None);
  query::device::update_device(enable_device(id, true))
    .await
    .unwrap();
  // Not enrolled: the Ed25519 signature alone is taken.
  authenticate("Device", classical(&k1)).await.unwrap();
  // Only enrolled keys taken: refused either way, nothing enrolled.
  refused(
    under(Required, authenticate("Device", proved(&k1))).await,
    POST_QUANTUM_KEY_NOT_REGISTERED,
  );
  refused(
    under(Required, authenticate("Device", classical(&k1))).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  assert_eq!(stored_device_key(id, &k1).await, None);
  let updated_at = device_of(id).await.updated_at;
  authenticate("Device", proved(&k1)).await.unwrap();
  assert_eq!(
    stored_device_key(id, &k1).await,
    Some(fingerprint(&k1))
  );
  // The key list is the same: the device's updated_at stays.
  assert_eq!(device_of(id).await.updated_at, updated_at);
  refused(
    authenticate("Device", classical(&k1)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  // Enrolled with the first one: the next, with another key, is
  // refused.
  refused(
    authenticate("Device", forged(&k1, &other)).await,
    ANOTHER_KEY,
  );

  // ==== writes naming the keys again ====

  // Given without a fingerprint: each keeps its own.
  let updated = query::device::update_device(update_device(
    id,
    vec![public(&k1), public(&k2)],
  ))
  .await
  .unwrap();
  assert!(
    updated
      .public_keys
      .iter()
      .all(|key| key.post_quantum.is_some()),
    "{:?}",
    updated.public_keys
  );
  // Given with another one: 409, nothing changed.
  let with_other = format!("{}.{}", public(&k1), fingerprint(&other));
  failed(
    query::device::update_device(update_device(
      id,
      vec![with_other.clone()],
    ))
    .await,
    StatusCode::CONFLICT,
    POST_QUANTUM_KEY_CONFLICT,
  );
  assert_eq!(device_of(id).await.public_keys.len(), 2);
  failed(
    query::device::add_device_public_key(id, &with_other).await,
    StatusCode::CONFLICT,
    POST_QUANTUM_KEY_CONFLICT,
  );
  assert_eq!(
    stored_device_key(id, &k1).await,
    Some(fingerprint(&k1))
  );
  // The same key twice with two fingerprints: 400.
  failed(
    query::device::update_device(update_device(
      id,
      vec![hybrid(&k1), with_other],
    ))
    .await,
    StatusCode::BAD_REQUEST,
    "two post-quantum fingerprints",
  );
  // A malformed fingerprint: 400, saying so.
  failed(
    query::device::add_device_public_key(
      id,
      &format!("{}.not-a-fingerprint", public(&k1)),
    )
    .await,
    StatusCode::BAD_REQUEST,
    INVALID_FINGERPRINT,
  );
  // Added without one, then given with one: enrolled.
  let k3 = pair();
  query::device::add_device_public_key(id, &public(&k3))
    .await
    .unwrap();
  assert_eq!(stored_device_key(id, &k3).await, None);
  query::device::add_device_public_key(id, &hybrid(&k3))
    .await
    .unwrap();
  assert_eq!(
    stored_device_key(id, &k3).await,
    Some(fingerprint(&k3))
  );
  // Only enrolled keys taken: a key the write leaves without a
  // fingerprint is refused (400), an enrolled one named without its
  // own is not.
  let k4 = pair();
  for result in [
    under(
      Required,
      query::device::add_device_public_key(id, &public(&k4)),
    )
    .await,
    under(
      Required,
      query::device::update_device(update_device(
        id,
        vec![public(&k1), public(&k4)],
      )),
    )
    .await,
    under(
      Required,
      query::device::create_device(create_device(
        "pq-device-required",
        vec![public(&k4)],
      )),
    )
    .await,
  ] {
    failed(result, StatusCode::BAD_REQUEST, FINGERPRINT_REQUIRED);
  }
  under(
    Required,
    query::device::update_device(update_device(
      id,
      vec![public(&k1), hybrid(&k4)],
    )),
  )
  .await
  .unwrap();
  assert_eq!(
    stored_device_key(id, &k4).await,
    Some(fingerprint(&k4))
  );
  assert_eq!(
    stored_device_key(id, &k1).await,
    Some(fingerprint(&k1))
  );
  // Another key in its place first, then the key again with another
  // fingerprint: the way to change it, which the 409 names. Each is
  // the only key of the device.
  let replaced = format!("{}.{}", public(&k1), fingerprint(&other));
  for key in [hybrid(&k4), replaced] {
    let device =
      query::device::update_device(update_device(id, vec![key]))
        .await
        .unwrap();
    assert_eq!(device.public_keys.len(), 1);
  }
  assert_eq!(
    stored_device_key(id, &k1).await,
    Some(fingerprint(&other))
  );
  query::device::delete_device(id.0.clone()).await.unwrap();
}

/// Onboarding keys.
async fn onboarding_keys() {
  let admin = write_args(
    user_client("pq-onboarding-admin", true, Vec::new()).await,
  );

  // ==== made by Core: enrolled at creation ====

  let created = onboarding_key("pq-onboarding", None)
    .resolve(&admin)
    .await
    .unwrap();
  let keys = EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    &created.private_key,
  )
  .unwrap();
  assert_eq!(
    stored_onboarding_key(&keys).await,
    Some(fingerprint(&keys))
  );
  // A private key chosen: Core derives its fingerprint as well.
  let chosen = pair();
  onboarding_key(
    "pq-onboarding-chosen",
    Some(chosen.private.as_str()),
  )
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    stored_onboarding_key(&chosen).await,
    Some(fingerprint(&chosen))
  );

  authenticate("OnboardingKey", proved(&keys)).await.unwrap();
  refused(
    authenticate("OnboardingKey", classical(&keys)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  under(Optional, authenticate("OnboardingKey", classical(&keys)))
    .await
    .unwrap();
  let other = pair();
  refused(
    authenticate("OnboardingKey", forged(&keys, &other)).await,
    ANOTHER_KEY,
  );

  // ==== its public key set again ====

  let id = &created.created.id;
  let set = |public_key: String| UpdateOnboardingKey {
    public_key: Some(public_key),
    ..update_onboarding_key(id)
  };
  // The same key without a fingerprint keeps its own; with another
  // one, 409.
  query::onboarding_key::update_onboarding_key(set(public(&keys)))
    .await
    .unwrap();
  assert_eq!(
    stored_onboarding_key(&keys).await,
    Some(fingerprint(&keys))
  );
  failed(
    query::onboarding_key::update_onboarding_key(set(format!(
      "{}.{}",
      public(&keys),
      fingerprint(&other)
    )))
    .await,
    StatusCode::CONFLICT,
    POST_QUANTUM_KEY_CONFLICT,
  );
  failed(
    query::onboarding_key::update_onboarding_key(set(format!(
      "{}.not-a-fingerprint",
      public(&keys)
    )))
    .await,
    StatusCode::BAD_REQUEST,
    INVALID_FINGERPRINT,
  );
  // Only enrolled keys taken: another key without one is refused.
  let plain = pair();
  failed(
    under(
      Required,
      query::onboarding_key::update_onboarding_key(set(public(
        &plain,
      ))),
    )
    .await,
    StatusCode::BAD_REQUEST,
    FINGERPRINT_REQUIRED,
  );
  // Another key without one: not enrolled, until its first request
  // taken (a disabled key's enrolls nothing).
  query::onboarding_key::update_onboarding_key(set(public(&plain)))
    .await
    .unwrap();
  assert_eq!(stored_onboarding_key(&plain).await, None);
  query::onboarding_key::update_onboarding_key(UpdateOnboardingKey {
    enabled: Some(false),
    ..update_onboarding_key(id)
  })
  .await
  .unwrap();
  assert!(
    authenticate("OnboardingKey", proved(&plain)).await.is_err()
  );
  assert_eq!(stored_onboarding_key(&plain).await, None);
  query::onboarding_key::update_onboarding_key(UpdateOnboardingKey {
    enabled: Some(true),
    ..update_onboarding_key(id)
  })
  .await
  .unwrap();
  authenticate("OnboardingKey", classical(&plain))
    .await
    .unwrap();
  authenticate("OnboardingKey", proved(&plain)).await.unwrap();
  assert_eq!(
    stored_onboarding_key(&plain).await,
    Some(fingerprint(&plain))
  );
  refused(
    authenticate("OnboardingKey", classical(&plain)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  // Another key with its fingerprint: enrolled with it.
  let next = pair();
  query::onboarding_key::update_onboarding_key(set(hybrid(&next)))
    .await
    .unwrap();
  assert_eq!(
    stored_onboarding_key(&next).await,
    Some(fingerprint(&next))
  );
  query::onboarding_key::delete_onboarding_key(
    created.created.id.0.clone(),
  )
  .await
  .unwrap();
}

/// Recovery keys, and the key a recovery registers.
async fn recovery_keys() {
  let admin = write_args(
    user_client("pq-recovery-admin", true, Vec::new()).await,
  );
  let live = pair();
  let device = query::device::create_device(create_device(
    "pq-recovery-device",
    vec![hybrid(&live)],
  ))
  .await
  .unwrap();
  let id = &device.id;

  // ==== made by Core: enrolled at creation ====

  let created = CreateRecoveryKey {
    device: id.clone(),
    expires: 0,
  }
  .resolve(&admin)
  .await
  .unwrap();
  let keys = EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    &created.private_key,
  )
  .unwrap();
  assert_eq!(created.created.post_quantum, fingerprint(&keys));
  assert_eq!(stored_recovery_key(&keys).await, fingerprint(&keys));
  refused(
    authenticate("RecoveryKey", classical(&keys)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  let other = pair();
  refused(
    authenticate("RecoveryKey", forged(&keys, &other)).await,
    ANOTHER_KEY,
  );
  let client = authenticate("RecoveryKey", proved(&keys))
    .await
    .unwrap()
    .client;
  assert!(matches!(client, Client::RecoveryKey(..)));

  // ==== the key a recovery registers ====

  failed(
    RecoverDevice {
      public_key: format!("{}.not-a-fingerprint", public(&other)),
    }
    .resolve(&write_args(client.clone()))
    .await,
    StatusCode::BAD_REQUEST,
    INVALID_FINGERPRINT,
  );
  let recovered = pair();
  let device = RecoverDevice {
    public_key: hybrid(&recovered),
  }
  .resolve(&write_args(client))
  .await
  .unwrap();
  assert_eq!(device.public_keys.len(), 1);
  assert_eq!(
    stored_device_key(id, &recovered).await,
    Some(fingerprint(&recovered))
  );
  refused(
    authenticate("Device", classical(&recovered)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  authenticate("Device", proved(&recovered)).await.unwrap();
  // Used up: refused, and refused the same as a live key to a
  // request whose signature doesn't count.
  refused(
    authenticate("RecoveryKey", classical(&keys)).await,
    POST_QUANTUM_SIGNATURE_REQUIRED,
  );
  failed(
    authenticate("RecoveryKey", proved(&keys)).await,
    StatusCode::UNAUTHORIZED,
    "Invalid client credentials",
  );

  // ==== none without its fingerprint ====

  // Core makes each recovery key with its fingerprint, and the table
  // takes none without it: no request enrolls a recovery key.
  let without = sqlx::query(
    "INSERT INTO recovery_keys
      (id, device_id, public_key, created_at, updated_at)
    VALUES ($1, $2, $3, now(), now())",
  )
  .bind(uuid::Uuid::now_v7())
  .bind(crate::db::sql::id_uuid(id).unwrap())
  .bind(public(&pair()))
  .execute(crate::db::pool())
  .await
  .unwrap_err();
  assert_eq!(
    without
      .as_database_error()
      .and_then(|e| e.code())
      .as_deref(),
    Some("23502"),
    "a not-null violation: {without}"
  );
  query::device::delete_device(id.0.clone()).await.unwrap();
}

/// A device onboarding, rotating its key and recovering with the real
/// Rust client (cicada_client's device runtime, as Periphery and the
/// loader run it) against this Core over http: every key it
/// registers is enrolled from the start, every request it makes is
/// signed with both keys and taken.
async fn device_flow() {
  use cicada_client::device::{Device, DeviceConfig, Shutdown};

  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = format!("http://{}", listener.local_addr().unwrap());
  crate::auth::test_hosts::add(address.clone());
  let server = tokio::spawn(async move {
    axum::serve(
      listener,
      crate::api::app()
        .into_make_service_with_connect_info::<std::net::SocketAddr>(
        ),
    )
    .await
    .unwrap()
  });
  let admin =
    write_args(user_client("pq-flow-admin", true, Vec::new()).await);
  let onboarding = onboarding_key("pq-flow-onboarding", None)
    .resolve(&admin)
    .await
    .unwrap();
  let dir = std::env::temp_dir()
    .join(format!("cicada-pq-flow-{}", uuid::Uuid::new_v4()));
  std::fs::create_dir_all(&dir).unwrap();
  let key_file = dir.join("device.key");
  let config = DeviceConfig {
    address: address.clone(),
    private_key: format!("file:{}", key_file.display()),
    onboarding_key: Some(onboarding.private_key.clone()),
    device_name: String::from("pq-flow-device"),
    key_rotation_interval: String::from("60s"),
    ..DeviceConfig::default()
  };
  let blocking =
    |device: Arc<Device>,
     run: fn(&Device) -> mogh_error::anyhow::Result<()>| async move {
      tokio::task::spawn_blocking(move || run(&device))
        .await
        .unwrap()
    };
  let live = |device: &Device| -> Arc<EncodedKeyPair> {
    Arc::clone(&device.keys().load())
  };

  // ==== onboarding ====

  let device =
    Arc::new(Device::new(config.clone(), Shutdown::new()).unwrap());
  blocking(device.clone(), Device::ensure_access)
    .await
    .unwrap();
  let onboarded = live(&device);
  let record =
    query::device::find_device_with_public_key(public(&onboarded))
      .await
      .unwrap()
      .expect("onboarded");
  let id = record.id.clone();
  assert_eq!(
    stored_device_key(&id, &onboarded).await,
    Some(fingerprint(&onboarded))
  );
  // The onboarding key signed with both keys, the ones it is
  // enrolled with.
  assert_eq!(
    onboarding.created.post_quantum,
    Some(fingerprint(
      &EncodedKeyPair::from_private_key(
        PkiKind::Signature,
        &onboarding.private_key
      )
      .unwrap()
    ))
  );

  // ==== rotation ====

  // The key reached the rotation interval, by Core's record.
  sqlx::query(
    "UPDATE device_public_keys SET created_at = now() - interval '5 minutes'
     WHERE device_id = $1",
  )
  .bind(crate::db::sql::id_uuid(&id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let rotate = device.clone();
  tokio::task::spawn_blocking(move || {
    rotate.rotation_startup_blocking()
  })
  .await
  .unwrap();
  let rotated = live(&device);
  assert_ne!(rotated.public, onboarded.public, "rotated");
  let keys = device_of(&id).await.public_keys;
  assert_eq!(keys.len(), 1, "{keys:?}");
  assert_eq!(keys[0].public_key, public(&rotated));
  assert_eq!(keys[0].post_quantum, Some(fingerprint(&rotated)));
  blocking(device.clone(), Device::ensure_access)
    .await
    .unwrap();

  // ==== recovery ====

  let recovery = CreateRecoveryKey {
    device: id.clone(),
    expires: 0,
  }
  .resolve(&admin)
  .await
  .unwrap();
  // Core loses the device's key: an admin replaced it.
  let stranger = pair();
  query::device::update_device(update_device(
    &id,
    vec![hybrid(&stranger)],
  ))
  .await
  .unwrap();
  let recovering = Arc::new(
    Device::new(
      DeviceConfig {
        onboarding_key: None,
        recovery_key: Some(recovery.private_key.clone()),
        ..config
      },
      Shutdown::new(),
    )
    .unwrap(),
  );
  blocking(recovering.clone(), Device::ensure_access)
    .await
    .unwrap();
  let recovered = live(&recovering);
  assert_ne!(recovered.public, rotated.public, "a new key");
  let keys = device_of(&id).await.public_keys;
  assert_eq!(keys.len(), 1, "{keys:?}");
  assert_eq!(keys[0].public_key, public(&recovered));
  assert_eq!(keys[0].post_quantum, Some(fingerprint(&recovered)));
  let used = query::recovery_key::find_recovery_key_with_public_key(
    recovery.created.public_key.clone(),
  )
  .await
  .unwrap()
  .unwrap();
  assert!(used.consumed_at.is_some());

  server.abort();
  query::device::delete_device(id.0.clone()).await.unwrap();
  query::onboarding_key::delete_onboarding_key(
    onboarding.created.id.0.clone(),
  )
  .await
  .unwrap();
  let _ = std::fs::remove_dir_all(&dir);
}
