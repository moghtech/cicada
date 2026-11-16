//! The code follow-ups of the 0001_init.sql review (its section 6):
//! host paths are an admin's, id-or-name lookups prefer the
//! id, the new name / field rules, and the locks closing the
//! races between concurrent writes (each shown with a deterministic
//! interleaving: one side's transaction held open while the other
//! runs, then committed).

use std::time::Duration;

use cicada_client::{
  api::write::*,
  entities::{
    CheckpointingMode, InterpolationMode,
    encryption_key::EncryptionKeyKind, filesystem::FilesystemId,
    provider::ProviderKind,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::db::{
  pool,
  records::NodeRecord,
  sql::{InsertBuilder, id_uuid, new_id},
};

/// How long a blocked side gets to reach its lock wait before the
/// test fails.
const BLOCKED_TIMEOUT: Duration = Duration::from_secs(20);

/// The backend (its pid) a case's holding transaction runs on, for
/// [assert_blocked]: `backend_pid(&mut tx).await`.
pub(crate) async fn backend_pid(
  holder: &mut sqlx::PgConnection,
) -> i32 {
  sqlx::query_scalar("SELECT pg_backend_pid()")
    .fetch_one(holder)
    .await
    .unwrap()
}

/// `task` must be waiting on a lock of the `holders`: see
/// [assert_all_blocked].
pub(crate) async fn assert_blocked<T>(
  task: &tokio::task::JoinHandle<T>,
  holders: &[i32],
  what: &str,
) {
  assert_all_blocked(&[task.abort_handle()], holders, what).await;
}

/// Every one of `tasks` must be waiting on a lock (row, transaction
/// or advisory) held by the case's `holders` (the backends of its
/// holding transactions, see [backend_pid]), or by another of the
/// tasks queued behind them, before the case goes on: polls until
/// that many backends wait behind the holders (`pg_blocking_pids`,
/// followed from the holders through the waiters). A waiter behind
/// anything else (a spawned task an earlier case left blocked) never
/// counts, so the holder never commits before the case's own writes
/// queue. Fails when one of the tasks finishes first (it did not
/// wait), or when they are not all waiting within
/// [BLOCKED_TIMEOUT]. Deterministic, unlike a sleep: the holder
/// commits only once the interleaving the case describes is in
/// place.
pub(super) async fn assert_all_blocked(
  tasks: &[tokio::task::AbortHandle],
  holders: &[i32],
  what: &str,
) {
  let deadline = tokio::time::Instant::now() + BLOCKED_TIMEOUT;
  loop {
    assert!(
      tasks.iter().all(|task| !task.is_finished()),
      "{what} must wait for the lock"
    );
    let waiting = waiting_behind(holders).await;
    if waiting >= tasks.len() as i64 {
      return;
    }
    assert!(
      tokio::time::Instant::now() < deadline,
      "{what} never waited for the lock ({waiting} of {} waiting \
      behind the holder)",
      tasks.len()
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }
}

/// How many backends wait on a lock behind the `holders`: blocked
/// by one of them, or by a backend counted already.
async fn waiting_behind(holders: &[i32]) -> i64 {
  sqlx::query_scalar(
    "WITH RECURSIVE behind (pid) AS (
       SELECT pid FROM pg_stat_activity
       WHERE pg_blocking_pids(pid) && $1
       UNION
       SELECT waiter.pid FROM pg_stat_activity waiter, behind
       WHERE behind.pid = ANY (pg_blocking_pids(waiter.pid))
     )
     SELECT COUNT(*) FROM behind",
  )
  .bind(holders)
  .fetch_one(pool())
  .await
  .unwrap()
}

/// [assert_all_blocked] counts the waiters behind its own holder
/// only: a task left waiting behind another holder (an earlier
/// case's) does not count, the case's own task does. (Five
/// connections, the test pool's size, with the poll's.)
async fn blocked_counts_its_own_waiters() {
  let lock = async |key: i64| {
    let mut tx = pool().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
      .bind(key)
      .execute(&mut *tx)
      .await
      .unwrap();
    tx
  };
  let queue = |key: i64| tokio::spawn(lock(key));
  // Keys of their own: no other case takes them.
  let (stray_key, own_key) = (0x6c6f_636b_0001, 0x6c6f_636b_0002);
  let mut other = lock(stray_key).await;
  let other_pid = backend_pid(&mut other).await;
  let stray = queue(stray_key);
  assert_blocked(&stray, &[other_pid], "the stray").await;
  let mut holder = lock(own_key).await;
  let holder_pid = backend_pid(&mut holder).await;
  assert_eq!(waiting_behind(&[holder_pid]).await, 0, "the stray");
  let own = queue(own_key);
  assert_blocked(&own, &[holder_pid], "the case's task").await;
  assert_eq!(waiting_behind(&[holder_pid]).await, 1);
  holder.commit().await.unwrap();
  own.await.unwrap().commit().await.unwrap();
  other.commit().await.unwrap();
  stray.await.unwrap().commit().await.unwrap();
}

fn forbidden(err: mogh_error::Error, field: &str) {
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  let message = format!("{:#}", err.error);
  assert!(message.contains(field), "{message}");
  assert!(message.contains("admin"), "{message}");
}

/// 6.1: every field naming a path on the Core host is an
/// admin's to set or change (403 for a manager, before the file
/// is read or the provider probed); leaving it out, re-sending the
/// stored value or clearing it stays open to managers. A filesystem
/// provider endpoint that is not https (a local path, file://)
/// follows the same rule. (Disk key paths: see
/// `encryption_key_delete_suite`.)
pub(super) async fn host_path_gate_suite() {
  use crate::db::query::{
    provider as fp, provider as kp, provider as sp,
  };

  let manager = write_args(manager_client("fu-path-manager").await);
  let admin = write_args(admin_client("fu-path-admin").await);

  // ==== SECRET PROVIDERS ====
  let create_sp = |token_path: &str| CreateProvider {
    kms_id: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: None,
    name: String::from("fu-sp-created"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.fu.invalid"),
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    encryption_key: None,
    token_path: Some(String::from(token_path)),
    cache_ttl_secs: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  forbidden(
    create_sp("/etc/cicada/jwt-secret")
      .resolve(&manager)
      .await
      .unwrap_err(),
    "token_path",
  );
  // An admin gets past the gate: to the probe, which fails on
  // the missing file (400), never a 403.
  let err = create_sp("/run/secrets/fu-missing")
    .resolve(&admin)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);

  let secret_provider =
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("fu-sp"),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://vault.fu.invalid"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/fu-sp")),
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
    })
    .await
    .unwrap();
  let update_sp = |token_path: Option<&str>| UpdateProvider {
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    clear_credential: None,
    poll_interval_secs: None,
    id: secret_provider.id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    encryption_key: None,
    token_path: token_path.map(String::from),
    cache_ttl_secs: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  forbidden(
    update_sp(Some("/etc/shadow"))
      .resolve(&manager)
      .await
      .unwrap_err(),
    "token_path",
  );
  // Re-sent unchanged (surrounding whitespace trimmed) or left
  // out: open to a manager.
  for token_path in [Some(" /run/secrets/fu-sp "), None] {
    update_sp(token_path).resolve(&manager).await.unwrap();
  }
  // An empty string clears the path, which would leave the provider
  // without a credential: refused past the gate (400, not 403).
  let err = update_sp(Some("")).resolve(&manager).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  let updated = update_sp(Some("/run/secrets/fu-sp-2"))
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(
    updated.token_path.as_deref(),
    Some("/run/secrets/fu-sp-2")
  );

  // ==== KEY PROVIDERS ====
  let create_kp =
    |kind, token: Option<&str>, cert: Option<&str>| CreateProvider {
      cache_ttl_secs: None,
      poll_interval_secs: None,
      name: String::from("fu-kp-created"),
      kind,
      endpoint: String::from("https://kms.fu.invalid"),
      auth_endpoint: None,
      kms_id: Some(String::from("fu-kms")),
      credential_id: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      token_path: token.map(String::from),
      certificate_path: cert.map(String::from),
      certificate_key_path: cert.map(|_| String::from("/etc/fu.key")),
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    };
  forbidden(
    create_kp(ProviderKind::Vault, Some("/etc/passwd"), None)
      .resolve(&manager)
      .await
      .unwrap_err(),
    "token_path",
  );
  forbidden(
    create_kp(ProviderKind::OvhKms, None, Some("/etc/fu.pem"))
      .resolve(&manager)
      .await
      .unwrap_err(),
    "certificate_path",
  );
  let err =
    create_kp(ProviderKind::Vault, Some("/run/fu-missing"), None)
      .resolve(&admin)
      .await
      .unwrap_err();
  assert_ne!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);

  let key_provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("fu-kp"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.fu.invalid"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(String::from("/run/secrets/fu-kp")),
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
  let update_kp = |token_path: Option<&str>| UpdateProvider {
    clear_credential: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
    id: key_provider.id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: token_path.map(String::from),
    certificate_path: None,
    certificate_key_path: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  forbidden(
    update_kp(Some("/etc/passwd"))
      .resolve(&manager)
      .await
      .unwrap_err(),
    "token_path",
  );
  update_kp(Some("/run/secrets/fu-kp"))
    .resolve(&manager)
    .await
    .unwrap();
  update_kp(None).resolve(&manager).await.unwrap();
  let updated = update_kp(Some("/run/secrets/fu-kp-2"))
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(
    updated.token_path.as_deref(),
    Some("/run/secrets/fu-kp-2")
  );

  // ==== FILESYSTEM PROVIDERS ====
  let create_fp =
    |name: &str, endpoint: &str, token: Option<&str>| {
      CreateProvider {
        kms_id: None,
        auth_endpoint: None,
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        role: None,
        certificate: None,
        certificate_key: None,
        certificate_path: None,
        certificate_key_path: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        cache_ttl_secs: None,
        credential_id: None,
        name: String::from(name),
        kind: ProviderKind::Git,
        endpoint: String::from(endpoint),
        poll_interval_secs: None,
        credential: None,
        encryption_key: None,
        token_path: token.map(String::from),
        jwt_path: None,
      }
    };
  forbidden(
    create_fp(
      "fu-fp-token",
      "https://git.fu.invalid",
      Some("/etc/passwd"),
    )
    .resolve(&manager)
    .await
    .unwrap_err(),
    "token_path",
  );
  // Local endpoints: a file:// url, a bare path.
  for endpoint in ["file:///srv/fu-repos", "/srv/fu-repos"] {
    forbidden(
      create_fp("fu-fp-local", endpoint, None)
        .resolve(&manager)
        .await
        .unwrap_err(),
      "endpoint",
    );
  }
  // Cleartext http stays a 400 for everyone, and so does ssh
  // (unsupported transport, admin or not) — including the
  // `ssh://git@host` form, refused before the userinfo rule can
  // steer at credential fields that do not apply to ssh.
  for (endpoint, needle) in [
    ("http://git.fu.invalid", "http"),
    ("ssh://git.fu.invalid/repos", "ssh"),
    ("ssh://git@git.fu.invalid/repos", "ssh"),
  ] {
    for client in [&manager, &admin] {
      let err = create_fp("fu-fp-refused", endpoint, None)
        .resolve(client)
        .await
        .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{endpoint}");
      assert!(
        format!("{:#}", err.error).contains(needle),
        "{endpoint}: {:#}",
        err.error
      );
    }
  }
  // https without a file is a manager's.
  let remote =
    create_fp("fu-fp-remote", "https://git.fu.invalid", None)
      .resolve(&manager)
      .await
      .unwrap();
  let local = create_fp("fu-fp-local", "file:///srv/fu-repos", None)
    .resolve(&admin)
    .await
    .unwrap();
  let update_fp =
    |id: &cicada_client::entities::provider::ProviderId,
     endpoint: Option<&str>,
     token: Option<&str>| UpdateProvider {
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      cache_ttl_secs: None,
      credential_id: None,
      id: id.clone(),
      name: None,
      endpoint: endpoint.map(String::from),
      poll_interval_secs: None,
      credential: None,
      encryption_key: None,
      token_path: token.map(String::from),
      clear_credential: None,
      jwt_path: None,
    };
  // The local endpoint re-sent unchanged (trailing slash trimmed
  // like the create's), and a move to https: a manager's.
  update_fp(&local.id, Some("file:///srv/fu-repos/"), None)
    .resolve(&manager)
    .await
    .unwrap();
  // Changing it to another local one, or the https one to a local
  // one: an admin's.
  forbidden(
    update_fp(&local.id, Some("file:///etc"), None)
      .resolve(&manager)
      .await
      .unwrap_err(),
    "endpoint",
  );
  forbidden(
    update_fp(&remote.id, Some("/srv/fu-repos"), None)
      .resolve(&manager)
      .await
      .unwrap_err(),
    "endpoint",
  );
  update_fp(&local.id, Some("https://git2.fu.invalid"), None)
    .resolve(&manager)
    .await
    .unwrap();
  forbidden(
    update_fp(&remote.id, None, Some("/etc/passwd"))
      .resolve(&manager)
      .await
      .unwrap_err(),
    "token_path",
  );
  update_fp(&remote.id, None, Some("/run/secrets/fu-git"))
    .resolve(&admin)
    .await
    .unwrap();
  update_fp(&remote.id, None, Some("/run/secrets/fu-git"))
    .resolve(&manager)
    .await
    .unwrap();
  // Dropping the file is a manager's.
  let cleared = UpdateProvider {
    clear_credential: Some(true),
    ..update_fp(&remote.id, None, None)
  }
  .resolve(&manager)
  .await
  .unwrap();
  assert!(cleared.token_path.is_none());

  // Nothing a refused request named was stored.
  assert!(
    fp::get_provider(&local.id.0)
      .await
      .unwrap()
      .token_path
      .is_none()
  );
  assert_eq!(
    fp::get_provider(&local.id.0).await.unwrap().endpoint,
    "https://git2.fu.invalid"
  );

  for _ in 0..2 {
    sp::delete_provider(secret_provider.id.0.clone())
      .await
      .unwrap();
    kp::delete_provider(key_provider.id.0.clone())
      .await
      .unwrap();
    fp::delete_provider(remote.id.0.clone()).await.unwrap();
    fp::delete_provider(local.id.0.clone()).await.unwrap();
  }
}

/// 6.4, 6.8, 6.9: id-or-name lookups prefer the id; over-long
/// values are a 400 (and never drop an audit row); `Inherit` is
/// refused on filesystems; duplicate grant ids are stored once;
/// api key names are validated on update too.
pub(super) async fn lookup_and_validation_suite() {
  use cicada_client::entities::{
    ClientType,
    log::{LogOperation, LogTargetKind},
  };

  let admin = write_args(
    user_client("fu-lookup-admin", true, Vec::new()).await,
  );

  // ==== 6.4: the id wins ====
  let owner = query::user::create_user(CreateUser {
    username: String::from("fu-lookup-owner"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  // A username spelling the owner's id.
  let impostor = query::user::create_user(CreateUser {
    username: owner.id.0.clone(),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  for _ in 0..3 {
    assert_eq!(
      query::user::find_user_entity(owner.id.0.clone())
        .await
        .unwrap()
        .id
        .0,
      owner.id.0
    );
  }
  // The impostor stays reachable by its own id.
  assert_eq!(
    query::user::find_user_entity(impostor.id.0.clone())
      .await
      .unwrap()
      .username,
    owner.id.0
  );

  let policy_body = |name: &str| CreatePolicy {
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
  };
  let policy = query::policy::create_policy(policy_body("fu-policy"))
    .await
    .unwrap();
  let shadow =
    query::policy::create_policy(policy_body(&policy.id.0))
      .await
      .unwrap();
  assert_eq!(
    query::policy::get_policy(policy.id.0.clone())
      .await
      .unwrap()
      .id
      .0,
    policy.id.0
  );

  let fs = filesystem("fu-lookup-fs").await;
  let shadow_fs = filesystem(&fs.id.0).await;
  assert_eq!(
    query::filesystem::get_filesystem(fs.id.0.clone())
      .await
      .unwrap()
      .id
      .0,
    fs.id.0
  );

  // ==== 6.9: duplicate grant ids are stored once ====
  let env = environment("fu-grant-env").await;
  let granted = query::policy::create_policy(CreatePolicy {
    environments: scope(Some(vec![env.clone(), env.clone()])),
    filesystems: scope(Some(vec![fs.id.clone(), fs.id.clone()])),
    ..policy_body("fu-dup-policy")
  })
  .await
  .unwrap();
  assert_eq!(granted.environments, std::slice::from_ref(&env.0));
  assert_eq!(granted.filesystems, std::slice::from_ref(&fs.id.0));
  let updated = query::policy::update_policy(UpdatePolicy {
    id: granted.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![env.clone(), env.clone()])),
    filesystems: scope(Some(vec![
      fs.id.clone(),
      fs.id.clone(),
      fs.id.clone(),
    ])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  assert_eq!(updated.environments, std::slice::from_ref(&env.0));
  assert_eq!(updated.filesystems, std::slice::from_ref(&fs.id.0));

  // ==== 6.9: 'Inherit' on a filesystem ====
  for (checkpointing, interpolation, field) in [
    (Some(CheckpointingMode::Inherit), None, "checkpointing"),
    (None, Some(InterpolationMode::Inherit), "interpolation"),
  ] {
    let err = CreateFilesystem {
      checkpointing,
      interpolation,
      ..filesystem_body("fu-inherit-fs")
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "{:#}",
      err.error
    );
    assert!(format!("{:#}", err.error).contains(field));
    let err = UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs.id.clone(),
      name: None,
      checkpointing,
      interpolation,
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
      "{:#}",
      err.error
    );
  }
  assert_eq!(
    query::filesystem::get_filesystem(String::from("fu-inherit-fs"))
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND,
    "nothing was created"
  );

  // ==== 6.9: api key names ====
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: owner.id.clone(),
      name: String::from("fu-key"),
      key: String::from("K_fu_key_K"),
      secret: String::from("bcrypt-hash"),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let rename = |name: &str| UpdateApiKey {
    id: key.id.clone(),
    name: Some(String::from(name)),
    enabled: None,
    cidr_whitelist: None,
  };
  for name in [
    String::new(),
    String::from("   "),
    "k".repeat(201),
    // Control characters (the auth server's rule): an escape
    // sequence, a forged log line.
    String::from("deploy\u{1b}[2J"),
    String::from("deploy\nFAKE LOG LINE"),
  ] {
    let err = rename(&name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  assert_eq!(
    rename(&"k".repeat(200)).resolve(&admin).await.unwrap().name,
    "k".repeat(200)
  );
  {
    use mogh_auth_server::AuthImpl as _;
    let err = crate::auth::CicadaAuthImpl
      .validate_api_key_name(" ")
      .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    for name in ["deploy\u{7}", "a\tb", &"k".repeat(201)] {
      let err = crate::auth::CicadaAuthImpl
        .validate_api_key_name(name)
        .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    }
    crate::auth::CicadaAuthImpl
      .validate_api_key_name("fu ok")
      .unwrap();
  }

  // ==== 6.8: over-long values ====
  // Random hex does not compress (pglz finds no repeats): well
  // past the btree entry limit (about 2.7 kB) even after TOAST
  // compression.
  let long = (0..200)
    .map(|_| format!("{:032x}", rand::random::<u128>()))
    .collect::<String>();
  let err = filesystem_body(&long).resolve(&admin).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("at most 255"));
  // A name the handlers do not cap reaches the index: 54000, which
  // maps to a 400 centrally instead of a 500.
  let err = query::policy::create_policy(policy_body(&long))
    .await
    .unwrap_err();
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(err).status,
    StatusCode::BAD_REQUEST
  );
  // The audit row of a request naming it still lands, its target
  // name truncated.
  let log = query::log::create_log(query::log::CreateLogQuery {
    operation: LogOperation::Create,
    method: String::from("FuLongTarget"),
    actor_type: ClientType::User,
    actor_id: id_uuid(&owner.id).unwrap(),
    actor_name: String::from("fu-lookup-owner"),
    ip: TEST_IP,
    target_type: Some(LogTargetKind::Policy),
    target_id: None,
    target_name: Some(long.clone()),
    target_filesystem: None,
    target_environments: Vec::new(),
    login_expires_at: None,
    read_dedupe_disabled: false,
    error: Some(String::from("refused")),
  })
  .await
  .unwrap();
  let stored = log.target.unwrap().name.unwrap();
  assert!(
    stored.len() <= query::log::MAX_LOG_TARGET_NAME_BYTES,
    "{}",
    stored.len()
  );
  let (prefix, _hash) = stored.rsplit_once('…').unwrap();
  assert!(long.starts_with(prefix));

  // The read dedupe key stays bounded: an interpolated read naming
  // 1000 environments, with the longest name a secret may have
  // (random, so incompressible), records and dedupes. The
  // environments go into the key as a digest.
  let read = |name: &str, environments: &[Option<uuid::Uuid>]| {
    query::log::create_log(query::log::CreateLogQuery {
      operation: LogOperation::Read,
      method: String::from("FuWideRead"),
      actor_type: ClientType::User,
      actor_id: id_uuid(&owner.id).unwrap(),
      actor_name: String::from("fu-lookup-owner"),
      ip: TEST_IP,
      target_type: Some(LogTargetKind::Secret),
      target_id: None,
      target_name: Some(String::from(name)),
      target_filesystem: None,
      target_environments: environments
        .iter()
        .map(|id| query::log::AuditEnvironment {
          id: *id,
          name: String::from("fu-env"),
        })
        .collect(),
      login_expires_at: None,
      read_dedupe_disabled: false,
      error: None,
    })
  };
  let max_name = (0..crate::names::MAX_SECRET_NAME_BYTES / 32)
    .map(|_| format!("{:032x}", rand::random::<u128>()))
    .collect::<String>();
  assert_eq!(max_name.len(), crate::names::MAX_SECRET_NAME_BYTES);
  let wide = (0..1000)
    .map(|_| Some(uuid::Uuid::now_v7()))
    .collect::<Vec<_>>();
  let first = read(&max_name, &wide).await.unwrap();
  assert_eq!(first.count, 1);
  // A valid name is stored whole.
  assert_eq!(
    first.target.as_ref().unwrap().name.as_deref(),
    Some(max_name.as_str())
  );
  let again = read(&max_name, &wide).await.unwrap();
  assert_eq!(again.id.0, first.id.0, "the repeat read dedupes");
  assert_eq!(again.count, 2);
  // Another environment set is another row.
  let mut other = wide.clone();
  other[999] = Some(uuid::Uuid::now_v7());
  let different = read(&max_name, &other).await.unwrap();
  assert_ne!(different.id.0, first.id.0);
  assert_eq!(different.count, 1);
  // Unresolved references (NULL elements) dedupe among themselves,
  // and stay apart from fewer of them, from resolved ones and from
  // none at all.
  let unresolved = read("fu-wide", &[None]).await.unwrap();
  assert_eq!(read("fu-wide", &[None]).await.unwrap().count, 2);
  let mut rows = vec![unresolved.id.0.clone()];
  for environments in [
    vec![None, None],
    vec![wide[0]],
    vec![None, wide[0]],
    vec![wide[0], None],
    Vec::new(),
  ] {
    let row = read("fu-wide", &environments).await.unwrap();
    assert_eq!(row.count, 1, "{environments:?}");
    assert!(!rows.contains(&row.id.0), "{environments:?}");
    rows.push(row.id.0);
  }
  // Names over the cap sharing the kept prefix stay apart.
  let over = |tail: &str| format!("{max_name}{tail}");
  let password = read(&over("/password"), &[]).await.unwrap();
  let token = read(&over("/api_token"), &[]).await.unwrap();
  assert_ne!(password.id.0, token.id.0);
  assert_eq!(read(&over("/password"), &[]).await.unwrap().count, 2);
  for log in [&password, &token] {
    let name = log.target.as_ref().unwrap().name.clone().unwrap();
    assert!(
      name.len() <= query::log::MAX_LOG_TARGET_NAME_BYTES,
      "{}",
      name.len()
    );
  }

  // Cleanup (users stay, as everywhere).
  for id in [policy.id, shadow.id, granted.id] {
    query::policy::delete_policy(id).await.unwrap();
  }
  purge_fs(&shadow_fs.id).await;
  purge_fs(&fs.id).await;
  purge_env(&env).await;
}

/// 6.5: node archives vs the tree writes they race (see
/// [lock_races_suite]).
async fn node_archive_races() {
  // ==== 6.5: folder archive vs child create ====
  let fs = filesystem("fu-race-fs").await;
  let folder =
    node(&fs.id, 1, "fu-race-folder", NodeKind::Folder).await;
  let fs_uuid = id_uuid(&fs.id).unwrap();
  // A create under the folder, mid-flight: the destination locked
  // FOR SHARE (as `ensure_active_folder_destination` does), the
  // child inserted, not yet committed.
  let mut create = pool().begin().await.unwrap();
  sqlx::query(
    "SELECT 1 FROM nodes WHERE filesystem = $1 AND inode = $2 FOR SHARE",
  )
  .bind(fs_uuid)
  .bind(folder.inode as i64)
  .execute(&mut *create)
  .await
  .unwrap();
  let inode = query::node::allocate_inode(fs_uuid, &mut *create)
    .await
    .unwrap();
  let mut insert = InsertBuilder::new("nodes");
  insert
    .set("filesystem", fs_uuid)
    .set("inode", inode)
    .set("parent", folder.inode as i64)
    .set("name", String::from("fu-race-child"))
    .set("kind", String::from("File"));
  let child = insert.fetch_created(&mut *create).await.unwrap();
  let child_id: uuid::Uuid =
    sqlx::Row::try_get(&child, "id").unwrap();
  // The archive of the folder waits for the create...
  let archive = spawn_delete(&folder.id, &fs.id, None);
  assert_blocked(
    &archive,
    &[backend_pid(&mut create).await],
    "the folder archive",
  )
  .await;
  create.commit().await.unwrap();
  // ...and then takes the new child along.
  let archived = archive.await.unwrap().unwrap();
  assert!(
    archived
      .iter()
      .any(|node| id_uuid(&node.id).unwrap() == child_id),
    "the child created mid-archive is archived with its folder"
  );
  let active: bool = sqlx::query_scalar(
    "SELECT archived IS NULL FROM nodes WHERE id = $1",
  )
  .bind(child_id)
  .fetch_one(pool())
  .await
  .unwrap();
  assert!(!active);
  // The other order: the archive holds the folder (and, as every
  // archive does, the filesystem's tree lock), a create waits and
  // finds it archived.
  purge_fs(&fs.id).await;
  let fs = filesystem("fu-race-fs-2").await;
  let folder =
    node(&fs.id, 1, "fu-race-folder", NodeKind::Folder).await;
  let mut archive = pool().begin().await.unwrap();
  hold_trees(&mut archive, &[&fs.id]).await;
  sqlx::query("UPDATE nodes SET archived = now() WHERE id = $1")
    .bind(id_uuid(&folder.id).unwrap())
    .execute(&mut *archive)
    .await
    .unwrap();
  let create = tokio::spawn(query::node::create_node(
    query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: folder.inode,
      name: String::from("fu-race-late"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    },
  ));
  assert_blocked(
    &create,
    &[backend_pid(&mut archive).await],
    "the child create",
  )
  .await;
  archive.commit().await.unwrap();
  let err = create.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  purge_fs(&fs.id).await;

  // A cross-filesystem move of the folder in flight (as move_node
  // holds it: both tree locks, the folder locked FOR UPDATE, it and
  // its child moved to fresh inodes in the other filesystem, not
  // yet committed). The archive, authorized on the folder's old
  // filesystem, waits, then finds the folder on the other one: a
  // conflict (409), nothing archived. From its caller's read it
  // archived the folder on a filesystem whose permissions (and
  // managed-filesystem rule) the caller never checked.
  let fs = filesystem("fu-race-fs-3").await;
  let other_fs = filesystem("fu-race-fs-4").await;
  let folder =
    node(&fs.id, 1, "fu-race-moving", NodeKind::Folder).await;
  let child =
    node(&fs.id, folder.inode, "fu-race-moved", NodeKind::File).await;
  let (mut moving, _) = cross_move_in_flight(
    &folder.id,
    &[&child.id],
    &fs.id,
    &other_fs.id,
  )
  .await;
  let archive = spawn_delete(&folder.id, &fs.id, None);
  assert_blocked(
    &archive,
    &[backend_pid(&mut moving).await],
    "the folder archive",
  )
  .await;
  moving.commit().await.unwrap();
  let err = archive.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert!(format!("{:#}", err.error).contains("another filesystem"));
  // Authorized on the filesystem it is on now, the archive reads
  // the folder where the move put it and takes the child along
  // from there.
  let archived = spawn_delete(&folder.id, &other_fs.id, None)
    .await
    .unwrap()
    .unwrap();
  let mut ids = archived
    .iter()
    .map(|node| node.id.0.clone())
    .collect::<Vec<_>>();
  ids.sort();
  let mut expected = vec![folder.id.0.clone(), child.id.0.clone()];
  expected.sort();
  assert_eq!(
    ids, expected,
    "the moved child is archived with its folder"
  );
  assert!(
    archived
      .iter()
      .all(|node| node.filesystem.0 == other_fs.id.0),
    "archived where the move put them"
  );
  // The archived state is read under the lock too: a restore
  // committing while a second delete waits sends that delete down
  // the archive branch, where a read from before the lock would
  // have purged the restored (active) subtree.
  let mut restore = pool().begin().await.unwrap();
  sqlx::query("UPDATE nodes SET archived = NULL WHERE id = ANY($1)")
    .bind(vec![
      id_uuid(&folder.id).unwrap(),
      id_uuid(&child.id).unwrap(),
    ])
    .execute(&mut *restore)
    .await
    .unwrap();
  let delete = spawn_delete(&folder.id, &other_fs.id, None);
  assert_blocked(
    &delete,
    &[backend_pid(&mut restore).await],
    "the folder delete",
  )
  .await;
  restore.commit().await.unwrap();
  let archived = delete.await.unwrap().unwrap();
  assert_eq!(archived.len(), 2);
  let remaining: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM nodes WHERE id = ANY($1) AND archived IS NOT NULL",
  )
  .bind(vec![
    id_uuid(&folder.id).unwrap(),
    id_uuid(&child.id).unwrap(),
  ])
  .fetch_one(pool())
  .await
  .unwrap();
  assert_eq!(remaining, 2, "archived, not purged");
  purge_fs(&fs.id).await;
  purge_fs(&other_fs.id).await;
}

/// 6.2, 6.3, 6.5, 6.6, 6.7: the locks closing the races between
/// concurrent writes, each with one side held open in a transaction
/// while the other runs (and has to wait), then committed.
pub(super) async fn lock_races_suite() {
  use cicada_client::entities::external_login::ExternalLoginKind;

  use crate::db::query::{
    encryption_key as ek, provider as kp,
    user::{ExternalLoginLink, ExternalUserReport},
  };

  blocked_counts_its_own_waiters().await;
  node_archive_races().await;

  // ==== 6.6: key provider archive vs key create / move / restore ====
  let provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("fu-race-kp"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.fu.invalid"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(String::from("/run/secrets/fu-race-kp")),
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
  let provider_uuid = id_uuid(&provider.id).unwrap();
  let remote_query = |name: &str| {
    let mut query = disk_key_query(name);
    query.kind = EncryptionKeyKind::External;
    query.path = None;
    query.key = Some(format!("secret/fu/{name}"));
    query.provider = Some(provider_uuid);
    query
  };
  // A key create mid-flight holds the provider (FOR SHARE) and has
  // inserted the key: the archive waits, then sees the key.
  let mut create = pool().begin().await.unwrap();
  kp::lock_active_provider(&mut create, provider_uuid)
    .await
    .unwrap();
  let mut insert = InsertBuilder::new("encryption_keys");
  insert
    .set("name", String::from("fu-race-key"))
    .set("kind", String::from("External"))
    .set(
      "cipher",
      cicada_client::entities::encryption_key::EncryptionKeyCipher::default()
        .as_ref()
        .to_string(),
    )
    .set("key", Some(String::from("secret/fu/race")))
    .set("provider", provider_uuid)
    .set("verification", String::from("verification"))
    .set("verification_encrypted", String::from("verification-encrypted"))
    .set("verification_nonce", String::from("verification-nonce"));
  let key_row = insert.fetch_created(&mut *create).await.unwrap();
  let key_id: uuid::Uuid =
    sqlx::Row::try_get(&key_row, "id").unwrap();
  let archive =
    tokio::spawn(kp::delete_provider(provider.id.0.clone()));
  assert_blocked(
    &archive,
    &[backend_pid(&mut create).await],
    "the provider archive",
  )
  .await;
  create.commit().await.unwrap();
  let err = archive.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert!(
    kp::get_provider(&provider.id.0)
      .await
      .unwrap()
      .archived
      .is_none(),
    "the provider stays active under its key"
  );
  sqlx::query("DELETE FROM encryption_keys WHERE id = $1")
    .bind(key_id)
    .execute(pool())
    .await
    .unwrap();

  // The other order: the archive holds the provider (FOR UPDATE,
  // archived, not yet committed); a key create waits, then finds
  // it archived. So does a move onto it and a restore of a key on
  // it.
  let moving =
    ek::create_encryption_key(remote_query("fu-race-moving"))
      .await
      .unwrap();
  let other = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("fu-race-kp-2"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault2.fu.invalid"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(String::from("/run/secrets/fu-race-kp-2")),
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
  // `moving` lives on `other` for the move back below.
  let moving = ek::update_encryption_key(UpdateEncryptionKey {
    kms: None,
    cipher: None,
    id: moving.id.clone(),
    name: None,
    path: None,
    provider: Some(other.id.clone()),
    default: None,
    app: None,
    parts: None,
  })
  .await
  .unwrap();
  let restoring =
    ek::create_encryption_key(remote_query("fu-race-restoring"))
      .await
      .unwrap();
  ek::delete_encryption_key(restoring.id.0.clone())
    .await
    .unwrap();

  let mut archive = pool().begin().await.unwrap();
  sqlx::query("SELECT 1 FROM providers WHERE id = $1 FOR UPDATE")
    .bind(provider_uuid)
    .execute(&mut *archive)
    .await
    .unwrap();
  sqlx::query("UPDATE providers SET archived = now() WHERE id = $1")
    .bind(provider_uuid)
    .execute(&mut *archive)
    .await
    .unwrap();
  let create = tokio::spawn(ek::create_encryption_key(remote_query(
    "fu-race-late-key",
  )));
  let moved =
    tokio::spawn(ek::update_encryption_key(UpdateEncryptionKey {
      kms: None,
      cipher: None,
      id: moving.id.clone(),
      name: None,
      path: None,
      provider: Some(provider.id.clone()),
      default: None,
      app: None,
      parts: None,
    }));
  let restored =
    tokio::spawn(ek::restore_encryption_key(restoring.id.clone()));
  assert_all_blocked(
    &[
      create.abort_handle(),
      moved.abort_handle(),
      restored.abort_handle(),
    ],
    &[backend_pid(&mut archive).await],
    "the key create, move and restore",
  )
  .await;
  archive.commit().await.unwrap();
  for (what, result) in [
    ("create", create.await.unwrap().map(|_| ())),
    ("move", moved.await.unwrap().map(|_| ())),
    ("restore", restored.await.unwrap().map(|_| ())),
  ] {
    let err = result.expect_err(what);
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "{what}: {:#}",
      err.error
    );
    assert!(
      format!("{:#}", err.error).contains("archived"),
      "{what}"
    );
  }
  assert!(
    ek::get_encryption_key(&restoring.id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  );
  // Re-sending an archived key's own (archived) provider is no
  // move: neither checked nor locked, a rename alongside it goes
  // through.
  let renamed = ek::update_encryption_key(UpdateEncryptionKey {
    kms: None,
    cipher: None,
    id: restoring.id.clone(),
    name: Some(String::from("fu-race-restoring-renamed")),
    path: None,
    provider: Some(provider.id.clone()),
    default: None,
    app: None,
    parts: None,
  })
  .await
  .unwrap();
  assert_eq!(renamed.name, "fu-race-restoring-renamed");
  assert_eq!(renamed.provider.unwrap().0, provider.id.0);
  assert_eq!(
    ek::get_encryption_key(&moving.id.0)
      .await
      .unwrap()
      .provider
      .unwrap()
      .0,
    other.id.0
  );
  for key in [&moving.id, &restoring.id] {
    sqlx::query("DELETE FROM encryption_keys WHERE id = $1")
      .bind(id_uuid(key).unwrap())
      .execute(pool())
      .await
      .unwrap();
  }
  for id in [&provider.id, &other.id] {
    sqlx::query("DELETE FROM providers WHERE id = $1")
      .bind(id_uuid(id).unwrap())
      .execute(pool())
      .await
      .unwrap();
  }

  // ==== 6.2: token exchange vs trusted issuer update / delete ====
  {
    use mogh_auth_client::config::{
      TrustedIssuer, TrustedIssuerKeys, WorkloadClaim, WorkloadRule,
    };

    use crate::{
      auth::trusted_issuer as ti,
      db::query::user::{
        WorkloadUser, find_workload_user, get_or_create_workload_user,
      },
    };

    let rule = |groups: &[&str]| WorkloadRule {
      id: String::from("fuRaceRule000001"),
      name: String::from("Fu Race Deploy"),
      enabled: true,
      claims: vec![WorkloadClaim {
        claim: String::from("repository_id"),
        pattern: String::from("1234"),
      }],
      groups: groups.iter().map(|group| group.to_string()).collect(),
      admin: false,
      token_ttl_secs: 900,
    };
    let issuer = |rules: Vec<WorkloadRule>| TrustedIssuer {
      id: String::from("fuRaceIssuer0001"),
      name: String::from("Fu Race Issuer"),
      enabled: true,
      issuer: String::from("https://token.fu.invalid"),
      keys: TrustedIssuerKeys::JwksUri(String::from(
        "https://token.fu.invalid/jwks",
      )),
      audiences: vec![String::from("https://cicada.fu.invalid")],
      max_token_age_secs: 300,
      rules,
    };
    // The exchange as the auth server matched it: the rule's groups
    // are applied as stored, whatever the match saw.
    let exchange = || WorkloadUser {
      issuer_id: String::from("fuRaceIssuer0001"),
      rule_id: String::from("fuRaceRule000001"),
      rule_name: String::from("Fu Race Deploy"),
      subject: String::from("repo:fu/race"),
    };
    ti::create_issuer(issuer(vec![rule(&["fu-old"])]))
      .await
      .unwrap();

    // The rule as stored wins over the matched one: an update that
    // committed after the match still applies.
    ti::update_issuer(issuer(vec![rule(&["fu-new"])]))
      .await
      .unwrap();
    let (user, created) =
      get_or_create_workload_user(exchange()).await.unwrap();
    assert!(created);
    assert_eq!(user.groups, ["fu-new"]);

    // An update in flight (the row rewritten, not yet committed): the
    // exchange waits, then applies the rule as updated.
    let mut update = pool().begin().await.unwrap();
    sqlx::query(
      "UPDATE trusted_issuers SET config = $2 WHERE issuer_id = $1",
    )
    .bind("fuRaceIssuer0001")
    .bind(
      serde_json::to_value(issuer(vec![rule(&["fu-newer"])]))
        .unwrap(),
    )
    .execute(&mut *update)
    .await
    .unwrap();
    let pending =
      tokio::spawn(get_or_create_workload_user(exchange()));
    assert_blocked(
      &pending,
      &[backend_pid(&mut update).await],
      "the token exchange",
    )
    .await;
    update.commit().await.unwrap();
    let (user, _) = pending.await.unwrap().unwrap();
    assert_eq!(user.groups, ["fu-newer"]);

    // A delete in flight: the exchange waits, then refuses (401)
    // instead of re-creating the deleted rule's user.
    let mut delete = pool().begin().await.unwrap();
    sqlx::query("DELETE FROM users WHERE workload_issuer = $1")
      .bind("fuRaceIssuer0001")
      .execute(&mut *delete)
      .await
      .unwrap();
    sqlx::query("DELETE FROM trusted_issuers WHERE issuer_id = $1")
      .bind("fuRaceIssuer0001")
      .execute(&mut *delete)
      .await
      .unwrap();
    let pending =
      tokio::spawn(get_or_create_workload_user(exchange()));
    assert_blocked(
      &pending,
      &[backend_pid(&mut delete).await],
      "the token exchange",
    )
    .await;
    delete.commit().await.unwrap();
    let err = pending.await.unwrap().unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::UNAUTHORIZED,
      "{:#}",
      err.error
    );
    assert!(
      find_workload_user("fuRaceIssuer0001", "fuRaceRule000001")
        .await
        .unwrap()
        .is_none(),
      "the deleted rule's user is not re-created"
    );

    // A disabled rule earns no user either.
    let mut disabled = rule(&["fu-new"]);
    disabled.enabled = false;
    ti::create_issuer(issuer(vec![disabled])).await.unwrap();
    let err =
      get_or_create_workload_user(exchange()).await.unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    ti::delete_issuer(String::from("fuRaceIssuer0001"))
      .await
      .unwrap();
  }

  // ==== 6.3: external login vs login provider delete ====
  // A valid (default) config, so the provider's delete can hand the
  // deleted row back.
  let insert_provider = async |provider_id: &str| {
    sqlx::query(
      "INSERT INTO login_providers
       (id, provider_id, name, slug, config, created_at, updated_at)
       VALUES ($1, $2, $2, $2, $3, now(), now())",
    )
    .bind(new_id())
    .bind(provider_id)
    .bind(
      serde_json::to_value(
        mogh_auth_client::config::ExternalLoginProviderConfig::Oidc(
          Default::default(),
        ),
      )
      .unwrap(),
    )
    .execute(pool())
    .await
    .unwrap();
  };
  let link =
    |provider_id: &str, external_id: &str| ExternalLoginLink {
      provider_id: String::from(provider_id),
      kind: ExternalLoginKind::Oidc,
      external_id: String::from(external_id),
      report: ExternalUserReport {
        groups: Some(vec![String::from("fu-oidc-group")]),
      },
      stored_provider: true,
    };
  let sign_up_body = |username: &str| {
    let username = String::from(username);
    move |_: bool| CreateUser {
      username,
      password: None,
      avatar: None,
      enabled: true,
      groups: Some(vec![String::from("fu-oidc-group")]),
      admin: None,
      cidr_whitelist: None,
    }
  };
  insert_provider("fu-race-oidc").await;

  // A provider delete in flight: the sign up waits, then refuses
  // (401) instead of leaving an orphan link.
  let mut delete = pool().begin().await.unwrap();
  sqlx::query("DELETE FROM login_providers WHERE provider_id = $1")
    .bind("fu-race-oidc")
    .execute(&mut *delete)
    .await
    .unwrap();
  let sign_up = tokio::spawn(query::user::sign_up_user(
    sign_up_body("fu-race-signup"),
    Some(link("fu-race-oidc", "fu-sub-1")),
    false,
  ));
  assert_blocked(
    &sign_up,
    &[backend_pid(&mut delete).await],
    "the sign up",
  )
  .await;
  delete.commit().await.unwrap();
  let err = sign_up.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{:#}", err.error);
  assert!(
    query::user::find_user_with_username(String::from(
      "fu-race-signup"
    ))
    .await
    .unwrap()
    .is_none()
  );
  let orphans: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM external_logins WHERE provider_id = $1",
  )
  .bind("fu-race-oidc")
  .fetch_one(pool())
  .await
  .unwrap();
  assert_eq!(orphans, 0);

  // With the provider there, the sign up links; a link to a gone
  // provider is refused too.
  insert_provider("fu-race-oidc-2").await;
  let user_id = query::user::sign_up_user(
    sign_up_body("fu-race-signup-2"),
    Some(link("fu-race-oidc-2", "fu-sub-2")),
    false,
  )
  .await
  .unwrap();
  let err = query::user::link_external_login(
    cicada_client::entities::user::UserId(user_id.clone()),
    link("fu-race-gone", "fu-sub-3"),
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);

  // A sync through a link removed since the login found the user
  // (the provider deleted, the grants revoked) grants nothing back.
  sqlx::query("DELETE FROM external_logins WHERE provider_id = $1")
    .bind("fu-race-oidc-2")
    .execute(pool())
    .await
    .unwrap();
  sqlx::query("UPDATE users SET groups = '{}' WHERE username = $1")
    .bind("fu-race-signup-2")
    .execute(pool())
    .await
    .unwrap();
  let err = query::user::sync_external_user(
    user_id.clone(),
    String::from("fu-race-oidc-2"),
    true,
    ExternalUserReport {
      groups: Some(vec![String::from("fu-oidc-group")]),
    },
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  let user = query::user::get_user(&user_id).await.unwrap();
  assert!(user.groups.is_empty() && !user.admin);
  sqlx::query("DELETE FROM login_providers WHERE provider_id = $1")
    .bind("fu-race-oidc-2")
    .execute(pool())
    .await
    .unwrap();

  // A user signed up through the stored provider, the link having
  // recorded nothing yet (no groups reported at sign up).
  let linked_user = async |provider_id: &str, username: &str| {
    insert_provider(provider_id).await;
    let username = String::from(username);
    query::user::sign_up_user(
      move |_| CreateUser {
        username,
        password: None,
        avatar: None,
        enabled: true,
        groups: None,
        admin: None,
        cidr_whitelist: None,
      },
      Some(ExternalLoginLink {
        report: ExternalUserReport::default(),
        ..link(provider_id, &format!("{provider_id}-sub"))
      }),
      false,
    )
    .await
    .unwrap()
  };
  let granting_report = || ExternalUserReport {
    groups: Some(vec![String::from("fu-oidc-ops")]),
  };
  // A sync mid-flight, as sync_external_user holds it: the stored
  // provider (FOR KEY SHARE), the user and the link locked, the
  // report's grants written, not yet committed.
  let sync_in_flight = async |user_id: &str, provider_id: &str| {
    let user = crate::db::sql::parse_id::<
      cicada_client::entities::user::UserId,
    >(user_id)
    .unwrap();
    let mut sync = pool().begin().await.unwrap();
    // Each statement binds exactly the parameters it names: sqlx
    // caches a connection's prepared statements by their text, with
    // the parameter types of the first binds, and the user lock is
    // the very text unlink_external_login runs. Binding the provider
    // too would poison that cache entry for it (a later unlink on
    // this pooled connection then fails: "bind message supplies 1
    // parameters, but prepared statement requires 2").
    sqlx::query(
      "SELECT 1 FROM login_providers WHERE provider_id = $1 \
      FOR KEY SHARE",
    )
    .bind(provider_id)
    .execute(&mut *sync)
    .await
    .unwrap();
    for (statement, with_provider) in [
      ("SELECT 1 FROM users WHERE id = $1 FOR UPDATE", false),
      (
        "SELECT 1 FROM external_logins \
        WHERE user_id = $1 AND provider_id = $2 FOR UPDATE",
        true,
      ),
      (
        "UPDATE users SET groups = '{fu-oidc-ops}' WHERE id = $1",
        false,
      ),
      (
        "UPDATE external_logins SET groups = '{fu-oidc-ops}' \
        WHERE user_id = $1 AND provider_id = $2",
        true,
      ),
    ] {
      let query = sqlx::query(statement).bind(user);
      let query = if with_provider {
        query.bind(provider_id)
      } else {
        query
      };
      query.execute(&mut *sync).await.unwrap();
    }
    sync
  };
  let assert_revoked = async |user_id: &str| {
    let user = query::user::get_user(user_id).await.unwrap();
    assert!(
      user.groups.is_empty(),
      "the grants went with the link: {:?}",
      user.groups
    );
  };

  // A provider delete in flight (its row deleted, the grants taken
  // and the links removed, not yet committed): a login's sync waits
  // on the provider, then refuses (401) instead of granting through
  // the removed link.
  let user_id = linked_user("fu-race-oidc-3", "fu-race-sync-3").await;
  let mut delete = pool().begin().await.unwrap();
  sqlx::query("DELETE FROM login_providers WHERE provider_id = $1")
    .bind("fu-race-oidc-3")
    .execute(&mut *delete)
    .await
    .unwrap();
  let sync = tokio::spawn(query::user::sync_external_user(
    user_id.clone(),
    String::from("fu-race-oidc-3"),
    true,
    granting_report(),
  ));
  assert_blocked(
    &sync,
    &[backend_pid(&mut delete).await],
    "the login's sync",
  )
  .await;
  query::user::remove_link_grants(
    &mut delete,
    None,
    "fu-race-oidc-3",
  )
  .await
  .unwrap();
  sqlx::query("DELETE FROM external_logins WHERE provider_id = $1")
    .bind("fu-race-oidc-3")
    .execute(&mut *delete)
    .await
    .unwrap();
  delete.commit().await.unwrap();
  let err = sync.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{:#}", err.error);
  assert_revoked(&user_id).await;

  // The other order: a sync in flight granting through a link that
  // recorded nothing yet. The provider delete waits for it, then
  // revokes what it granted (its grant removal alone matched
  // nothing, so did not wait, and the grants outlived the link).
  let user_id = linked_user("fu-race-oidc-4", "fu-race-sync-4").await;
  let mut sync = sync_in_flight(&user_id, "fu-race-oidc-4").await;
  let delete = tokio::spawn(
    query::login_provider::delete_login_provider("fu-race-oidc-4"),
  );
  assert_blocked(
    &delete,
    &[backend_pid(&mut sync).await],
    "the provider delete",
  )
  .await;
  sync.commit().await.unwrap();
  delete.await.unwrap().unwrap();
  assert_revoked(&user_id).await;

  // So does an unlink. Of a user with a password: a user's only
  // way to log in is never unlinked (unlink_guard_suite).
  let user_id = linked_user("fu-race-oidc-5", "fu-race-sync-5").await;
  sqlx::query("UPDATE users SET password = 'hashed' WHERE id = $1")
    .bind(
      crate::db::sql::parse_id::<cicada_client::entities::user::UserId>(
        &user_id,
      )
      .unwrap(),
    )
    .execute(pool())
    .await
    .unwrap();
  let mut sync = sync_in_flight(&user_id, "fu-race-oidc-5").await;
  let unlink = tokio::spawn(query::user::unlink_external_login(
    user_id.clone(),
    String::from("fu-race-oidc-5"),
  ));
  assert_blocked(
    &unlink,
    &[backend_pid(&mut sync).await],
    "the unlink",
  )
  .await;
  sync.commit().await.unwrap();
  unlink.await.unwrap().unwrap();
  assert_revoked(&user_id).await;
  sqlx::query("DELETE FROM login_providers WHERE provider_id = $1")
    .bind("fu-race-oidc-5")
    .execute(pool())
    .await
    .unwrap();

  // ==== 6.7: a git sync pins a keyless filesystem's key ====
  let keyless = filesystem("fu-keyless-fs").await;
  assert!(keyless.encryption_key.is_none());
  let default = ek::default_encryption_key().await.unwrap().id;
  let pinned = crate::filesystem_providers::sync_write_key(&keyless)
    .await
    .unwrap();
  assert_eq!(pinned.0, default.0);
  assert_eq!(
    query::filesystem::get_filesystem(keyless.id.0.clone())
      .await
      .unwrap()
      .encryption_key
      .unwrap()
      .0,
    default.0
  );
  // A later pin (another write that read the filesystem keyless)
  // gets the pinned key back, not its own.
  let late = disk_key("fu-late-pin-key").await;
  assert_eq!(
    query::filesystem::pin_encryption_key(&keyless.id, &late.id)
      .await
      .unwrap()
      .0,
    default.0
  );
  purge_fs(&keyless.id).await;
  purge_key(&late.id).await;
}

/// A move as the api runs it: authorized on `source` (the
/// filesystem the handler read the node on), `filesystem` unset
/// for a reparent in place.
fn spawn_move(
  node: &NodeId,
  filesystem: Option<&FilesystemId>,
  parent: u64,
  source: &FilesystemId,
) -> tokio::task::JoinHandle<mogh_error::Result<NodeRecord>> {
  let node = node.clone();
  let destination = filesystem.unwrap_or(source).clone();
  let source = source.clone();
  tokio::spawn(async move {
    query::node::move_node(&node, &source, &destination, parent).await
  })
}

/// An UpdateNode reparent as the api runs it (see [spawn_move]).
fn spawn_reparent(
  node: &NodeId,
  parent: u64,
  source: &FilesystemId,
) -> tokio::task::JoinHandle<mogh_error::Result<NodeRecord>> {
  let body = UpdateNode {
    id: node.clone(),
    parent: Some(parent),
    ..Default::default()
  };
  let source = source.clone();
  tokio::spawn(async move {
    query::node::update_node(body, &source).await
  })
}

/// A DeleteNode as the api runs it: authorized on `filesystem`.
fn spawn_delete(
  node: &NodeId,
  filesystem: &FilesystemId,
  move_children: Option<u64>,
) -> tokio::task::JoinHandle<mogh_error::Result<Vec<NodeRecord>>> {
  let node = node.clone();
  let filesystem = filesystem.clone();
  tokio::spawn(async move {
    query::node::delete_node(node, &filesystem, move_children).await
  })
}

/// The filesystems' tree locks, as the tree write a holding
/// transaction stands in for takes them (see
/// query::node::lock_trees).
async fn hold_trees(
  tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
  filesystems: &[&FilesystemId],
) {
  query::node::lock_trees(
    tx,
    filesystems
      .iter()
      .map(|filesystem| id_uuid(*filesystem).unwrap()),
  )
  .await
  .unwrap();
}

/// A cross filesystem move of `folder` (to the root of `to`, with
/// `children`, its direct children) in flight, as move_node holds
/// it: both tree locks, the folder locked FOR UPDATE, it and the
/// children re-homed onto fresh inodes of `to`, not yet committed.
/// Returns the transaction and the folder's new inode.
async fn cross_move_in_flight(
  folder: &NodeId,
  children: &[&NodeId],
  from: &FilesystemId,
  to: &FilesystemId,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i64) {
  let to_uuid = id_uuid(to).unwrap();
  let mut tx = pool().begin().await.unwrap();
  hold_trees(&mut tx, &[from, to]).await;
  sqlx::query("SELECT 1 FROM nodes WHERE id = $1 FOR UPDATE")
    .bind(id_uuid(folder).unwrap())
    .execute(&mut *tx)
    .await
    .unwrap();
  let folder_inode = query::node::allocate_inode(to_uuid, &mut *tx)
    .await
    .unwrap();
  let mut moves = vec![(folder, 1, folder_inode)];
  for child in children {
    let inode = query::node::allocate_inode(to_uuid, &mut *tx)
      .await
      .unwrap();
    moves.push((child, folder_inode, inode));
  }
  for (id, parent, inode) in moves {
    sqlx::query(
      "UPDATE nodes SET filesystem = $2, parent = $3, inode = $4
       WHERE id = $1",
    )
    .bind(id_uuid(id).unwrap())
    .bind(to_uuid)
    .bind(parent)
    .bind(inode)
    .execute(&mut *tx)
    .await
    .unwrap();
  }
  (tx, folder_inode)
}

/// A reparent in flight, as move_node holds a same filesystem one:
/// the tree lock (unless `tree_lock` is false, see the three moves
/// case), the destination folder FOR SHARE, the node reparented,
/// not yet committed.
async fn reparent_in_flight(
  node: &NodeId,
  filesystem: &FilesystemId,
  parent: &NodeRecord,
  tree_lock: bool,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
  let mut tx = pool().begin().await.unwrap();
  if tree_lock {
    hold_trees(&mut tx, &[filesystem]).await;
  }
  sqlx::query("SELECT 1 FROM nodes WHERE id = $1 FOR SHARE")
    .bind(id_uuid(&parent.id).unwrap())
    .execute(&mut *tx)
    .await
    .unwrap();
  sqlx::query("UPDATE nodes SET parent = $2 WHERE id = $1")
    .bind(id_uuid(node).unwrap())
    .bind(parent.inode as i64)
    .execute(&mut *tx)
    .await
    .unwrap();
  tx
}

/// (filesystem, parent inode, archived) as committed.
async fn position(node: &NodeId) -> (uuid::Uuid, i64, bool) {
  sqlx::query_as(
    "SELECT filesystem, parent, archived IS NOT NULL
     FROM nodes WHERE id = $1",
  )
  .bind(id_uuid(node).unwrap())
  .fetch_one(pool())
  .await
  .unwrap()
}

/// The filesystem's nodes (archived included) not reachable from
/// its root: a cycle, or a parent inode that does not exist there.
async fn unreachable_nodes(filesystem: &FilesystemId) -> i64 {
  sqlx::query_scalar(
    "WITH RECURSIVE reach AS (
       SELECT id, inode FROM nodes
       WHERE filesystem = $1 AND parent = 1
       UNION
       SELECT n.id, n.inode FROM nodes n
       JOIN reach r ON n.filesystem = $1 AND n.parent = r.inode
     )
     SELECT (SELECT COUNT(*) FROM nodes WHERE filesystem = $1)
       - (SELECT COUNT(*) FROM reach)",
  )
  .bind(id_uuid(filesystem).unwrap())
  .fetch_one(pool())
  .await
  .unwrap()
}

fn uuid(id: &FilesystemId) -> uuid::Uuid {
  id_uuid(id).unwrap()
}

fn status<T>(
  result: mogh_error::Result<T>,
) -> Result<(), StatusCode> {
  result.map(|_| ()).map_err(|e| {
    crate::db::sql::conflict_on_unique_violation(e).status
  })
}

/// The node tree writes read everything they decide on under its
/// lock, in their transaction, in the order of query::node's lock
/// order (lock_trees): the tree locks of the filesystems they
/// change, the destination, the node, then (across filesystems)
/// its subtree. Each race is played out with the other side's
/// transaction held open (taking the locks the write it stands in
/// for takes) until the racing write is seen waiting on a lock,
/// then committed.
pub(super) async fn move_races_suite() {
  move_vs_folder_archive().await;
  moves_vs_cross_filesystem_move().await;
  reparents_into_moving_folder().await;
  crossing_moves().await;
  three_moves().await;
  batch_archive_vs_reparent().await;
  rechecks_vs_cross_filesystem_move().await;
}

async fn move_vs_folder_archive() {
  // ==== a move vs an archive of the node's folder ====
  // The archive in flight, as archive_subtrees holds it: the tree
  // lock, the folder and its child stamped, not yet committed. The
  // move of the child waits, then finds it archived (400); from
  // the read before its transaction it moved the archived node as
  // if active.
  let fs = filesystem("mv-race-fs").await;
  let from = node(&fs.id, 1, "mv-from", NodeKind::Folder).await;
  let dest = node(&fs.id, 1, "mv-dest", NodeKind::Folder).await;
  let file =
    node(&fs.id, from.inode, "mv-file", NodeKind::File).await;
  let mut archive = pool().begin().await.unwrap();
  hold_trees(&mut archive, &[&fs.id]).await;
  sqlx::query("UPDATE nodes SET archived = now() WHERE id = ANY($1)")
    .bind(vec![
      id_uuid(&from.id).unwrap(),
      id_uuid(&file.id).unwrap(),
    ])
    .execute(&mut *archive)
    .await
    .unwrap();
  let moving = spawn_move(&file.id, None, dest.inode, &fs.id);
  assert_blocked(
    &moving,
    &[backend_pid(&mut archive).await],
    "the move",
  )
  .await;
  archive.commit().await.unwrap();
  let err = moving.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert!(format!("{:#}", err.error).contains("archived"));
  assert_eq!(
    position(&file.id).await,
    (uuid(&fs.id), from.inode as i64, true),
    "archived where it was"
  );
  // Moving an archived node is refused outright too.
  let err = spawn_move(&file.id, None, dest.inode, &fs.id)
    .await
    .unwrap()
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  // The other order: the move in flight. The archive of the node's
  // old folder waits, then leaves the node out: it is no longer
  // the folder's child.
  let from = node(&fs.id, 1, "mv-from-2", NodeKind::Folder).await;
  let file =
    node(&fs.id, from.inode, "mv-file-2", NodeKind::File).await;
  let mut moving =
    reparent_in_flight(&file.id, &fs.id, &dest, true).await;
  let archive = spawn_delete(&from.id, &fs.id, None);
  assert_blocked(
    &archive,
    &[backend_pid(&mut moving).await],
    "the folder archive",
  )
  .await;
  moving.commit().await.unwrap();
  let archived = archive.await.unwrap().unwrap();
  assert_eq!(
    archived.iter().map(|n| n.id.0.as_str()).collect::<Vec<_>>(),
    [from.id.0.as_str()],
    "the moved node escapes its old folder's archive"
  );
  assert_eq!(
    position(&file.id).await,
    (uuid(&fs.id), dest.inode as i64, false)
  );
  purge_fs(&fs.id).await;
}

async fn moves_vs_cross_filesystem_move() {
  // ==== a move (or update) vs a cross filesystem move ====
  // The cross filesystem move of the folder in flight. A reparent
  // in place (authorized on the node's old filesystem) waits, then
  // refuses (409): from the read before its transaction it wrote
  // the old filesystem's destination inode onto the node in the new
  // one, orphaning it there.
  let fs = filesystem("mv-race-fs-3").await;
  let other = filesystem("mv-race-fs-4").await;
  let dest = node(&fs.id, 1, "mv-dest", NodeKind::Folder).await;
  let folder = node(&fs.id, 1, "mv-leaving", NodeKind::Folder).await;
  let child =
    node(&fs.id, folder.inode, "mv-left", NodeKind::File).await;
  let (mut leaving, folder_inode) =
    cross_move_in_flight(&folder.id, &[&child.id], &fs.id, &other.id)
      .await;
  let moving = spawn_move(&folder.id, None, dest.inode, &fs.id);
  let updating = spawn_reparent(&folder.id, dest.inode, &fs.id);
  assert_all_blocked(
    &[moving.abort_handle(), updating.abort_handle()],
    &[backend_pid(&mut leaving).await],
    "the move and the update",
  )
  .await;
  leaving.commit().await.unwrap();
  for (what, result) in [
    ("move", moving.await.unwrap()),
    ("update", updating.await.unwrap()),
  ] {
    let err = result.expect_err(what);
    assert_eq!(
      err.status,
      StatusCode::CONFLICT,
      "{what}: {:#}",
      err.error
    );
  }
  assert_eq!(
    position(&folder.id).await,
    (uuid(&other.id), 1, false),
    "where the cross filesystem move put it"
  );
  assert_eq!(
    position(&child.id).await,
    (uuid(&other.id), folder_inode, false)
  );

  // ==== a cross filesystem move vs a child moving out ====
  // A reparent of a child out of the folder in flight. The cross
  // filesystem move of the folder waits, then leaves it behind;
  // from its unlocked walk it took the child along anyway, undoing
  // the committed move.
  let folder = node(&fs.id, 1, "mv-crossing", NodeKind::Folder).await;
  let staying =
    node(&fs.id, folder.inode, "mv-staying", NodeKind::File).await;
  let going =
    node(&fs.id, folder.inode, "mv-going", NodeKind::File).await;
  let mut out =
    reparent_in_flight(&staying.id, &fs.id, &dest, true).await;
  let moving = spawn_move(&folder.id, Some(&other.id), 1, &fs.id);
  assert_blocked(
    &moving,
    &[backend_pid(&mut out).await],
    "the cross filesystem move",
  )
  .await;
  out.commit().await.unwrap();
  let moved = moving.await.unwrap().unwrap();
  assert_eq!(moved.filesystem.0, other.id.0);
  assert_eq!(
    position(&staying.id).await,
    (uuid(&fs.id), dest.inode as i64, false),
    "the child moved out stays where its own move put it"
  );
  assert_eq!(
    position(&going.id).await,
    (uuid(&other.id), moved.inode as i64, false),
    "the rest of the subtree moves along"
  );
  purge_fs(&fs.id).await;
  purge_fs(&other.id).await;
}

async fn reparents_into_moving_folder() {
  // ==== reparents into a folder moving to another filesystem ====
  // Folder n (with its child folder g) moves to the other
  // filesystem in flight. A move of q into g, an update of r's
  // parent to g and a delete of x relocating its children into g
  // (all addressing g by its inode on the old filesystem) wait,
  // then find g gone from there: 404, nothing written. The previous
  // round's ancestry lock matched g's row after it had moved (the
  // lock re-checks only the outer quals) and wrote g's old inode as
  // their parent, on a filesystem where it no longer exists:
  // orphans no root walk reaches.
  let fs = filesystem("mv-race-fs-6").await;
  let other = filesystem("mv-race-fs-7").await;
  let n = node(&fs.id, 1, "mv-orphan-n", NodeKind::Folder).await;
  let g =
    node(&fs.id, n.inode, "mv-orphan-g", NodeKind::Folder).await;
  let q = node(&fs.id, 1, "mv-orphan-q", NodeKind::File).await;
  let r = node(&fs.id, 1, "mv-orphan-r", NodeKind::Folder).await;
  let x = node(&fs.id, 1, "mv-orphan-x", NodeKind::Folder).await;
  let xc =
    node(&fs.id, x.inode, "mv-orphan-xc", NodeKind::File).await;
  let (mut leaving, _) =
    cross_move_in_flight(&n.id, &[&g.id], &fs.id, &other.id).await;
  let moving = spawn_move(&q.id, None, g.inode, &fs.id);
  let updating = spawn_reparent(&r.id, g.inode, &fs.id);
  let relocating = spawn_delete(&x.id, &fs.id, Some(g.inode));
  assert_all_blocked(
    &[
      moving.abort_handle(),
      updating.abort_handle(),
      relocating.abort_handle(),
    ],
    &[backend_pid(&mut leaving).await],
    "the reparents into the moving folder",
  )
  .await;
  leaving.commit().await.unwrap();
  for (what, result) in [
    ("move", status(moving.await.unwrap())),
    ("update", status(updating.await.unwrap())),
    ("relocating delete", status(relocating.await.unwrap())),
  ] {
    assert_eq!(result, Err(StatusCode::NOT_FOUND), "{what}");
  }
  for id in [&q.id, &r.id, &x.id] {
    assert_eq!(position(id).await, (uuid(&fs.id), 1, false));
  }
  assert_eq!(
    position(&xc.id).await,
    (uuid(&fs.id), x.inode as i64, false),
    "x's child stays under x"
  );
  assert_eq!(unreachable_nodes(&fs.id).await, 0);
  assert_eq!(unreachable_nodes(&other.id).await, 0);
  purge_fs(&fs.id).await;
  purge_fs(&other.id).await;
}

async fn crossing_moves() {
  // ==== crossing moves: never a cycle ====
  // Folder `x` goes under `y/c` while `y` goes under `x/d`: each
  // alone is fine, both together detach x and y as an unreachable
  // cycle. The move of y in flight; the move of x waits on the
  // tree lock, then checks for a cycle on a fresh snapshot and
  // refuses (400). Holding only its destination folder (and
  // checking before its locks), it never waited on y and both
  // committed.
  let fs = filesystem("mv-race-fs-5").await;
  let x = node(&fs.id, 1, "mv-x", NodeKind::Folder).await;
  let y = node(&fs.id, 1, "mv-y", NodeKind::Folder).await;
  let c = node(&fs.id, y.inode, "mv-c", NodeKind::Folder).await;
  let d = node(&fs.id, x.inode, "mv-d", NodeKind::Folder).await;
  let mut crossing =
    reparent_in_flight(&y.id, &fs.id, &d, true).await;
  let moving = spawn_move(&x.id, None, c.inode, &fs.id);
  assert_blocked(
    &moving,
    &[backend_pid(&mut crossing).await],
    "the crossing move",
  )
  .await;
  crossing.commit().await.unwrap();
  let err = moving.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert!(format!("{:#}", err.error).contains("own subtree"));
  assert_eq!(position(&x.id).await, (uuid(&fs.id), 1, false));
  assert_eq!(
    position(&y.id).await,
    (uuid(&fs.id), d.inode as i64, false)
  );

  // The two real moves at once (y back to the root first): never
  // both committed. Serialized on the tree lock, the loser sees
  // the winner's move: a cycle refusal (400), never a deadlock.
  spawn_move(&y.id, None, 1, &fs.id).await.unwrap().unwrap();
  for round in 0..3 {
    let (first, second) = tokio::join!(
      spawn_move(&x.id, None, c.inode, &fs.id),
      spawn_move(&y.id, None, d.inode, &fs.id),
    );
    let mut statuses =
      [status(first.unwrap()), status(second.unwrap())];
    statuses.sort_by_key(|status| status.is_err());
    assert_eq!(
      statuses,
      [Ok(()), Err(StatusCode::BAD_REQUEST)],
      "round {round}"
    );
    assert_eq!(unreachable_nodes(&fs.id).await, 0, "round {round}");
    // Both back to the root for the next round.
    for id in [&x.id, &y.id] {
      spawn_move(id, None, 1, &fs.id).await.unwrap().unwrap();
    }
  }

  // ==== a delete relocating its children is a reparent too ====
  // A move of p (the relocation target y's folder) under x/d in
  // flight: the delete of x with `move_children: y` waits, then
  // finds y inside x's subtree (y -> p -> d -> x) and refuses
  // (400) instead of reparenting x's children (d among them) under
  // y. Locking only y (which the move never touches), it did not
  // wait: its cycle check read y -> p -> root, and d went under y,
  // detaching d -> p -> y -> d while x was archived.
  let p = node(&fs.id, 1, "mv-p", NodeKind::Folder).await;
  spawn_move(&y.id, None, p.inode, &fs.id)
    .await
    .unwrap()
    .unwrap();
  let mut into = reparent_in_flight(&p.id, &fs.id, &d, true).await;
  let delete = spawn_delete(&x.id, &fs.id, Some(y.inode));
  assert_blocked(
    &delete,
    &[backend_pid(&mut into).await],
    "the relocating delete",
  )
  .await;
  into.commit().await.unwrap();
  let err = delete.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert!(format!("{:#}", err.error).contains("own subtree"));
  assert_eq!(position(&x.id).await, (uuid(&fs.id), 1, false));
  assert_eq!(
    position(&d.id).await,
    (uuid(&fs.id), x.inode as i64, false)
  );
  assert_eq!(unreachable_nodes(&fs.id).await, 0);
  // With p back at the root, the relocation goes through: x's
  // children (d) move under y, x alone is archived.
  spawn_move(&p.id, None, 1, &fs.id).await.unwrap().unwrap();
  let archived = spawn_delete(&x.id, &fs.id, Some(y.inode))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(
    archived.iter().map(|n| n.id.0.as_str()).collect::<Vec<_>>(),
    [x.id.0.as_str()]
  );
  assert_eq!(
    position(&d.id).await,
    (uuid(&fs.id), y.inode as i64, false)
  );
  purge_fs(&fs.id).await;
}

async fn three_moves() {
  // ==== three moves: never a cycle ====
  // Folders a, c, x1 (holding b) and x2 (holding e) at the root.
  // Two moves commit while two more wait: x1 goes under c and x2
  // under a (h1, h2: raw writes without the tree lock, standing in
  // for any parent change the waiting moves did not lock out),
  // while t moves a under b and t2 moves c under e. Serially the
  // last of the four is a cycle (a -> b -> x1 -> c -> e -> x2 ->
  // a). The previous round's ancestry locks covered the chains as
  // read before h1 / h2 committed ([x1, b] and [x2, e]), so t and
  // t2 held disjoint locks, both checked a chain without the
  // other's move, and both committed the cycle. On the tree lock
  // they run one after the other, and the second one's check sees
  // the first: exactly one of them commits.
  let fs = filesystem("mv-race-fs-8").await;
  let a = node(&fs.id, 1, "mv-3-a", NodeKind::Folder).await;
  let c = node(&fs.id, 1, "mv-3-c", NodeKind::Folder).await;
  let x1 = node(&fs.id, 1, "mv-3-x1", NodeKind::Folder).await;
  let b = node(&fs.id, x1.inode, "mv-3-b", NodeKind::Folder).await;
  let x2 = node(&fs.id, 1, "mv-3-x2", NodeKind::Folder).await;
  let e = node(&fs.id, x2.inode, "mv-3-e", NodeKind::Folder).await;
  let mut h1 = reparent_in_flight(&x1.id, &fs.id, &c, false).await;
  let mut h2 = reparent_in_flight(&x2.id, &fs.id, &a, false).await;
  let t = spawn_move(&a.id, None, b.inode, &fs.id);
  let t2 = spawn_move(&c.id, None, e.inode, &fs.id);
  assert_all_blocked(
    &[t.abort_handle(), t2.abort_handle()],
    &[backend_pid(&mut h1).await, backend_pid(&mut h2).await],
    "the two moves",
  )
  .await;
  h1.commit().await.unwrap();
  h2.commit().await.unwrap();
  let mut statuses =
    [status(t.await.unwrap()), status(t2.await.unwrap())];
  statuses.sort_by_key(|status| status.is_err());
  assert_eq!(statuses, [Ok(()), Err(StatusCode::BAD_REQUEST)]);
  assert_eq!(unreachable_nodes(&fs.id).await, 0, "no cycle");
  purge_fs(&fs.id).await;
}

async fn batch_archive_vs_reparent() {
  // ==== a batch archive vs a reparent: no deadlock ====
  // Folder p under g, p's id sorting first. A create under g in
  // flight holds g (FOR SHARE, no tree lock). A batch archive of
  // {g, p} locks p (id order) and waits for g; a move of f under p
  // arrives meanwhile. The previous round's move locked p's
  // ancestry top down (g first, which the create's share lock did
  // not block, then p, which the batch held) while the batch
  // waited for g behind it: a deadlock, one side aborted (409). The
  // move now waits on the tree lock the batch holds, then finds p
  // archived (400); the batch archives both.
  let fs = filesystem("mv-race-fs-9").await;
  let p = node(&fs.id, 1, "mv-dl-p", NodeKind::Folder).await;
  let g = node(&fs.id, 1, "mv-dl-g", NodeKind::Folder).await;
  let f = node(&fs.id, 1, "mv-dl-f", NodeKind::File).await;
  assert!(id_uuid(&p.id).unwrap() < id_uuid(&g.id).unwrap());
  spawn_move(&p.id, None, g.inode, &fs.id)
    .await
    .unwrap()
    .unwrap();
  let mut create = pool().begin().await.unwrap();
  sqlx::query("SELECT 1 FROM nodes WHERE id = $1 FOR SHARE")
    .bind(id_uuid(&g.id).unwrap())
    .execute(&mut *create)
    .await
    .unwrap();
  let batch = tokio::spawn(query::node::batch_delete_nodes(vec![
    (g.id.clone(), fs.id.clone()),
    (p.id.clone(), fs.id.clone()),
  ]));
  assert_blocked(
    &batch,
    &[backend_pid(&mut create).await],
    "the batch archive",
  )
  .await;
  let moving = spawn_move(&f.id, None, p.inode, &fs.id);
  assert_all_blocked(
    &[batch.abort_handle(), moving.abort_handle()],
    &[backend_pid(&mut create).await],
    "the batch archive and the move",
  )
  .await;
  create.commit().await.unwrap();
  let archived = batch.await.unwrap().unwrap();
  assert_eq!(archived.len(), 2, "g and p");
  let err = moving.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert_eq!(position(&f.id).await, (uuid(&fs.id), 1, false));
  purge_fs(&fs.id).await;
}

async fn rechecks_vs_cross_filesystem_move() {
  // ==== restore, delete and data writes vs a cross filesystem move ====
  // Each is authorized on the filesystem its handler read the node
  // on, and re-checks it under the node's lock: the cross
  // filesystem move of m (with its archived child `gone` and its
  // file `data`) in flight, a restore of `gone`, a delete of
  // `data` and a data write to it (under the old filesystem's
  // key), all authorized on the old filesystem, wait and then
  // refuse (409); so does a batch delete of `data` racing the move
  // back. From their handlers' reads they restored / archived the
  // nodes on a filesystem whose permissions and managed rule were
  // never checked, and wrote the data under the old filesystem's
  // key. (Three racing writes at a time: with the holder and the
  // lock poller they use up the test pool's five connections.)
  let key = disk_key("mv-race-key").await;
  let key_2 = disk_key("mv-race-key-2").await;
  let fs = keyed_filesystem("mv-race-fs-10", &key.id).await;
  let other = keyed_filesystem("mv-race-fs-11", &key_2.id).await;
  let m = node(&fs.id, 1, "mv-m", NodeKind::Folder).await;
  let gone = node(&fs.id, m.inode, "mv-gone", NodeKind::File).await;
  let data = node(&fs.id, m.inode, "mv-data", NodeKind::File).await;
  let write = |filesystem: &FilesystemId,
               key: &cicada_client::entities::encryption_key::EncryptionKeyId,
               tag: &str| {
    let (id, filesystem, key, tag) = (
      data.id.clone(),
      filesystem.clone(),
      key.clone(),
      tag.to_string(),
    );
    tokio::spawn(async move {
      query::node::update_node_data_checkpointed(
        id,
        &filesystem,
        key,
        encrypted_data(&tag),
        4,
        None,
      )
      .await
    })
  };
  write(&fs.id, &key.id, "mv-first").await.unwrap().unwrap();
  spawn_delete(&gone.id, &fs.id, None).await.unwrap().unwrap();
  let (mut leaving, _) = cross_move_in_flight(
    &m.id,
    &[&gone.id, &data.id],
    &fs.id,
    &other.id,
  )
  .await;
  let restoring = tokio::spawn({
    let (id, filesystem) = (gone.id.clone(), fs.id.clone());
    async move { query::node::restore_node(id, &filesystem).await }
  });
  let deleting = spawn_delete(&data.id, &fs.id, None);
  let writing = write(&fs.id, &key.id, "mv-stale");
  assert_all_blocked(
    &[
      restoring.abort_handle(),
      deleting.abort_handle(),
      writing.abort_handle(),
    ],
    &[backend_pid(&mut leaving).await],
    "the restore, delete and data write",
  )
  .await;
  leaving.commit().await.unwrap();
  for (what, result) in [
    ("restore", status(restoring.await.unwrap())),
    ("delete", status(deleting.await.unwrap())),
    ("data write", status(writing.await.unwrap())),
  ] {
    assert_eq!(result, Err(StatusCode::CONFLICT), "{what}");
  }
  let at = position(&m.id).await;
  assert_eq!((at.0, at.2), (uuid(&other.id), false));
  assert!(position(&gone.id).await.2, "still archived");
  assert!(!position(&data.id).await.2, "still active");
  let data_row = query::node::get_node(&data.id.0).await.unwrap();
  assert_eq!(
    data_row.data.unwrap().data,
    encrypted_data("mv-first").data,
    "the stale write did not land"
  );
  // The batch delete, racing m's move back.
  let (mut returning, _) = cross_move_in_flight(
    &m.id,
    &[&gone.id, &data.id],
    &other.id,
    &fs.id,
  )
  .await;
  let batch = tokio::spawn(query::node::batch_delete_nodes(vec![(
    data.id.clone(),
    other.id.clone(),
  )]));
  assert_blocked(
    &batch,
    &[backend_pid(&mut returning).await],
    "the batch delete",
  )
  .await;
  returning.commit().await.unwrap();
  let err = batch.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert_eq!(position(&data.id).await.0, uuid(&fs.id));
  assert!(!position(&data.id).await.2, "still active");

  // The key half: a key rotation of the file in flight (the node's
  // key swapped, not yet committed). A write under the key it had
  // waits, then refuses (409): written, the node went back onto the
  // key it was just rotated off, unrotated until the next
  // rotation. Under the key it has now, the write goes through.
  let mut rotating = pool().begin().await.unwrap();
  sqlx::query("UPDATE nodes SET encryption_key = $2 WHERE id = $1")
    .bind(id_uuid(&data.id).unwrap())
    .bind(id_uuid(&key_2.id).unwrap())
    .execute(&mut *rotating)
    .await
    .unwrap();
  let writing = write(&fs.id, &key.id, "mv-old-key");
  assert_blocked(
    &writing,
    &[backend_pid(&mut rotating).await],
    "the data write",
  )
  .await;
  rotating.commit().await.unwrap();
  let err = writing.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert!(format!("{:#}", err.error).contains("encryption key"));
  let written = write(&fs.id, &key_2.id, "mv-new-key")
    .await
    .unwrap()
    .unwrap();
  assert_eq!(written.encryption_key.unwrap().0, key_2.id.0);
  purge_fs(&fs.id).await;
  purge_fs(&other.id).await;
  purge_key(&key.id).await;
  purge_key(&key_2.id).await;
}
