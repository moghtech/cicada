use super::*;

/// The init admin of a new install
/// ([create_init_admin](crate::auth::init_admin::create_init_admin)):
/// created only while no user who can sign in exists (a workload
/// user is none), as an enabled admin logging in with the
/// password, validated as a sign up is, and recorded against the
/// `System` actor. With a signing key from the config, the key is
/// created with the user, in one transaction, and a refused key
/// setting creates neither. Runs on the empty users table, and
/// leaves it empty.
pub(super) async fn init_admin_suite() {
  use axum::http::StatusCode;
  use cicada_client::entities::{
    ClientType,
    log::{LogOperation, LogRecord, LogTargetKind},
  };
  use mogh_pki::{EncodedKeyPair, PkiKind};

  use crate::{
    auth::init_admin::{InitAdminSigningKey, create_init_admin},
    db::query::log::LogFilters,
  };

  const PASSWORD: &str = "init-admin-password";

  assert!(query::user::no_users_exist().await.unwrap());

  // A new install: created enabled and admin, and the
  // password stored as its hash, which verifies it alone.
  let created = create_init_admin("init-admin", PASSWORD, None)
    .await
    .unwrap()
    .expect("a new install gets its init admin");
  assert!(created.signing_key.is_none(), "none was asked for");
  let admin = created.user;
  assert_eq!(admin.username, "init-admin");
  assert!(admin.enabled, "enabled");
  assert!(admin.admin, "an admin");
  assert!(admin.groups.is_empty());
  assert!(admin.workload.is_none());
  assert_ne!(admin.password, PASSWORD, "stored hashed");
  assert!(bcrypt::verify(PASSWORD, &admin.password).unwrap());
  assert!(
    !bcrypt::verify("other-password", &admin.password).unwrap()
  );
  assert!(!query::user::no_users_exist().await.unwrap());
  let found =
    query::user::find_user_with_username(String::from("init-admin"))
      .await
      .unwrap()
      .expect("found by name");
  assert_eq!(found.id, admin.id);

  // Recorded as Core's own work: a Create targeting the user by id
  // and name, by the System actor. Recording runs on a spawned
  // task.
  let rows = |kind: LogTargetKind, target: uuid::Uuid| async move {
    for _ in 0..250 {
      let rows: Vec<LogRecord> = query::log::list_logs(
        LogFilters {
          targets: vec![target],
          target_kinds: vec![kind],
          ..Default::default()
        },
        &[],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap();
      if !rows.is_empty() {
        return rows;
      }
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no record of the init admin's creation ({kind:?})");
  };
  let recorded = rows(
    LogTargetKind::User,
    crate::db::sql::id_uuid(&admin.id).unwrap(),
  )
  .await;
  assert_eq!(recorded.len(), 1, "{recorded:?}");
  let row = &recorded[0];
  assert_eq!(row.operation, LogOperation::Create);
  assert_eq!(row.method, "CreateInitAdmin");
  assert_eq!(row.actor.kind, ClientType::System);
  assert_eq!(row.actor.name, "Core");
  assert_eq!(row.ip, "0.0.0.0");
  let target = row.target.as_ref().expect("targets the user");
  assert_eq!(target.kind, LogTargetKind::User);
  assert_eq!(target.id.as_deref(), Some(admin.id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some("init-admin"));
  assert!(row.error.is_none(), "{row:?}");

  // With a user in place, nothing is created again: not under the
  // same name (a restart), nor under another (a changed config),
  // nor with a signing key the config gained since.
  let pair = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let signing_key =
    |public_key: &str, expires: &str| InitAdminSigningKey {
      name: String::from("terraform"),
      public_key: public_key.to_string(),
      expires: expires.to_string(),
      cidr_whitelist: vec![
        String::from(" 10.0.0.0/8 "),
        String::from("192.168.1.1"),
      ],
    };
  assert!(
    create_init_admin("init-admin", PASSWORD, None)
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    create_init_admin("other-admin", PASSWORD, None)
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    create_init_admin(
      "init-admin",
      PASSWORD,
      Some(signing_key(&pair.public.as_pem(), "90d"))
    )
    .await
    .unwrap()
    .is_none()
  );
  assert_eq!(
    query::user::list_all_users(
      &[],
      &[],
      Page::ALL,
      Default::default(),
      None
    )
    .await
    .unwrap()
    .len(),
    1
  );
  assert!(
    query::signing_key::find_signing_key(pair.public.as_str())
      .await
      .unwrap()
      .is_none(),
    "no key without its user"
  );

  // A workload user (a CI job of a trusted issuer from the config,
  // exchanging a token before anyone logged in) is no first user:
  // the init admin is still created, and takes the flag.
  sqlx::query("DELETE FROM users")
    .execute(crate::db::pool())
    .await
    .unwrap();
  let (workload, created) = crate::db::tests::orphan_workload_user(
    "initAdminCi00001",
    "deploy",
    "Init Admin Deploy",
    &[],
    "repo:org/repo:ref:refs/heads/main",
  )
  .await;
  assert!(created);
  assert!(!workload.admin);
  assert!(query::user::no_users_exist().await.unwrap());
  let again = create_init_admin("init-admin", PASSWORD, None)
    .await
    .unwrap()
    .expect("a workload user is no first user")
    .user;
  assert_ne!(again.id, admin.id);
  assert!(again.enabled && again.admin);
  let workload = query::user::get_user(&workload.id.0).await.unwrap();
  assert!(!workload.admin, "the workload user is left alone");
  assert!(
    create_init_admin("init-admin", PASSWORD, None)
      .await
      .unwrap()
      .is_none()
  );

  // Refused as a sign up would be, with nothing created: a
  // username outside `[a-zA-Z0-9._@-]`, an empty one, a password
  // under 8 characters or over bcrypt's 72 bytes.
  sqlx::query("DELETE FROM users")
    .execute(crate::db::pool())
    .await
    .unwrap();
  let long = "x".repeat(73);
  for (username, password) in [
    ("init admin", PASSWORD),
    ("", PASSWORD),
    ("init-admin", "short"),
    ("init-admin", long.as_str()),
  ] {
    let err = create_init_admin(username, password, None)
      .await
      .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "{username:?}: {:#}",
      err.error
    );
    assert!(
      query::user::no_users_exist().await.unwrap(),
      "{username:?}: a refused init admin leaves no user behind"
    );
  }

  // ==== with a signing key from the config ====

  // A key setting Core refuses creates neither the key nor the
  // user: a fixed config and a restart give both. The public key
  // (not a key, or no Ed25519 key), the expiry, the whitelist and
  // the name are each validated as CreateSigningKey validates them.
  let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
  for (key, setting) in [
    (signing_key("not a key", "90d"), "init_admin_signing_key"),
    (
      signing_key(x25519.public.as_str(), "90d"),
      "init_admin_signing_key",
    ),
    (
      signing_key(pair.public.as_str(), "90"),
      "init_admin_signing_key_expires",
    ),
    (
      InitAdminSigningKey {
        cidr_whitelist: vec![String::from("nope")],
        ..signing_key(pair.public.as_str(), "90d")
      },
      "init_admin_signing_key_cidr_whitelist",
    ),
    (
      InitAdminSigningKey {
        name: String::new(),
        ..signing_key(pair.public.as_str(), "90d")
      },
      "init_admin_signing_key_name",
    ),
  ] {
    let err = create_init_admin("init-admin", PASSWORD, Some(key))
      .await
      .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "{setting}: {:#}",
      err.error
    );
    assert!(
      format!("{:#}", err.error).contains(setting),
      "{setting}: {:#}",
      err.error
    );
    assert!(
      query::user::no_users_exist().await.unwrap(),
      "{setting}: a refused key leaves no user behind"
    );
  }

  // Created with the user: enabled, the PEM key stored as a signed
  // request names its signer (base64 spki), the expiry counted
  // from now, the whitelist trimmed. Both creations are recorded
  // under CreateInitAdmin, by the System actor.
  let before = chrono::Utc::now();
  let created = create_init_admin(
    "init-admin",
    PASSWORD,
    Some(signing_key(&pair.public.as_pem(), "90d")),
  )
  .await
  .unwrap()
  .expect("a new install gets its init admin");
  let key = created.signing_key.expect("with its signing key");
  assert_eq!(key.user, created.user.id);
  assert_eq!(key.name, "terraform");
  assert_eq!(key.public_key, pair.public.as_str());
  assert!(key.enabled);
  assert_eq!(key.cidr_whitelist, ["10.0.0.0/8", "192.168.1.1"]);
  let expires_at = key.expires_at.expect("expires in 90 days");
  let ninety_days = chrono::TimeDelta::days(90);
  assert!(expires_at >= before + ninety_days, "{expires_at}");
  assert!(
    expires_at <= chrono::Utc::now() + ninety_days,
    "{expires_at}"
  );
  let stored =
    query::signing_key::find_signing_key(pair.public.as_str())
      .await
      .unwrap()
      .expect("found by its public key");
  assert_eq!(stored.id.0, key.id.0);
  // The key authenticates as the admin would with it: usable
  // (enabled, unexpired) and owned by the init admin.
  let (verified, _) =
    crate::auth::signing_key::find_verify_signing_key(
      &mogh_auth_server::SignedBy::ed25519(pair.public.as_str()),
      TEST_IP,
    )
    .await
    .unwrap();
  assert_eq!(verified.user, created.user.id);
  // Given without its fingerprint: not enrolled yet.
  assert_eq!(key.post_quantum, None);
  let recorded = rows(
    LogTargetKind::SigningKey,
    crate::db::sql::id_uuid(&key.id).unwrap(),
  )
  .await;
  assert_eq!(recorded.len(), 1, "{recorded:?}");
  let row = &recorded[0];
  assert_eq!(row.operation, LogOperation::Create);
  assert_eq!(row.method, "CreateInitAdmin");
  assert_eq!(row.actor.kind, ClientType::System);
  let target = row.target.as_ref().expect("targets the key");
  assert_eq!(target.kind, LogTargetKind::SigningKey);
  assert_eq!(target.id.as_deref(), Some(key.id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some("terraform"));
  let recorded = rows(
    LogTargetKind::User,
    crate::db::sql::id_uuid(&created.user.id).unwrap(),
  )
  .await;
  assert_eq!(recorded.len(), 1, "{recorded:?}");
  assert_eq!(recorded[0].method, "CreateInitAdmin");

  // `0` never expires, and the key is given as base64 spki as well.
  sqlx::query("DELETE FROM users")
    .execute(crate::db::pool())
    .await
    .unwrap();
  assert!(
    query::signing_key::find_signing_key(pair.public.as_str())
      .await
      .unwrap()
      .is_none(),
    "the key goes with its user"
  );
  let created = create_init_admin(
    "init-admin",
    PASSWORD,
    Some(InitAdminSigningKey {
      cidr_whitelist: Vec::new(),
      ..signing_key(pair.public.as_str(), "0")
    }),
  )
  .await
  .unwrap()
  .unwrap();
  let key = created.signing_key.unwrap();
  assert_eq!(key.public_key, pair.public.as_str());
  assert_eq!(key.expires_at, None);
  assert!(key.cidr_whitelist.is_empty());
  // This creation records on a spawned task like the others: wait
  // for its rows before sweeping them, or a straggler lands after
  // the delete and the logs suite counts it.
  rows(
    LogTargetKind::User,
    crate::db::sql::id_uuid(&created.user.id).unwrap(),
  )
  .await;
  rows(
    LogTargetKind::SigningKey,
    crate::db::sql::id_uuid(&key.id).unwrap(),
  )
  .await;

  // Leave the tables as found (the logs suite counts every row).
  sqlx::query("DELETE FROM users")
    .execute(crate::db::pool())
    .await
    .unwrap();
  sqlx::query("DELETE FROM logs WHERE method = 'CreateInitAdmin'")
    .execute(crate::db::pool())
    .await
    .unwrap();
  assert!(query::user::no_users_exist().await.unwrap());
}
