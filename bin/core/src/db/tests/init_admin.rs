use super::*;

/// The init admin of a new install
/// ([create_init_admin](crate::auth::init_admin::create_init_admin)):
/// created only while no user who can sign in exists (a workload
/// user is none), as an enabled super admin logging in with the
/// password, validated as a sign up is, and recorded against the
/// `System` actor. Runs on the empty users table, and leaves it
/// empty.
pub(super) async fn init_admin_suite() {
  use axum::http::StatusCode;
  use cicada_client::entities::{
    ClientType,
    log::{LogOperation, LogRecord, LogTargetKind},
  };

  use crate::{
    auth::init_admin::create_init_admin, db::query::log::LogFilters,
  };

  const PASSWORD: &str = "init-admin-password";

  assert!(query::user::no_users_exist().await.unwrap());

  // A new install: created enabled with both flags, and the
  // password stored as its hash, which verifies it alone.
  let admin = create_init_admin("init-admin", PASSWORD)
    .await
    .unwrap()
    .expect("a new install gets its init admin");
  assert_eq!(admin.username, "init-admin");
  assert!(admin.enabled, "enabled");
  assert!(admin.admin, "an admin");
  assert!(admin.super_admin, "the super admin");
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
  let rows = |target: uuid::Uuid| async move {
    for _ in 0..250 {
      let rows: Vec<LogRecord> = query::log::list_logs(
        LogFilters {
          targets: vec![target],
          target_kinds: vec![LogTargetKind::User],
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
    panic!("no record of the init admin's creation");
  };
  let recorded =
    rows(crate::db::sql::id_uuid(&admin.id).unwrap()).await;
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
  // same name (a restart), nor under another (a changed config).
  assert!(
    create_init_admin("init-admin", PASSWORD)
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    create_init_admin("other-admin", PASSWORD)
      .await
      .unwrap()
      .is_none()
  );
  assert_eq!(
    query::user::list_all_users(&[], Page::ALL, Default::default())
      .await
      .unwrap()
      .len(),
    1
  );

  // A workload user (a CI job of a trusted issuer from the config,
  // exchanging a token before anyone logged in) is no first user:
  // the init admin is still created, and takes the flags.
  sqlx::query("DELETE FROM users")
    .execute(crate::db::pool())
    .await
    .unwrap();
  let (workload, created) = query::user::get_or_create_workload_user(
    query::user::WorkloadUser {
      issuer_id: String::from("init-admin-ci"),
      rule_id: String::from("deploy"),
      rule_name: String::from("Init Admin Deploy"),
      groups: Vec::new(),
      admin: true,
      subject: String::from("repo:org/repo:ref:refs/heads/main"),
      stored_issuer: false,
    },
  )
  .await
  .unwrap();
  assert!(created);
  assert!(!workload.super_admin);
  assert!(query::user::no_users_exist().await.unwrap());
  let again = create_init_admin("init-admin", PASSWORD)
    .await
    .unwrap()
    .expect("a workload user is no first user");
  assert_ne!(again.id, admin.id);
  assert!(again.enabled && again.admin && again.super_admin);
  let workload = query::user::get_user(&workload.id.0).await.unwrap();
  assert!(!workload.super_admin, "the workload user is left alone");
  assert!(
    create_init_admin("init-admin", PASSWORD)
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
    let err =
      create_init_admin(username, password).await.unwrap_err();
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

  // Leave the tables as found (the logs suite counts every row).
  sqlx::query("DELETE FROM logs WHERE method = 'CreateInitAdmin'")
    .execute(crate::db::pool())
    .await
    .unwrap();
  assert!(query::user::no_users_exist().await.unwrap());
}
