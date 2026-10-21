use super::*;

/// The write / read resolver guards that sit in front of the
/// queries: self-protection on the user resolvers, the live
/// connection kick on device writes, the managed-filesystem and
/// interpolation gates on UpdateNode, the secret_write gate on
/// secret writes (all-or-nothing for batches), the onboarding key
/// client's read refusals, the admin-only reads, and the unique
/// name CONFLICT mapping the write dispatcher applies.
pub(super) async fn resolver_guards_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::{
      read::{
        FindSecret, GetApiTokenInfo, GetCounts, GetNode,
        GetOnboardingKey, ListFilesystems, ListLogs,
        ListOnboardingKeys, Search,
      },
      write::{
        BatchDeleteSecrets, BatchDeleteUsers, DeleteDevice,
        DeleteUser, EndUserSessions, UpdateDevice, UpdateFilesystem,
        UpdateNode, UpdateSecretData, UpdateUser,
      },
      ws::CoreWsFrame,
    },
    entities::{CheckpointingMode, provider::ProviderKind},
  };
  use mogh_resolver::Resolve as _;

  use crate::{
    api::write::{WriteRequest, WriteRequestMethod},
    auth::middleware::Client,
    db::{
      query::{
        filesystem::SourceChange, filesystem_source as fs_source,
        provider as fp,
      },
      sql::{conflict_on_unique_violation, new_id},
    },
    ws::registry::{self, DeviceConnection, Interest},
  };

  let admin = user_client("guard-admin", true, Vec::new()).await;
  let member = user_client(
    "guard-member",
    false,
    vec![String::from("guard-group")],
  )
  .await;
  let args = |client: &Client| read_args(client.clone());
  let wargs = |client: &Client| write_args(client.clone());

  // ==== users: no self-lockout ====

  // An admin cannot delete itself (the instance must keep an
  // admin who can act), and self-updates silently drop the
  // enabled / admin flags rather than failing the whole update:
  // the rename lands, the flags stay.
  let admin_id = admin.as_user().unwrap().id.clone();
  let err = DeleteUser {
    id: admin_id.clone(),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let updated = UpdateUser {
    id: admin_id.clone(),
    username: Some(String::from("guard-admin-renamed")),
    enabled: Some(false),
    groups: None,
    admin: Some(false),
    super_admin: Some(false),
    cidr_whitelist: None,
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  assert_eq!(updated.username, "guard-admin-renamed");
  assert!(updated.enabled);
  assert!(updated.admin);
  // Another user is fair game for the same request.
  let member_id = member.as_user().unwrap().id.clone();
  let updated = UpdateUser {
    id: member_id.clone(),
    username: None,
    enabled: Some(false),
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  assert!(!updated.enabled);
  UpdateUser {
    id: member_id.clone(),
    username: None,
    enabled: Some(true),
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();

  // ==== users: a rename follows the username rule ====

  // CreateUser's rule, which the auth surface's own rename runs
  // too: not empty, at most 100 characters, `a-z A-Z 0-9 . _ @ -`
  // only. 400 whoever is renamed, and nothing is written.
  let rename = |id: &UserId, username: String| UpdateUser {
    id: id.clone(),
    username: Some(username),
    enabled: None,
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  };
  for username in [
    String::new(),
    String::from(" "),
    "a".repeat(300),
    String::from("guard\nmember"),
    String::from("guard member"),
  ] {
    for id in [&member_id, &admin_id] {
      let err = rename(id, username.clone())
        .resolve(&wargs(&admin))
        .await
        .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{username:?}");
    }
  }
  assert_eq!(
    query::user::get_user(&member_id.0).await.unwrap().username,
    "guard-member"
  );
  let renamed = rename(&member_id, String::from("guard.member@x"))
    .resolve(&wargs(&admin))
    .await
    .unwrap();
  assert_eq!(renamed.username, "guard.member@x");
  rename(&member_id, String::from("guard-member"))
    .resolve(&wargs(&admin))
    .await
    .unwrap();

  // ==== users: the super admin's privileges ====

  // Granting admin / super admin (on create or update), editing a
  // super admin at all, and deleting one are super-admin-only:
  // a plain admin gets FORBIDDEN on each, a super admin succeeds.
  let super_record = query::user::create_user(CreateUser {
    username: String::from("guard-super"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let super_admin = Client::User(
    query::user::get_user_entity(super_record.id.0.clone())
      .await
      .unwrap(),
  );
  let new_user = |admin: bool, super_admin: bool| CreateUser {
    username: format!("guard-minted-{admin}-{super_admin}"),
    password: Some(String::from("guard-password-1")),
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(admin),
    super_admin: Some(super_admin),
    cidr_whitelist: None,
  };
  for body in [new_user(true, false), new_user(false, true)] {
    let err = body.resolve(&wargs(&admin)).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  let plain = new_user(false, false)
    .resolve(&wargs(&admin))
    .await
    .unwrap();
  let minted = new_user(true, false)
    .resolve(&wargs(&super_admin))
    .await
    .unwrap();
  assert!(minted.admin && !minted.super_admin);
  // No password (absent or empty) is accepted, though the user
  // then has no way to log in (see CreateUser's `password`).
  for password in [None, Some(String::new())] {
    let passwordless = CreateUser {
      username: format!("guard-passwordless-{}", password.is_some()),
      password,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
      cidr_whitelist: None,
    }
    .resolve(&wargs(&super_admin))
    .await
    .unwrap();
    assert!(!passwordless.password);
  }
  // A short password is still rejected.
  let err = CreateUser {
    username: String::from("guard-short-password"),
    password: Some(String::from("short")),
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  }
  .resolve(&wargs(&super_admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let flag_update = |id: &UserId, admin: Option<bool>| UpdateUser {
    id: id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin,
    super_admin: None,
    cidr_whitelist: None,
  };
  let err = flag_update(&member_id, Some(true))
    .resolve(&wargs(&admin))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // Any edit of a super admin by a plain admin, even one that
  // touches no flag, is refused (disabling would be a lockout).
  let err = UpdateUser {
    id: super_record.id.clone(),
    username: None,
    enabled: Some(false),
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = DeleteUser {
    id: super_record.id.clone(),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // The super admin grants and revokes freely.
  let promoted = flag_update(&member_id, Some(true))
    .resolve(&wargs(&super_admin))
    .await
    .unwrap();
  assert!(promoted.admin);
  let demoted = flag_update(&member_id, Some(false))
    .resolve(&wargs(&super_admin))
    .await
    .unwrap();
  assert!(!demoted.admin);

  // ==== users: admins manage the users without admin ====

  // Another admin is a super admin's to manage, like a super admin:
  // a plain admin's edit of one (disabling, renaming, regrouping,
  // whitelisting), delete, or end of its sessions is FORBIDDEN,
  // and a batch delete drops it. The super admin does all of it.
  let peer_record = query::user::create_user(CreateUser {
    username: String::from("guard-peer-admin"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let peer_id = peer_record.id.clone();
  let edit =
    |enabled: Option<bool>,
     username: Option<&str>,
     groups: Option<Vec<String>>,
     cidr_whitelist: Option<Vec<String>>| UpdateUser {
      id: peer_id.clone(),
      username: username.map(String::from),
      enabled,
      groups,
      admin: None,
      super_admin: None,
      cidr_whitelist,
    };
  for (body, what) in [
    (edit(Some(false), None, None, None), "disabling"),
    (
      edit(None, Some("guard-peer-renamed"), None, None),
      "renaming",
    ),
    (
      edit(None, None, Some(vec![String::from("guard-group")]), None),
      "regrouping",
    ),
    (
      edit(None, None, None, Some(vec![String::from("10.0.0.0/8")])),
      "whitelisting",
    ),
  ] {
    let err = body.resolve(&wargs(&admin)).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{what}");
    assert!(
      format!("{:#}", err.error)
        .contains("Only a super admin can update another admin"),
      "{what}: {:#}",
      err.error
    );
  }
  let err = DeleteUser {
    id: peer_id.clone(),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error)
      .contains("Only a super admin can delete an admin"),
    "{:#}",
    err.error
  );
  let err = EndUserSessions {
    id: Some(peer_id.clone()),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // A plain admin's batch drops the admin and deletes the user
  // without admin.
  let batch_plain = query::user::create_user(CreateUser {
    username: String::from("guard-batch-plain"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let deleted = BatchDeleteUsers {
    ids: vec![peer_id.clone(), batch_plain.id.clone()],
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  assert_eq!(
    deleted
      .iter()
      .map(|user| user.id.0.as_str())
      .collect::<Vec<_>>(),
    [batch_plain.id.0.as_str()]
  );
  let stored = query::user::get_user(&peer_id.0).await.unwrap();
  assert!(stored.enabled && stored.admin);
  assert_eq!(stored.username, "guard-peer-admin");
  assert!(stored.groups.is_empty());
  assert!(stored.cidr_whitelist.is_empty());
  // The super admin manages the admin.
  let disabled = edit(Some(false), None, None, None)
    .resolve(&wargs(&super_admin))
    .await
    .unwrap();
  assert!(!disabled.enabled);
  EndUserSessions {
    id: Some(peer_id.clone()),
  }
  .resolve(&wargs(&super_admin))
  .await
  .unwrap();
  DeleteUser {
    id: peer_id.clone(),
  }
  .resolve(&wargs(&super_admin))
  .await
  .unwrap();

  // ==== users: the target rules hold under the guard's lock ====

  // Who may edit or delete whom is decided again on the target's
  // row as the write locks it, under the guard's lock: a target
  // promoted to admin (or super admin) while a plain admin's write
  // waits for the lock is refused (403), or spared by a batch,
  // like one promoted before the write, rather than edited on the
  // strength of the read before it.

  /// Holds the guard's lock (as a concurrent guarded write would),
  /// waits until `write` queues behind it, then promotes `target`
  /// to admin (and to super admin with `super_admin`) and lets the
  /// write go.
  async fn promoted_meanwhile<T>(
    target: &UserId,
    super_admin: bool,
    write: impl std::future::Future<Output = T>,
  ) -> T {
    let pool = crate::db::pool();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
      .bind(query::user::SUPER_ADMIN_LOCK)
      .execute(&mut *tx)
      .await
      .unwrap();
    let target = crate::db::sql::id_uuid(target).unwrap();
    let promote = async move {
      let mut polls = 0;
      while sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM pg_locks
         WHERE locktype = 'advisory' AND NOT granted
         AND database = (
           SELECT oid FROM pg_database
           WHERE datname = current_database()
         )",
      )
      .fetch_one(pool)
      .await
      .unwrap()
        == 0
      {
        polls += 1;
        assert!(polls < 500, "the write never queued for the lock");
        tokio::time::sleep(std::time::Duration::from_millis(10))
          .await;
      }
      sqlx::query(
        "UPDATE users SET admin = TRUE, super_admin = $2
         WHERE id = $1",
      )
      .bind(target)
      .bind(super_admin)
      .execute(&mut *tx)
      .await
      .unwrap();
      tx.commit().await.unwrap();
    };
    tokio::join!(write, promote).0
  }
  let raced = async |username: &str| {
    query::user::create_user(CreateUser {
      username: String::from(username),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
      cidr_whitelist: None,
    })
    .await
    .unwrap()
  };
  let raced_update = raced("guard-raced-update").await;
  let err = promoted_meanwhile(
    &raced_update.id,
    false,
    UpdateUser {
      id: raced_update.id.clone(),
      username: None,
      enabled: Some(false),
      groups: None,
      admin: None,
      super_admin: None,
      cidr_whitelist: None,
    }
    .resolve(&wargs(&admin)),
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    query::user::get_user(&raced_update.id.0)
      .await
      .unwrap()
      .enabled
  );
  let raced_delete = raced("guard-raced-delete").await;
  let err = promoted_meanwhile(
    &raced_delete.id,
    true,
    DeleteUser {
      id: raced_delete.id.clone(),
    }
    .resolve(&wargs(&admin)),
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  query::user::get_user(&raced_delete.id.0).await.unwrap();
  let raced_batch = raced("guard-raced-batch").await;
  let deleted = promoted_meanwhile(
    &raced_batch.id,
    false,
    BatchDeleteUsers {
      ids: vec![raced_batch.id.clone()],
    }
    .resolve(&wargs(&admin)),
  )
  .await
  .unwrap();
  assert!(deleted.is_empty(), "{deleted:?}");
  query::user::get_user(&raced_batch.id.0).await.unwrap();
  for user in [raced_update, raced_delete, raced_batch] {
    query::user::delete_user(user.id).await.unwrap();
  }

  // ==== users: the last super admin stays ====

  // Demoting, disabling or deleting the last acting super admin
  // (enabled, admin and super admin) is refused at the query
  // layer with CONFLICT, whoever asks and however: with none left
  // nobody could grant the flags again. Other suites' super
  // admins are stood down for the check and restored after.
  let others = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT id FROM users
     WHERE enabled AND admin AND super_admin AND id <> $1",
  )
  .bind(crate::db::sql::id_uuid(&super_record.id).unwrap())
  .fetch_all(crate::db::pool())
  .await
  .unwrap()
  .into_iter()
  .map(|id| UserId::from_u128(id.as_u128()))
  .collect::<Vec<_>>();
  let set_enabled = |id: &UserId, enabled: bool| UpdateUser {
    id: id.clone(),
    username: None,
    enabled: Some(enabled),
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  };
  for id in &others {
    query::user::update_user(set_enabled(id, false))
      .await
      .unwrap();
  }
  let stand_down =
    |enabled: Option<bool>,
     admin: Option<bool>,
     super_admin: Option<bool>| UpdateUser {
      id: super_record.id.clone(),
      username: None,
      enabled,
      groups: None,
      admin,
      super_admin,
      cidr_whitelist: None,
    };
  for body in [
    stand_down(Some(false), None, None),
    stand_down(None, Some(false), None),
    stand_down(None, None, Some(false)),
  ] {
    let err = query::user::update_user(body).await.unwrap_err();
    assert_eq!(err.status, StatusCode::CONFLICT);
  }
  let err = query::user::delete_user(super_record.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  // A batch holding the last one is refused whole: the plain
  // user in it survives too.
  let err = query::user::batch_delete_users(
    vec![plain.id.clone(), super_record.id.clone()],
    false,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  query::user::get_user(&plain.id.0).await.unwrap();
  // The refused writes rolled back, and a harmless edit of the
  // last super admin still goes through.
  let still =
    query::user::get_user(&super_record.id.0).await.unwrap();
  assert!(still.enabled && still.admin && still.super_admin);
  let renamed = query::user::update_user(UpdateUser {
    id: super_record.id.clone(),
    username: Some(String::from("guard-super-renamed")),
    enabled: None,
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  assert_eq!(renamed.username, "guard-super-renamed");
  // With a second super admin standing, the first may go (here
  // through the api: a super admin deleting a super admin), and
  // then the second is the last.
  let second = query::user::create_user(CreateUser {
    username: String::from("guard-super-2"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let second_client = Client::User(
    query::user::get_user_entity(second.id.0.clone())
      .await
      .unwrap(),
  );
  DeleteUser {
    id: super_record.id.clone(),
  }
  .resolve(&wargs(&second_client))
  .await
  .unwrap();
  let err = query::user::delete_user(second.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);

  // Contended: the guard is a lock, not a check. Two super admins
  // demoting each other at the same instant are serialized, so
  // one commits and the other is refused — without the lock both
  // would see the other still standing and the instance would end
  // up with none. `second` (the last one right now) steps aside
  // for the pair, and takes the flag back afterwards so the
  // cleanup below is unchanged.
  let contender = |username: &str| CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
  };
  let first_contender =
    query::user::create_user(contender("guard-contended-a"))
      .await
      .unwrap();
  let second_contender =
    query::user::create_user(contender("guard-contended-b"))
      .await
      .unwrap();
  let set_super_admin = |id: &UserId, super_admin: bool| UpdateUser {
    id: id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: None,
    super_admin: Some(super_admin),
    cidr_whitelist: None,
  };
  query::user::update_user(set_super_admin(&second.id, false))
    .await
    .unwrap();
  let (a, b) = tokio::join!(
    query::user::update_user(set_super_admin(
      &first_contender.id,
      false
    )),
    query::user::update_user(set_super_admin(
      &second_contender.id,
      false
    ))
  );
  assert!(
    a.is_ok() != b.is_ok(),
    "exactly one mutual demotion may commit"
  );
  let err = a.err().or(b.err()).unwrap();
  assert_eq!(err.status, StatusCode::CONFLICT);
  // One of the pair is still standing.
  let still_standing = sqlx::query_scalar::<_, i64>(
    "SELECT COUNT(*) FROM users
     WHERE enabled AND admin AND super_admin",
  )
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(still_standing, 1);
  query::user::update_user(set_super_admin(&second.id, true))
    .await
    .unwrap();
  for id in [first_contender.id, second_contender.id] {
    query::user::delete_user(id).await.unwrap();
  }

  // Restore the other suites' super admins; with none, the
  // second is stood down behind the guard's back for cleanup.
  for id in &others {
    query::user::update_user(set_enabled(id, true))
      .await
      .unwrap();
  }
  if others.is_empty() {
    sqlx::query("UPDATE users SET super_admin = FALSE WHERE id = $1")
      .bind(crate::db::sql::id_uuid(&second.id).unwrap())
      .execute(crate::db::pool())
      .await
      .unwrap();
  }
  for id in [plain.id, minted.id, second.id] {
    query::user::delete_user(id).await.unwrap();
  }

  // ==== devices: writes kick the live connection ====

  let device = query::device::create_device(
    cicada_client::api::write::CreateDevice {
      name: String::from("guard-device"),
      public_keys: vec![test_public_key("guard-device-pk")],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    },
  )
  .await
  .unwrap();
  let connect =
    |device: &cicada_client::entities::device::DeviceRecord| {
      let (outbound, rx) = tokio::sync::mpsc::channel(8);
      let conn = DeviceConnection::new(
        device.clone(),
        test_public_key("guard-device-pk"),
        None,
        TEST_IP,
        String::from("9.9.9"),
        None,
        Vec::new(),
        Interest::default(),
        outbound,
      );
      registry::insert(conn.clone());
      (conn, rx)
    };
  let kicked = |rx: &mut tokio::sync::mpsc::Receiver<CoreWsFrame>| {
    matches!(rx.try_recv(), Ok(CoreWsFrame::Kick(_)))
  };

  // Admin only: a member's attempt leaves the connection alone.
  let (conn, mut rx) = connect(&device);
  let update = async |client: &Client| {
    UpdateDevice {
      id: device.id.clone(),
      name: Some(String::from("guard-device-renamed")),
      public_keys: None,
      enabled: None,
      groups: None,
      cidr_whitelist: None,
      key_max_age_secs: None,
      delete_after_disconnect_secs: None,
    }
    .resolve(&wargs(client))
    .await
  };
  let err = update(&member).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(!conn.is_cancelled());
  // Any update (the session may depend on enabled / groups) kicks
  // the connection with a Kick frame, so the reconnect
  // re-authenticates against the fresh row.
  let renamed = update(&admin).await.unwrap();
  assert_eq!(renamed.name, "guard-device-renamed");
  assert!(conn.is_cancelled());
  assert!(kicked(&mut rx));
  registry::remove(&conn);

  let (conn, mut rx) = connect(&device);
  let err = DeleteDevice {
    id: device.id.clone(),
  }
  .resolve(&wargs(&member))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(!conn.is_cancelled());
  DeleteDevice {
    id: device.id.clone(),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  assert!(conn.is_cancelled());
  assert!(kicked(&mut rx));
  registry::remove(&conn);
  assert!(query::device::get_device(&device.id.0).await.is_err());

  // ==== UpdateNode: write permission, managed tree, interpolation ====

  let key = seeded_memory_key("guard-key", 91).await;
  let fs = keyed_filesystem("guard-fs", &key.id).await;
  let folder =
    node(&fs.id, 1, "guard-folder", NodeKind::Folder).await;
  let file = node(&fs.id, 1, "guard.txt", NodeKind::File).await;
  let env_granted =
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from("guard-env-granted"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id;
  let env_other =
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from("guard-env-other"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id;
  // Read-only on the filesystem and the environment to start.
  let policy = query::policy::create_policy(CreatePolicy {
    encryption_keys: None,
    all_encryption_keys: false,
    name: String::from("guard-policy"),
    enabled: true,
    groups: Some(vec![String::from("guard-group")]),
    filesystems: Some(vec![fs.id.clone()]),
    all_filesystems: false,
    environments: Some(vec![env_granted.clone()]),
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
  })
  .await
  .unwrap();
  let set_policy = |filesystem_write: bool, secret_write: bool| {
    query::policy::update_policy(UpdatePolicy {
      encryption_keys: None,
      all_encryption_keys: None,
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      filesystems: None,
      all_filesystems: None,
      environments: None,
      all_environments: None,
      filesystem_write: Some(filesystem_write),
      secret_write: Some(secret_write),
    })
  };
  let update_node = |id: &NodeId| UpdateNode {
    id: id.clone(),
    parent: None,
    name: None,
    perm: None,
    checkpointing: None,
    interpolation: None,
    interpolated: None,
    environments: Vec::new(),
  };

  // Granted read-only: FORBIDDEN, before anything else is checked.
  let err = UpdateNode {
    checkpointing: Some(CheckpointingMode::Disabled),
    ..update_node(&file.id)
  }
  .resolve(&wargs(&member))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  set_policy(true, false).await.unwrap();
  let updated = UpdateNode {
    checkpointing: Some(CheckpointingMode::Disabled),
    ..update_node(&file.id)
  }
  .resolve(&wargs(&member))
  .await
  .unwrap();
  assert_eq!(updated.checkpointing, CheckpointingMode::Disabled);

  // Interpolating with an ungranted (or unknown) environment is
  // FORBIDDEN for non-admins; without interpolation the names are
  // not even resolved.
  let err = UpdateNode {
    interpolated: Some(true),
    environments: vec![String::from("guard-env-other")],
    ..update_node(&file.id)
  }
  .resolve(&wargs(&member))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  UpdateNode {
    interpolated: Some(false),
    environments: vec![String::from("guard-env-other")],
    ..update_node(&file.id)
  }
  .resolve(&wargs(&member))
  .await
  .unwrap();
  UpdateNode {
    interpolated: Some(true),
    environments: vec![String::from("guard-env-granted")],
    ..update_node(&file.id)
  }
  .resolve(&wargs(&member))
  .await
  .unwrap();

  // A provider-sourced filesystem: renames and reparenting
  // conflict with the synced tree (BAD_REQUEST, even for admins),
  // while the per-node modes stay editable.
  let provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("guard-fp"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://example.com"),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &UpdateFilesystem {
      source_environments: None,
      id: fs.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    },
    SourceChange::Set(fs_source::Source {
      environments: Vec::new(),
      filesystem: fs.id.clone(),
      provider: provider.id.clone(),
      repo: String::from("org/guard"),
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();
  for (label, request) in [
    (
      "rename",
      UpdateNode {
        name: Some(String::from("guard-renamed.txt")),
        ..update_node(&file.id)
      },
    ),
    (
      "reparent",
      UpdateNode {
        parent: Some(folder.inode),
        ..update_node(&file.id)
      },
    ),
    (
      "perm",
      UpdateNode {
        perm: Some(0o600),
        ..update_node(&file.id)
      },
    ),
  ] {
    let err = request.resolve(&wargs(&admin)).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{label}");
    assert!(
      format!("{:#}", err.error).contains("sourced from"),
      "{label}: {:#}",
      err.error
    );
  }
  let updated = UpdateNode {
    checkpointing: Some(CheckpointingMode::Enabled),
    ..update_node(&file.id)
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  assert_eq!(updated.name, "guard.txt");
  assert_eq!(updated.checkpointing, CheckpointingMode::Enabled);

  // ==== secret writes: secret_write, all-or-nothing batches ====

  let create_secret = |name: &str, environment: &EnvironmentId| {
    query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        name: String::from(name),
        environment: environment.clone(),
        description: String::new(),
      },
    )
  };
  let s_granted =
    create_secret("GUARD_GRANTED", &env_granted).await.unwrap();
  let s_other =
    create_secret("GUARD_OTHER", &env_other).await.unwrap();
  let set_data = async |client: &Client| {
    UpdateSecretData {
      id: s_granted.id.clone(),
      data: String::from("value"),
      checkpoint_name: Some(String::from("guard-checkpoint")),
      checkpoint_description: None,
    }
    .resolve(&wargs(client))
    .await
  };
  // A read-only environment grant: FORBIDDEN, no data written.
  let err = set_data(&member).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    query::secret::get_secret(&s_granted.id.0)
      .await
      .unwrap()
      .data
      .is_none()
  );
  // With secret_write the update lands, checkpointed (secrets
  // always checkpoint).
  set_policy(true, true).await.unwrap();
  let secret = set_data(&member).await.unwrap();
  assert_eq!(secret.data.as_deref(), Some("value"));
  let checkpoints = query::checkpoint::list_checkpoints(
    CheckpointTarget::Secret(s_granted.id.clone()),
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(checkpoints.len(), 1);
  assert_eq!(checkpoints[0].name, "guard-checkpoint");

  // A batch spanning a granted and an ungranted environment
  // follows the batch filter contract (like the node batches):
  // the ungranted id is dropped, the granted one archived.
  let deleted = BatchDeleteSecrets {
    ids: vec![s_granted.id.clone(), s_other.id.clone()],
  }
  .resolve(&wargs(&member))
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);
  assert_eq!(deleted[0].id.0, s_granted.id.0);
  assert!(
    query::secret::get_secret(&s_other.id.0)
      .await
      .unwrap()
      .archived
      .is_none(),
    "an ungranted id must be filtered out, not archived"
  );
  assert!(
    query::secret::get_secret(&s_granted.id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  );

  // ==== onboarding keys: no reads at all ====

  // An onboarding key exists to register a device, nothing more:
  // every content and dashboard read is FORBIDDEN (it holds no
  // policies, and the user-only surfaces refuse it outright).
  let onboarding_record =
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from("guard-onboarding-key"),
        public_key: Some(String::from("guard-onboarding-key-pk")),
        enabled: true,
        expires_at: None,
        groups: Some(vec![String::from("guard-group")]),
        cidr_whitelist: Vec::new(),
        device_key_max_age_secs: 0,
        device_delete_after_disconnect_secs: 0,
        issuer_id: None,
        rule_id: None,
      },
    )
    .await
    .unwrap();
  let onboarding = Client::OnboardingKey(onboarding_record.clone());
  let err = GetNode {
    id: file.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args(&onboarding))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "GetNode");
  let err = ListFilesystems {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
  }
  .resolve(&args(&onboarding))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "ListFilesystems");
  let err = FindSecret {
    name: String::from("GUARD_OTHER"),
    environment: String::from("guard-env-other"),
  }
  .resolve(&args(&onboarding))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "FindSecret");
  let err =
    GetCounts {}.resolve(&args(&onboarding)).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "GetCounts");
  let err = Search {
    keyword: String::from("guard-"),
  }
  .resolve(&args(&onboarding))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "Search");

  // And the write dispatcher refuses every request but the
  // registration itself, before the handlers are reached: the
  // batch writes would otherwise filter every id away and answer
  // an empty 200 instead of 403.
  let dispatch = async |request| {
    crate::api::write::dispatch(
      request,
      onboarding.clone(),
      TEST_IP,
      None,
      None,
      None,
      None,
    )
    .await
  };
  for request in [
    WriteRequest::BatchDeleteApiKeys(
      cicada_client::api::write::BatchDeleteApiKeys {
        ids: Vec::new(),
      },
    ),
    WriteRequest::BatchDeleteSecrets(BatchDeleteSecrets {
      ids: Vec::new(),
    }),
    WriteRequest::UpdateSecretData(UpdateSecretData {
      id: s_granted.id.clone(),
      data: String::from("value"),
      checkpoint_name: None,
      checkpoint_description: None,
    }),
  ] {
    let method: WriteRequestMethod = (&request).into();
    let err = dispatch(request).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{method}");
  }
  // CreateDevice is the exception: registering its device is what
  // an onboarding key is for.
  dispatch(WriteRequest::CreateDevice(
    cicada_client::api::write::CreateDevice {
      name: String::from("guard-onboarded-device"),
      public_keys: vec![test_public_key("guard-onboarded-device-pk")],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    },
  ))
  .await
  .unwrap();
  let onboarded = query::device::find_device_with_public_key(
    test_public_key("guard-onboarded-device-pk"),
  )
  .await
  .unwrap()
  .expect("the onboarding key registered its device");
  // The groups came from the key, as the resolver enforces.
  assert_eq!(onboarded.groups, ["guard-group"]);
  query::device::delete_device(onboarded.id.0).await.unwrap();

  // ==== admin-only reads ====

  let list_keys = async |client: &Client| {
    ListOnboardingKeys {
      terms: vec![String::from("guard-onboarding")],
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&args(client))
    .await
  };
  let listed = list_keys(&admin).await.unwrap();
  assert_eq!(
    listed.iter().map(|k| k.id.0.as_str()).collect::<Vec<_>>(),
    [onboarding_record.id.0.as_str()]
  );
  let fetched = GetOnboardingKey {
    id: onboarding_record.id.clone(),
  }
  .resolve(&args(&admin))
  .await
  .unwrap();
  assert_eq!(fetched.name, "guard-onboarding-key");
  for client in [&member, &onboarding] {
    let err = list_keys(client).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    let err = GetOnboardingKey {
      id: onboarding_record.id.clone(),
    }
    .resolve(&args(client))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  // The audit log is admin-only too.
  let list_logs = async |client: &Client, ips: &[&str]| {
    ListLogs {
      operations: Vec::new(),
      actors: Vec::new(),
      targets: Vec::new(),
      involving: Vec::new(),
      target_kinds: Vec::new(),
      target_names: Vec::new(),
      ips: ips.iter().map(|ip| ip.to_string()).collect(),
      methods: Vec::new(),
      failed: None,
      terms: Vec::new(),
      limit: Some(1),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&args(client))
    .await
  };
  list_logs(&admin, &[]).await.unwrap();
  let err = list_logs(&member, &[]).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // A malformed ips filter entry is refused rather than dropped,
  // but only once the caller passed the admin check: a member
  // learns nothing from its filters.
  list_logs(&admin, &["10.0.0.0/8", " ", "2001:db8::1"])
    .await
    .unwrap();
  let err = list_logs(&admin, &["10.0.0.0/8", "10.0.0.0/33"])
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let err = list_logs(&member, &["garbage"]).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // GetApiTokenInfo acts on the presented token session, whoever
  // the client is; without one it is a BAD_REQUEST.
  let session = crate::auth::token::TokenSession {
    id: new_id(),
    expires: chrono::Utc::now() + chrono::TimeDelta::hours(1),
    max_expires: chrono::Utc::now() + chrono::TimeDelta::hours(24),
  };
  let info = GetApiTokenInfo {}
    .resolve(&crate::api::ReadArgs {
      client: admin.clone(),
      token: Some(session.clone()),
      device_key: None,
      found_node: Default::default(),
    })
    .await
    .unwrap();
  assert_eq!(info.expires, session.expires);
  assert!((3590..=3600).contains(&info.ttl_seconds));
  let err =
    GetApiTokenInfo {}.resolve(&args(&admin)).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  // ==== unique names: CONFLICT ====

  // The name-availability pre-checks race with concurrent writes;
  // the unique indexes are the backstop, and the write dispatcher
  // maps their 23505 to CONFLICT (users map it in the query layer
  // already, the rest rely on the dispatcher).
  let err =
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from("guard-env-granted"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap_err();
  assert_eq!(
    conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );
  let err =
    query::filesystem::create_filesystem(filesystem_body("guard-fs"))
      .await
      .unwrap_err();
  assert_eq!(
    conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );
  let err = query::policy::create_policy(CreatePolicy {
    encryption_keys: None,
    all_encryption_keys: false,
    name: String::from("guard-policy"),
    enabled: true,
    groups: None,
    filesystems: None,
    all_filesystems: false,
    environments: None,
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
  })
  .await
  .unwrap_err();
  assert_eq!(
    conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );
  let err = query::user::create_user(CreateUser {
    username: String::from("guard-member"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  // Idempotent: an already mapped error passes through unchanged.
  assert_eq!(
    conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );

  // ==== unknown ids: BAD REQUEST ====

  // The same mapper covers the other constraint a write can trip:
  // a well formed id with no row behind it reaches the foreign
  // key, which is the caller's mistake (a purged filesystem in a
  // policy's list), not a server error.
  {
    use cicada_client::entities::{
      filesystem::FilesystemId, typeid::ResourceId as _,
    };

    let err = query::policy::create_policy(CreatePolicy {
      encryption_keys: None,
      all_encryption_keys: false,
      name: String::from("guard-policy-unknown-filesystem"),
      enabled: true,
      groups: None,
      filesystems: Some(vec![FilesystemId::from_u128(
        new_id().as_u128(),
      )]),
      all_filesystems: false,
      environments: None,
      all_environments: false,
      filesystem_write: false,
      secret_write: false,
    })
    .await
    .unwrap_err();
    assert_eq!(
      conflict_on_unique_violation(err).status,
      StatusCode::BAD_REQUEST
    );
    // The whole create rolled back with it.
    assert_eq!(
      query::policy::get_policy(String::from(
        "guard-policy-unknown-filesystem"
      ))
      .await
      .unwrap_err()
      .status,
      StatusCode::NOT_FOUND
    );
  }

  // Purge the fixtures so later suites see an unchanged db.
  query::policy::delete_policy(policy.id).await.unwrap();
  query::onboarding_key::delete_onboarding_key(
    onboarding_record.id.0,
  )
  .await
  .unwrap();
  // The batch above archived s_granted: one delete purges it;
  // s_other is still active and takes both stages.
  query::secret::delete_secret(s_granted.id.0).await.unwrap();
  query::secret::delete_secret(s_other.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(s_other.id.0).await.unwrap();
  purge_fs(&fs.id).await;
  fp::delete_provider(provider.id.0.clone()).await.unwrap();
  fp::delete_provider(provider.id.0).await.unwrap();
  purge_env(&env_granted).await;
  purge_env(&env_other).await;
  purge_key(&key.id).await;
}
