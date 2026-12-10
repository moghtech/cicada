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

  // ==== users: the admin's privileges ====

  // Granting admin (on create or update), editing an admin at all,
  // and deleting one take an admin: a manager holding every
  // capability gets FORBIDDEN on each, an admin succeeds.
  let manager = manager_client("guard-manager").await;
  let root_record = query::user::create_user(CreateUser {
    username: String::from("guard-root"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let root = Client::User(
    query::user::get_user_entity(root_record.id.0.clone())
      .await
      .unwrap(),
  );
  let new_user = |admin: bool| CreateUser {
    username: format!("guard-minted-{admin}"),
    password: Some(String::from("guard-password-1")),
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(admin),
    cidr_whitelist: None,
  };
  let err =
    new_user(true).resolve(&wargs(&manager)).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let plain =
    new_user(false).resolve(&wargs(&manager)).await.unwrap();
  let minted = new_user(true).resolve(&wargs(&root)).await.unwrap();
  assert!(minted.admin);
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
      cidr_whitelist: None,
    }
    .resolve(&wargs(&root))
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
    cidr_whitelist: None,
  }
  .resolve(&wargs(&root))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let flag_update = |id: &UserId, admin: Option<bool>| UpdateUser {
    id: id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin,
    cidr_whitelist: None,
  };
  let err = flag_update(&member_id, Some(true))
    .resolve(&wargs(&manager))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // Any edit of an admin by a manager, even one that touches no
  // flag, is refused (disabling would be a lockout).
  let err = UpdateUser {
    id: root_record.id.clone(),
    username: None,
    enabled: Some(false),
    groups: None,
    admin: None,
    cidr_whitelist: None,
  }
  .resolve(&wargs(&manager))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = DeleteUser {
    id: root_record.id.clone(),
  }
  .resolve(&wargs(&manager))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // The admin grants and revokes freely.
  let promoted = flag_update(&member_id, Some(true))
    .resolve(&wargs(&root))
    .await
    .unwrap();
  assert!(promoted.admin);
  let demoted = flag_update(&member_id, Some(false))
    .resolve(&wargs(&root))
    .await
    .unwrap();
  assert!(!demoted.admin);

  // ==== users: the identity capabilities never reach an admin ====

  // Another admin is an admin's to manage: a manager's edit of one
  // (disabling, renaming, regrouping, whitelisting), delete, or end
  // of its sessions is FORBIDDEN, and a batch delete drops it. An
  // admin does all of it.
  let peer_record = query::user::create_user(CreateUser {
    username: String::from("guard-peer-admin"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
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
    let err = body.resolve(&wargs(&manager)).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{what}");
    assert!(
      format!("{:#}", err.error)
        .contains("Only an admin can update another admin"),
      "{what}: {:#}",
      err.error
    );
  }
  let err = DeleteUser {
    id: peer_id.clone(),
  }
  .resolve(&wargs(&manager))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error)
      .contains("Only an admin can delete an admin"),
    "{:#}",
    err.error
  );
  let err = EndUserSessions {
    id: Some(peer_id.clone()),
  }
  .resolve(&wargs(&manager))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // A manager's batch drops the admin and deletes the user without
  // admin.
  let batch_plain = query::user::create_user(CreateUser {
    username: String::from("guard-batch-plain"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let deleted = BatchDeleteUsers {
    ids: vec![peer_id.clone(), batch_plain.id.clone()],
  }
  .resolve(&wargs(&manager))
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
  // An admin manages the admin.
  let disabled = edit(Some(false), None, None, None)
    .resolve(&wargs(&root))
    .await
    .unwrap();
  assert!(!disabled.enabled);
  EndUserSessions {
    id: Some(peer_id.clone()),
  }
  .resolve(&wargs(&root))
  .await
  .unwrap();
  DeleteUser {
    id: peer_id.clone(),
  }
  .resolve(&wargs(&root))
  .await
  .unwrap();

  // ==== users: the target rules hold under the guard's lock ====

  // Who may edit or delete whom is decided again on the target's
  // row as the write locks it, under the guard's lock: a target
  // promoted to admin while a manager's write waits for the lock is
  // refused (403), or spared by a batch, like one promoted before
  // the write, rather than edited on the strength of the read
  // before it.

  /// Promotes `target` to admin in a transaction it keeps open,
  /// holding the guard's lock too (as a concurrent guarded write
  /// would), waits until `write` (spawned) queues behind it (for the
  /// guard's lock, or for the target's row, which the write of a key
  /// the target owns locks), then commits and lets the write go.
  async fn promoted_meanwhile<T: Send + 'static>(
    target: &UserId,
    write: impl std::future::Future<Output = T> + Send + 'static,
  ) -> T {
    let mut tx = crate::db::pool().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
      .bind(query::user::ADMIN_LOCK)
      .execute(&mut *tx)
      .await
      .unwrap();
    let target = crate::db::sql::id_uuid(target).unwrap();
    sqlx::query("UPDATE users SET admin = TRUE WHERE id = $1")
      .bind(target)
      .execute(&mut *tx)
      .await
      .unwrap();
    let write = tokio::spawn(write);
    assert_blocked(
      &write,
      &[backend_pid(&mut tx).await],
      "the write",
    )
    .await;
    tx.commit().await.unwrap();
    write.await.unwrap()
  }
  let raced = async |username: &str| {
    query::user::create_user(CreateUser {
      username: String::from(username),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      cidr_whitelist: None,
    })
    .await
    .unwrap()
  };
  let raced_update = raced("guard-raced-update").await;
  let err = promoted_meanwhile(&raced_update.id, {
    let (request, args) = (
      UpdateUser {
        id: raced_update.id.clone(),
        username: None,
        enabled: Some(false),
        groups: None,
        admin: None,
        cidr_whitelist: None,
      },
      wargs(&manager),
    );
    async move { request.resolve(&args).await }
  })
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
  let err = promoted_meanwhile(&raced_delete.id, {
    let (request, args) = (
      DeleteUser {
        id: raced_delete.id.clone(),
      },
      wargs(&manager),
    );
    async move { request.resolve(&args).await }
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  query::user::get_user(&raced_delete.id.0).await.unwrap();
  let raced_batch = raced("guard-raced-batch").await;
  let deleted = promoted_meanwhile(&raced_batch.id, {
    let (request, args) = (
      BatchDeleteUsers {
        ids: vec![raced_batch.id.clone()],
      },
      wargs(&manager),
    );
    async move { request.resolve(&args).await }
  })
  .await
  .unwrap();
  assert!(deleted.is_empty(), "{deleted:?}");
  query::user::get_user(&raced_batch.id.0).await.unwrap();

  // The keys a user owns follow the same rule, decided again on the
  // owner's row as the key's write locks it: a manager's update or
  // batch delete of a key whose owner is promoted to admin meanwhile
  // is refused (403), or spares the key, rather than run on the
  // strength of the read before it.
  {
    use cicada_client::api::write::{
      BatchDeleteApiKeys, BatchDeleteSigningKeys, UpdateApiKey,
      UpdateSigningKey,
    };

    let owner = raced("guard-raced-keys").await;
    let demote = async || {
      sqlx::query("UPDATE users SET admin = FALSE WHERE id = $1")
        .bind(crate::db::sql::id_uuid(&owner.id).unwrap())
        .execute(crate::db::pool())
        .await
        .unwrap();
    };
    let api_key = query::api_key::create_api_key(
      query::api_key::CreateApiKeyQuery {
        user: owner.id.clone(),
        name: String::from("guard-raced-api-key"),
        key: String::from("K_guard_raced_api_key_K"),
        secret: String::from("not-a-hash"),
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap();
    let signing_key = query::signing_key::create_signing_key(
      query::signing_key::CreateSigningKeyQuery {
        user: owner.id.clone(),
        name: String::from("guard-raced-signing-key"),
        public_key: test_public_key("guard-raced-signing-key"),
        post_quantum: None,
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap();

    let err = promoted_meanwhile(&owner.id, {
      let (request, args) = (
        UpdateApiKey {
          id: api_key.id.clone(),
          name: None,
          enabled: Some(false),
          cidr_whitelist: None,
        },
        wargs(&manager),
      );
      async move { request.resolve(&args).await }
    })
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "UpdateApiKey");
    demote().await;
    let deleted = promoted_meanwhile(&owner.id, {
      let (request, args) = (
        BatchDeleteApiKeys {
          ids: vec![api_key.id.clone()],
        },
        wargs(&manager),
      );
      async move { request.resolve(&args).await }
    })
    .await
    .unwrap();
    assert!(deleted.is_empty(), "{deleted:?}");
    assert!(
      query::api_key::find_api_key(api_key.key.clone())
        .await
        .unwrap()
        .enabled
    );
    demote().await;

    let err = promoted_meanwhile(&owner.id, {
      let (request, args) = (
        UpdateSigningKey {
          id: signing_key.id.clone(),
          name: None,
          enabled: Some(false),
          cidr_whitelist: None,
        },
        wargs(&manager),
      );
      async move { request.resolve(&args).await }
    })
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "UpdateSigningKey");
    demote().await;
    let deleted = promoted_meanwhile(&owner.id, {
      let (request, args) = (
        BatchDeleteSigningKeys {
          ids: vec![signing_key.id.clone()],
        },
        wargs(&manager),
      );
      async move { request.resolve(&args).await }
    })
    .await
    .unwrap();
    assert!(deleted.is_empty(), "{deleted:?}");
    assert!(
      query::signing_key::find_signing_key(&signing_key.public_key)
        .await
        .unwrap()
        .is_some_and(|key| key.enabled)
    );
    demote().await;

    // Without the race, the same writes are the manager's to make.
    UpdateApiKey {
      id: api_key.id.clone(),
      name: None,
      enabled: Some(false),
      cidr_whitelist: None,
    }
    .resolve(&wargs(&manager))
    .await
    .unwrap();
    let deleted = BatchDeleteSigningKeys {
      ids: vec![signing_key.id.clone()],
    }
    .resolve(&wargs(&manager))
    .await
    .unwrap();
    assert_eq!(deleted.len(), 1);
    query::user::delete_user(owner.id).await.unwrap();
  }

  for user in [raced_update, raced_delete, raced_batch] {
    query::user::delete_user(user.id).await.unwrap();
  }

  // ==== users: the last admin stays ====

  // Demoting, disabling or deleting the last acting admin (enabled
  // and admin) is refused at the query layer with CONFLICT, whoever
  // asks and however: with none left nobody could grant the flag
  // again. The other admins are stood down for the check and
  // restored after.
  let others = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT id FROM users WHERE enabled AND admin AND id <> $1",
  )
  .bind(crate::db::sql::id_uuid(&root_record.id).unwrap())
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
    cidr_whitelist: None,
  };
  for id in &others {
    query::user::update_user(set_enabled(id, false))
      .await
      .unwrap();
  }
  let stand_down =
    |enabled: Option<bool>, admin: Option<bool>| UpdateUser {
      id: root_record.id.clone(),
      username: None,
      enabled,
      groups: None,
      admin,
      cidr_whitelist: None,
    };
  for body in
    [stand_down(Some(false), None), stand_down(None, Some(false))]
  {
    let err = query::user::update_user(body).await.unwrap_err();
    assert_eq!(err.status, StatusCode::CONFLICT);
  }
  let err = query::user::delete_user(root_record.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  // A batch holding the last one is refused whole: the plain
  // user in it survives too.
  let err = query::user::batch_delete_users(
    vec![plain.id.clone(), root_record.id.clone()],
    false,
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  query::user::get_user(&plain.id.0).await.unwrap();
  // The refused writes rolled back, and a harmless edit of the
  // last admin still goes through.
  let still = query::user::get_user(&root_record.id.0).await.unwrap();
  assert!(still.enabled && still.admin);
  let renamed = query::user::update_user(UpdateUser {
    id: root_record.id.clone(),
    username: Some(String::from("guard-root-renamed")),
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  assert_eq!(renamed.username, "guard-root-renamed");
  // With a second admin standing, the first may go (here through
  // the api: an admin deleting an admin), and then the second is
  // the last.
  let second = query::user::create_user(CreateUser {
    username: String::from("guard-root-2"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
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
    id: root_record.id.clone(),
  }
  .resolve(&wargs(&second_client))
  .await
  .unwrap();
  let err = query::user::delete_user(second.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);

  // Contended: the guard is a lock, not a check. Two admins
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
  let set_admin = |id: &UserId, admin: bool| UpdateUser {
    id: id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: Some(admin),
    cidr_whitelist: None,
  };
  query::user::update_user(set_admin(&second.id, false))
    .await
    .unwrap();
  let (a, b) = tokio::join!(
    query::user::update_user(set_admin(&first_contender.id, false)),
    query::user::update_user(set_admin(&second_contender.id, false))
  );
  assert!(
    a.is_ok() != b.is_ok(),
    "exactly one mutual demotion may commit"
  );
  let err = a.err().or(b.err()).unwrap();
  assert_eq!(err.status, StatusCode::CONFLICT);
  // One of the pair is still standing.
  let still_standing = sqlx::query_scalar::<_, i64>(
    "SELECT COUNT(*) FROM users WHERE enabled AND admin",
  )
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(still_standing, 1);
  query::user::update_user(set_admin(&second.id, true))
    .await
    .unwrap();
  for id in [first_contender.id, second_contender.id] {
    query::user::delete_user(id).await.unwrap();
  }

  // Restore the other admins; with none, the second is stood down
  // behind the guard's back for cleanup.
  for id in &others {
    query::user::update_user(set_enabled(id, true))
      .await
      .unwrap();
  }
  if others.is_empty() {
    sqlx::query("UPDATE users SET admin = FALSE WHERE id = $1")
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
      checkpoint_retention: None,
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
      checkpoint_retention: None,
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
    name: String::from("guard-policy"),
    enabled: true,
    groups: Some(vec![String::from("guard-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::FileRead,
    ]),
    environments: scope(Some(vec![env_granted.clone()])),
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let set_policy = |file_writes: bool, secret_writes: bool| {
    let mut capabilities =
      vec![Capability::SecretRead, Capability::FileRead];
    if file_writes {
      capabilities.extend(FILE_WRITES);
    }
    if secret_writes {
      capabilities.extend(SECRET_WRITES);
    }
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: Some(capabilities),
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
  };
  let update_node = |id: &NodeId| UpdateNode {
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
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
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
        checkpoint_retention: None,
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
        post_quantum: None,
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
      groups: Vec::new(),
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
    key: crate::auth::middleware::KeySession::ApiKey(
      cicada_client::entities::api_key::ApiKeyId::from_u128(1),
    ),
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
      checkpoint_retention: None,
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
    name: String::from("guard-policy"),
    enabled: true,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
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
      name: String::from("guard-policy-unknown-filesystem"),
      enabled: true,
      groups: None,
      roles: None,
      capabilities: Some(vec![Capability::FileRead]),
      environments: None,
      filesystems: scope(Some(vec![FilesystemId::from_u128(
        new_id().as_u128(),
      )])),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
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
