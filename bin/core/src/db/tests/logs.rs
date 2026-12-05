use super::*;

pub(super) async fn logs_suite() {
  use cicada_client::entities::{
    ClientType,
    log::{LogOperation, LogTargetKind},
    typeid::decode_any,
  };

  use crate::db::query::log::{CreateLogQuery, LogFilters};
  use crate::db::sql::new_id;

  let alice = new_id();
  let laptop = new_id();
  let filesystem = new_id();
  let secret = new_id();

  // A read addressing no particular resource.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Read,
    method: String::from("ListSecrets"),
    actor_type: ClientType::User,
    actor_id: alice,
    actor_name: String::from("alice"),
    ip: TEST_IP,
    target_type: None,
    target_id: None,
    target_name: None,
    target_filesystem: None,
    target_environments: Vec::new(),
    login_expires_at: None,
    read_dedupe_disabled: false,
    error: None,
  })
  .await
  .unwrap();
  // A create, targeting the created secret by name.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Create,
    method: String::from("CreateSecret"),
    actor_type: ClientType::User,
    actor_id: alice,
    actor_name: String::from("alice"),
    ip: TEST_IP,
    target_type: Some(LogTargetKind::Secret),
    target_id: None,
    target_name: Some(String::from("db-password")),
    target_filesystem: None,
    target_environments: Vec::new(),
    login_expires_at: None,
    read_dedupe_disabled: false,
    error: None,
  })
  .await
  .unwrap();
  // A device read targeting a filesystem by id.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Read,
    method: String::from("GetFilesystem"),
    actor_type: ClientType::Device,
    actor_id: laptop,
    actor_name: String::from("laptop"),
    ip: TEST_IP,
    target_type: Some(LogTargetKind::Filesystem),
    target_id: Some(filesystem),
    target_name: None,
    target_filesystem: None,
    target_environments: Vec::new(),
    login_expires_at: None,
    read_dedupe_disabled: false,
    error: None,
  })
  .await
  .unwrap();
  // A failed delete targeting a secret by id.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Delete,
    method: String::from("DeleteSecret"),
    actor_type: ClientType::User,
    actor_id: alice,
    actor_name: String::from("alice"),
    ip: TEST_IP,
    target_type: Some(LogTargetKind::Secret),
    target_id: Some(secret),
    target_name: None,
    target_filesystem: None,
    target_environments: Vec::new(),
    login_expires_at: None,
    read_dedupe_disabled: false,
    error: Some(String::from("secret is in use")),
  })
  .await
  .unwrap();

  // The full list comes back newest first with round tripped
  // typeid encodings.
  let all = query::log::list_logs(
    LogFilters::default(),
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    all.len(),
    4,
    "the logs table holds rows this suite did not write: {:?}",
    all
      .iter()
      .map(|log| (log.method.as_str(), log.actor.name.as_str()))
      .collect::<Vec<_>>()
  );
  assert!(all.windows(2).all(|w| w[0].created_at >= w[1].created_at));
  let delete = &all[0];
  assert_eq!(delete.method, "DeleteSecret");
  assert_eq!(delete.operation, LogOperation::Delete);
  assert_eq!(delete.actor.kind, ClientType::User);
  assert!(
    delete.actor.id.starts_with("user_"),
    "{}",
    delete.actor.id
  );
  assert_eq!(decode_any(&delete.actor.id).unwrap(), alice.as_u128());
  let target = delete.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Secret);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    secret.as_u128()
  );
  assert_eq!(target.name, None);
  assert_eq!(delete.error.as_deref(), Some("secret is in use"));

  let create =
    all.iter().find(|log| log.method == "CreateSecret").unwrap();
  let target = create.target.as_ref().unwrap();
  assert_eq!(target.id, None);
  assert_eq!(target.name.as_deref(), Some("db-password"));
  assert_eq!(create.error, None);
  let get_fs = all
    .iter()
    .find(|log| log.method == "GetFilesystem")
    .unwrap();
  assert!(get_fs.actor.id.starts_with("dev_"), "{}", get_fs.actor.id);
  assert!(
    get_fs
      .target
      .as_ref()
      .unwrap()
      .id
      .as_ref()
      .unwrap()
      .starts_with("fs_")
  );
  assert!(
    all
      .iter()
      .find(|log| log.method == "ListSecrets")
      .unwrap()
      .target
      .is_none()
  );

  // Each filter narrows independently; empty means no filter.
  let reads = query::log::list_logs(
    LogFilters {
      operations: vec![LogOperation::Read],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(reads.len(), 2);
  assert!(
    reads.iter().all(|log| log.operation == LogOperation::Read)
  );
  let by_alice = query::log::list_logs(
    LogFilters {
      actors: vec![alice],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(by_alice.len(), 3);
  let on_filesystem = query::log::list_logs(
    LogFilters {
      targets: vec![filesystem],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(on_filesystem.len(), 1);
  assert_eq!(on_filesystem[0].method, "GetFilesystem");
  let on_secrets = query::log::list_logs(
    LogFilters {
      target_kinds: vec![LogTargetKind::Secret],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(on_secrets.len(), 2);
  // The failed filter splits the trail by outcome: the failed
  // delete alone, then the three that succeeded; unset is no
  // filter (the full list above).
  let failed = query::log::list_logs(
    LogFilters {
      failed: Some(true),
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(failed.len(), 1);
  assert_eq!(failed[0].method, "DeleteSecret");
  let succeeded = query::log::list_logs(
    LogFilters {
      failed: Some(false),
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(succeeded.len(), 3);
  assert!(succeeded.iter().all(|log| log.error.is_none()));
  // Filters compose: alice's failed secret deletes from 10/8.
  let combined = query::log::list_logs(
    LogFilters {
      operations: vec![LogOperation::Delete],
      actors: vec![alice],
      targets: vec![secret],
      involving: Vec::new(),
      target_kinds: vec![LogTargetKind::Secret],
      target_names: Vec::new(),
      ips: vec!["10.0.0.0/8".parse().unwrap()],
      methods: vec![String::from("DeleteSecret")],
      failed: Some(true),
      environment_ids: None,
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(combined.len(), 1);
  assert_eq!(combined[0].method, "DeleteSecret");

  // Terms match method, actor name, target name and (on a failed
  // request) the error message, all case insensitive substrings,
  // ANDed together.
  let by_method = query::log::list_logs(
    LogFilters::default(),
    &[String::from("getfiles")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(by_method.len(), 1);
  // The methods filter is exact (the dashboard's method ranking
  // links with it): a prefix of the name matches nothing, the
  // entries OR together.
  let methods = async |methods: &[&str]| {
    query::log::list_logs(
      LogFilters {
        methods: methods.iter().map(|m| m.to_string()).collect(),
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .into_iter()
    .map(|log| log.method)
    .collect::<Vec<_>>()
  };
  assert_eq!(methods(&["GetFilesystem"]).await, ["GetFilesystem"]);
  assert!(methods(&["GetFile"]).await.is_empty());
  assert!(methods(&["getfilesystem"]).await.is_empty());
  let mut two = methods(&["GetFilesystem", "DeleteSecret"]).await;
  two.sort();
  assert_eq!(two, ["DeleteSecret", "GetFilesystem"]);
  let by_actor_and_target = query::log::list_logs(
    LogFilters::default(),
    &[String::from("alice"), String::from("db-pass")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(by_actor_and_target.len(), 1);
  assert_eq!(by_actor_and_target[0].method, "CreateSecret");
  let by_error = query::log::list_logs(
    LogFilters::default(),
    &[String::from("IN USE")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(by_error.len(), 1);
  assert_eq!(by_error[0].method, "DeleteSecret");

  // Pagination.
  let page = query::log::list_logs(
    LogFilters::default(),
    &[],
    Page { limit: 3, page: 0 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(page.len(), 3);
  let page = query::log::list_logs(
    LogFilters::default(),
    &[],
    Page { limit: 3, page: 1 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(page.len(), 1);

  // Audit enrichment lookups tolerate missing nodes.
  assert_eq!(
    query::log::node_audit_info(new_id()).await.unwrap(),
    None
  );

  // ==== GetActivity: the dashboard summary over the same rows ====
  {
    use cicada_client::api::read::GetActivity;
    use mogh_resolver::Resolve as _;

    let admin =
      super::user_client("logs-activity-admin", true, Vec::new())
        .await;
    let member =
      super::user_client("logs-activity-member", false, Vec::new())
        .await;
    // Admin only, like ListLogs.
    let err = GetActivity::default()
      .resolve(&super::read_args(member))
      .await
      .unwrap_err();
    assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
    // An unknown time zone is a bad request, not a server error.
    let err = GetActivity {
      timezone: Some(String::from("Mars/Olympus_Mons")),
      ..Default::default()
    }
    .resolve(&super::read_args(admin.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);

    let activity = GetActivity {
      days: Some(3),
      timezone: Some(String::from("Europe/Berlin")),
      top: Some(1),
    }
    .resolve(&super::read_args(admin.clone()))
    .await
    .unwrap();
    assert_eq!(activity.days, 3);
    assert_eq!(activity.timezone, "Europe/Berlin");
    // Every day of the window is present, oldest first, and the
    // four seed rows (all created just now) land in today's
    // bucket: two successful reads, one successful create, one
    // failed delete.
    assert_eq!(activity.buckets.len(), 3);
    assert!(
      activity.buckets.windows(2).all(|w| w[0].date < w[1].date),
      "{:?}",
      activity.buckets
    );
    let today = activity.buckets.last().unwrap();
    assert_eq!((today.reads, today.writes, today.errors), (2, 1, 1));
    assert!(
      activity.buckets[..2]
        .iter()
        .all(|b| (b.reads, b.writes, b.errors) == (0, 0, 0))
    );
    // The last bucket is today's calendar day in the requested
    // zone, not in UTC or the server's zone.
    let today_in_berlin = sqlx::query_scalar::<_, String>(
      "SELECT to_char(now() AT TIME ZONE 'Europe/Berlin',
        'YYYY-MM-DD')",
    )
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
    assert_eq!(today.date, today_in_berlin);
    // The operation mix counts failed requests too.
    let requests = |op| {
      activity
        .operations
        .iter()
        .find(|o| o.operation == op)
        .map(|o| o.requests)
    };
    assert_eq!(requests(LogOperation::Read), Some(2));
    assert_eq!(requests(LogOperation::Create), Some(1));
    assert_eq!(requests(LogOperation::Delete), Some(1));
    assert_eq!(requests(LogOperation::Update), None);
    // The two sides of the summary agree: every request of the
    // window lands in exactly one bucket.
    assert_eq!(
      activity
        .buckets
        .iter()
        .map(|b| b.reads + b.writes + b.errors)
        .sum::<u64>(),
      activity.operations.iter().map(|o| o.requests).sum::<u64>()
    );
    // The ranked lists honour `top`: alice made 3 of the 4
    // requests (one failed), so she outranks the device.
    assert_eq!(activity.actors.len(), 1);
    let top_actor = &activity.actors[0];
    assert_eq!(top_actor.kind, ClientType::User);
    assert_eq!(decode_any(&top_actor.id).unwrap(), alice.as_u128());
    assert_eq!(top_actor.name, "alice");
    assert_eq!((top_actor.requests, top_actor.errors), (3, 1));
    assert_eq!(activity.methods.len(), 1);
    assert_eq!(activity.methods[0].requests, 1);
    // The four methods tie at one request, so the name breaks the
    // tie and the ranking stays stable across calls.
    assert_eq!(activity.methods[0].method, "CreateSecret");
    // The device's filesystem read ranks the filesystem, which
    // no row of the filesystems table backs (nameless).
    assert_eq!(activity.filesystems.len(), 1);
    let top_fs = &activity.filesystems[0];
    assert_eq!(decode_any(&top_fs.id).unwrap(), filesystem.as_u128());
    assert_eq!(top_fs.name, None);
    assert_eq!(
      (top_fs.reads, top_fs.writes, top_fs.errors),
      (1, 0, 0)
    );
    // No environment was addressed.
    assert!(activity.environments.is_empty());

    // One more entry of room brings in the device: actors rank
    // per (type, id), so a device is an actor of its own, carrying
    // the device id prefix and its own name snapshot.
    let wider = GetActivity {
      days: Some(3),
      timezone: Some(String::from("Europe/Berlin")),
      top: Some(2),
    }
    .resolve(&super::read_args(admin))
    .await
    .unwrap();
    assert_eq!(wider.actors.len(), 2);
    let device_actor = &wider.actors[1];
    assert_eq!(device_actor.kind, ClientType::Device);
    assert!(
      device_actor.id.starts_with("dev_"),
      "{}",
      device_actor.id
    );
    assert_eq!(
      decode_any(&device_actor.id).unwrap(),
      laptop.as_u128()
    );
    assert_eq!(device_actor.name, "laptop");
    assert_eq!((device_actor.requests, device_actor.errors), (1, 0));
  }

  // Repeated successful reads of the same resource by the same
  // client within the dedupe window collapse into one row with an
  // incremented count; updated_at tracks the latest read while
  // created_at stays at the first.
  let node = new_id();
  let read_file =
    |actor_id, actor_name: &str, error: Option<&str>| {
      query::log::create_log(CreateLogQuery {
        operation: LogOperation::Read,
        method: String::from("ReadFile"),
        actor_type: ClientType::User,
        actor_id,
        actor_name: String::from(actor_name),
        ip: TEST_IP,
        target_type: Some(LogTargetKind::Node),
        target_id: Some(node),
        target_name: Some(String::from("notes.txt")),
        target_filesystem: Some(filesystem),
        target_environments: Vec::new(),
        login_expires_at: None,
        read_dedupe_disabled: false,
        error: error.map(String::from),
      })
    };
  let first = read_file(alice, "alice", None).await.unwrap();
  assert_eq!(first.count, 1);
  let second = read_file(alice, "alice", None).await.unwrap();
  assert_eq!(second.id.0, first.id.0);
  assert_eq!(second.count, 2);
  assert_eq!(second.created_at, first.created_at);
  assert!(second.updated_at >= first.updated_at);
  // A different client reading the same file gets its own row.
  let other = read_file(laptop, "laptop", None).await.unwrap();
  assert_ne!(other.id.0, first.id.0);
  assert_eq!(other.count, 1);
  // Failed reads never dedupe: every failure gets its own row.
  let failed =
    read_file(alice, "alice", Some("denied")).await.unwrap();
  let failed_again =
    read_file(alice, "alice", Some("denied")).await.unwrap();
  assert_ne!(failed_again.id.0, failed.id.0);
  assert_eq!(failed_again.count, 1);
  // With the dedupe disabled (the audit_read_dedupe_disabled core
  // config), identical successful reads insert their own rows —
  // and never merge into an existing windowed row either.
  let no_dedupe = || {
    query::log::create_log(CreateLogQuery {
      operation: LogOperation::Read,
      method: String::from("ReadFile"),
      actor_type: ClientType::User,
      actor_id: alice,
      actor_name: String::from("alice"),
      ip: TEST_IP,
      target_type: Some(LogTargetKind::Node),
      target_id: Some(node),
      target_name: Some(String::from("notes.txt")),
      target_filesystem: Some(filesystem),
      target_environments: Vec::new(),
      login_expires_at: None,
      read_dedupe_disabled: true,
      error: None,
    })
  };
  let raw = no_dedupe().await.unwrap();
  let raw_again = no_dedupe().await.unwrap();
  assert_ne!(raw.id.0, first.id.0);
  assert_ne!(raw_again.id.0, raw.id.0);
  assert_eq!(raw_again.count, 1);
  // Identical writes never dedupe either.
  let write_file = || {
    query::log::create_log(CreateLogQuery {
      operation: LogOperation::Update,
      method: String::from("UpdateNodeData"),
      actor_type: ClientType::User,
      actor_id: alice,
      actor_name: String::from("alice"),
      ip: TEST_IP,
      target_type: Some(LogTargetKind::Node),
      target_id: Some(node),
      target_name: Some(String::from("notes.txt")),
      target_filesystem: Some(filesystem),
      target_environments: Vec::new(),
      login_expires_at: None,
      read_dedupe_disabled: false,
      error: None,
    })
  };
  let write = write_file().await.unwrap();
  let write_again = write_file().await.unwrap();
  assert_ne!(write_again.id.0, write.id.0);
  assert_eq!(write_again.count, 1);

  // Node rows carry their owning filesystem in target_filesystem:
  // the targets filter matches it, so filtering by a filesystem
  // surfaces node activity without satellite rows, and the target
  // surfaces the encoded filesystem id.
  let on_filesystem = query::log::list_logs(
    LogFilters {
      targets: vec![filesystem],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert!(
    on_filesystem
      .iter()
      .any(|log| log.method == "GetFilesystem")
  );
  let read = on_filesystem
    .iter()
    .find(|log| log.method == "ReadFile")
    .expect("node read should match the filesystem filter");
  let fs_ref =
    read.target.as_ref().unwrap().filesystem.as_ref().unwrap();
  assert!(fs_ref.0.starts_with("fs_"), "{}", fs_ref.0);
  assert_eq!(decode_any(&fs_ref.0).unwrap(), filesystem.as_u128());

  // Interpolated file reads carry the environments applied, in
  // request order, each with the name snapshot and the resolved
  // id (None when no active environment had the name). The
  // environment set is part of the dedupe key: the same file read
  // with different environments reveals different secrets, so it
  // records apart from the plain read and from other sets; the
  // targets filter matches the environment ids.
  {
    use crate::db::query::log::AuditEnvironment;

    let prod = new_id();
    let staging = new_id();
    let interpolated = |environments: Vec<AuditEnvironment>| {
      query::log::create_log(CreateLogQuery {
        operation: LogOperation::Read,
        method: String::from("ReadFile"),
        actor_type: ClientType::User,
        actor_id: alice,
        actor_name: String::from("alice"),
        ip: TEST_IP,
        target_type: Some(LogTargetKind::Node),
        target_id: Some(node),
        target_name: Some(String::from("notes.txt")),
        target_filesystem: Some(filesystem),
        target_environments: environments,
        login_expires_at: None,
        read_dedupe_disabled: false,
        error: None,
      })
    };
    let prod_ghost = || {
      vec![
        AuditEnvironment {
          id: Some(prod),
          name: String::from("prod"),
        },
        AuditEnvironment {
          id: None,
          name: String::from("ghost"),
        },
      ]
    };
    let with_prod = interpolated(prod_ghost()).await.unwrap();
    // Apart from the plain read of the same file (`first`), which
    // deduped earlier in this suite.
    assert_ne!(with_prod.id.0, first.id.0);
    assert_eq!(with_prod.count, 1);
    let environments =
      &with_prod.target.as_ref().unwrap().environments;
    assert_eq!(environments.len(), 2);
    assert_eq!(environments[0].name, "prod");
    let prod_ref = environments[0].id.as_ref().unwrap();
    assert!(prod_ref.0.starts_with("env_"), "{}", prod_ref.0);
    assert_eq!(decode_any(&prod_ref.0).unwrap(), prod.as_u128());
    assert_eq!(environments[1].name, "ghost");
    assert_eq!(environments[1].id, None);
    // The same environment set dedupes (unresolved names included).
    let with_prod_again = interpolated(prod_ghost()).await.unwrap();
    assert_eq!(with_prod_again.id.0, with_prod.id.0);
    assert_eq!(with_prod_again.count, 2);
    // A different set — even the same environments in a different
    // order, which changes which secret wins a collision — is its
    // own row.
    let with_staging = interpolated(vec![
      AuditEnvironment {
        id: Some(prod),
        name: String::from("prod"),
      },
      AuditEnvironment {
        id: Some(staging),
        name: String::from("staging"),
      },
    ])
    .await
    .unwrap();
    assert_ne!(with_staging.id.0, with_prod.id.0);
    let reordered = interpolated(vec![
      AuditEnvironment {
        id: Some(staging),
        name: String::from("staging"),
      },
      AuditEnvironment {
        id: Some(prod),
        name: String::from("prod"),
      },
    ])
    .await
    .unwrap();
    assert_ne!(reordered.id.0, with_staging.id.0);
    assert_eq!(reordered.count, 1);
    // The plain read still dedupes onto its own row.
    let plain = read_file(alice, "alice", None).await.unwrap();
    assert_eq!(plain.id.0, first.id.0);
    assert!(plain.target.as_ref().unwrap().environments.is_empty());
    // Filtering by an environment surfaces the reads that
    // interpolated it, and nothing else.
    let on_staging = query::log::list_logs(
      LogFilters {
        targets: vec![staging],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    let mut staging_rows = on_staging
      .iter()
      .map(|log| log.id.0.clone())
      .collect::<Vec<_>>();
    staging_rows.sort();
    let mut expected =
      vec![with_staging.id.0.clone(), reordered.id.0.clone()];
    expected.sort();
    assert_eq!(staging_rows, expected);
    let on_prod = query::log::list_logs(
      LogFilters {
        targets: vec![prod],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(on_prod.len(), 3);
    assert!(on_prod.iter().all(|log| {
      log
        .target
        .as_ref()
        .unwrap()
        .environments
        .iter()
        .any(|environment| environment.name == "prod")
    }));
    // The filter composes with the other target branches: the
    // file's own id matches every read of it.
    let on_node = query::log::list_logs(
      LogFilters {
        targets: vec![node],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    assert!(on_node.len() > on_prod.len());
  }

  // targets_archived drives the Delete → Archive refinement in
  // api/audit: true only between the archiving delete and the
  // permanent one, one query for a batch.
  {
    let fs = super::filesystem("logs-archive-fs").await;
    let fs_uuid =
      uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
    let other = super::filesystem("logs-archive-fs-2").await;
    let other_uuid =
      uuid::Uuid::from_u128(decode_any(&other.id.0).unwrap());
    let archived = async |kind, ids: &[uuid::Uuid]| {
      let mut archived = query::log::targets_archived(kind, ids)
        .await
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
      archived.sort();
      archived
    };
    let both = [fs_uuid, other_uuid];
    assert!(
      archived(LogTargetKind::Filesystem, &both).await.is_empty()
    );
    // First delete archives.
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
    assert_eq!(
      archived(LogTargetKind::Filesystem, &both).await,
      [fs_uuid]
    );
    query::filesystem::delete_filesystem(other.id.clone())
      .await
      .unwrap();
    let mut expected = both.to_vec();
    expected.sort();
    assert_eq!(
      archived(LogTargetKind::Filesystem, &both).await,
      expected
    );
    // Second delete removes for real; a gone row is not archived.
    query::filesystem::delete_filesystem(fs.id).await.unwrap();
    assert_eq!(
      archived(LogTargetKind::Filesystem, &both).await,
      [other_uuid]
    );
    query::filesystem::delete_filesystem(other.id)
      .await
      .unwrap();
    assert!(
      archived(LogTargetKind::Filesystem, &both).await.is_empty()
    );
    // Kinds without an archive stage are never archived.
    assert!(archived(LogTargetKind::User, &[alice]).await.is_empty());
  }

  // node_audit_info carries the name, owning filesystem and the
  // folder flag that drops folder reads from the trail.
  {
    use crate::db::query::node::CreateNodeQuery;

    let fs = super::filesystem("logs-node-fs").await;
    let folder = query::node::create_node(CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("docs"),
      kind: NodeKind::Folder,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
    let file = query::node::create_node(CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: folder.inode,
      name: String::from("readme.md"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
    let fs_uuid =
      uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
    let folder_uuid =
      uuid::Uuid::from_u128(decode_any(&folder.id.0).unwrap());
    let file_uuid =
      uuid::Uuid::from_u128(decode_any(&file.id.0).unwrap());
    assert_eq!(
      query::log::node_audit_info(folder_uuid).await.unwrap(),
      Some((String::from("docs"), fs_uuid, true))
    );
    assert_eq!(
      query::log::node_audit_info(file_uuid).await.unwrap(),
      Some((String::from("readme.md"), fs_uuid, false))
    );
    // Clean up: archive then purge (cascades the nodes), so later
    // suites see an unchanged db.
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs.id).await.unwrap();
  }

  // ==== GetActivity: count weighting and the resource rankings
  // over the deduped rows above ====
  {
    use cicada_client::{
      api::read::GetActivity, entities::filesystem::FilesystemId,
    };
    use mogh_resolver::Resolve as _;

    use crate::db::query::log::AuditEnvironment;
    use crate::db::sql::id_uuid;

    let admin = super::user_client(
      "logs-activity-ranking-admin",
      true,
      Vec::new(),
    )
    .await;
    let summary = async |days: u32, top: u32| {
      GetActivity {
        days: Some(days),
        timezone: Some(String::from("UTC")),
        top: Some(top),
      }
      .resolve(&super::read_args(admin.clone()))
      .await
      .unwrap()
    };

    // Every figure sums the rows' `count` rather than counting
    // rows: the deduped plain read of notes.txt alone stands for
    // three requests and the prod/ghost read for two, so the
    // suite's 15 rows are 18 requests.
    let activity = summary(7, 100).await;
    let requests = |operation| {
      activity
        .operations
        .iter()
        .find(|o| o.operation == operation)
        .map(|o| o.requests)
        .unwrap_or_default()
    };
    assert_eq!(requests(LogOperation::Read), 14);
    assert_eq!(requests(LogOperation::Create), 1);
    assert_eq!(requests(LogOperation::Update), 2);
    assert_eq!(requests(LogOperation::Delete), 1);
    assert_eq!(
      activity
        .buckets
        .iter()
        .map(|b| b.reads + b.writes + b.errors)
        .sum::<u64>(),
      18
    );
    let method = |name: &str| {
      activity
        .methods
        .iter()
        .find(|m| m.method == name)
        .unwrap_or_else(|| panic!("no {name} in {:?}", activity))
    };
    // Ten of ReadFile's twelve requests succeeded, two failed
    // (failures never dedupe, so those are two rows of one).
    let read_file = method("ReadFile");
    assert_eq!((read_file.requests, read_file.errors), (12, 2));
    let update = method("UpdateNodeData");
    assert_eq!((update.requests, update.errors), (2, 0));
    let actor = |kind, id: uuid::Uuid| {
      activity
        .actors
        .iter()
        .find(|a| {
          a.kind == kind && decode_any(&a.id).unwrap() == id.as_u128()
        })
        .unwrap_or_else(|| panic!("no actor {id} in {:?}", activity))
    };
    let alice_activity = actor(ClientType::User, alice);
    assert_eq!(
      (alice_activity.requests, alice_activity.errors),
      (16, 3)
    );
    // Actors rank per (type, id): the laptop uuid read a file as
    // a user and a filesystem as a device, and those are two
    // clients, one request each.
    let laptop_device = actor(ClientType::Device, laptop);
    assert_eq!(
      (laptop_device.requests, laptop_device.errors),
      (1, 0)
    );
    let laptop_user = actor(ClientType::User, laptop);
    assert_eq!((laptop_user.requests, laptop_user.errors), (1, 0));
    // The node rows rank under their owning filesystem, the
    // GetFilesystem read under the same id directly.
    let ranked_fs = activity
      .filesystems
      .iter()
      .find(|f| decode_any(&f.id).unwrap() == filesystem.as_u128())
      .unwrap();
    assert_eq!(
      (ranked_fs.reads, ranked_fs.writes, ranked_fs.errors),
      (11, 2, 2)
    );
    // The interpolated reads rank their environments by the same
    // weighting (prod 2 + 1 + 1, staging 1 + 1); neither uuid
    // backs a row, and the unresolved "ghost" element contributes
    // nothing at all.
    assert_eq!(activity.environments.len(), 2);
    assert!(activity.environments.iter().all(|e| e.name.is_none()));
    assert_eq!(
      activity
        .environments
        .iter()
        .map(|e| e.reads)
        .collect::<Vec<_>>(),
      vec![4, 2]
    );

    // The rankings against real rows: addressed by id, by name
    // (which only ever resolves to an active row), and through
    // the interpolated environment list, whose unresolved
    // elements are NULL and drop out. An archived resource keeps
    // its name and is flagged; a purged one is only an id.
    let env_active = super::environment("logs-activity-env").await;
    let env_named =
      super::environment("logs-activity-env-named").await;
    let env_unnest =
      super::environment("logs-activity-env-unnest").await;
    let env_archived =
      super::environment("logs-activity-env-archived").await;
    let env_purged =
      super::environment("logs-activity-env-purged").await;
    let fs_active = super::filesystem("logs-activity-fs").await;
    let fs_archived =
      super::filesystem("logs-activity-fs-archived").await;
    let fs_purged =
      super::filesystem("logs-activity-fs-purged").await;
    let base = |method: &str| CreateLogQuery {
      operation: LogOperation::Read,
      method: String::from(method),
      actor_type: ClientType::User,
      actor_id: alice,
      actor_name: String::from("alice"),
      ip: TEST_IP,
      target_type: None,
      target_id: None,
      target_name: None,
      target_filesystem: None,
      target_environments: Vec::new(),
      login_expires_at: None,
      read_dedupe_disabled: true,
      error: None,
    };
    let rows = [
      CreateLogQuery {
        target_type: Some(LogTargetKind::Environment),
        target_id: Some(id_uuid(&env_active).unwrap()),
        ..base("ActivityEnvById")
      },
      CreateLogQuery {
        operation: LogOperation::Create,
        target_type: Some(LogTargetKind::Environment),
        target_name: Some(String::from("logs-activity-env-named")),
        ..base("ActivityEnvByName")
      },
      // Archived by the time the summary runs: the name branch
      // must not resolve it (a new environment could hold the
      // name), the id branch must.
      CreateLogQuery {
        target_type: Some(LogTargetKind::Environment),
        target_name: Some(String::from("logs-activity-env-archived")),
        ..base("ActivityEnvArchivedByName")
      },
      CreateLogQuery {
        target_type: Some(LogTargetKind::Environment),
        target_id: Some(id_uuid(&env_archived).unwrap()),
        ..base("ActivityEnvArchivedById")
      },
      CreateLogQuery {
        target_type: Some(LogTargetKind::Environment),
        target_id: Some(id_uuid(&env_purged).unwrap()),
        ..base("ActivityEnvPurged")
      },
      CreateLogQuery {
        target_type: Some(LogTargetKind::Node),
        target_id: Some(new_id()),
        target_name: Some(String::from("interpolated.env")),
        target_filesystem: Some(id_uuid(&fs_active.id).unwrap()),
        target_environments: vec![
          AuditEnvironment {
            id: Some(id_uuid(&env_unnest).unwrap()),
            name: String::from("logs-activity-env-unnest"),
          },
          AuditEnvironment {
            id: None,
            name: String::from("ghost"),
          },
        ],
        ..base("ActivityInterpolatedRead")
      },
      CreateLogQuery {
        target_type: Some(LogTargetKind::Filesystem),
        target_id: Some(id_uuid(&fs_active.id).unwrap()),
        ..base("ActivityFsById")
      },
      CreateLogQuery {
        target_type: Some(LogTargetKind::Filesystem),
        target_name: Some(String::from("logs-activity-fs")),
        ..base("ActivityFsByName")
      },
      CreateLogQuery {
        target_type: Some(LogTargetKind::Filesystem),
        target_id: Some(id_uuid(&fs_archived.id).unwrap()),
        ..base("ActivityFsArchived")
      },
      CreateLogQuery {
        target_type: Some(LogTargetKind::Filesystem),
        target_id: Some(id_uuid(&fs_purged.id).unwrap()),
        ..base("ActivityFsPurged")
      },
    ];
    for row in rows {
      query::log::create_log(row).await.unwrap();
    }
    query::environment::delete_environment(env_archived.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs_archived.id.clone())
      .await
      .unwrap();
    super::purge_env(&env_purged).await;
    super::purge_fs(&fs_purged.id).await;

    let ranked = summary(7, 100).await;
    let environment = |id: &EnvironmentId| {
      ranked
        .environments
        .iter()
        .find(|r| r.id == id.0)
        .unwrap_or_else(|| {
          panic!("no {} in {:?}", id.0, ranked.environments)
        })
    };
    let active = environment(&env_active);
    assert_eq!(active.name.as_deref(), Some("logs-activity-env"));
    assert!(!active.archived);
    assert_eq!((active.reads, active.writes), (1, 0));
    let named = environment(&env_named);
    assert_eq!(
      named.name.as_deref(),
      Some("logs-activity-env-named")
    );
    assert_eq!((named.reads, named.writes), (0, 1));
    let unnest = environment(&env_unnest);
    assert_eq!(
      unnest.name.as_deref(),
      Some("logs-activity-env-unnest")
    );
    assert_eq!(unnest.reads, 1);
    // Only the by-id row: the name row found no active
    // environment to resolve to and dropped out.
    let archived = environment(&env_archived);
    assert_eq!(
      archived.name.as_deref(),
      Some("logs-activity-env-archived")
    );
    assert!(archived.archived);
    assert_eq!(archived.reads, 1);
    let purged = environment(&env_purged);
    assert_eq!(purged.name, None);
    assert!(!purged.archived);
    assert_eq!(purged.reads, 1);
    // prod and staging from the interpolated block, plus these
    // five — the NULL "ghost" element is no entry of its own.
    assert_eq!(ranked.environments.len(), 7);

    let ranked_filesystem = |id: &FilesystemId| {
      ranked
        .filesystems
        .iter()
        .find(|r| r.id == id.0)
        .unwrap_or_else(|| {
          panic!("no {} in {:?}", id.0, ranked.filesystems)
        })
    };
    // Addressed by id, by name, and as the interpolated read's
    // owning filesystem.
    let active = ranked_filesystem(&fs_active.id);
    assert_eq!(active.name.as_deref(), Some("logs-activity-fs"));
    assert!(!active.archived);
    assert_eq!(active.reads, 3);
    let archived = ranked_filesystem(&fs_archived.id);
    assert_eq!(
      archived.name.as_deref(),
      Some("logs-activity-fs-archived")
    );
    assert!(archived.archived);
    assert_eq!(archived.reads, 1);
    let purged = ranked_filesystem(&fs_purged.id);
    assert_eq!(purged.name, None);
    assert!(!purged.archived);
    assert_eq!(purged.reads, 1);
    assert_eq!(ranked.filesystems.len(), 4);

    // The request params clamp instead of erroring, and a blank
    // time zone is the same as none.
    let clamped = GetActivity {
      days: Some(0),
      timezone: Some(String::from("   ")),
      top: Some(0),
    }
    .resolve(&super::read_args(admin.clone()))
    .await
    .unwrap();
    assert_eq!(clamped.days, 1);
    assert_eq!(clamped.timezone, "UTC");
    assert_eq!(clamped.buckets.len(), 1);
    assert_eq!(clamped.methods.len(), 1);
    assert_eq!(clamped.actors.len(), 1);
    assert_eq!(clamped.filesystems.len(), 1);
    assert_eq!(clamped.environments.len(), 1);
    let wide = GetActivity {
      days: Some(1000),
      timezone: None,
      top: Some(1000),
    }
    .resolve(&super::read_args(admin))
    .await
    .unwrap();
    assert_eq!(wide.days, 90);
    assert_eq!(wide.timezone, "UTC");
    assert_eq!(wide.buckets.len(), 90);

    // Leave the db as the suite found it.
    super::purge_env(&env_active).await;
    super::purge_env(&env_named).await;
    super::purge_env(&env_unnest).await;
    query::environment::delete_environment(env_archived)
      .await
      .unwrap();
    super::purge_fs(&fs_active.id).await;
    query::filesystem::delete_filesystem(fs_archived.id)
      .await
      .unwrap();
  }

  // ==== GetActivity: the window is cut into local calendar days
  // on both sides ====
  {
    use cicada_client::api::read::GetActivityResponse;

    use crate::db::query::dashboard;

    // Pinned `now`s and backdated rows reach the days a zone's
    // clocks skip. Bucketing by local timestamp (rather than by
    // local date) silently emptied every bucket of a window whose
    // first day has no local midnight, because the series sat an
    // hour off the hits.
    sqlx::query("DELETE FROM logs")
      .execute(crate::db::pool())
      .await
      .unwrap();
    let read_at = async |method: &str, created_at: &str| {
      let row = query::log::create_log(CreateLogQuery {
        operation: LogOperation::Read,
        method: String::from(method),
        actor_type: ClientType::User,
        actor_id: alice,
        actor_name: String::from("alice"),
        ip: TEST_IP,
        target_type: None,
        target_id: None,
        target_name: None,
        target_filesystem: None,
        target_environments: Vec::new(),
        login_expires_at: None,
        read_dedupe_disabled: true,
        error: None,
      })
      .await
      .unwrap();
      // created_at is stamped on insert, so backdating is a
      // direct UPDATE, as in the retention suite.
      sqlx::query("UPDATE logs SET created_at = $1 WHERE id = $2")
        .bind(
          created_at
            .parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap(),
        )
        .bind(uuid::Uuid::from_u128(decode_any(&row.id.0).unwrap()))
        .execute(crate::db::pool())
        .await
        .unwrap();
    };
    let dates = |activity: &GetActivityResponse| {
      activity
        .buckets
        .iter()
        .map(|b| b.date.clone())
        .collect::<Vec<_>>()
    };
    let reads_on = |activity: &GetActivityResponse, date: &str| {
      activity
        .buckets
        .iter()
        .find(|b| b.date == date)
        .unwrap_or_else(|| {
          panic!("no {date} bucket in {:?}", activity.buckets)
        })
        .reads
    };

    // Chile starts DST at 00:00 on 2026-09-06: that local
    // midnight does not exist, and Postgres resolves the window
    // start to 01:00 local — the same calendar day the rows are
    // keyed by, so the day is one ordinary bucket.
    read_at("ActivityDstSantiago", "2026-09-08T18:00:00Z").await;
    let window = dashboard::activity_window(
      "2026-09-10T12:00:00Z".parse().unwrap(),
      5,
      String::from("America/Santiago"),
    )
    .await
    .unwrap();
    let activity =
      dashboard::activity(window, 10, None).await.unwrap();
    assert_eq!(
      dates(&activity),
      [
        "2026-09-06",
        "2026-09-07",
        "2026-09-08",
        "2026-09-09",
        "2026-09-10"
      ]
    );
    // 15:00 local on the 8th.
    assert_eq!(reads_on(&activity, "2026-09-08"), 1);
    assert_eq!(
      activity
        .buckets
        .iter()
        .map(|b| b.reads + b.writes + b.errors)
        .sum::<u64>(),
      activity.operations.iter().map(|o| o.requests).sum::<u64>()
    );

    // Berlin springs forward at 02:00 local on 2026-03-29, a
    // 23 hour day inside the window: the rows fall half an hour
    // either side of its local midnight and bucket accordingly.
    sqlx::query("DELETE FROM logs")
      .execute(crate::db::pool())
      .await
      .unwrap();
    read_at("ActivityDstBerlinLate", "2026-03-28T23:30:00Z").await;
    read_at("ActivityDstBerlinEarly", "2026-03-28T22:30:00Z").await;
    let window = dashboard::activity_window(
      "2026-03-30T12:00:00Z".parse().unwrap(),
      5,
      String::from("Europe/Berlin"),
    )
    .await
    .unwrap();
    let activity =
      dashboard::activity(window, 10, None).await.unwrap();
    assert_eq!(
      dates(&activity),
      [
        "2026-03-26",
        "2026-03-27",
        "2026-03-28",
        "2026-03-29",
        "2026-03-30"
      ]
    );
    assert_eq!(reads_on(&activity, "2026-03-29"), 1);
    assert_eq!(reads_on(&activity, "2026-03-28"), 1);
    assert_eq!(
      activity
        .buckets
        .iter()
        .map(|b| b.reads + b.writes + b.errors)
        .sum::<u64>(),
      2
    );
  }

  // ==== Client ip: on every row as the bare address, part of the
  // read dedupe key, term searchable ====
  {
    let roaming_ip: std::net::IpAddr = "2001:db8::7".parse().unwrap();
    let read_from = |ip| {
      query::log::create_log(CreateLogQuery {
        operation: LogOperation::Read,
        method: String::from("IpReadFile"),
        actor_type: ClientType::User,
        actor_id: alice,
        actor_name: String::from("alice"),
        ip,
        target_type: Some(LogTargetKind::Node),
        target_id: Some(node),
        target_name: Some(String::from("notes.txt")),
        target_filesystem: Some(filesystem),
        target_environments: Vec::new(),
        login_expires_at: None,
        read_dedupe_disabled: false,
        error: None,
      })
    };
    let office = read_from(TEST_IP).await.unwrap();
    assert_eq!(office.ip, "10.1.2.3");
    // The same client reading from a second address gets a second
    // row, so a new source address never hides in another row's
    // count. Reads from one address still collapse.
    let roaming = read_from(roaming_ip).await.unwrap();
    assert_ne!(roaming.id.0, office.id.0);
    assert_eq!(roaming.ip, "2001:db8::7");
    assert_eq!(roaming.count, 1);
    let roaming_again = read_from(roaming_ip).await.unwrap();
    assert_eq!(roaming_again.id.0, roaming.id.0);
    assert_eq!(roaming_again.count, 2);
    assert_eq!(read_from(TEST_IP).await.unwrap().count, 2);
    // Terms match the bare address (no /32 or /128 suffix).
    let search = async |ip: &str| {
      query::log::list_logs(
        LogFilters::default(),
        &[String::from("IpReadFile"), String::from(ip)],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap()
    };
    let from_roaming = search("2001:DB8::7").await;
    assert_eq!(from_roaming.len(), 1);
    assert_eq!(from_roaming[0].id.0, roaming.id.0);
    assert_eq!(from_roaming[0].ip, "2001:db8::7");
    let from_office = search("10.1.2.3").await;
    assert_eq!(from_office.len(), 1);
    assert_eq!(from_office[0].id.0, office.id.0);
    assert!(search("10.1.2.3/32").await.is_empty());
    // The ips filter matches by containment: a range covers every
    // address inside it (bare ips are single host networks), the
    // families never cross, and the entries OR together.
    let within = async |ranges: &[&str]| {
      let mut ids = query::log::list_logs(
        LogFilters {
          ips: ranges.iter().map(|r| r.parse().unwrap()).collect(),
          ..Default::default()
        },
        &[String::from("IpReadFile")],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap()
      .into_iter()
      .map(|log| log.id.0)
      .collect::<Vec<_>>();
      ids.sort();
      ids
    };
    let (office_id, roaming_id) =
      (office.id.0.as_str(), roaming.id.0.as_str());
    let mut both = [office_id, roaming_id];
    both.sort();
    assert_eq!(within(&["10.0.0.0/8"]).await, [office_id]);
    assert_eq!(within(&["10.1.2.3/32"]).await, [office_id]);
    assert!(within(&["10.1.2.4/32"]).await.is_empty());
    assert!(within(&["192.168.0.0/16"]).await.is_empty());
    assert_eq!(within(&["2001:db8::/32"]).await, [roaming_id]);
    assert_eq!(within(&["10.0.0.0/8", "2001:db8::/32"]).await, both);
    assert_eq!(within(&["0.0.0.0/0", "::/0"]).await, both);
    assert_eq!(within(&["0.0.0.0/0"]).await, [office_id]);
    assert_eq!(within(&["::/0"]).await, [roaming_id]);
  }

  // Purge so later suites see an unchanged db.
  sqlx::query("DELETE FROM logs")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// The `audit` record / enrich glue over the query layer:
/// the record-time Delete → Archive refinement, folder read
/// suppression, node locator resolution and its fallbacks, and
/// created-id attachment. `audit::record` spawns its writes, so
/// assertions poll the logs table (by suite-unique method names)
/// for the rows to land.
pub(super) async fn audit_enrich_suite() {
  use cicada_client::{
    api::read::{
      FindNode, FindNodeWithPath, GetEnvironmentEnvFile,
      GetEnvironmentSecrets,
    },
    entities::{
      filesystem::FilesystemId,
      log::{LogOperation, LogTargetKind},
      typeid::decode_any,
    },
  };

  use crate::{
    api::read::ReadRequest,
    audit::{self, AuditTarget, NodeLocator},
    db::query::{log::LogFilters, node::CreateNodeQuery},
    db::sql::new_id,
  };

  let client = user_client("audit-enrich-user", true, vec![]).await;

  // Which kind a delete was is only known at record time: the
  // first delete of an archivable resource leaves the row
  // archived, so the record refines to Archive; the second
  // removes it for real and the record stays Delete.
  let fs = filesystem("audit-enrich-archive-fs").await;
  let fs_uuid = uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
  let fs_target = || {
    vec![AuditTarget::id(LogTargetKind::Filesystem, &fs.id).unwrap()]
  };
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  audit::record(
    LogOperation::Delete,
    "AuditEnrichDeleteArchives",
    &client,
    TEST_IP,
    fs_target(),
    None,
  );
  let logs = wait_logs("AuditEnrichDeleteArchives", 1).await;
  assert_eq!(logs[0].operation, LogOperation::Archive);
  // The request's client ip lands on the record.
  assert_eq!(logs[0].ip, TEST_IP.to_string());
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Filesystem);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    fs_uuid.as_u128()
  );
  // The surviving archived row still resolves a name snapshot.
  assert_eq!(target.name.as_deref(), Some("audit-enrich-archive-fs"));
  // A failed delete records the attempt unrefined, even though
  // the target sits archived: nothing happened to it.
  audit::record(
    LogOperation::Delete,
    "AuditEnrichDeleteFailed",
    &client,
    TEST_IP,
    fs_target(),
    Some(&mogh_error::Error::msg("filesystem is busy")),
  );
  let logs = wait_logs("AuditEnrichDeleteFailed", 1).await;
  assert_eq!(logs[0].operation, LogOperation::Delete);
  assert_eq!(logs[0].error.as_deref(), Some("filesystem is busy"));
  // Deleting the already archived row removes it permanently.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  audit::record(
    LogOperation::Delete,
    "AuditEnrichDeleteRemoves",
    &client,
    TEST_IP,
    fs_target(),
    None,
  );
  let logs = wait_logs("AuditEnrichDeleteRemoves", 1).await;
  assert_eq!(logs[0].operation, LogOperation::Delete);

  // Through the write dispatch, which snapshots what a delete
  // targets before it resolves: the purge (the second delete)
  // keeps the name like the archive before it, a node its
  // filesystem and a secret its environment.
  {
    use cicada_client::api::write::{
      DeleteFilesystem, DeleteNode, DeleteSecret,
    };

    use crate::api::write::WriteRequest;

    let fs = filesystem("audit-enrich-purge-fs").await;
    let file =
      node(&fs.id, 1, "audit-enrich-purge.txt", NodeKind::File).await;
    let env = super::environment("audit-enrich-purge-env").await;
    let secret = query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from("audit-enrich-purge-secret"),
        environment: env.clone(),
        description: String::new(),
      },
    )
    .await
    .unwrap();
    let uuid_of =
      |id: &str| uuid::Uuid::from_u128(decode_any(id).unwrap());
    let twice = |request: WriteRequest| {
      let client = client.clone();
      async move {
        for _ in 0..2 {
          crate::api::write::dispatch(
            request.clone(),
            client.clone(),
            TEST_IP,
            None,
            None,
            None,
            None,
          )
          .await
          .unwrap();
        }
      }
    };
    // The archive record, then the purge record.
    let records = |method: &'static str, target: uuid::Uuid| async move {
      for _ in 0..250 {
        let mut logs = query::log::list_logs(
          LogFilters {
            targets: vec![target],
            methods: vec![String::from(method)],
            ..Default::default()
          },
          &[],
          Page::ALL,
          Default::default(),
        )
        .await
        .unwrap();
        if logs.len() >= 2 {
          logs.sort_by_key(|log| {
            log.operation != LogOperation::Archive
          });
          assert_eq!(logs[0].operation, LogOperation::Archive);
          assert_eq!(logs[1].operation, LogOperation::Delete);
          return logs;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20))
          .await;
      }
      panic!("timed out waiting for the {method} records");
    };

    twice(WriteRequest::DeleteNode(DeleteNode {
      id: file.id.clone(),
      move_children: None,
      interpolated: false,
      environments: Vec::new(),
    }))
    .await;
    for log in records("DeleteNode", uuid_of(&file.id.0)).await {
      let target = log.target.unwrap();
      assert_eq!(
        target.name.as_deref(),
        Some("audit-enrich-purge.txt"),
        "{:?}",
        log.operation
      );
      assert_eq!(
        target.filesystem.as_ref().map(|fs| fs.0.as_str()),
        Some(fs.id.0.as_str()),
        "{:?}",
        log.operation
      );
    }

    twice(WriteRequest::DeleteSecret(DeleteSecret {
      id: secret.id.clone(),
    }))
    .await;
    for log in records("DeleteSecret", uuid_of(&secret.id.0)).await {
      let target = log.target.unwrap();
      assert_eq!(
        target.name.as_deref(),
        Some("audit-enrich-purge-secret"),
        "{:?}",
        log.operation
      );
      assert_eq!(target.environments.len(), 1, "{:?}", log.operation);
      assert_eq!(
        target.environments[0].name,
        "audit-enrich-purge-env"
      );
      assert_eq!(
        target.environments[0].id.as_ref().map(|id| id.0.as_str()),
        Some(env.0.as_str())
      );
    }

    twice(WriteRequest::DeleteFilesystem(DeleteFilesystem {
      id: fs.id.clone(),
    }))
    .await;
    for log in records("DeleteFilesystem", uuid_of(&fs.id.0)).await {
      assert_eq!(
        log.target.unwrap().name.as_deref(),
        Some("audit-enrich-purge-fs"),
        "{:?}",
        log.operation
      );
    }
    super::purge_env(&env).await;
  }

  // Fixtures for the node paths: a folder and a file inside it.
  let fs = filesystem("audit-enrich-node-fs").await;
  let fs_uuid = uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
  let folder = query::node::create_node(CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("audit-enrich-docs"),
    kind: NodeKind::Folder,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let file = query::node::create_node(CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("audit-enrich-readme.md"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let file_uuid =
    uuid::Uuid::from_u128(decode_any(&file.id.0).unwrap());

  // Folder reads carry no file contents: enrich drops the whole
  // record (None) on both the id path and the locator path.
  assert!(
    audit::enrich(
      LogOperation::Read,
      vec![AuditTarget::id(LogTargetKind::Node, &folder.id).unwrap()],
    )
    .await
    .is_none()
  );
  assert!(
    audit::enrich(
      LogOperation::Read,
      vec![
        AuditTarget::node(NodeLocator::Path(FindNodeWithPath {
          filesystem: fs.id.clone(),
          path: "/audit-enrich-docs".into(),
          interpolated: false,
          environments: Vec::new(),
        }))
        .unwrap(),
      ],
    )
    .await
    .is_none()
  );
  // Only reads: a folder targeting write still records.
  assert!(
    audit::enrich(
      LogOperation::Update,
      vec![AuditTarget::id(LogTargetKind::Node, &folder.id).unwrap()],
    )
    .await
    .is_some()
  );
  // End to end through record: the folder read writes no row,
  // the file read writes one carrying the node's name and owning
  // filesystem (the filesystem target filter matches node rows).
  audit::record(
    LogOperation::Read,
    "AuditEnrichFolderRead",
    &client,
    TEST_IP,
    vec![AuditTarget::id(LogTargetKind::Node, &folder.id).unwrap()],
    None,
  );
  audit::record(
    LogOperation::Read,
    "AuditEnrichFileRead",
    &client,
    TEST_IP,
    vec![AuditTarget::id(LogTargetKind::Node, &file.id).unwrap()],
    None,
  );
  // An interpolated read names its environments by path, and the
  // snapshot keeps the path (the id resolved where one exists).
  let tree =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("audit-tree"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  let tree_prod =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(tree.id.clone()),
      name: String::from("prod"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  audit::record(
    LogOperation::Read,
    "AuditEnrichTreeRead",
    &client,
    TEST_IP,
    vec![
      AuditTarget::node(NodeLocator::Path(FindNodeWithPath {
        filesystem: fs.id.clone(),
        path: "/audit-enrich-docs/audit-enrich-readme.md".into(),
        interpolated: true,
        environments: vec![
          String::from("audit-tree/prod"),
          String::from("audit-tree/nope"),
        ],
      }))
      .unwrap(),
    ],
    None,
  );
  // The read inherited `audit-tree` through `audit-tree/prod`, so
  // the record carries it too, root first ahead of its child, the
  // way the interpolation layered them; the unresolved reference
  // stays in its place, name-only.
  let logs = wait_logs("AuditEnrichTreeRead", 1).await;
  let environments = &logs[0].target.as_ref().unwrap().environments;
  assert_eq!(
    environments
      .iter()
      .map(|environment| environment.name.as_str())
      .collect::<Vec<_>>(),
    ["audit-tree", "audit-tree/prod", "audit-tree/nope"]
  );
  assert_eq!(environments[0].id.as_ref(), Some(&tree.id));
  assert_eq!(environments[1].id.as_ref(), Some(&tree_prod.id));
  assert!(environments[2].id.is_none());
  // Expanded like the read: an ancestor listed after its
  // descendant is already recorded (a no-op), and one listed
  // first keeps its place.
  for (method, references) in [
    (
      "AuditEnrichTreeChildFirst",
      ["audit-tree/prod", "audit-tree"],
    ),
    (
      "AuditEnrichTreeParentFirst",
      ["audit-tree", "audit-tree/prod"],
    ),
  ] {
    audit::record(
      LogOperation::Read,
      method,
      &client,
      TEST_IP,
      vec![
        AuditTarget::id(LogTargetKind::Node, &file.id)
          .unwrap()
          .interpolating(true, &references.map(String::from)),
      ],
      None,
    );
    let logs = wait_logs(method, 1).await;
    assert_eq!(
      logs[0]
        .target
        .as_ref()
        .unwrap()
        .environments
        .iter()
        .map(|environment| environment.id.clone())
        .collect::<Vec<_>>(),
      [Some(tree.id.clone()), Some(tree_prod.id.clone())],
      "{method}"
    );
  }

  // An environment export serves what the environment inherits
  // (unless `local_only`): the record targets the environment —
  // a path reference resolved to its id, so the environment's own
  // trail finds it — and carries the ancestors it read through,
  // so the parent's trail finds it too. A root has none.
  let export_targets =
    |environments: &[&str], local_only: bool, secrets: bool| {
      let environments =
        environments.iter().map(|e| e.to_string()).collect();
      let request = if secrets {
        ReadRequest::GetEnvironmentSecrets(GetEnvironmentSecrets {
          environments,
          local_only,
          keys: Vec::new(),
        })
      } else {
        ReadRequest::GetEnvironmentEnvFile(GetEnvironmentEnvFile {
          environments,
          local_only,
          keys: Vec::new(),
        })
      };
      request.audit_targets().unwrap()
    };
  for (method, targets) in [
    (
      "AuditEnrichExportByPath",
      export_targets(&["/audit-tree/prod/"], false, false),
    ),
    (
      "AuditEnrichExportById",
      export_targets(&[tree_prod.id.0.as_str()], false, false),
    ),
    (
      "AuditEnrichSecretsExport",
      export_targets(&["audit-tree/prod"], false, true),
    ),
    (
      "AuditEnrichLocalExport",
      export_targets(&["audit-tree/prod"], true, false),
    ),
    (
      "AuditEnrichRootExport",
      export_targets(&["audit-tree"], false, false),
    ),
  ] {
    audit::record(
      LogOperation::Read,
      method,
      &client,
      TEST_IP,
      targets,
      None,
    );
  }
  for method in [
    "AuditEnrichExportByPath",
    "AuditEnrichExportById",
    "AuditEnrichSecretsExport",
  ] {
    let logs = wait_logs(method, 1).await;
    let target = logs[0].target.as_ref().unwrap();
    assert_eq!(target.kind, LogTargetKind::Environment, "{method}");
    assert_eq!(target.id.as_ref(), Some(&tree_prod.id.0), "{method}");
    assert_eq!(target.name.as_deref(), Some("audit-tree/prod"));
    assert_eq!(target.environments.len(), 1, "{method}");
    assert_eq!(target.environments[0].id.as_ref(), Some(&tree.id));
    assert_eq!(target.environments[0].name, "audit-tree");
  }
  // `local_only` reads the environment alone: nothing inherited,
  // nothing more recorded (the reference kept as given).
  let logs = wait_logs("AuditEnrichLocalExport", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.name.as_deref(), Some("audit-tree/prod"));
  assert!(target.id.is_none());
  assert!(target.environments.is_empty());
  let logs = wait_logs("AuditEnrichRootExport", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.id.as_ref(), Some(&tree.id.0));
  assert!(target.environments.is_empty());
  // Filtering by the parent surfaces the child's inheriting reads
  // (exports and the interpolated file reads) besides its own,
  // never the `local_only` one.
  let tree_uuid =
    uuid::Uuid::from_u128(decode_any(&tree.id.0).unwrap());
  let on_tree = query::log::list_logs(
    LogFilters {
      targets: vec![tree_uuid],
      ..Default::default()
    },
    &[String::from("AuditEnrich")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  let mut methods = on_tree
    .iter()
    .map(|log| log.method.as_str())
    .collect::<Vec<_>>();
  methods.sort();
  assert_eq!(
    methods,
    [
      "AuditEnrichExportById",
      "AuditEnrichExportByPath",
      "AuditEnrichRootExport",
      "AuditEnrichSecretsExport",
      "AuditEnrichTreeChildFirst",
      "AuditEnrichTreeParentFirst",
      "AuditEnrichTreeRead",
    ]
  );
  for id in [tree_prod.id, tree.id] {
    query::environment::delete_environment(id.clone())
      .await
      .unwrap();
    query::environment::delete_environment(id).await.unwrap();
  }
  let logs = wait_logs("AuditEnrichFileRead", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(target.name.as_deref(), Some("audit-enrich-readme.md"));
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128()
  );
  // Both records were spawned in order, and so is a marker read
  // recorded after them: once the marker's row has landed, the
  // folder read's (earlier) task has had its turn — assert its
  // absence then, rather than after a fixed sleep.
  audit::record(
    LogOperation::Read,
    "AuditEnrichMarkerRead",
    &client,
    TEST_IP,
    vec![AuditTarget::id(LogTargetKind::Node, &file.id).unwrap()],
    None,
  );
  wait_logs("AuditEnrichMarkerRead", 1).await;
  assert!(
    query::log::list_logs(
      LogFilters::default(),
      &[String::from("AuditEnrichFolderRead")],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .is_empty()
  );

  // Batch requests target every id: one record per resource,
  // each carrying its own target id, all under the request's
  // operation.
  let fs_b = super::filesystem("audit-enrich-batch-fs").await;
  let batch =
    crate::api::write::WriteRequest::BatchRestoreFilesystems(
      cicada_client::api::write::BatchRestoreFilesystems {
        ids: vec![fs.id.clone(), fs_b.id.clone()],
      },
    );
  let targets = batch.audit_targets().targets;
  assert_eq!(targets.len(), 2);
  audit::record(
    LogOperation::Update,
    "AuditEnrichBatchRestore",
    &client,
    TEST_IP,
    targets,
    None,
  );
  let logs = wait_logs("AuditEnrichBatchRestore", 2).await;
  assert_eq!(logs.len(), 2);
  assert!(
    logs.iter().all(|log| log.operation == LogOperation::Update)
  );
  let mut targeted = logs
    .iter()
    .map(|log| {
      let target = log.target.as_ref().unwrap();
      assert_eq!(target.kind, LogTargetKind::Filesystem);
      decode_any(target.id.as_ref().unwrap()).unwrap()
    })
    .collect::<Vec<_>>();
  targeted.sort();
  let mut expected = vec![
    fs_uuid.as_u128(),
    uuid::Uuid::from_u128(decode_any(&fs_b.id.0).unwrap()).as_u128(),
  ];
  expected.sort();
  assert_eq!(targeted, expected);
  super::purge_fs(&fs_b.id).await;

  // A locator resolves to the node row the request addressed:
  // the record carries the individual node's id and name plus
  // the owning filesystem, not just the request parameters.
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorFind",
    &client,
    TEST_IP,
    vec![
      AuditTarget::node(NodeLocator::Find(
        FindNode::with_parent_name(
          fs.id.clone(),
          folder.inode,
          "audit-enrich-readme.md",
          false,
          Vec::new(),
        ),
      ))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorFind", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    file_uuid.as_u128()
  );
  assert_eq!(target.name.as_deref(), Some("audit-enrich-readme.md"));
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128()
  );

  // A read records the node its resolver found
  // (ReadArgs::found_node) rather than looking it up again: the
  // FindNode resolver hands the node over...
  let locator = || {
    AuditTarget::node(NodeLocator::Find(FindNode::with_parent_name(
      fs.id.clone(),
      folder.inode,
      "audit-enrich-readme.md",
      false,
      Vec::new(),
    )))
    .unwrap()
  };
  {
    use mogh_resolver::Resolve as _;
    let args = super::read_args(client.clone());
    FindNode::with_parent_name(
      fs.id.clone(),
      folder.inode,
      "audit-enrich-readme.md",
      false,
      Vec::new(),
    )
    .resolve(&args)
    .await
    .unwrap();
    let targets = audit::with_found_node(
      vec![locator()],
      args.found_node.get().unwrap(),
    )
    .unwrap();
    audit::record(
      LogOperation::Read,
      "AuditEnrichLocatorResolved",
      &client,
      TEST_IP,
      targets,
      None,
    );
    let logs = wait_logs("AuditEnrichLocatorResolved", 1).await;
    let target = logs[0].target.as_ref().unwrap();
    assert_eq!(
      decode_any(target.id.as_ref().unwrap()).unwrap(),
      file_uuid.as_u128()
    );
    assert_eq!(
      target.name.as_deref(),
      Some("audit-enrich-readme.md")
    );
    assert_eq!(
      decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
      fs_uuid.as_u128()
    );
  }
  // ...and the record targets it as found, with no lookup: a found
  // node the database doesn't have (the locator would find the file
  // above) is recorded as it was found. A found folder is no record.
  let found_id = new_id();
  let targets = audit::with_found_node(
    vec![locator()],
    &audit::FoundNode::new(
      found_id,
      "audit-enrich-found.md",
      fs_uuid,
      false,
    ),
  )
  .unwrap();
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorFound",
    &client,
    TEST_IP,
    targets,
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorFound", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    found_id.as_u128()
  );
  assert_eq!(target.name.as_deref(), Some("audit-enrich-found.md"));
  assert!(
    audit::with_found_node(
      vec![locator()],
      &audit::FoundNode::new(found_id, "docs", fs_uuid, true),
    )
    .is_none()
  );

  // An interpolated read records the environments applied: the
  // names as the request gave them, in order, resolved to ids
  // where an active environment has the name and name-only
  // otherwise. Both the locator path and the id path carry them.
  let prod = super::environment("audit-enrich-prod").await;
  let prod_uuid = uuid::Uuid::from_u128(decode_any(&prod.0).unwrap());
  let environments = || {
    vec![
      String::from("audit-enrich-ghost-env"),
      String::from("audit-enrich-prod"),
    ]
  };
  audit::record(
    LogOperation::Read,
    "AuditEnrichInterpolatedFind",
    &client,
    TEST_IP,
    vec![
      AuditTarget::node(NodeLocator::Find(
        FindNode::with_parent_name(
          fs.id.clone(),
          folder.inode,
          "audit-enrich-readme.md",
          true,
          environments(),
        ),
      ))
      .unwrap(),
    ],
    None,
  );
  audit::record(
    LogOperation::Read,
    "AuditEnrichInterpolatedGet",
    &client,
    TEST_IP,
    vec![
      AuditTarget::id(LogTargetKind::Node, &file.id)
        .unwrap()
        .interpolating(true, &environments()),
    ],
    None,
  );
  for method in
    ["AuditEnrichInterpolatedFind", "AuditEnrichInterpolatedGet"]
  {
    let logs = wait_logs(method, 1).await;
    let target = logs[0].target.as_ref().unwrap();
    assert_eq!(
      decode_any(target.id.as_ref().unwrap()).unwrap(),
      file_uuid.as_u128(),
      "{method}"
    );
    let recorded = &target.environments;
    assert_eq!(recorded.len(), 2, "{method}");
    assert_eq!(recorded[0].name, "audit-enrich-ghost-env");
    assert_eq!(recorded[0].id, None);
    assert_eq!(recorded[1].name, "audit-enrich-prod");
    assert_eq!(
      decode_any(&recorded[1].id.as_ref().unwrap().0).unwrap(),
      prod_uuid.as_u128()
    );
  }
  // Filtering by the environment surfaces both interpolated reads.
  let on_prod = query::log::list_logs(
    LogFilters {
      targets: vec![prod_uuid],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(on_prod.len(), 2);
  // Without `interpolated` the server ignores the environment
  // list, and so does the record.
  audit::record(
    LogOperation::Read,
    "AuditEnrichUninterpolatedGet",
    &client,
    TEST_IP,
    vec![
      AuditTarget::id(LogTargetKind::Node, &file.id)
        .unwrap()
        .interpolating(false, &environments()),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichUninterpolatedGet", 1).await;
  assert!(logs[0].target.as_ref().unwrap().environments.is_empty());
  super::purge_env(&prod).await;

  // A failed lookup (the request itself failed the same way)
  // falls back to what the request carried instead of erroring:
  // the name / path plus the filesystem keep the attempt visible.
  let ghost_fs = FilesystemId::from_u128(new_id().as_u128());
  let ghost_uuid =
    uuid::Uuid::from_u128(decode_any(&ghost_fs.0).unwrap());
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorGhost",
    &client,
    TEST_IP,
    vec![
      AuditTarget::node(NodeLocator::Find(
        FindNode::with_parent_name(
          ghost_fs.clone(),
          1,
          "audit-enrich-ghost.txt",
          false,
          Vec::new(),
        ),
      ))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorGhost", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(target.id, None);
  assert_eq!(target.name.as_deref(), Some("audit-enrich-ghost.txt"));
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    ghost_uuid.as_u128()
  );
  // Path locators fall back to the path string.
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorGhostPath",
    &client,
    TEST_IP,
    vec![
      AuditTarget::node(NodeLocator::Path(FindNodeWithPath {
        filesystem: ghost_fs.clone(),
        path: "/audit-enrich/ghost.env".into(),
        interpolated: false,
        environments: Vec::new(),
      }))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorGhostPath", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(target.name.as_deref(), Some("/audit-enrich/ghost.env"));
  // With not even a name to fall back on (an inode lookup), the
  // record targets the filesystem itself — and picks up its name
  // snapshot like any id referenced target.
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorFsFallback",
    &client,
    TEST_IP,
    vec![
      AuditTarget::node(NodeLocator::Find(FindNode::with_inode(
        fs.id.clone(),
        424_242,
        false,
        Vec::new(),
      )))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorFsFallback", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Filesystem);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    fs_uuid.as_u128()
  );
  assert_eq!(target.name.as_deref(), Some("audit-enrich-node-fs"));

  // attach_created_id links the created resource: the id lifted
  // from the create response lands on the first id-less target,
  // skipping targets that already carry one (a copy's source).
  let created = new_id();
  let mut targets = vec![
    AuditTarget::id(LogTargetKind::Node, &file.id).unwrap(),
    AuditTarget::node_name("audit-enrich-copy.md", &fs.id).unwrap(),
  ];
  audit::attach_created_id(&mut targets, created);
  audit::record(
    LogOperation::Create,
    "AuditEnrichCopyCreate",
    &client,
    TEST_IP,
    targets,
    None,
  );
  let logs = wait_logs("AuditEnrichCopyCreate", 2).await;
  let copy = logs
    .iter()
    .find(|log| {
      log.target.as_ref().unwrap().name.as_deref()
        == Some("audit-enrich-copy.md")
    })
    .expect("created target should carry the request name");
  let target = copy.target.as_ref().unwrap();
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    created.as_u128()
  );
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128()
  );
  // The source kept its own id (and got its name enriched).
  let source = logs
    .iter()
    .find(|log| {
      log.target.as_ref().unwrap().name.as_deref()
        == Some("audit-enrich-readme.md")
    })
    .expect("source target should enrich to the node name");
  assert_eq!(
    decode_any(source.target.as_ref().unwrap().id.as_ref().unwrap())
      .unwrap(),
    file_uuid.as_u128()
  );

  // The node writes that address a node indirectly carry it into
  // the record. UpdateNodeDataBytes names an inode: enrichment
  // resolves it, so a FUSE write shows under the file instead of
  // only its filesystem.
  let bytes = crate::api::write::WriteRequest::UpdateNodeDataBytes(
    cicada_client::api::write::UpdateNodeDataBytes {
      filesystem: fs.id.clone(),
      inode: file.inode,
      data: b"audit-enrich".to_vec(),
      offset: 0,
      ..Default::default()
    },
  );
  let targets = bytes.audit_targets().targets;
  assert_eq!(targets.len(), 1);
  audit::record(
    LogOperation::Update,
    "AuditEnrichBytesWrite",
    &client,
    TEST_IP,
    targets,
    None,
  );
  let logs = wait_logs("AuditEnrichBytesWrite", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    file_uuid.as_u128()
  );
  assert_eq!(target.name.as_deref(), Some("audit-enrich-readme.md"));
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128()
  );

  // CopyNode addresses two nodes: the source by id, and the copy
  // it creates by name — the created id lands on the name target
  // and enrichment fills in its filesystem, so the record links
  // the copy rather than only the source.
  let copy = crate::api::write::WriteRequest::CopyNode(
    cicada_client::api::write::CopyNode {
      id: file.id.clone(),
      name: String::from("audit-enrich-copy-2.md"),
      parent: None,
    },
  );
  let mut targets = copy.audit_targets().targets;
  assert_eq!(targets.len(), 2);
  let made = query::node::create_node(CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("audit-enrich-copy-2.md"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let made_u128 = decode_any(&made.id.0).unwrap();
  audit::attach_created_id(
    &mut targets,
    uuid::Uuid::from_u128(made_u128),
  );
  audit::record(
    LogOperation::Create,
    "AuditEnrichCopyNodeTargets",
    &client,
    TEST_IP,
    targets,
    None,
  );
  let logs = wait_logs("AuditEnrichCopyNodeTargets", 2).await;
  let copied = logs
    .iter()
    .find(|log| {
      log.target.as_ref().unwrap().name.as_deref()
        == Some("audit-enrich-copy-2.md")
    })
    .expect("the copy should be recorded under its own name");
  let target = copied.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    made_u128
  );
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128(),
    "a named node target still learns its filesystem"
  );
  assert!(
    logs.iter().any(|log| {
      decode_any(log.target.as_ref().unwrap().id.as_ref().unwrap())
        .unwrap()
        == file_uuid.as_u128()
    }),
    "the source keeps its own target row"
  );

  // Secret targets carry their environment, so an environment's
  // trail (the ListLogs target filter, the activity ranking) shows
  // its secrets' requests without a second row. Referenced by id,
  // the row supplies name and environment; a create names the
  // environment itself, which holds even when it failed before a
  // row existed; FindSecret's id-or-name reference resolves either
  // way, and an unknown one stays name-only.
  {
    use cicada_client::entities::{
      environment::EnvironmentId, typeid::ResourceId as _,
    };

    let env = super::environment("audit-enrich-env").await;
    let env_u128 = decode_any(&env.0).unwrap();
    let secret = query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from("audit-enrich-secret"),
        environment: env.clone(),
        description: String::new(),
      },
    )
    .await
    .unwrap();
    let err = mogh_error::Error::msg("refused");

    audit::record(
      LogOperation::Read,
      "AuditEnrichSecretById",
      &client,
      TEST_IP,
      vec![
        AuditTarget::id(LogTargetKind::Secret, &secret.id).unwrap(),
      ],
      None,
    );
    let logs = wait_logs("AuditEnrichSecretById", 1).await;
    let target = logs[0].target.as_ref().unwrap();
    assert_eq!(target.name.as_deref(), Some("audit-enrich-secret"));
    assert_eq!(target.environments.len(), 1);
    assert_eq!(target.environments[0].name, "audit-enrich-env");
    assert_eq!(
      decode_any(&target.environments[0].id.as_ref().unwrap().0)
        .unwrap(),
      env_u128
    );

    // A failed create: no row to look at, the request's own
    // environment still lands on the record.
    audit::record(
      LogOperation::Create,
      "AuditEnrichSecretCreate",
      &client,
      TEST_IP,
      vec![
        AuditTarget::name(LogTargetKind::Secret, "audit-enrich-new")
          .unwrap()
          .in_environment(&env),
      ],
      Some(&err),
    );
    let logs = wait_logs("AuditEnrichSecretCreate", 1).await;
    let target = logs[0].target.as_ref().unwrap();
    assert!(target.id.is_none());
    assert_eq!(target.environments.len(), 1);
    assert_eq!(target.environments[0].name, "audit-enrich-env");

    // Into an environment that does not exist: nothing to snapshot.
    audit::record(
      LogOperation::Create,
      "AuditEnrichSecretGhostCreate",
      &client,
      TEST_IP,
      vec![
        AuditTarget::name(
          LogTargetKind::Secret,
          "audit-enrich-ghost",
        )
        .unwrap()
        .in_environment(&EnvironmentId::from_u128(
          new_id().as_u128(),
        )),
      ],
      Some(&err),
    );
    let logs = wait_logs("AuditEnrichSecretGhostCreate", 1).await;
    assert!(logs[0].target.as_ref().unwrap().environments.is_empty());

    // FindSecret references the environment by id or by name.
    for (method, reference) in [
      ("AuditEnrichSecretFindId", env.0.clone()),
      (
        "AuditEnrichSecretFindName",
        String::from("audit-enrich-env"),
      ),
    ] {
      audit::record(
        LogOperation::Read,
        method,
        &client,
        TEST_IP,
        vec![
          AuditTarget::name(
            LogTargetKind::Secret,
            "audit-enrich-secret",
          )
          .unwrap()
          .in_environment_ref(&reference),
        ],
        None,
      );
      let logs = wait_logs(method, 1).await;
      let target = logs[0].target.as_ref().unwrap();
      assert_eq!(target.environments.len(), 1, "{method}");
      assert_eq!(target.environments[0].name, "audit-enrich-env");
      assert_eq!(
        decode_any(&target.environments[0].id.as_ref().unwrap().0)
          .unwrap(),
        env_u128,
        "{method}"
      );
    }
    audit::record(
      LogOperation::Read,
      "AuditEnrichSecretFindUnknown",
      &client,
      TEST_IP,
      vec![
        AuditTarget::name(
          LogTargetKind::Secret,
          "audit-enrich-secret",
        )
        .unwrap()
        .in_environment_ref("audit-enrich-nowhere"),
      ],
      Some(&err),
    );
    let logs = wait_logs("AuditEnrichSecretFindUnknown", 1).await;
    let target = logs[0].target.as_ref().unwrap();
    assert_eq!(target.environments.len(), 1);
    assert_eq!(target.environments[0].name, "audit-enrich-nowhere");
    assert!(target.environments[0].id.is_none());

    // The environment's target filter finds the four records that
    // resolved to it — not the ghost, not the unknown name.
    let logs = query::log::list_logs(
      LogFilters {
        targets: vec![uuid::Uuid::from_u128(env_u128)],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(
      logs
        .iter()
        .filter(|log| log.method.starts_with("AuditEnrichSecret"))
        .count(),
      4,
      "the environment's trail carries its secrets' requests"
    );

    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
    super::purge_env(&env).await;
  }

  // Purge the fixtures (archive + permanent delete cascades the
  // nodes) and the trail, so later suites see an unchanged db.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
  sqlx::query("DELETE FROM logs")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// Fixed-age retention over the query layer: `prune_logs_before`
/// removes only rows created before the cutoff, in batches, and
/// treats deduped read rows (keyed by their first read) exactly
/// like write rows. Runs on the empty logs table `logs_suite`
/// leaves and purges its own rows.
pub(super) async fn logs_retention_suite() {
  use cicada_client::entities::{
    ClientType,
    log::{LogOperation, LogTargetKind},
  };

  use crate::db::query::log::{CreateLogQuery, LogFilters};
  use crate::db::sql::new_id;

  let alice = new_id();
  let node = new_id();
  let log = |operation, method: &str, dedupe: bool| {
    query::log::create_log(CreateLogQuery {
      operation,
      method: String::from(method),
      actor_type: ClientType::User,
      actor_id: alice,
      actor_name: String::from("alice"),
      ip: TEST_IP,
      target_type: Some(LogTargetKind::Node),
      target_id: Some(node),
      target_name: Some(String::from("retention.txt")),
      target_filesystem: None,
      target_environments: Vec::new(),
      login_expires_at: None,
      read_dedupe_disabled: !dedupe,
      error: None,
    })
  };
  let all = || {
    query::log::list_logs(
      LogFilters::default(),
      &[],
      Page::ALL,
      Default::default(),
    )
  };

  // Rows that will be backdated past the cutoff: two writes and
  // one deduped read (its count bumped by a second read).
  let old_write =
    log(LogOperation::Update, "RetentionOldWrite", false)
      .await
      .unwrap();
  let old_write_2 =
    log(LogOperation::Create, "RetentionOldWrite2", false)
      .await
      .unwrap();
  let old_read = log(LogOperation::Read, "RetentionOldRead", true)
    .await
    .unwrap();
  let old_read_again =
    log(LogOperation::Read, "RetentionOldRead", true)
      .await
      .unwrap();
  assert_eq!(old_read_again.id.0, old_read.id.0);
  assert_eq!(old_read_again.count, 2);
  // Rows that stay: a write and a deduped read.
  let new_write =
    log(LogOperation::Update, "RetentionNewWrite", false)
      .await
      .unwrap();
  let new_read = log(LogOperation::Read, "RetentionNewRead", true)
    .await
    .unwrap();
  let rows = all().await.unwrap();
  assert_eq!(
    rows.len(),
    5,
    "the logs table holds rows this suite did not write: {:?}",
    rows
      .iter()
      .map(|log| (log.method.as_str(), log.actor.name.as_str()))
      .collect::<Vec<_>>()
  );

  // Backdate the old rows 100 days by a direct UPDATE (created_at
  // is set on insert). The deduped read keeps a fresh updated_at
  // (the trigger bumps it here as any later read would): retention
  // goes by created_at, the first read of the window, regardless.
  let old_ids = [&old_write.id.0, &old_write_2.id.0, &old_read.id.0]
    .map(|id| {
      uuid::Uuid::from_u128(
        cicada_client::entities::typeid::decode_any(id).unwrap(),
      )
    });
  sqlx::query(
    "UPDATE logs SET created_at = now() - interval '100 days' \
     WHERE id = ANY($1)",
  )
  .bind(old_ids.to_vec())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let read_row = all()
    .await
    .unwrap()
    .into_iter()
    .find(|log| log.id.0 == old_read.id.0)
    .unwrap();
  assert!(read_row.updated_at > read_row.created_at);

  // A cutoff before every row prunes nothing.
  let ancient = chrono::Utc::now() - chrono::TimeDelta::days(365);
  assert_eq!(
    query::log::prune_logs_before(ancient, 10_000)
      .await
      .unwrap(),
    0
  );
  assert_eq!(all().await.unwrap().len(), 5);

  // Batches: a batch of 2 takes the two oldest, the next the
  // remaining old row, the next comes back empty (the caller's
  // stop signal) — the newer rows are never touched.
  let cutoff = chrono::Utc::now() - chrono::TimeDelta::days(90);
  assert_eq!(
    query::log::prune_logs_before(cutoff, 2).await.unwrap(),
    2
  );
  assert_eq!(all().await.unwrap().len(), 3);
  assert_eq!(
    query::log::prune_logs_before(cutoff, 2).await.unwrap(),
    1
  );
  assert_eq!(
    query::log::prune_logs_before(cutoff, 2).await.unwrap(),
    0
  );
  let remaining = all().await.unwrap();
  let mut remaining_ids = remaining
    .iter()
    .map(|log| log.id.0.as_str())
    .collect::<Vec<_>>();
  remaining_ids.sort_unstable();
  let mut expected =
    [new_write.id.0.as_str(), new_read.id.0.as_str()];
  expected.sort_unstable();
  assert_eq!(remaining_ids, expected);
  assert!(remaining.iter().all(|log| log.created_at >= cutoff));
  // The pruned deduped read is gone for good: a repeat read opens
  // a fresh row with count 1 rather than finding the old one.
  let reopened = log(LogOperation::Read, "RetentionOldRead", true)
    .await
    .unwrap();
  assert_ne!(reopened.id.0, old_read.id.0);
  assert_eq!(reopened.count, 1);

  // Purge so later suites see an unchanged db.
  sqlx::query("DELETE FROM logs")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// The `targets` / `involving` filters in created_at order run as
/// per-column lookups (db/query/log.rs list_logs): they must give
/// the pages the single `OR` predicate gave, for every page size,
/// direction, companion filter and environment hint, through both
/// environment paths (the recent window, 8 rows under test, and
/// the full GIN read); and a quiet id's lookups must be index
/// scans on the id's column, not a walk of the whole trail by
/// created_at. Inserts its own rows (the newest of the trail, with
/// created_at ties) and deletes them.
pub(super) async fn logs_id_filter_suite() {
  use cicada_client::entities::log::{LogOperation, LogSortBy};
  use uuid::Uuid;

  use crate::db::query::log::LogFilters;
  use crate::db::sql::new_id;

  struct Row {
    id: Uuid,
    created_at: chrono::DateTime<chrono::Utc>,
    operation: LogOperation,
    actor: Uuid,
    target: Option<Uuid>,
    filesystem: Option<Uuid>,
    environments: Vec<Uuid>,
    failed: bool,
  }

  let fs = new_id();
  let node_a = new_id();
  let node_b = new_id();
  let prod = new_id();
  let staging = new_id();
  let quiet_env = new_id();
  let secret = new_id();
  let quiet_secret = new_id();
  let device = new_id();
  let user = new_id();
  let environments = [prod, staging, quiet_env];

  // Whole seconds a day ahead: the newest rows of the trail (so the
  // window holds them), stored exactly, three rows per second (ties
  // fall to the id).
  let base = chrono::DateTime::from_timestamp(
    chrono::Utc::now().timestamp() + 86_400,
    0,
  )
  .unwrap();
  let mut rows = Vec::new();
  for i in 0..60_i64 {
    let (operation, actor, target, filesystem, environments) =
      match i % 6 {
        // A node write.
        0 => {
          (LogOperation::Update, user, Some(node_a), Some(fs), vec![])
        }
        // A device reading a secret of prod.
        1 => {
          (LogOperation::Read, device, Some(secret), None, vec![prod])
        }
        // An interpolated file read through staging and its parent.
        2 => (
          LogOperation::Read,
          device,
          Some(node_b),
          Some(fs),
          vec![prod, staging],
        ),
        // A write to the device.
        3 => (LogOperation::Update, user, Some(device), None, vec![]),
        // A write to prod itself, busy in the older half only.
        4 if i < 30 => {
          (LogOperation::Update, user, Some(prod), None, vec![])
        }
        4 => {
          (LogOperation::Create, user, Some(secret), None, vec![prod])
        }
        // A targetless read.
        _ => (LogOperation::Read, device, None, None, vec![]),
      };
    rows.push(Row {
      id: new_id(),
      created_at: base + chrono::TimeDelta::seconds(i / 3),
      operation,
      actor,
      target,
      filesystem,
      environments,
      failed: i % 7 == 0,
    });
  }
  for row in &rows {
    sqlx::query(
      "INSERT INTO logs (id, operation, method, actor_type, actor_id, \
        actor_name, ip, target_id, target_filesystem, \
        target_environments, target_environment_names, error, \
        created_at, updated_at) \
      VALUES ($1, $2, $3, 'User', $4, 'id-filter', '10.9.8.7', $5, \
        $6, $7, $8, $9, $10, $10)",
    )
    .bind(row.id)
    .bind(row.operation.as_ref())
    .bind(format!("IdFilter{}", row.operation.as_ref()))
    .bind(row.actor)
    .bind(row.target)
    .bind(row.filesystem)
    .bind((!row.environments.is_empty()).then(|| row.environments.clone()))
    .bind((!row.environments.is_empty()).then(|| {
      row.environments.iter().map(Uuid::to_string).collect::<Vec<_>>()
    }))
    .bind(row.failed.then_some("boom"))
    .bind(row.created_at)
    .execute(crate::db::pool())
    .await
    .unwrap();
  }

  // What the other filters keep of a row, beside the id filter.
  #[derive(Debug, Clone, Copy)]
  enum Companion {
    None,
    Reads,
    Failed,
    // A search term: the method names carry the operation.
    ReadTerm,
    // The other id filter (`involving` beside `targets`).
    Involving(Uuid),
  }
  let id_match = |row: &Row, ids: &[Uuid], involving: bool| {
    row.target.is_some_and(|target| ids.contains(&target))
      || row.filesystem.is_some_and(|fs| ids.contains(&fs))
      || row.environments.iter().any(|env| ids.contains(env))
      || (involving && ids.contains(&row.actor))
  };
  // The page the single predicate gave, over the rows above.
  let expected = |ids: &[Uuid],
                  involving: bool,
                  companion: Companion,
                  descending: bool,
                  page: Page| {
    let mut hits = rows
      .iter()
      .filter(|row| {
        id_match(row, ids, involving)
          && match companion {
            Companion::None => true,
            Companion::Reads | Companion::ReadTerm => {
              row.operation == LogOperation::Read
            }
            Companion::Failed => row.failed,
            Companion::Involving(id) => id_match(row, &[id], true),
          }
      })
      .map(|row| (row.created_at, row.id))
      .collect::<Vec<_>>();
    hits.sort_unstable();
    if descending {
      hits.reverse();
    }
    page.slice(hits.into_iter().map(|(_, id)| id).collect())
  };

  let cases = [
    ("quiet secret", vec![quiet_secret], false),
    ("secret", vec![secret], false),
    ("filesystem", vec![fs], false),
    ("node", vec![node_a], false),
    ("prod", vec![prod], false),
    ("staging", vec![staging], false),
    ("quiet environment", vec![quiet_env], false),
    ("filesystem + prod", vec![fs, prod], false),
    (
      "mixed, repeated",
      vec![secret, staging, node_b, staging],
      false,
    ),
    ("device as target", vec![device], false),
    ("involving device", vec![device], true),
    ("involving user", vec![user], true),
    ("involving prod", vec![prod], true),
    ("involving quiet", vec![quiet_env, quiet_secret], true),
  ];
  for (name, ids, involving) in &cases {
    let companions = [
      Companion::None,
      Companion::Reads,
      Companion::Failed,
      Companion::ReadTerm,
      Companion::Involving(device),
    ];
    for companion in companions {
      if *involving && matches!(companion, Companion::Involving(_)) {
        continue;
      }
      // The api's hint, and none (every id looked up as an
      // environment too).
      for hint in [true, false] {
        for descending in [true, false] {
          for limit in [0, 4, 9] {
            for page in 0.. {
              let page = Page { limit, page };
              let mut filters = LogFilters {
                environment_ids: hint.then(|| {
                  ids
                    .iter()
                    .filter(|id| environments.contains(id))
                    .copied()
                    .collect()
                }),
                ..Default::default()
              };
              if *involving {
                filters.involving = ids.clone();
              } else {
                filters.targets = ids.clone();
              }
              let mut terms = Vec::new();
              match companion {
                Companion::None => {}
                Companion::Reads => {
                  filters.operations = vec![LogOperation::Read]
                }
                Companion::Failed => filters.failed = Some(true),
                Companion::ReadTerm => {
                  terms.push(String::from("IdFilterRead"))
                }
                Companion::Involving(id) => {
                  filters.involving = vec![id]
                }
              }
              let listed = query::log::list_logs(
                filters,
                &terms,
                page,
                Sort::api(LogSortBy::CreatedAt, Some(descending)),
              )
              .await
              .unwrap()
              .into_iter()
              .map(|log| {
                Uuid::from_u128(
                  cicada_client::entities::typeid::decode_any(
                    &log.id.0,
                  )
                  .unwrap(),
                )
              })
              .collect::<Vec<_>>();
              let want = expected(
                ids, *involving, companion, descending, page,
              );
              assert_eq!(
                listed, want,
                "{name} / {companion:?} / hint {hint} / descending \
                {descending} / {page:?}"
              );
              // One page past the end, then stop.
              if limit == 0 || want.is_empty() {
                break;
              }
            }
          }
        }
      }
    }
  }

  // A quiet secret's and a quiet device's pages are index lookups
  // on their columns, never the created_at walk the single
  // predicate planned (which reads the whole trail when the id has
  // no rows). Sequential and bitmap scans off: on the suite's small
  // tables they'd win either way, and the walk is what's measured.
  // The logs table is analyzed first (in the check's transaction,
  // rolled back with it): on the statistics the earlier suites leave
  // stale, and autovacuum refreshes at its own times, the planner
  // took the created_at walk in some runs (as schema_checks_suite
  // found for its counts).
  for (filters, index) in [
    (
      LogFilters {
        targets: vec![quiet_secret],
        environment_ids: Some(Vec::new()),
        ..Default::default()
      },
      "logs_target",
    ),
    (
      LogFilters {
        involving: vec![device],
        environment_ids: Some(Vec::new()),
        ..Default::default()
      },
      "logs_actor",
    ),
  ] {
    let mut tx = crate::db::pool().begin().await.unwrap();
    // The plan depends on the size of the logs table. With only the
    // 60 rows of this suite (when it runs alone), the walk by
    // created_at costs less than the lookups. These 5000 older rows
    // give the table the size of a real trail, and the rollback
    // removes them. In a test, 500 rows were sufficient.
    sqlx::query(
      "INSERT INTO logs (id, operation, method, actor_type, actor_id, \
        actor_name, ip, created_at, updated_at) \
      SELECT gen_random_uuid(), 'Read', 'IdFilterTrail', 'User', \
        gen_random_uuid(), 'id-filter-trail', '10.9.8.7', \
        now() - i * interval '1 second', \
        now() - i * interval '1 second' \
      FROM generate_series(1, 5000) AS i",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("ANALYZE logs").execute(&mut *tx).await.unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off")
      .execute(&mut *tx)
      .await
      .unwrap();
    sqlx::query("SET LOCAL enable_bitmapscan = off")
      .execute(&mut *tx)
      .await
      .unwrap();
    let plan = query::log::explain_list_logs(
      &mut tx,
      None,
      filters,
      &[],
      Page::api(None, None),
      Sort::default(),
    )
    .await
    .unwrap()
    .join("\n");
    tx.rollback().await.unwrap();
    assert!(plan.contains(&format!("using {index} ")), "{plan}");
    assert!(!plan.contains("logs_created_at"), "{plan}");
  }

  sqlx::query("DELETE FROM logs WHERE id = ANY($1)")
    .bind(rows.iter().map(|row| row.id).collect::<Vec<_>>())
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// ListLogs answers at most 1000 rows per request: `limit: 0`
/// (everything for the other listings) and larger limits page by
/// 1000, and the pages after the first stay reachable.
pub(super) async fn logs_page_cap_suite() {
  use cicada_client::api::read::ListLogs;
  use mogh_resolver::Resolve as _;

  // 1003 rows of a method no other suite records, one a second,
  // ahead of the rest of the trail.
  sqlx::query(
    "INSERT INTO logs (id, operation, method, actor_type, actor_id, \
      actor_name, ip, created_at, updated_at) \
    SELECT gen_random_uuid(), 'Read', 'PageCap', 'User', \
      gen_random_uuid(), 'page-cap', '10.9.8.7', \
      now() + interval '2 days' + i * interval '1 second', \
      now() + interval '2 days' + i * interval '1 second' \
    FROM generate_series(1, 1003) AS i",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();

  let admin =
    read_args(user_client("page-cap-admin", true, Vec::new()).await);
  let list = async |limit: Option<u32>, page: Option<u32>| {
    ListLogs {
      operations: Vec::new(),
      actors: Vec::new(),
      targets: Vec::new(),
      involving: Vec::new(),
      target_kinds: Vec::new(),
      target_names: Vec::new(),
      ips: Vec::new(),
      methods: vec![String::from("PageCap")],
      failed: None,
      terms: Vec::new(),
      limit,
      page,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&admin)
    .await
    .unwrap()
    .len()
  };
  for (limit, page, rows) in [
    // Everything, or more than the cap: one page of 1000.
    (Some(0), None, 1000),
    (Some(5000), None, 1000),
    (Some(1000), None, 1000),
    // The rest is paged through.
    (Some(0), Some(1), 3),
    (Some(5000), Some(1), 3),
    (Some(1000), Some(1), 3),
    (Some(0), Some(2), 0),
    // Below the cap, as before.
    (None, None, 30),
    (Some(999), None, 999),
    (Some(999), Some(1), 4),
  ] {
    assert_eq!(list(limit, page).await, rows, "{limit:?} / {page:?}");
  }

  sqlx::query("DELETE FROM logs WHERE method = 'PageCap'")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// A failed request's error is stored cut to its first 4 KiB: an
/// error can echo what the request sent (every environment a refused
/// export named, the text a parse stopped at), and the record is the
/// backstop that keeps one request from writing an outsized row.
/// The kept start says what failed, the end how long it was.
pub(super) async fn log_error_cap_suite() {
  use cicada_client::entities::{ClientType, log::LogOperation};

  use crate::db::query::log::{CreateLogQuery, MAX_LOG_ERROR_BYTES};

  let record = async |error: String| {
    query::log::create_log(CreateLogQuery {
      operation: LogOperation::Update,
      method: String::from("LogErrorCap"),
      actor_type: ClientType::User,
      actor_id: crate::db::sql::new_id(),
      actor_name: String::from("log-error-cap"),
      ip: TEST_IP,
      target_type: None,
      target_id: None,
      target_name: None,
      target_filesystem: None,
      target_environments: Vec::new(),
      login_expires_at: None,
      read_dedupe_disabled: false,
      error: Some(error),
    })
    .await
    .unwrap()
    .error
    .unwrap()
  };
  // An error echoing a megabyte of input.
  let echoed = format!(
    "Permission denied for environments: {}",
    "ünicode/environment, ".repeat(50_000)
  );
  let stored = record(echoed.clone()).await;
  assert!(stored.len() <= MAX_LOG_ERROR_BYTES, "{}", stored.len());
  assert!(
    stored.starts_with("Permission denied for environments: ü")
  );
  assert!(
    stored.ends_with(&format!("… (cut from {} bytes)", echoed.len())),
    "stored {} bytes",
    stored.len()
  );
  // What fits is stored whole.
  let whole = "x".repeat(MAX_LOG_ERROR_BYTES);
  assert_eq!(record(whole.clone()).await, whole);

  sqlx::query("DELETE FROM logs WHERE method = 'LogErrorCap'")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// A non-admin reads the records of what its other capabilities
/// list, its own, and those without a target of the principals it
/// reaches ([query::log::LogVisibility]); an admin reads everything.
/// The dashboard counts the same records.
pub(super) async fn logs_visibility_suite() {
  use cicada_client::{
    api::{
      read::{GetActivity, ListLogs},
      write::CreatePolicy,
    },
    entities::{
      ClientType,
      capability::Capability,
      log::{LogOperation, LogTargetKind},
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::query::log::CreateLogQuery;

  let env_a = environment("lv-env-a").await;
  let env_b = environment("lv-env-b").await;
  let fs = filesystem("lv-fs").await;
  let teammate =
    user_client("lv-teammate", false, vec![String::from("lv-team")])
      .await;
  let outsider = user_client(
    "lv-outsider",
    false,
    vec![String::from("lv-others")],
  )
  .await;
  let viewer =
    user_client("lv-viewer", false, vec![String::from("lv-viewers")])
      .await;
  let admin = user_client("lv-admin", true, Vec::new()).await;
  let uuid = |client: &crate::auth::middleware::Client| {
    crate::db::sql::id_uuid(&client.as_user().unwrap().id).unwrap()
  };
  let policy = |name: &str,
                capabilities: Vec<Capability>,
                environments: Option<Vec<EnvironmentId>>,
                managed_groups: Vec<&str>| {
    CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from("lv-viewers")]),
      roles: None,
      capabilities: Some(capabilities),
      environments: scope(environments),
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Some(
        managed_groups
          .iter()
          .map(|group| group.to_string())
          .collect(),
      ),
    }
  };
  // The viewer lists the secrets of `lv-env-a` and reads the users
  // of `lv-team`, and reads the trail.
  let narrow = query::policy::create_policy(policy(
    "lv-policy",
    vec![
      Capability::LogRead,
      Capability::SecretList,
      Capability::UserRead,
    ],
    Some(vec![env_a.clone()]),
    vec!["lv-team"],
  ))
  .await
  .unwrap();

  // One row per rule, each with a method of its own.
  let row = |method: &str,
             actor: (ClientType, uuid::Uuid, &str),
             target: Option<(LogTargetKind, Option<uuid::Uuid>)>,
             target_environments: Vec<&EnvironmentId>| {
    CreateLogQuery {
      operation: if method == "LvLoginTeam" {
        LogOperation::Login
      } else {
        LogOperation::Read
      },
      method: String::from(method),
      actor_type: actor.0,
      actor_id: actor.1,
      actor_name: String::from(actor.2),
      ip: TEST_IP,
      target_type: target.map(|target| target.0),
      target_id: target.and_then(|target| target.1),
      target_name: target.map(|_| format!("{method}-target")),
      target_filesystem: (target.map(|target| target.0)
        == Some(LogTargetKind::Node))
      .then(|| crate::db::sql::id_uuid(&fs.id).unwrap()),
      target_environments: target_environments
        .iter()
        .map(|environment| query::log::AuditEnvironment {
          id: Some(crate::db::sql::id_uuid(*environment).unwrap()),
          name: String::from("lv-env"),
        })
        .collect(),
      error: (method == "LvFailOut" || method == "LvOwn")
        .then(|| String::from("Permission denied")),
      login_expires_at: None,
      read_dedupe_disabled: true,
    }
  };
  let outsider_actor =
    (ClientType::User, uuid(&outsider), "lv-outsider");
  let rows = [
    row(
      "LvSecretA",
      outsider_actor,
      Some((LogTargetKind::Secret, None)),
      vec![&env_a],
    ),
    row(
      "LvSecretB",
      outsider_actor,
      Some((LogTargetKind::Secret, None)),
      vec![&env_b],
    ),
    row(
      "LvNodeF",
      outsider_actor,
      Some((LogTargetKind::Node, None)),
      Vec::new(),
    ),
    row(
      "LvEnvA",
      outsider_actor,
      Some((
        LogTargetKind::Environment,
        Some(crate::db::sql::id_uuid(&env_a).unwrap()),
      )),
      Vec::new(),
    ),
    row(
      "LvUserTeam",
      outsider_actor,
      Some((LogTargetKind::User, Some(uuid(&teammate)))),
      Vec::new(),
    ),
    row(
      "LvUserOut",
      outsider_actor,
      Some((LogTargetKind::User, Some(uuid(&outsider)))),
      Vec::new(),
    ),
    row(
      "LvLoginTeam",
      (ClientType::User, uuid(&teammate), "lv-teammate"),
      None,
      Vec::new(),
    ),
    row("LvFailOut", outsider_actor, None, Vec::new()),
    row(
      "LvOwn",
      (ClientType::User, uuid(&viewer), "lv-viewer"),
      None,
      Vec::new(),
    ),
    row(
      "LvRole",
      outsider_actor,
      Some((LogTargetKind::Role, Some(uuid::Uuid::new_v4()))),
      Vec::new(),
    ),
    row(
      "LvSystem",
      (ClientType::System, uuid::Uuid::nil(), "Core"),
      None,
      Vec::new(),
    ),
  ];
  let methods = rows
    .iter()
    .map(|row| row.method.clone())
    .collect::<Vec<_>>();
  for row in rows {
    query::log::create_log(row).await.unwrap();
  }
  let listed = async |client: &crate::auth::middleware::Client| {
    let mut methods = ListLogs {
      operations: Vec::new(),
      actors: Vec::new(),
      targets: Vec::new(),
      involving: Vec::new(),
      target_kinds: Vec::new(),
      target_names: Vec::new(),
      ips: Vec::new(),
      methods: methods.clone(),
      failed: None,
      terms: Vec::new(),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&read_args(client.clone()))
    .await
    .unwrap()
    .into_iter()
    .map(|log| log.method)
    .collect::<Vec<_>>();
    methods.sort();
    methods
  };
  let charted = async |client: &crate::auth::middleware::Client| {
    let mut methods = GetActivity {
      days: Some(1),
      timezone: None,
      top: Some(100),
    }
    .resolve(&read_args(client.clone()))
    .await
    .unwrap()
    .methods
    .into_iter()
    .map(|method| method.method)
    .filter(|method| method.starts_with("Lv"))
    .collect::<Vec<_>>();
    methods.sort();
    methods
  };
  let expect = |names: &[&str]| {
    let mut names = names
      .iter()
      .map(|name| name.to_string())
      .collect::<Vec<_>>();
    names.sort();
    names
  };
  // The narrow viewer: the secret of the listed environment (not
  // the environment's own row, which takes `environment:list`),
  // the teammate's row and login, and its own failed request.
  let narrow_view =
    expect(&["LvSecretA", "LvUserTeam", "LvLoginTeam", "LvOwn"]);
  assert_eq!(listed(&viewer).await, narrow_view);
  assert_eq!(charted(&viewer).await, narrow_view);
  // The gate and the visibility from one resolution of the
  // viewer's grants per request.
  let (_, listing) =
    counting_grant_resolutions(listed(&viewer)).await;
  let (_, chart) = counting_grant_resolutions(charted(&viewer)).await;
  assert_eq!((listing, chart), (1, 1));
  // The admin: everything.
  let mut all = methods.clone();
  all.sort();
  assert_eq!(listed(&admin).await, all);
  assert_eq!(charted(&admin).await, all);
  // Reading every user reaches the outsider's rows, its failed
  // request and Core's own; `role:read` the role's.
  let wide = query::policy::create_policy(policy(
    "lv-policy-wide",
    vec![Capability::UserRead, Capability::RoleRead],
    None,
    vec!["*"],
  ))
  .await
  .unwrap();
  let wide_view = expect(&[
    "LvSecretA",
    "LvUserTeam",
    "LvLoginTeam",
    "LvOwn",
    "LvUserOut",
    "LvFailOut",
    "LvRole",
    "LvSystem",
  ]);
  assert_eq!(listed(&viewer).await, wide_view);
  assert_eq!(charted(&viewer).await, wide_view);
  // A member without `log:read` is refused, listing or chart.
  let err = ListLogs {
    operations: Vec::new(),
    actors: Vec::new(),
    targets: Vec::new(),
    involving: Vec::new(),
    target_kinds: Vec::new(),
    target_names: Vec::new(),
    ips: Vec::new(),
    methods: methods.clone(),
    failed: None,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&read_args(teammate.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);

  // Later suites start without these rows and fixtures.
  sqlx::query("DELETE FROM logs WHERE method = ANY($1)")
    .bind(methods)
    .execute(crate::db::pool())
    .await
    .unwrap();
  for policy in [narrow, wide] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  for client in [teammate, outsider, viewer, admin] {
    query::user::delete_user(client.as_user().unwrap().id.clone())
      .await
      .unwrap();
  }
  purge_env(&env_a).await;
  purge_env(&env_b).await;
  purge_fs(&fs.id).await;
}
