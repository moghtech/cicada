use super::*;

/// The device hook run log: [ReportHookRun] is for device clients
/// alone and records against the caller (over-long fields stored
/// cut, never refused, and no audit trail row — the log is its own
/// record); [ListHookRuns] needs `device:read` reaching the device
/// (a scoped manager reads its group's device only, devices and
/// plain users get 403, an unknown device is a 404); the listing
/// filters, sorts and paginates; the retention prunes by age and by
/// per-device cap (each insert cuts its own device's log, the
/// hourly pass backstops it); and the rows die with their device.
///
/// [ReportHookRun]: cicada_client::api::write::ReportHookRun
/// [ListHookRuns]: cicada_client::api::read::ListHookRuns
pub(super) async fn hook_runs_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::{
      read::ListHookRuns,
      write::{CreateDevice, ReportHookRun},
    },
    entities::hook_run::{
      HookRunSortBy, HookTrigger, MAX_HOOK_RUN_MOUNT_BYTES,
      MAX_HOOK_RUN_MOUNTS, MAX_HOOK_RUN_OUTPUT_BYTES,
      MAX_HOOK_RUN_TEXT_BYTES,
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::api::write::WriteRequest;
  use crate::auth::middleware::Client;
  use crate::db::query::hook_run::{
    prune_hook_runs_before, prune_hook_runs_over_cap,
  };

  let admin = user_client("hookrun-admin", true, Vec::new()).await;
  let user = user_client("hookrun-user", false, Vec::new()).await;
  // device:read (and the list) over the managed group
  // `hookrun-group` alone: reaches the device in it, not the other.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("hookrun-readers"),
    enabled: true,
    groups: Some(vec![String::from("hookrun-readers")]),
    roles: None,
    capabilities: Some(vec![
      Capability::DeviceList,
      Capability::DeviceRead,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Some(vec![String::from("hookrun-group")]),
  })
  .await
  .unwrap();
  let manager = user_client(
    "hookrun-manager",
    false,
    vec![String::from("hookrun-readers")],
  )
  .await;
  let create_device = |name: &str, group: &str| {
    query::device::create_device(CreateDevice {
      name: String::from(name),
      public_keys: vec![test_public_key(&format!("{name}-pk"))],
      enabled: true,
      groups: vec![String::from(group)],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
  };
  let device = create_device("hookrun-device", "hookrun-group")
    .await
    .unwrap();
  let other = create_device("hookrun-other", "hookrun-elsewhere")
    .await
    .unwrap();
  let device_client = Client::Device(device.clone());

  let report = |error: Option<&str>, attempt: u32| ReportHookRun {
    hook: String::from("app|exec=systemctl reload app"),
    action: String::from("exec systemctl reload app"),
    trigger: if error.is_some() {
      HookTrigger::Event
    } else {
      HookTrigger::Sync
    },
    mounts: vec![String::from("app+prod")],
    mountpoints: vec![String::from("/run/cicada/app/.env")],
    environments: vec![String::from("app"), String::from("prod")],
    attempt,
    max_attempts: 4,
    duration_ms: 1200,
    error: error.map(String::from),
    output: Some(String::from("stdout: reloaded")),
  };
  let list =
    |device: &cicada_client::entities::device::DeviceRecord| {
      ListHookRuns {
        device: device.id.clone(),
        failed: None,
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }
    };

  // ==== device clients only ====

  for (label, client) in
    [("admin", &admin), ("user", &user), ("manager", &manager)]
  {
    let err = report(None, 1)
      .resolve(&write_args(client.clone()))
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");
  }

  // ==== reports land against the caller, cut to their bounds ====

  // Through the write dispatch, which audits every other write:
  // a run report leaves no trail row (the hook run log is its own
  // record).
  crate::api::write::dispatch(
    WriteRequest::ReportHookRun(report(None, 1)),
    device_client.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap();
  let failed = report(Some("exec: systemctl: exit status: 1"), 2)
    .resolve(&write_args(device_client.clone()))
    .await
    .unwrap();
  assert_eq!(failed.device.0, device.id.0);
  assert_eq!(failed.attempt, 2);
  assert_eq!(failed.max_attempts, 4);
  assert_eq!(failed.trigger, HookTrigger::Event);
  assert_eq!(failed.duration_ms, 1200);
  // Over-long fields and lists are stored cut, never refused.
  let oversized = ReportHookRun {
    hook: "h".repeat(MAX_HOOK_RUN_TEXT_BYTES * 2),
    output: Some("o".repeat(MAX_HOOK_RUN_OUTPUT_BYTES * 2)),
    mounts: (0..MAX_HOOK_RUN_MOUNTS * 2)
      .map(|i| format!("mount-{i}"))
      .collect(),
    mountpoints: vec!["m".repeat(MAX_HOOK_RUN_MOUNT_BYTES * 2)],
    // The clamps: an attempt of 0 stores as 1.
    attempt: 0,
    max_attempts: 0,
    ..report(None, 1)
  }
  .resolve(&write_args(device_client.clone()))
  .await
  .unwrap();
  assert_eq!(oversized.hook.len(), MAX_HOOK_RUN_TEXT_BYTES);
  assert_eq!(
    oversized.output.as_ref().unwrap().len(),
    MAX_HOOK_RUN_OUTPUT_BYTES
  );
  assert_eq!(oversized.mounts.len(), MAX_HOOK_RUN_MOUNTS);
  assert_eq!(
    oversized.mountpoints[0].len(),
    MAX_HOOK_RUN_MOUNT_BYTES
  );
  assert_eq!(oversized.attempt, 1);
  assert_eq!(oversized.max_attempts, 1);
  // The dispatch above audited nothing: recording runs on a
  // spawned task, so give one a moment to (wrongly) land.
  tokio::time::sleep(std::time::Duration::from_millis(250)).await;
  assert_eq!(
    query::log::list_logs(
      query::log::LogFilters {
        methods: vec![String::from("ReportHookRun")],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .len(),
    0,
    "a hook run report must not reach the audit trail"
  );

  // ==== the listing is the device's read ====

  // A plain user holds no device:read; a device never does.
  for (label, client) in [("user", &user), ("device", &device_client)]
  {
    let err = list(&device)
      .resolve(&read_args(client.clone()))
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");
  }
  // The scoped manager reaches its group's device, not the other.
  let runs = list(&device)
    .resolve(&read_args(manager.clone()))
    .await
    .unwrap();
  assert_eq!(runs.len(), 3);
  let err = list(&other)
    .resolve(&read_args(manager.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // 404 on an unknown device, like the recovery keys.
  let err = ListHookRuns {
    device: cicada_client::entities::device::DeviceId::from_u128(42),
    ..list(&device)
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  // A device another suite's run never touched lists empty.
  assert!(
    list(&other)
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .is_empty()
  );

  // ==== filters, sorting, pagination ====

  // Newest first by default; the three reports above in reverse.
  assert_eq!(
    runs.iter().map(|run| run.attempt).collect::<Vec<_>>(),
    [1, 2, 1]
  );
  let failed_only = ListHookRuns {
    failed: Some(true),
    ..list(&device)
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(failed_only.len(), 1);
  assert_eq!(failed_only[0].attempt, 2);
  let succeeded = ListHookRuns {
    failed: Some(false),
    ..list(&device)
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(succeeded.len(), 2);
  // Terms match the hook / action / mounts / error / output.
  for (term, count) in [
    ("systemctl", 3),
    ("exit status", 1),
    ("reloaded", 2),
    ("mount-63", 1),
    ("no-such-term", 0),
  ] {
    let matched = ListHookRuns {
      terms: vec![String::from(term)],
      ..list(&device)
    }
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap();
    assert_eq!(matched.len(), count, "{term}");
  }
  // Duration sorts longest first; a page past the end is empty.
  let by_duration = ListHookRuns {
    sort_by: HookRunSortBy::Duration,
    ..list(&device)
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert!(by_duration[0].duration_ms >= by_duration[2].duration_ms);
  let paged = ListHookRuns {
    limit: Some(2),
    page: Some(0),
    ..list(&device)
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(paged.len(), 2);
  let past = ListHookRuns {
    limit: Some(2),
    page: Some(5),
    ..list(&device)
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert!(past.is_empty());

  // ==== retention: per-device cap, then age ====

  // The other device's log is its own: capping at 2 cuts the
  // reporter's to its 2 newest and leaves the other untouched.
  report(None, 1)
    .resolve(&write_args(Client::Device(other.clone())))
    .await
    .unwrap();
  assert_eq!(prune_hook_runs_over_cap(2).await.unwrap(), 1);
  let kept = list(&device)
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap();
  assert_eq!(kept.len(), 2);
  assert_eq!(
    list(&other)
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .len(),
    1
  );
  assert_eq!(prune_hook_runs_over_cap(2).await.unwrap(), 0);
  // Age: a row backdated past the window goes, the rest stay.
  sqlx::query(
    "UPDATE hook_runs SET created_at = now() - interval '100 days' \
    WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&kept[1].id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let cutoff = chrono::Utc::now() - chrono::TimeDelta::days(90);
  assert_eq!(
    prune_hook_runs_before(cutoff, 10_000).await.unwrap(),
    1
  );
  assert_eq!(
    prune_hook_runs_before(cutoff, 10_000).await.unwrap(),
    0
  );
  assert_eq!(
    list(&device)
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .len(),
    1
  );

  // ==== the report's own insert prunes to the cap ====

  // Directly at the query layer with a tiny cap (the resolver
  // passes the config's, 500 here): cap 0 caps nothing, a capped
  // insert keeps the device's newest rows, the insert itself first
  // among them, and the other device's log untouched.
  let other_id = crate::db::sql::id_uuid(&other.id).unwrap();
  let direct = async |hook: &str, cap: u32| {
    query::hook_run::create_hook_run(
      other_id,
      cap,
      ReportHookRun {
        hook: String::from(hook),
        ..report(None, 1)
      },
    )
    .await
    .unwrap()
  };
  let listed_other = async || {
    list(&other)
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
  };
  // The plain run from the cap-prune block above, plus this one.
  direct("insert-cap-a", 0).await;
  assert_eq!(listed_other().await.len(), 2);
  direct("insert-cap-b", 2).await;
  let kept_other = listed_other().await;
  assert_eq!(kept_other.len(), 2);
  assert!(
    kept_other
      .iter()
      .all(|run| run.hook.starts_with("insert-cap")),
    "{kept_other:?}"
  );
  let newest = direct("insert-cap-c", 1).await;
  let kept_other = listed_other().await;
  assert_eq!(kept_other.len(), 1);
  assert_eq!(kept_other[0].id.0, newest.id.0);
  assert_eq!(
    list(&device)
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .len(),
    1,
    "the other device's inserts never prune this one's log"
  );

  // ==== the rows die with their device ====

  query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  let orphans = sqlx::query_scalar::<_, i64>(
    "SELECT count(*) FROM hook_runs WHERE device_id = $1",
  )
  .bind(crate::db::sql::id_uuid(&device.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(orphans, 0);

  query::device::delete_device(other.id.0).await.unwrap();
  query::policy::delete_policy(policy.id).await.unwrap();
}
