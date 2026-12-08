//! Periphery on the host, the swarm reached through its engines'
//! API: what the docs promise under Change hooks for `service=`, and
//! for `container=` with a container which is a service's task.

use std::time::Duration;

use cicada_e2e::{
  core::{Core, CoreOptions},
  periphery::{Periphery, PeripheryOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

use crate::cluster::{APP_IMAGE, Swarm};

const SECS: Duration = Duration::from_secs(1);
/// What the services run: it says when it is sent SIGHUP, and stops
/// at once when it is told to.
const APP: &str = "trap 'echo got HUP' HUP; trap 'exit 0' TERM; echo started; while true; do sleep 1 & wait $!; done";

/// The environment `app/prod` with one secret, granted to the group
/// `swarm`, and an onboarding key of that group: the secret's id
/// (which the test changes) and the key.
fn fixtures(core: &Core) -> (String, String) {
  let app = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "app", "encryption_key": null }),
    )
    .unwrap();
  let prod = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "prod", "parent": app["id"], "encryption_key": null }),
    )
    .unwrap();
  let db_password = core
    .write_raw(
      "CreateSecret",
      json!({ "name": "DB_PASSWORD", "environment": prod["id"], "data": "pw1" }),
    )
    .unwrap()["id"]
    .as_str()
    .unwrap()
    .to_string();
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "swarm", "enabled": true, "groups": ["swarm"], "filesystems": [], "roles": ["reader"],
              "environments": [prod["id"]] }),
    )
    .unwrap();
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "swarm", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["swarm"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  (db_password, onboarding_key)
}

fn update_secret(core: &Core, id: &str, data: &str) {
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": id, "data": data, "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
}

/// The hook runs a device reported, oldest first.
fn hook_runs(core: &Core, device: &str) -> Vec<Value> {
  let mut runs = core
    .device_named(device)
    .and_then(|device| {
      core
        .read_raw("ListHookRuns", json!({ "device": device["id"] }))
        .ok()
    })
    .and_then(|runs| runs.as_array().cloned())
    .unwrap_or_default();
  runs.reverse();
  runs
}

/// The runs of the hook spelled `hook` among `runs`.
fn runs_of<'a>(runs: &'a [Value], hook: &str) -> Vec<&'a Value> {
  runs.iter().filter(|run| run["hook"] == hook).collect()
}

fn output_of(run: &Value) -> &str {
  run["output"].as_str().unwrap_or_default()
}

fn tail(log: String) -> String {
  log.lines().rev().take(15).collect::<Vec<_>>().join("\n")
}

/// `service=` restarts a service through the manager, once however
/// many Peripheries ask at once and again for one whose files change
/// later, and signals a service's tasks on the engine's node;
/// `container=` leaves a service's task alone where it would restart
/// it; a service which is not there and an engine which is no
/// manager end the run with a warning.
#[test]
#[ignore]
fn service_hooks_and_the_container_guard() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("swarm_hooks", 9381)).unwrap();
  let swarm = Swarm::up().unwrap();
  let (db_password, onboarding_key) = fixtures(&core);

  // ==== the services: a task of each on either node ====
  let spread = [
    "--replicas",
    "2",
    "--replicas-max-per-node",
    "1",
    "--stop-grace-period",
    "2s",
    "--update-parallelism",
    "1",
    "--update-delay",
    "2s",
  ];
  let app = ["sh", "-c", APP];
  swarm.create_service("stack_app", &spread, &app).unwrap();
  swarm.create_service("stack_sig", &spread, &app).unwrap();
  // A task carrying the label the `container=` hook restarts by,
  // and a container of no service carrying it too.
  swarm
    .create_service(
      "stack_task",
      &[
        "--constraint",
        "node.hostname==node1",
        "--container-label",
        "cicada.reload=true",
        "--stop-grace-period",
        "2s",
      ],
      &app,
    )
    .unwrap();
  swarm
    .manager
    .docker(&[
      "run",
      "-d",
      "--name",
      "plain",
      "--label",
      "cicada.reload=true",
      APP_IMAGE,
      "sh",
      "-c",
      APP,
    ])
    .unwrap();
  let app_tasks = swarm
    .settled("stack_app", 2, 120 * SECS)
    .unwrap_or_default();
  let sig_tasks = swarm
    .settled("stack_sig", 2, 120 * SECS)
    .unwrap_or_default();
  let guarded_tasks = swarm
    .settled("stack_task", 1, 120 * SECS)
    .unwrap_or_default();
  let on_each_node = |service: &str| {
    swarm
      .nodes()
      .iter()
      .all(|node| node.task_containers(service).len() == 1)
  };
  checks.check(
    "the services run, a task of the spread ones on either node",
    app_tasks.len() == 2
      && sig_tasks.len() == 2
      && guarded_tasks.len() == 1
      && on_each_node("stack_app")
      && on_each_node("stack_sig"),
    || {
      swarm
        .manager
        .docker(&["service", "ls"])
        .unwrap_or_else(|e| format!("{e:#}"))
    },
  );
  let container_id = |containers: &[Value]| {
    containers
      .first()
      .and_then(|container| container["Id"].as_str())
      .unwrap_or_default()
      .to_string()
  };
  let sig_on_manager =
    container_id(&swarm.manager.task_containers("stack_sig"));
  let sig_on_worker =
    container_id(&swarm.worker.task_containers("stack_sig"));
  let guarded =
    container_id(&swarm.manager.task_containers("stack_task"));
  let guarded_started = swarm.manager.started_at(&guarded);
  let plain_started = swarm.manager.started_at("plain");

  // ==== two Peripheries on the manager's API ====
  let (manager, worker) = (swarm.manager.api(), swarm.worker.api());
  let on_worker = format!("app/prod|service=stack_app|host={worker}");
  let config_a = format!(
    "onboarding_key = {onboarding_key:?}\ndefault_sync_interval = \"60s\"\nhook_debounce_ms = 500\ncontainer_host = {manager:?}\n\
     environments = [\"app/prod\"]\n\
     hooks = [\n  \"app/prod|service=stack_app\",\n  \"app/prod|service=stack_sig|signal=HUP\",\n  \"app/prod|container=label:cicada.reload=true|timeout=1\",\n  \"app/prod|service=stack_missing\",\n  {on_worker:?},\n]\n"
  );
  // The second keeps its file across a stop, so a change made while
  // it is down runs its hook when it is back.
  let config_b = format!(
    "onboarding_key = {onboarding_key:?}\ndefault_sync_interval = \"60s\"\nhook_debounce_ms = 500\ncontainer_host = {manager:?}\n\
     environments = [\"app/prod|clear=false\"]\nhooks = [\"app/prod|service=stack_app\"]\n"
  );
  let start = |name: &str, config: &str| {
    Periphery::start(PeripheryOptions {
      name: name.to_string(),
      scratch: core.scratch.clone(),
      address: core.address.clone(),
      config: config.to_string(),
      env: Vec::new(),
    })
    .unwrap()
  };
  let a = start("swarm-e2e-a", &config_a);
  let b = start("swarm-e2e-b", &config_b);
  checks.check(
    "both Peripheries report ready after the first sync",
    a.wait_ready(60 * SECS) && b.wait_ready(60 * SECS),
    || format!("{}\n{}", tail(a.log()), tail(b.log())),
  );
  // A new Periphery has no record of a clear. Its first sync fills
  // the files: this is a refill, and the time of the refill has no
  // start. The container= hook restarts the container that started
  // before the first sync. The service= hooks do not run for a refill.
  let refilled = wait::until(20 * SECS, SECS / 4, || {
    (!hook_runs(&core, "swarm-e2e-a").is_empty()).then_some(())
  });
  std::thread::sleep(3 * SECS);
  let first_runs = hook_runs(&core, "swarm-e2e-a");
  checks.check(
    "the first sync restarts no service, and the container= hook restarts the container that started before it",
    refilled.is_some()
      && swarm.force_update("stack_app") == 0
      && first_runs.len() == 1
      && first_runs[0]["hook"]
        == "app/prod|container=label:cicada.reload=true|timeout=1"
      && first_runs[0]["error"].is_null()
      && output_of(&first_runs[0]).contains(
        "container plain started at "
      )
      && output_of(&first_runs[0])
        .contains(", while the mounts had no contents")
      && output_of(&first_runs[0])
        .contains("restart container plain: done")
      && swarm.manager.started_at("plain") != plain_started
      && swarm.manager.started_at(&guarded) == guarded_started
      && hook_runs(&core, "swarm-e2e-b").is_empty(),
    || format!("{first_runs:#?}"),
  );
  // The change below restarts the container again.
  let plain_started = swarm.manager.started_at("plain");

  // ==== a change: one restart for both, as the service rolls ====
  update_secret(&core, &db_password, "pw2");
  let forced = wait::until(30 * SECS, SECS / 4, || {
    (swarm.force_update("stack_app") >= 1).then_some(())
  });
  checks.check(
    "the change restarts the service through the manager",
    forced.is_some(),
    || tail(a.log()),
  );
  let rolled = swarm
    .restarted("stack_app", 2, &app_tasks, 60 * SECS)
    .unwrap_or_default();
  checks.check(
    "the service replaced both tasks and completed its update",
    rolled.len() == 2
      && swarm.update_state("stack_app") == "completed"
      && on_each_node("stack_app"),
    || {
      format!(
        "before {app_tasks:?}, after {rolled:?}, {}",
        swarm.update_state("stack_app")
      )
    },
  );
  // The refill of the first sync and the five hooks of the change.
  wait::until(20 * SECS, SECS / 4, || {
    (hook_runs(&core, "swarm-e2e-a").len() >= 6
      && !hook_runs(&core, "swarm-e2e-b").is_empty())
    .then_some(())
  });
  let runs_a = hook_runs(&core, "swarm-e2e-a");
  let runs_b = hook_runs(&core, "swarm-e2e-b");
  let asked = runs_of(&runs_a, "app/prod|service=stack_app")
    .into_iter()
    .chain(runs_of(&runs_b, "app/prod|service=stack_app"))
    .collect::<Vec<_>>();
  checks.check(
    "two Peripheries asking at once make one restart: one asked for it, the other found it asked for since its own change",
    swarm.force_update("stack_app") == 1
      && asked.len() == 2
      && asked.iter().all(|run| {
        run["error"].is_null()
          && run["action"] == "service restart stack_app"
      })
      && asked
        .iter()
        .filter(|run| {
          output_of(run) == "restart of service stack_app requested"
        })
        .count()
        == 1
      && asked
        .iter()
        .filter(|run| {
          output_of(run)
            == "service stack_app was restarted since the change: nothing to do"
        })
        .count()
        == 1,
    || {
      format!(
        "ForceUpdate {}, runs {asked:#?}",
        swarm.force_update("stack_app")
      )
    },
  );

  // ==== the signal: the tasks on the engine's node ====
  let signaled = wait::until(15 * SECS, SECS / 4, || {
    swarm
      .manager
      .logs(&sig_on_manager)
      .contains("got HUP")
      .then_some(())
  });
  checks.check(
    "signal= reaches the task on the engine's node, once, and leaves it running",
    signaled.is_some()
      && swarm.manager.logs(&sig_on_manager).matches("got HUP").count()
        == 1
      && swarm.running("stack_sig") == sig_tasks,
    || swarm.manager.logs(&sig_on_manager),
  );
  checks.check(
    "the other node's task is its own Periphery's to signal",
    !swarm.worker.logs(&sig_on_worker).contains("got HUP"),
    || swarm.worker.logs(&sig_on_worker),
  );
  let signal_runs =
    runs_of(&runs_a, "app/prod|service=stack_sig|signal=HUP");
  checks.check(
    "the signal's run names the task it reached",
    signal_runs.len() == 1
      && signal_runs[0]["error"].is_null()
      && signal_runs[0]["action"]
        == "service kill -s SIGHUP stack_sig"
      && output_of(signal_runs[0])
        .starts_with("send SIGHUP to container stack_sig.")
      && output_of(signal_runs[0]).ends_with(": done"),
    || format!("{signal_runs:#?}"),
  );

  // ==== container=: a service's task is left alone ====
  let restarted = wait::until(15 * SECS, SECS / 4, || {
    (swarm.manager.started_at("plain") != plain_started).then_some(())
  });
  checks.check(
    "container= restarts the container of no service",
    restarted.is_some(),
    || swarm.manager.started_at("plain"),
  );
  checks.check(
    "container= does not restart the service's task: the same container runs, alone, its task unchanged",
    container_id(&swarm.manager.task_containers("stack_task"))
      == guarded
      && swarm.manager.started_at(&guarded) == guarded_started
      && swarm.manager.task_containers("stack_task").len() == 1
      && swarm.running("stack_task") == guarded_tasks,
    || {
      format!(
        "{:?}, started {} (was {guarded_started}), tasks {:?}",
        swarm.manager.task_containers("stack_task"),
        swarm.manager.started_at(&guarded),
        swarm.running("stack_task")
      )
    },
  );
  // The first run is the refill of the first sync (see above).
  let guard_runs = runs_of(
    &runs_a,
    "app/prod|container=label:cicada.reload=true|timeout=1",
  );
  checks.check(
    "the run says which container it left alone, and names service= for it",
    guard_runs.len() == 2
      && guard_runs.iter().all(|run| {
        run["error"].is_null()
          && output_of(run).contains(
            "is a task of the Swarm service stack_task, not restarted | use service=stack_task"
          )
          && output_of(run).contains("restart container plain: done")
      }),
    || format!("{guard_runs:#?}"),
  );

  // ==== what a retry would not change ends the run, warned ====
  let missing = runs_of(&runs_a, "app/prod|service=stack_missing");
  let no_manager = runs_of(&runs_a, &on_worker);
  checks.check(
    "a service which is not there and an engine which is no manager end their runs at the first attempt",
    missing.len() == 1
      && missing[0]["error"].is_null()
      && output_of(missing[0]) == "no such service: stack_missing"
      && no_manager.len() == 1
      && no_manager[0]["error"].is_null()
      && output_of(no_manager[0])
        == "read service stack_app: the engine asked is no Swarm manager",
    || format!("{missing:#?}\n{no_manager:#?}"),
  );
  let log = a.log();
  let warned = |text: &str| {
    log
      .lines()
      .any(|line| line.contains(" WARN ") && line.contains(text))
  };
  checks.check(
    "each of them is a warning in the log, with what to do about it",
    warned("is a task of the Swarm service stack_task, not restarting it")
      && warned("no such service: stack_missing")
      && warned("the engine asked is no Swarm manager | a service is restarted through a manager"),
    || {
      log
        .lines()
        .filter(|line| line.contains(" WARN "))
        .collect::<Vec<_>>()
        .join("\n")
    },
  );

  // ==== a node whose files change later makes its own restart ====
  b.stop();
  update_secret(&core, &db_password, "pw3");
  let forced = wait::until(30 * SECS, SECS / 4, || {
    (swarm.force_update("stack_app") >= 2).then_some(())
  });
  let rolled_again = swarm
    .restarted("stack_app", 2, &rolled, 60 * SECS)
    .unwrap_or_default();
  checks.check(
    "with one Periphery down, the other restarts the service for the next change",
    forced.is_some()
      && swarm.force_update("stack_app") == 2
      && rolled_again.len() == 2,
    || {
      format!(
        "ForceUpdate {}, before {rolled:?}, after {rolled_again:?}",
        swarm.force_update("stack_app")
      )
    },
  );
  let b = start("swarm-e2e-b", &config_b);
  let late = wait::until(60 * SECS, SECS / 4, || {
    (swarm.force_update("stack_app") >= 3).then_some(())
  });
  checks.check(
    "the Periphery which was down writes the change when it is back, after that restart, and asks for its own",
    b.wait_ready(60 * SECS)
      && late.is_some()
      && swarm.force_update("stack_app") == 3,
    || {
      format!(
        "ForceUpdate {}\n{}",
        swarm.force_update("stack_app"),
        tail(b.log())
      )
    },
  );
  let settled =
    swarm.restarted("stack_app", 2, &rolled_again, 60 * SECS);
  checks.check(
    "after three restarts every node runs one task of the service, none left beside it",
    settled.is_some() && on_each_node("stack_app"),
    || {
      swarm
        .manager
        .docker(&["service", "ps", "stack_app"])
        .unwrap_or_else(|e| format!("{e:#}"))
    },
  );
  let errors = a
    .error_lines(&[])
    .into_iter()
    .chain(b.error_lines(&[]))
    .collect::<Vec<_>>();
  checks.check(
    "no error lines in either Periphery's log",
    errors.is_empty(),
    || errors.join("\n"),
  );

  drop(a);
  drop(b);
  drop(swarm);
  drop(core);
  checks.finish();
}
