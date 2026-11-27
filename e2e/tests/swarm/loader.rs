//! An application embedding the loader as a replicated service of
//! the swarm: what the Docker Swarm docs page says under
//! Application loader. Every task is a device of its own, onboarded
//! with the key a swarm secret holds under a name of its task; a
//! change makes every task exit at once, and the tasks Swarm starts
//! for them onboard as new devices.

use std::time::Duration;

use cicada_e2e::{
  core::{Core, CoreOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

use crate::cluster::{Swarm, build_loader_image};

const SECS: Duration = Duration::from_secs(1);

/// The application's stack as the docs page shows it, the image and
/// Cicada's address aside: the loader's `watch` example, loading the
/// environment `app/prod`.
fn stack(image: &str, address: &str) -> String {
  format!(
    r#"
services:
  app:
    image: {image}
    command: [".env", "--env", "app/prod"]
    secrets:
      - cicada_onboarding_key
    environment:
      CICADA_ADDRESS: {address}
      CICADA_ONBOARDING_KEY_FILE: /run/secrets/cicada_onboarding_key
      CICADA_DEVICE_NAME: "app-{{{{.Task.ID}}}}"
      CICADA_EXIT_ON_CHANGE: "true"
      CICADA_LOGGING_ANSI: "false"
    deploy:
      replicas: 2

secrets:
  cicada_onboarding_key:
    external: true
"#
  )
}

/// The devices named for the tasks `tasks`, each as Core has it.
fn devices(core: &Core, tasks: &[String]) -> Vec<Option<Value>> {
  tasks
    .iter()
    .map(|task| core.device_named(&format!("app-{task}")))
    .collect()
}

/// The seconds into its day of an RFC 3339 time in UTC, as Swarm
/// stamps a task's status.
fn seconds_of_day(at: &str) -> Option<f64> {
  let (_, time) = at.trim_end_matches('Z').split_once('T')?;
  let mut parts = time.split(':');
  let hours = parts.next()?.parse::<f64>().ok()?;
  let minutes = parts.next()?.parse::<f64>().ok()?;
  let seconds = parts.next()?.parse::<f64>().ok()?;
  Some(hours * 3600.0 + minutes * 60.0 + seconds)
}

fn connected(devices: &[Option<Value>]) -> bool {
  devices.iter().all(|device| {
    device.as_ref().is_some_and(|d| d["connected"] == true)
  })
}

#[test]
#[ignore]
fn loader_tasks_are_devices_of_their_own() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("swarm_loader", 9383);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let address = core.container_address.clone().unwrap();
  let swarm = Swarm::up().unwrap();
  let image = build_loader_image(&core.scratch).unwrap();
  for node in swarm.nodes() {
    node.load_image(&image).unwrap();
  }

  // ==== the environment, its grant, and the key every task onboards with ====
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
      json!({ "name": "apps", "enabled": true, "groups": ["apps"], "filesystems": [], "roles": ["reader"],
              "environments": [prod["id"]] }),
    )
    .unwrap();
  // A task which is replaced leaves its device behind: Cicada
  // deletes it once it stayed away for the window.
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "apps", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "device_delete_after_disconnect_secs": 600, "groups": ["apps"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  swarm
    .manager
    .container
    .exec_with_stdin(
      &["docker", "secret", "create", "cicada_onboarding_key", "-"],
      onboarding_key.as_bytes(),
    )
    .unwrap();

  // ==== two tasks, two devices ====
  swarm
    .manager
    .write_file("/apps.yaml", &stack(&image, &address))
    .unwrap();
  let deployed = swarm.manager.docker(&[
    "stack",
    "deploy",
    "-d",
    "--resolve-image",
    "never",
    "-c",
    "/apps.yaml",
    "apps",
  ]);
  checks.check(
    "docker stack deploy takes the application's stack",
    deployed.is_ok(),
    || format!("{:#}", deployed.as_ref().unwrap_err()),
  );
  let service_logs = || {
    swarm
      .manager
      .container
      .exec(&["sh", "-c", "docker service logs --raw apps_app 2>&1"])
      .unwrap_or_default()
      .lines()
      .rev()
      .take(20)
      .collect::<Vec<_>>()
      .join("\n")
  };
  let tasks =
    swarm.settled("apps_app", 2, 120 * SECS).unwrap_or_default();
  let onboarded = wait::until(60 * SECS, SECS, || {
    Some(devices(&core, &tasks))
      .filter(|devices| tasks.len() == 2 && connected(devices))
  });
  checks.check(
    "each task onboarded as a device named for it, with the key from the swarm secret, and connected",
    onboarded.as_ref().is_some_and(|devices| {
      devices.iter().flatten().all(|device| {
        device["groups"] == json!(["apps"])
          && device["agent"]
            .as_str()
            .is_some_and(|agent| agent.contains("loader"))
      })
    }),
    || {
      format!(
        "tasks {tasks:?}\n{:?}\n{}",
        core
          .read_raw("ListDevices", json!({}))
          .map(|devices| devices.to_string()),
        service_logs()
      )
    },
  );

  // ==== a change: every task exits, new tasks are new devices ====
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw2", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let replaced = swarm
    .restarted("apps_app", 2, &tasks, 120 * SECS)
    .unwrap_or_default();
  let ended = swarm
    .tasks("apps_app")
    .into_iter()
    .filter(|task| {
      task["ID"]
        .as_str()
        .is_some_and(|id| tasks.iter().any(|t| t == id))
    })
    .collect::<Vec<_>>();
  checks.check(
    "the change made both tasks exit with the loader's code, and Swarm started a task for each",
    replaced.len() == 2
      && ended.len() == 2
      && ended.iter().all(|task| {
        task["Status"]["ContainerStatus"]["ExitCode"] == 75
      }),
    || format!("replaced {replaced:?}\n{ended:#?}\n{}", service_logs()),
  );
  // The moments Swarm noted the two exits at: every task hears of
  // the change at once.
  let exits = ended
    .iter()
    .filter_map(|task| task["Status"]["Timestamp"].as_str())
    .map(String::from)
    .collect::<Vec<_>>();
  let apart = match exits
    .iter()
    .filter_map(|at| seconds_of_day(at))
    .collect::<Vec<_>>()
    .as_slice()
  {
    [one, other] => Some((one - other).abs()),
    _ => None,
  };
  checks.check(
    "the tasks exited together",
    apart.is_some_and(|apart| apart < 5.0),
    || format!("{exits:?}"),
  );
  let renewed = wait::until(60 * SECS, SECS, || {
    Some(devices(&core, &replaced))
      .filter(|devices| replaced.len() == 2 && connected(devices))
  });
  let left = devices(&core, &tasks);
  checks.check(
    "the new tasks onboarded as new devices, and the devices of the tasks before them stay behind, disconnected",
    renewed.is_some()
      && left.iter().all(|device| {
        device.as_ref().is_some_and(|d| d["connected"] == false)
      }),
    || format!("new {renewed:?}\nold {left:?}\n{}", service_logs()),
  );

  drop(swarm);
  drop(core);
  checks.finish();
}
