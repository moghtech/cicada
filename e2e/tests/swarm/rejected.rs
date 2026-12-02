//! The secret driver with sources that Cicada rejects, on the swarm.
//!
//! One Periphery is the secret driver of many services, and each
//! secret gives its source in its labels. The test makes sure that a
//! source that Cicada rejects stops only the secrets of that source.
//! The configuration of the driver has three mounts that cannot
//! start, and the driver must be healthy without them: its markers
//! do not follow mounts.
//!
//! * The driver task is healthy with the three mounts of its
//!   configuration that cannot start, and its log tells each of
//!   them.
//! * The driver task is healthy when Cicada rejects the sources of
//!   some secrets, and Swarm does not replace the task. A service
//!   that uses the other sources gets its secrets the first time
//!   that its task starts.
//! * A task that uses a secret of a rejected source does not start,
//!   and the log of Periphery gives the cause.
//! * After the device gets access, the driver gives the secret of an
//!   environment and the file of a filesystem without a restart.
//! * When Cicada removes the access to a source while the driver
//!   operates, the driver task stays healthy. The next driver task
//!   is healthy too.
//! * The driver task is healthy when the first sync of a source
//!   stops with a different error. The driver gives the error, and
//!   the secret is available when Cicada can give it again.
//! * When Cicada rejects all the sources, the driver task stays
//!   healthy, and a driver task that starts at that time is healthy
//!   too. After the device gets access again, the driver gives the
//!   secrets without a restart.
//! * The process of a driver continues when no mount of its
//!   configuration is in operation.

use std::{collections::BTreeSet, time::Duration};

use cicada_e2e::{
  core::{Core, CoreOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

use crate::{
  cluster::{Node, Swarm, build_periphery_image},
  fixtures::{fixtures, service_logs, service_ps, task_container},
};

const SECS: Duration = Duration::from_secs(1);
const STACK_FILE: &str = "compose/periphery.stack.yaml";
/// The stack of the driver, and its Periphery service.
const STACK: &str = "cicada";
const PERIPHERY: &str = "cicada_cperiphery";
/// The driver name in the stack file.
const DRIVER: &str = "cicada";
/// The device of the manager node.
const DEVICE: &str = "swarm-node1";
/// The stack of the application, and its service.
const APP_STACK_NAME: &str = "apps";
const APP: &str = "apps_app";
/// The time for which the test looks at a driver task that must
/// stay. Swarm replaces a task that is not healthy in less than 20
/// seconds.
const WATCH: Duration = Duration::from_secs(30);
/// The error of a task that did not get a secret.
const NO_SECRET: &str = "unable to get secret from secret store";
/// More than the interval of the healthcheck of the image. A
/// container becomes healthy or unhealthy only when a check of the
/// healthcheck completes.
const PROBE: Duration = Duration::from_secs(7);
/// The text in the log of the driver when a sync finds that Cicada
/// rejects the source of a mount. The log has this text at the first
/// sync of such a mount. It also has this text when Cicada removes
/// the access to a mount that was in sync.
const REVOKED: &str = "Core no longer serves what the mount delivers";

/// The text in the same line of the log when the mount also removed
/// its files.
const CLEARED: &str = "cleared the target";
/// The directory of the mounts of the secrets in the driver task.
const DECLARED: &str = "/run/cicada/.cicada-declared/cicada";

/// The stack of an application that uses the sources that the
/// device has access to. Each secret gives its source in its labels.
/// The task is on `node2`, the worker, and writes the contents of
/// its secrets when it starts.
const APP_STACK: &str = r#"
services:
  app:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /run/secrets/db_password) | $$(cat /run/secrets/config.yaml)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: db_password
        target: db_password
      - source: app_config
        target: config.yaml
    deploy:
      placement:
        constraints: [node.hostname == node2]

secrets:
  db_password:
    driver: cicada
    labels:
      cicada.environment: app/prod
      cicada.secret: DB_PASSWORD
  app_config:
    driver: cicada
    labels:
      cicada.filesystem: "app-config|env=app/prod"
      cicada.file: config.yaml
"#;

/// The text that the task of the application writes when it has
/// its secrets.
const APP_READ: &str = "read pw1 | db: postgres://app:pw1@db/app";

/// Makes the environment `billing` and the filesystem
/// `billing-config` in Cicada. The device has no access to them.
/// The result is the id of the environment and the id of the
/// filesystem.
fn billing(core: &Core) -> (Value, Value) {
  let environment = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "billing", "encryption_key": null }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "API_KEY", "environment": environment["id"], "data": "key1" }),
    )
    .unwrap();
  let fs = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "billing-config", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateNode",
      json!({ "filesystem": fs["id"], "parent": 1, "name": "billing.yaml", "perm": null, "kind": "File",
              "checkpointing": null, "interpolation": null, "data": "plan: gold\n", "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap();
  (environment["id"].clone(), fs["id"].clone())
}

/// Makes the environment `metrics` in Cicada, and gives the group
/// `swarm` access to it. The key of the environment is only in the
/// memory of Cicada. After a restart, Cicada cannot read the
/// environment until the key gets its material again
/// ([initialize]). Cicada then gives an error for the environment,
/// and does not reject the device.
///
/// The result is the id of the key, the material of the key, and
/// the id of the policy.
fn metrics(core: &Core) -> (Value, Value, Value) {
  let key = core
    .write_raw(
      "CreateEncryptionKey",
      json!({ "name": "metrics", "kind": "Memory" }),
    )
    .unwrap();
  let environment = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "metrics", "encryption_key": key["id"] }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "TOKEN", "environment": environment["id"], "data": "token1" }),
    )
    .unwrap();
  let policy = core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "metrics", "enabled": true, "groups": ["swarm"], "filesystems": [], "roles": ["reader"],
              "environments": [environment["id"]] }),
    )
    .unwrap();
  (key["id"].clone(), key["key"].clone(), policy["id"].clone())
}

/// Gives a key that is only in the memory of Cicada its material
/// again.
fn initialize(core: &Core, key: &Value, material: &Value) {
  core
    .write_raw(
      "InitializeEncryptionKey",
      json!({ "id": key, "key": material }),
    )
    .unwrap();
}

/// Sets the field `enabled` of a policy.
fn enable(core: &Core, policy: &Value, enabled: bool) {
  core
    .write_raw(
      "UpdatePolicy",
      json!({ "id": policy, "enabled": enabled }),
    )
    .unwrap();
}

/// Makes a secret of the driver in the swarm, with these labels.
/// The function tries again for a short time: Swarm makes a secret
/// only while its driver operates.
fn create_secret(swarm: &Swarm, name: &str, labels: &[&str]) {
  let mut create = vec!["secret", "create", "--driver", DRIVER];
  for label in labels {
    create.extend(["-l", label]);
  }
  create.push(name);
  let created = wait::until(60 * SECS, 2 * SECS, || {
    swarm.manager.docker(&create).ok()
  });
  assert!(created.is_some(), "the secret {name} was not made");
}

/// Makes a service on the worker node with one secret. Its task
/// writes the contents of the secret when it starts.
fn create_reader(swarm: &Swarm, service: &str, secret: &str) {
  swarm
    .create_service(
      service,
      &["--constraint", "node.role==worker", "--secret", secret],
      &[
        "sh",
        "-c",
        &format!(
          "echo \"read $(cat /run/secrets/{secret})\"; sleep 3600"
        ),
      ],
    )
    .unwrap();
}

/// Gets the ids of all the tasks of the driver that the manager
/// has. The manager keeps some of the tasks that stopped.
fn driver_tasks(swarm: &Swarm) -> BTreeSet<String> {
  swarm
    .tasks(PERIPHERY)
    .iter()
    .filter_map(|task| task["ID"].as_str().map(String::from))
    .collect()
}

/// Looks at the driver service for `window`. The result is the ids
/// of the tasks that the manager had in that time and that are not
/// in `known`.
fn watch(
  swarm: &Swarm,
  window: Duration,
  known: &BTreeSet<String>,
) -> BTreeSet<String> {
  let clock = wait::Clock::start();
  let mut seen = BTreeSet::new();
  while clock.elapsed() < window {
    seen.extend(
      driver_tasks(swarm)
        .into_iter()
        .filter(|task| !known.contains(task)),
    );
    std::thread::sleep(SECS);
  }
  seen
}

/// Tells if the one task of the driver is healthy and is `task`.
fn healthy(swarm: &Swarm, task: &[String]) -> bool {
  task.len() == 1
    && swarm.running(PERIPHERY) == task
    && task_container(&swarm.manager, PERIPHERY).is_some_and(
      |container| swarm.manager.health(&container) == "healthy",
    )
}

/// Tells which markers the container of the driver task has: the
/// ready marker, and the refused marker. The paths are the paths of
/// the image.
fn markers(swarm: &Swarm) -> (bool, bool) {
  let Some(container) = task_container(&swarm.manager, PERIPHERY)
  else {
    return (false, false);
  };
  let has = |file: &str| {
    swarm
      .manager
      .docker(&["exec", &container, "test", "-f", file])
      .is_ok()
  };
  (has("/run/cperiphery/ready"), has("/run/cperiphery/refused"))
}

/// Tells if the driver task `task` has the ready marker and no
/// refused marker, and is healthy after one more check of the
/// healthcheck.
fn stays_ready(swarm: &Swarm, task: &[String]) -> bool {
  let ready = markers(swarm) == (true, false);
  std::thread::sleep(PROBE);
  ready && markers(swarm) == (true, false) && healthy(swarm, task)
}

/// Gets the time of the newest line in the log of the driver. Each
/// line of Periphery starts with its time, and the times have the
/// same sequence as their text.
fn newest(swarm: &Swarm) -> String {
  service_logs(swarm, PERIPHERY)
    .lines()
    .filter_map(|line| line.split_whitespace().next())
    .filter(|time| time.starts_with("20") && time.ends_with('Z'))
    .max()
    .unwrap_or_default()
    .to_string()
}

/// Gets the newest line in the log of the driver that contains all
/// of `texts` and is newer than the time `since` ([newest]). An
/// empty `since` gets a line of all times. The manager keeps the
/// log of only some of the tasks that stopped. The log has the lines
/// of one task after the lines of a different task. As a result,
/// the test compares times, and does not count lines.
fn logged_since(
  swarm: &Swarm,
  since: &str,
  texts: &[&str],
) -> Option<String> {
  service_logs(swarm, PERIPHERY)
    .lines()
    .filter(|line| {
      texts.iter().all(|text| line.contains(text))
        && line
          .split_whitespace()
          .next()
          .is_some_and(|time| time > since)
    })
    .max()
    .map(String::from)
}

/// Waits until the log of the driver has a line for each of
/// `mounts` that is newer than the time `since`. The line tells that
/// Cicada removed the access to the source of the mount, and that
/// the mount removed its files.
fn revoked_since(
  swarm: &Swarm,
  since: &str,
  mounts: &[&str],
) -> bool {
  wait::until(120 * SECS, SECS, || {
    mounts
      .iter()
      .all(|mount| {
        logged_since(swarm, since, &[mount, REVOKED, CLEARED])
          .is_some()
      })
      .then_some(())
  })
  .is_some()
}

/// Gets the names of the files with contents in the mounts of the
/// secrets, in the driver task. The result has the sequence of the
/// names. The internal files of the sync are not in the result.
fn files_of_secrets(swarm: &Swarm) -> Vec<String> {
  let mut files = task_container(&swarm.manager, PERIPHERY)
    .and_then(|container| {
      swarm
        .manager
        .docker(&[
          "exec",
          &container,
          "sh",
          "-c",
          &format!(
            "cd {DECLARED} && find . -type f -size +0c -not -path '*/.*' -exec basename {{}} ';'"
          ),
        ])
        .ok()
    })
    .unwrap_or_default()
    .lines()
    .map(String::from)
    .collect::<Vec<_>>();
  files.sort();
  files
}

/// Waits until the driver rejects `secret` for a task of `service`
/// with a cause that contains `cause`, in a line that is newer than
/// `since`. The first line of a secret can tell that its mount has
/// no result. The result is the newest line that tells the secret,
/// also if it does not have the cause.
fn refused_with(
  swarm: &Swarm,
  since: &str,
  secret: &str,
  service: &str,
  cause: &str,
) -> String {
  let told = format!("Secret {secret} refused to task {service}.1.");
  wait::until(60 * SECS, SECS, || {
    logged_since(swarm, since, &[&told, cause])
  })
  .or_else(|| logged_since(swarm, since, &[&told]))
  .unwrap_or_default()
}

/// Gets the text that the task of a service on `node` wrote when it
/// started.
fn read_by(node: &Node, service: &str) -> String {
  task_container(node, service)
    .map(|container| node.logs(&container))
    .unwrap_or_default()
}

/// Tells if the task of a service on `node` wrote `text` when it
/// started. The engine has the line a short time after the task
/// starts, and the function waits for it.
fn reads(node: &Node, service: &str, text: &str) -> bool {
  wait::until(10 * SECS, SECS / 4, || {
    read_by(node, service).contains(text).then_some(())
  })
  .is_some()
}

/// Gets the newest lines of the log of the driver. The message of
/// a check shows these lines.
fn log_tail(swarm: &Swarm, count: usize) -> String {
  let mut lines = service_logs(swarm, PERIPHERY)
    .lines()
    .map(String::from)
    .collect::<Vec<_>>();
  lines.sort();
  lines[lines.len().saturating_sub(count)..].join("\n")
}

/// Stops the container of the driver task with the signal
/// `SIGKILL`. For Swarm, this is the same as a process that stops
/// with an error. Swarm then starts a new task. The result is that
/// new task.
fn replace_killed(
  swarm: &Swarm,
  before: &[String],
) -> Option<Vec<String>> {
  let container = task_container(&swarm.manager, PERIPHERY)?;
  swarm.manager.docker(&["kill", &container]).ok()?;
  swarm.restarted(PERIPHERY, 1, before, 120 * SECS)
}

#[test]
#[ignore]
fn a_rejected_source_stops_only_its_own_secrets() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("swarm_rejected", 9385);
  options.reachable_from_containers = true;
  let mut core = Core::start(options).unwrap();
  let address = core.container_address.clone().unwrap();
  let swarm = Swarm::up().unwrap();
  let image = build_periphery_image(&core.scratch).unwrap();
  swarm.manager.load_image(&image).unwrap();
  let (_, onboarding_key) = fixtures(&core);
  let (billing_environment, billing_filesystem) = billing(&core);
  let (metrics_key, metrics_material, metrics_policy) =
    metrics(&core);
  let granted = core
    .read_raw("ListPolicies", json!({}))
    .ok()
    .and_then(|policies| policies.as_array().cloned())
    .unwrap_or_default()
    .into_iter()
    .find(|policy| policy["name"] == "swarm")
    .map(|policy| policy["id"].clone())
    .unwrap();

  // ==== the driver, with three mounts that cannot start ====
  // The mounts of the configuration give no secrets. Cicada rejects
  // the environment of the first, and does not list the filesystem
  // of the second for the device. The third has an incorrect option.
  let stack =
    std::fs::read_to_string(cicada_e2e::repo_root().join(STACK_FILE))
      .unwrap();
  let own = format!(
    r#"
services:
  cperiphery:
    image: {image}
    environment:
      CICADA_ADDRESS: {address}
      CICADA_LOGGING_ANSI: "false"
      CICADA_ENVIRONMENTS: "billing|kind=file"
      CICADA_FILESYSTEMS: "billing-config;app-config|kind=nfs"
"#
  );
  swarm
    .manager
    .write_file("/periphery.stack.yaml", &stack)
    .unwrap();
  swarm.manager.write_file("/own.yaml", &own).unwrap();
  swarm
    .manager
    .container
    .exec_with_stdin(
      &["docker", "secret", "create", "cicada_onboarding_key", "-"],
      onboarding_key.as_bytes(),
    )
    .unwrap();
  swarm
    .manager
    .docker(&[
      "stack",
      "deploy",
      "-d",
      "--resolve-image",
      "never",
      "-c",
      "/periphery.stack.yaml",
      "-c",
      "/own.yaml",
      STACK,
    ])
    .unwrap();
  let first =
    swarm.settled(PERIPHERY, 1, 60 * SECS).unwrap_or_default();
  let lines: [&[&str]; 5] = [
    &[
      "its configuration has 3 mount spec(s) | these mounts give no secrets",
    ],
    &[
      "Failed to parse options from filesystem spec: 'billing-config' | No filesystem found matching billing-config",
    ],
    &[
      "Failed to parse options from filesystem spec: 'app-config|kind=nfs' | Unexpected mount kind",
    ],
    &["nvironment file billing", REVOKED],
    &[
      "The Swarm secret driver is ready, and it waits for no mount | wrote ready marker",
    ],
  ];
  let told = wait::until(60 * SECS, SECS, || {
    lines
      .iter()
      .all(|texts| logged_since(&swarm, "", texts).is_some())
      .then_some(())
  });
  checks.check(
    "the driver task is healthy with three mounts in its configuration that cannot start (an environment that Cicada rejects, a filesystem that Cicada does not list, a spec with an incorrect option): its log tells each of them, and it has the ready marker and no refused marker",
    told.is_some()
      && healthy(&swarm, &first)
      && markers(&swarm) == (true, false),
    || {
      format!(
        "markers (ready, refused): {:?}\n{}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 40)
      )
    },
  );

  // ==== two secrets with sources that Cicada rejects ====
  // The group of the device has access to `app/prod` and
  // `app-config`. It has no access to `billing` and
  // `billing-config`. The driver reads the secrets of the swarm
  // from the container engine, and starts their mounts before a
  // task asks for a secret.
  create_secret(
    &swarm,
    "billing-key",
    &["cicada.environment=billing", "cicada.secret=API_KEY"],
  );
  create_secret(
    &swarm,
    "billing-file",
    &[
      "cicada.filesystem=billing-config",
      "cicada.file=billing.yaml",
    ],
  );
  // The wait is longer than the interval at which the driver reads
  // the list of the secrets: the events of the engine tell a new
  // secret, and the list at intervals finds a secret with no event.
  let found = wait::until(90 * SECS, SECS, || {
    logged_since(&swarm, "", &["Secret directory billing", REVOKED])
      .zip(logged_since(
      &swarm,
      "",
      &[
        "No mount for the secret billing-file",
        "Core lists no filesystem \"billing-config\" for this device",
      ],
    ))
  });
  let seen = watch(&swarm, WATCH, &BTreeSet::new());
  checks.note(format!(
    "the manager had {} driver task(s) by the end of the {}s after the two secrets were made",
    seen.len(),
    WATCH.as_secs()
  ));
  checks.check(
    "the driver finds the two secrets in the swarm before a task asks for them, and its log tells that Cicada rejects their sources",
    found.is_some(),
    || log_tail(&swarm, 40),
  );
  checks.check(
    "with an environment and a filesystem that Cicada rejects, the driver task is healthy with no refused marker, and Swarm does not replace it",
    healthy(&swarm, &first)
      && seen.len() == 1
      && markers(&swarm) == (true, false),
    || {
      format!(
        "{} driver task(s), markers (ready, refused): {:?}\n{}\n{}",
        seen.len(),
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 25)
      )
    },
  );

  // ==== an application on the sources with access ====
  swarm
    .manager
    .write_file("/app.stack.yaml", APP_STACK)
    .unwrap();
  let clock = wait::Clock::start();
  let deployed = wait::until(120 * SECS, 2 * SECS, || {
    swarm
      .manager
      .docker(&[
        "stack",
        "deploy",
        "-d",
        "-c",
        "/app.stack.yaml",
        APP_STACK_NAME,
      ])
      .ok()
  });
  let started = swarm.settled(APP, 1, 180 * SECS);
  let failed = service_ps(&swarm, APP).matches(NO_SECRET).count();
  checks.note(format!(
    "the application ran {:.1}s after its deploy began, {failed} of its tasks got no secret before",
    clock.elapsed().as_secs_f32()
  ));
  checks.check(
    "the application on the other sources starts at its first attempt, and reads its two secrets",
    deployed.is_some()
      && started.is_some()
      && failed == 0
      && reads(&swarm.worker, APP, APP_READ),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP)
      )
    },
  );

  // ==== the tasks of the secrets with rejected sources ====
  create_reader(&swarm, "billing-env", "billing-key");
  create_reader(&swarm, "billing-fs", "billing-file");
  let key_refused = refused_with(
    &swarm,
    "",
    "billing-key",
    "billing-env",
    "Core refuses secret directory billing | ",
  );
  let file_refused = refused_with(
    &swarm,
    "",
    "billing-file",
    "billing-fs",
    "Core lists no filesystem \"billing-config\" for this device | it is not there, or the device has no access to it",
  );
  checks.check(
    "the driver refuses the secret of the rejected environment, and its log gives the cause",
    key_refused.contains("Core refuses secret directory billing | "),
    || format!("{key_refused}\n{}", log_tail(&swarm, 30)),
  );
  checks.check(
    "the driver refuses the secret of the filesystem that Cicada does not list, and its log gives the cause",
    file_refused.contains(
      "Core lists no filesystem \"billing-config\" for this device | it is not there, or the device has no access to it",
    ),
    || format!("{file_refused}\n{}", log_tail(&swarm, 30)),
  );
  let not_started = wait::until(60 * SECS, SECS, || {
    (service_ps(&swarm, "billing-env").contains(NO_SECRET)
      && service_ps(&swarm, "billing-fs").contains(NO_SECRET))
    .then_some(())
  });
  checks.check(
    "the tasks of the refused secrets do not start, and the driver task stays",
    not_started.is_some()
      && swarm.running("billing-env").is_empty()
      && swarm.running("billing-fs").is_empty()
      && healthy(&swarm, &first),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, "billing-env"),
        service_ps(&swarm, "billing-fs"),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );

  // ==== the device gets access ====
  let clock = wait::Clock::start();
  let billing_policy = core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "billing", "enabled": true, "groups": ["swarm"], "filesystems": [billing_filesystem],
              "roles": ["reader"], "environments": [billing_environment] }),
    )
    .unwrap()["id"]
    .clone();
  let environment_task = swarm.settled("billing-env", 1, 120 * SECS);
  checks.note(format!(
    "the task of the environment secret ran {:.1}s after the device got access",
    clock.elapsed().as_secs_f32()
  ));
  checks.check(
    "after the device gets access, the driver gives the secret of the environment without a restart",
    environment_task.is_some()
      && reads(&swarm.worker, "billing-env", "read key1")
      && healthy(&swarm, &first),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, "billing-env"),
        read_by(&swarm.worker, "billing-env"),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  let filesystem_task = swarm.settled("billing-fs", 1, 120 * SECS);
  checks.note(format!(
    "the task of the filesystem secret ran {:.1}s after the device got access",
    clock.elapsed().as_secs_f32()
  ));
  checks.check(
    "after the device gets access, the driver gives the file of the filesystem without a restart: a secret with a source needs no restart of the driver",
    filesystem_task.is_some()
      && reads(&swarm.worker, "billing-fs", "read plan: gold")
      && healthy(&swarm, &first)
      && driver_tasks(&swarm).len() == 1,
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, "billing-fs"),
        read_by(&swarm.worker, "billing-fs"),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );

  // ==== the access goes away while the driver operates ====
  let mounts =
    ["Secret directory billing", "Filesystem billing-config"];
  let since = newest(&swarm);
  let had = files_of_secrets(&swarm);
  enable(&core, &billing_policy, false);
  let revoked = revoked_since(&swarm, &since, &mounts);
  let left = files_of_secrets(&swarm);
  checks.check(
    "when the access goes away, the driver clears the two mounts (their files are gone, the files of the other sources stay), and its task stays healthy, with the ready marker and no refused marker",
    revoked
      && had == ["API_KEY", "DB_PASSWORD", "billing.yaml", "config.yaml"]
      && left == ["DB_PASSWORD", "config.yaml"]
      && stays_ready(&swarm, &first),
    || {
      format!(
        "files before {had:?}, after {left:?}, markers (ready, refused): {:?}\n{}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 25)
      )
    },
  );
  // A task that starts at this time gets no secret of a source that
  // lost its access after a sync.
  let since = newest(&swarm);
  for service in ["billing-env", "billing-fs"] {
    swarm
      .manager
      .docker(&["service", "update", "-q", "-d", "--force", service])
      .unwrap();
  }
  let key_refused = refused_with(
    &swarm,
    &since,
    "billing-key",
    "billing-env",
    "Core refuses secret directory billing | ",
  );
  let file_refused = refused_with(
    &swarm,
    &since,
    "billing-file",
    "billing-fs",
    "Core refuses filesystem billing-config | ",
  );
  checks.check(
    "the driver refuses the secrets of the two sources that lost their access, and its log gives the cause",
    key_refused.contains("Core refuses secret directory billing | ")
      && file_refused
        .contains("Core refuses filesystem billing-config | "),
    || format!("{key_refused}\n{file_refused}"),
  );
  let known = driver_tasks(&swarm);
  let second = replace_killed(&swarm, &first).unwrap_or_default();
  let seen = watch(&swarm, WATCH, &known);
  checks.note(format!(
    "Swarm started {} driver task(s) by the end of the {}s after the killed one was replaced (or was not, in 120s)",
    seen.len(),
    WATCH.as_secs()
  ));
  checks.check(
    "the driver task that starts after the access went away is healthy with no refused marker, and Swarm does not replace it",
    healthy(&swarm, &second)
      && seen.len() == 1
      && markers(&swarm) == (true, false),
    || {
      format!(
        "{} new task(s), markers (ready, refused): {:?}\n{}\n{}",
        seen.len(),
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 25)
      )
    },
  );
  let before = swarm.running(APP);
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let app_again = swarm.restarted(APP, 1, &before, 90 * SECS);
  checks.check(
    "a new task of the application on the other sources gets its secrets from that driver task",
    app_again.is_some() && reads(&swarm.worker, APP, APP_READ),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP)
      )
    },
  );

  // ==== the first sync of a source stops with a different error ====
  // After its restart, Cicada cannot read the environment
  // `metrics`. It answers an error for this source, and does not
  // reject it.
  core.restart().unwrap();
  let reconnected = wait::until(60 * SECS, SECS, || {
    core
      .device_named(DEVICE)
      .filter(|device| device["connected"] == true)
  });
  checks.check(
    "after a restart of Cicada, the driver task stays healthy, with the ready marker and no refused marker",
    reconnected.is_some() && stays_ready(&swarm, &second),
    || {
      format!(
        "markers (ready, refused): {:?}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  create_secret(
    &swarm,
    "metrics-token",
    &["cicada.environment=metrics", "cicada.secret=TOKEN"],
  );
  create_reader(&swarm, "metrics", "metrics-token");
  let token_refused = refused_with(
    &swarm,
    "",
    "metrics-token",
    "metrics",
    "secret directory metrics did not complete its first sync | ",
  );
  checks.note(format!(
    "the cause of the first sync that stopped: {}",
    token_refused
      .split_once(" | ")
      .map_or("", |(_, cause)| cause)
  ));
  checks.check(
    "the driver refuses the secret of the source whose first sync stops with an error, and its log gives the error",
    token_refused.contains(
      "secret directory metrics did not complete its first sync | ",
    ) && token_refused
      .contains("Failed to mount secret directory metrics"),
    || {
      format!(
        "{token_refused}\n{}\n{}",
        service_ps(&swarm, "metrics"),
        log_tail(&swarm, 30)
      )
    },
  );
  let known = driver_tasks(&swarm);
  let clock = wait::Clock::start();
  let third = replace_killed(&swarm, &second).unwrap_or_default();
  checks.note(format!(
    "the driver task that starts while Cicada cannot read one environment was healthy {:.1}s after the kill of the task before (or was not, in 120s)",
    clock.elapsed().as_secs_f32()
  ));
  let seen = watch(&swarm, WATCH, &known);
  checks.check(
    "with a source whose first sync stops with an error, the next driver task is healthy with the ready marker and no refused marker, and Swarm does not replace it",
    healthy(&swarm, &third)
      && markers(&swarm) == (true, false)
      && seen.len() == 1,
    || {
      format!(
        "{} new task(s), markers (ready, refused): {:?}\n{}\n{}",
        seen.len(),
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 30)
      )
    },
  );
  let clock = wait::Clock::start();
  initialize(&core, &metrics_key, &metrics_material);
  let metrics_task = swarm.settled("metrics", 1, 180 * SECS);
  checks.note(format!(
    "the task of the secret ran {:.1}s after Cicada could read the environment again",
    clock.elapsed().as_secs_f32()
  ));
  checks.check(
    "when Cicada can read the environment again, the driver gives the secret without a restart, and the task starts",
    metrics_task.is_some()
      && reads(&swarm.worker, "metrics", "read token1")
      && healthy(&swarm, &third),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, "metrics"),
        read_by(&swarm.worker, "metrics"),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );

  // ==== Cicada rejects all the sources ====
  let mounts = [
    "Secret directory app/prod",
    "Filesystem app-config",
    "Secret directory metrics",
  ];
  let since = newest(&swarm);
  enable(&core, &granted, false);
  enable(&core, &metrics_policy, false);
  let all_revoked = revoked_since(&swarm, &since, &mounts);
  checks.check(
    "when the last access goes away, the driver task stays healthy, with the ready marker and no refused marker",
    all_revoked && stays_ready(&swarm, &third),
    || {
      format!(
        "markers (ready, refused): {:?}\n{}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 30)
      )
    },
  );
  let known = driver_tasks(&swarm);
  let since_fourth = newest(&swarm);
  let fourth = replace_killed(&swarm, &third).unwrap_or_default();
  let seen = watch(&swarm, WATCH, &known);
  // The three mounts of the configuration in this task: Cicada
  // rejects the environment of the first, and the two other specs
  // have no mount.
  let unusable: [&[&str]; 3] = [
    &["nvironment file billing", REVOKED],
    &[
      "Failed to parse options from filesystem spec: 'billing-config' | ",
    ],
    &[
      "Failed to parse options from filesystem spec: 'app-config|kind=nfs' | ",
    ],
  ];
  let none_started = unusable.iter().all(|texts| {
    logged_since(&swarm, &since_fourth, texts).is_some()
  });
  checks.note(format!(
    "with all the sources rejected, Swarm started {} driver task(s) by the end of the {}s after the killed one was replaced (or was not, in 120s)",
    seen.len(),
    WATCH.as_secs()
  ));
  checks.check(
    "a driver task that starts while Cicada rejects all the sources is healthy with no refused marker, and Swarm does not replace it: no mount can stop it, and its log tells that no mount of its configuration started",
    healthy(&swarm, &fourth)
      && seen.len() == 1
      && markers(&swarm) == (true, false)
      && none_started,
    || {
      format!(
        "{} new task(s), markers (ready, refused): {:?}\n{}\n{}",
        seen.len(),
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 40)
      )
    },
  );
  // A new task of the application gets no secret at this time.
  let since = newest(&swarm);
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let password_refused = refused_with(
    &swarm,
    &since,
    "apps_db_password",
    "apps_app",
    "Core refuses secret directory app/prod | ",
  );
  // The driver task started after the access went away: Cicada
  // does not list the filesystem for it.
  let config_refused = refused_with(
    &swarm,
    &since,
    "apps_app_config",
    "apps_app",
    "Core lists no filesystem \"app-config\" for this device",
  );
  let stopped = wait::until(60 * SECS, SECS, || {
    (service_ps(&swarm, APP).contains(NO_SECRET)
      && swarm.running(APP).is_empty())
    .then_some(())
  });
  checks.check(
    "the driver refuses the two secrets of the application, its log gives the cause of each, and the driver task stays",
    password_refused
      .contains("Core refuses secret directory app/prod | ")
      && config_refused.contains(
        "Core lists no filesystem \"app-config\" for this device",
      )
      && stopped.is_some()
      && healthy(&swarm, &fourth),
    || {
      format!(
        "{password_refused}\n{config_refused}\n{}\n{}",
        service_ps(&swarm, APP),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  let clock = wait::Clock::start();
  enable(&core, &granted, true);
  // The update that stopped with the error is paused: the test asks
  // for it again.
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let app_back = swarm.restarted(APP, 1, &[], 120 * SECS);
  checks.note(format!(
    "the application ran {:.1}s after the device got its access again",
    clock.elapsed().as_secs_f32()
  ));
  checks.check(
    "with the access back, the driver gives the application its secrets without a restart",
    app_back.is_some()
      && reads(&swarm.worker, APP, APP_READ)
      && healthy(&swarm, &fourth),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, PERIPHERY),
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP)
      )
    },
  );

  // ==== no mount of the configuration in operation ====
  // Without the environment mount, the configuration has two specs,
  // and none of them has a mount. A Periphery that is not a driver
  // stops with an error at this point. The process of a driver
  // continues.
  let known = driver_tasks(&swarm);
  let since = newest(&swarm);
  swarm
    .manager
    .docker(&[
      "service",
      "update",
      "-q",
      "-d",
      "--env-rm",
      "CICADA_ENVIRONMENTS",
      PERIPHERY,
    ])
    .unwrap();
  let fifth = swarm
    .restarted(PERIPHERY, 1, &fourth, 120 * SECS)
    .unwrap_or_default();
  let seen = watch(&swarm, WATCH, &known);
  let continues = logged_since(
    &swarm,
    &since,
    &[
      "No mount of the configuration is in operation (2 could not be set up) | the Swarm secret driver continues to give its secrets",
    ],
  );
  let before = app_back.clone().unwrap_or_default();
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let app_again = swarm.restarted(APP, 1, &before, 120 * SECS);
  checks.check(
    "the process of a driver continues with no mount of its configuration in operation: its task is healthy, Swarm does not replace it, and it gives the application its secrets",
    healthy(&swarm, &fifth)
      && seen.len() == 1
      && markers(&swarm) == (true, false)
      && continues.is_some()
      && app_again.is_some()
      && reads(&swarm.worker, APP, APP_READ),
    || {
      format!(
        "{} new task(s), markers (ready, refused): {:?}\n{}\n{}\n{}\n{}",
        seen.len(),
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP),
        log_tail(&swarm, 40)
      )
    },
  );

  drop(swarm);
  drop(core);
  checks.finish();
}
