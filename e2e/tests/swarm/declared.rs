//! The secret driver with secrets that declare their source, on the
//! swarm.
//!
//! A secret gives its source in its labels: an environment
//! (`cicada.environment`) or a filesystem (`cicada.filesystem`) of
//! Cicada. The stack of the driver has no mount spec, and the stack
//! of an application contains all that the application gets from
//! Cicada. The test makes sure of these properties:
//!
//! * The driver task is healthy with no mount in its configuration.
//! * A task gets one secret of an environment, the `.env` file of
//!   an environment, and one file of a filesystem. The secrets with
//!   the same source use one mount of the driver.
//! * A change of a secret with the label `cicada.restart` restarts
//!   the services that use the secret one time, and the new task
//!   gets the new value. A service with no such secret does not
//!   restart. A change of a different secret of the same
//!   environment restarts only the services of that secret.
//! * A stack for different environments gets its secrets, and a
//!   change restarts its service. The driver task does not change
//!   for the stack. The label of one secret gives the options of
//!   the restart, and the restart uses them.
//! * The driver rejects only the secrets of a source that the
//!   device cannot read, and its log gives the cause. After the
//!   device gets access, the task starts with no restart of the
//!   driver. This is applicable to an environment and to a
//!   filesystem.
//! * The driver rejects a secret with a label option that gives
//!   the path of the files. The message tells the option, and
//!   tells where the service gives the path of the file in the task.
//!   The driver also gives a warning for that secret when it finds
//!   the secret in the swarm, one time.
//! * The driver reads the secrets of the swarm from the container
//!   engine. It starts the mount of a secret that no task asked
//!   for. A driver task that starts subsequently starts the mounts
//!   of all the secrets, and a change after that restarts the
//!   services.
//! * The spec of a secret names one secret of its environment with
//!   `keys=`. The task gets a `.env` file with only that secret. A
//!   change of a different secret of the environment does not
//!   restart the service, and a change of that secret restarts it
//!   one time.
//! * A stack deploy that changes the labels of a secret with the
//!   label `cicada.restart` restarts its service one time, after the
//!   mount of the new source completed its first sync. The new task
//!   gets the value of the new source.

use std::{collections::BTreeSet, time::Duration};

use cicada_e2e::{
  core::{Core, CoreOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use mogh_error::anyhow;
use serde_json::{Value, json};

use crate::{
  cluster::{Node, Swarm, build_periphery_image},
  fixtures::{
    fixtures, hook_runs, service_logs, service_ps, task_container,
  },
};

const SECS: Duration = Duration::from_secs(1);
const STACK_FILE: &str = "compose/periphery.stack.yaml";
/// The stack of the driver, and its Periphery service.
const STACK: &str = "cicada";
const PERIPHERY: &str = "cicada_cperiphery";
/// The device of the manager node.
const DEVICE: &str = "swarm-node1";
/// The services of the stack [APPS].
const APP: &str = "apps_app";
const API: &str = "apps_api";
const PLAIN: &str = "apps_plain";
/// The service of the stack [SHOP].
const WEB: &str = "shop_web";
/// The service of the stack with `keys=` in the spec of its secret.
const PICKER: &str = "picks_picker";
/// The services of the stack [BILLING].
const BILLING_ENV: &str = "billing_env";
const BILLING_FS: &str = "billing_fs";
/// The services of the stack [WRONG].
const WRONG_UNKNOWN: &str = "wrong_unknown";
const WRONG_OPTION: &str = "wrong_option";
/// The directory of the declared mounts in the driver task: each
/// driver name has a directory of its own.
const DECLARED: &str = "/run/cicada/.cicada-declared/cicada";
/// The key of the mount of the secret `idle`, which no service uses.
const IDLE: &str = "swarm:env:app/prod|sync=120s";
/// The longest time from a new secret to its mount, when no task
/// asks for the secret: the driver reads the list of the secrets of
/// the swarm at intervals of 60 seconds.
const LISTED_IN: Duration = Duration::from_secs(75);
/// The error of a task that did not get a secret.
const NO_SECRET: &str = "unable to get secret from secret store";
/// The inode number of the root folder of a filesystem in Cicada.
const ROOT: u64 = 1;
/// The warning of the driver for the secret of the stack `wrong`
/// with an option that a secret cannot give. The driver gives it
/// when it finds the secret in the list of the secrets of the swarm.
const LABEL_WARNING: &str = "The driver gives no value for the secret wrong_local | the label cicada.environment has the option 'local', which a secret cannot give";
/// The wait that the label of the secret `token` gives for the
/// restart of its service ([SHOP]), in seconds.
const TOKEN_DEBOUNCE: f64 = 6.0;

/// The stack of the applications. Each secret gives its source in
/// its labels, and the six secrets have three sources. Each task is
/// on `node2`, the worker, and writes the contents of its secrets
/// when it starts.
///
/// * `app` is the example of the docs page: one secret of an
///   environment and one file of a filesystem, the two with the
///   label `cicada.restart`.
/// * `api` uses a different secret of the same environment and a
///   different file of the same filesystem, the two with the label.
///   The file is in a folder of the filesystem.
/// * `plain` uses the same secret as `app` and the `.env` file of
///   the environment, with no restart.
const APPS: &str = r#"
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

  api:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /run/secrets/api_key) | $$(cat /run/secrets/api.yaml)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: api_key
        target: api_key
      - source: api_config
        target: api.yaml
    deploy:
      placement:
        constraints: [node.hostname == node2]

  plain:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /run/secrets/password) | $$(tr '\\n' ' ' < /run/secrets/env)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: plain_password
        target: password
      - source: env_file
        target: env
    deploy:
      placement:
        constraints: [node.hostname == node2]

secrets:
  db_password:
    driver: cicada
    labels:
      cicada.environment: app/prod
      cicada.secret: DB_PASSWORD
      cicada.restart: "true"
  app_config:
    driver: cicada
    labels:
      cicada.filesystem: "app-config|env=app/prod"
      cicada.file: config.yaml
      cicada.restart: "true"
  api_key:
    driver: cicada
    labels:
      cicada.environment: app/prod
      cicada.secret: API_KEY
      cicada.restart: "true"
  api_config:
    driver: cicada
    labels:
      cicada.filesystem: "app-config|env=app/prod"
      cicada.file: conf/api.yaml
      cicada.restart: "true"
  plain_password:
    driver: cicada
    labels:
      cicada.environment: app/prod
      cicada.secret: DB_PASSWORD
      cicada.restart: "false"
  env_file:
    driver: cicada
    labels:
      cicada.environment: app/prod
"#;

/// The stack of a different application, which the test deploys
/// while the driver operates. Its three secrets come from two
/// environments in one spec: two secrets of the environments, and
/// their `.env` file. One secret and the `.env` file have the label
/// `cicada.restart`. The label of the secret gives the options of
/// the restart, and the label of the `.env` file gives none.
const SHOP: &str = r#"
services:
  web:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /run/secrets/token) | $$(cat /run/secrets/region) | $$(tr '\\n' ' ' < /run/secrets/env)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: token
        target: token
      - source: region
        target: region
      - source: env
        target: env
    deploy:
      placement:
        constraints: [node.hostname == node2]

secrets:
  token:
    driver: cicada
    labels:
      cicada.environment: "base,shop"
      cicada.secret: TOKEN
      cicada.restart: "true|debounce=6s|retries=5|timeout=20s"
  region:
    driver: cicada
    labels:
      cicada.environment: "base,shop"
      cicada.secret: REGION
  env:
    driver: cicada
    labels:
      cicada.environment: "base,shop"
      cicada.restart: "true"
"#;

/// The stack of an application that gets one secret of an
/// environment as a `.env` file. The spec of its secret names the
/// secret with `keys=`. The secret has the label `cicada.restart`.
const PICKS: &str = r#"
services:
  picker:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(tr '\\n' ' ' < /run/secrets/env)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: picked_env
        target: env
    deploy:
      placement:
        constraints: [node.hostname == node2]

secrets:
  picked_env:
    driver: cicada
    labels:
      cicada.environment: "app/prod|keys=PICKED"
      cicada.restart: "true"
"#;

/// The stack with the secrets of two sources that the device cannot
/// read when the test deploys the stack: the environment `billing`,
/// and the filesystem `billing-config`. The spec of the filesystem
/// gives one folder of it (`remote=`).
const BILLING: &str = r#"
services:
  env:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /run/secrets/key)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: key
        target: key
    deploy:
      placement:
        constraints: [node.hostname == node2]

  fs:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /run/secrets/file)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: file
        target: file
    deploy:
      placement:
        constraints: [node.hostname == node2]

secrets:
  key:
    driver: cicada
    labels:
      cicada.environment: billing
      cicada.secret: API_KEY
  file:
    driver: cicada
    labels:
      cicada.filesystem: "billing-config|remote=plans"
      cicada.file: billing.yaml
"#;

/// The stack with two secrets that the driver cannot give: the
/// secret of an environment that is not in Cicada, and a secret
/// with an option that gives the place of the files.
const WRONG: &str = r#"
services:
  unknown:
    image: alpine:3
    command: ["sh", "-c", "echo \"read $$(cat /run/secrets/nowhere)\"; sleep 3600"]
    secrets:
      - nowhere
    deploy:
      placement:
        constraints: [node.hostname == node2]

  option:
    image: alpine:3
    command: ["sh", "-c", "echo \"read $$(cat /run/secrets/local)\"; sleep 3600"]
    secrets:
      - local
    deploy:
      placement:
        constraints: [node.hostname == node2]

secrets:
  nowhere:
    driver: cicada
    labels:
      cicada.environment: nowhere
      cicada.secret: API_KEY
  local:
    driver: cicada
    labels:
      cicada.environment: "app/prod|local=/etc"
      cicada.secret: DB_PASSWORD
"#;

/// Gets the policy with this name from Cicada.
fn policy(core: &Core, name: &str) -> Value {
  core
    .read_raw("ListPolicies", json!({}))
    .ok()
    .and_then(|policies| policies.as_array().cloned())
    .unwrap_or_default()
    .into_iter()
    .find(|policy| policy["name"] == name)
    .unwrap()
}

/// Makes an environment in Cicada. The result is its id.
fn environment(core: &Core, name: &str) -> Value {
  core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": name, "encryption_key": null }),
    )
    .unwrap()["id"]
    .clone()
}

/// Makes a secret in an environment. The result is its id.
fn secret(
  core: &Core,
  environment: &Value,
  name: &str,
  data: &str,
) -> String {
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": name, "environment": environment, "data": data }),
    )
    .unwrap()["id"]
    .as_str()
    .unwrap()
    .to_string()
}

/// Makes a filesystem in Cicada. The result is its id.
fn filesystem(core: &Core, name: &str) -> Value {
  core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": name, "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap()["id"]
    .clone()
}

/// Makes a folder in the root folder of a filesystem. The result is
/// its inode number.
fn folder(core: &Core, filesystem: &Value, name: &str) -> u64 {
  core
    .write_raw(
      "CreateNode",
      json!({ "filesystem": filesystem, "parent": ROOT, "name": name, "perm": null, "kind": "Folder",
              "checkpointing": null, "interpolation": null, "data": null, "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap()["inode"]
    .as_u64()
    .unwrap()
}

/// Makes a file in the folder `parent` of a filesystem.
fn file(
  core: &Core,
  filesystem: &Value,
  parent: u64,
  name: &str,
  data: &str,
) {
  core
    .write_raw(
      "CreateNode",
      json!({ "filesystem": filesystem, "parent": parent, "name": name, "perm": null, "kind": "File",
              "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap();
}

/// Gives the group of the device read access to these environments
/// and filesystems, with a new policy.
fn grant(
  core: &Core,
  name: &str,
  environments: &[&Value],
  filesystems: &[&Value],
) {
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": name, "enabled": true, "groups": ["swarm"], "filesystems": filesystems,
              "roles": ["reader"], "environments": environments }),
    )
    .unwrap();
}

/// Sets the value of a secret in Cicada.
fn update_secret(core: &Core, id: &str, data: &str) {
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": id, "data": data, "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
}

/// Gets the runs that the device of the driver sent to Cicada, in
/// the sequence of their times. The driver sends one run for each
/// restart of a service.
fn restarts(core: &Core) -> Vec<Value> {
  let mut runs = hook_runs(core, DEVICE);
  runs.reverse();
  runs
}

/// Writes a stack file to the manager, and deploys it as the stack
/// `name`.
fn deploy(
  swarm: &Swarm,
  name: &str,
  stack: &str,
) -> anyhow::Result<String> {
  let file = format!("/{name}.stack.yaml");
  swarm.manager.write_file(&file, stack)?;
  swarm
    .manager
    .docker(&["stack", "deploy", "-d", "-c", &file, name])
}

/// Counts the tasks of a service that did not get a secret.
fn without_secret(swarm: &Swarm, service: &str) -> usize {
  service_ps(swarm, service).matches(NO_SECRET).count()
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

/// Tells if the one task of the driver is healthy and is `task`.
fn healthy(swarm: &Swarm, task: &[String]) -> bool {
  task.len() == 1
    && swarm.running(PERIPHERY) == task
    && task_container(&swarm.manager, PERIPHERY).is_some_and(
      |container| swarm.manager.health(&container) == "healthy",
    )
}

/// Runs a shell command in the container of the driver task. The
/// result is the text that the command writes, or an empty text if
/// the command gives an error.
fn in_driver(swarm: &Swarm, command: &str) -> String {
  task_container(&swarm.manager, PERIPHERY)
    .and_then(|container| {
      swarm
        .manager
        .docker(&["exec", &container, "sh", "-c", command])
        .ok()
    })
    .unwrap_or_default()
}

/// Tells which markers the container of the driver task has: the
/// ready marker, and the refused marker. The paths are the paths of
/// the image.
fn markers(swarm: &Swarm) -> (bool, bool) {
  let has = |file: &str| {
    in_driver(swarm, &format!("test -f {file} && echo yes")) == "yes"
  };
  (has("/run/cperiphery/ready"), has("/run/cperiphery/refused"))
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

/// Gets the lines in the log of the driver that contain `text` and
/// are newer than the time `since` ([newest]), in the sequence of
/// their times. An empty `since` gets the lines of all times. The
/// manager keeps the log of only some of the tasks that stopped,
/// and the log has the lines of one task after the lines of a
/// different task. As a result, the test compares times, and does
/// not count lines.
fn logged_since(
  swarm: &Swarm,
  since: &str,
  text: &str,
) -> Vec<String> {
  let time = |line: &str| {
    line
      .split_whitespace()
      .next()
      .unwrap_or_default()
      .to_string()
  };
  let mut lines = service_logs(swarm, PERIPHERY)
    .lines()
    .filter(|line| line.contains(text) && time(line).as_str() > since)
    .map(String::from)
    .collect::<Vec<_>>();
  lines.sort_by_key(|line| time(line));
  lines
}

/// Gets the seconds of the day from the time at the start of a line
/// of the log (`2026-11-27T09:23:30.142282Z`).
fn seconds(line: &str) -> Option<f64> {
  let time = line.split_whitespace().next()?;
  let (_, clock) = time.trim_end_matches('Z').split_once('T')?;
  let mut parts =
    clock.split(':').map(|part| part.parse::<f64>().ok());
  Some(
    parts.next()?? * 3600.0
      + parts.next()?? * 60.0
      + parts.next()??,
  )
}

/// Gets the newest lines of the log of the driver, for the detail
/// of a check.
fn log_tail(swarm: &Swarm, count: usize) -> String {
  let lines = logged_since(swarm, "", "");
  lines[lines.len().saturating_sub(count)..].join("\n")
}

/// Gets the keys of the declared mounts that the driver started
/// after the time `since`, from its log. The key of a mount names
/// its source, and the secrets with the same source have one key.
fn started_since(swarm: &Swarm, since: &str) -> Vec<String> {
  let mut keys = logged_since(swarm, since, "[DECLARED] Starting ")
    .iter()
    .filter_map(|line| line.rsplit_once(" | "))
    .map(|(_, key)| key.trim().to_string())
    .collect::<Vec<_>>();
  keys.sort();
  keys
}

/// Gets the newest line in the log of the driver that tells that
/// the driver rejected `secret` for a task of `service`.
fn refusal(
  swarm: &Swarm,
  secret: &str,
  service: &str,
) -> Option<String> {
  logged_since(
    swarm,
    "",
    &format!("Secret {secret} refused to task {service}.1."),
  )
  .pop()
}

/// Gets the cause in a line of the log that tells a rejected
/// secret: the text after the task.
fn cause(line: &str) -> &str {
  line.split_once(" | ").map_or(line, |(_, cause)| cause)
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

/// Waits until a task of `service` runs that is not one of
/// `before`, for `timeout` at most. The result is the id of that
/// task. An update of the service continues after that time (refer
/// to [Swarm::restarted]).
fn new_task(
  swarm: &Swarm,
  service: &str,
  before: &[String],
  timeout: Duration,
) -> Option<String> {
  wait::until(timeout, SECS / 10, || {
    swarm
      .running(service)
      .into_iter()
      .find(|task| !before.contains(task))
  })
}

#[test]
#[ignore]
fn a_secret_declares_its_source() {
  skip_unless_enabled!();
  let total = wait::Clock::start();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("swarm_declared", 9391);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let address = core.container_address.clone().unwrap();

  // ==== the configuration in Cicada ====
  // The group of the device has access to `app/prod` and to
  // `app-config`: the policy of the fixtures names the two.
  let (db_password, onboarding_key) = fixtures(&core);
  let granted = policy(&core, "swarm");
  assert_eq!(granted["environment_names"], json!(["app/prod"]));
  assert_eq!(granted["filesystem_names"], json!(["app-config"]));
  let prod = granted["environments"][0].clone();
  let app_config = granted["filesystems"][0].clone();
  let api_key = secret(&core, &prod, "API_KEY", "key1");
  let conf = folder(&core, &app_config, "conf");
  file(&core, &app_config, conf, "api.yaml", "key: [[API_KEY]]\n");
  // The group has no access to `billing` and to `billing-config`
  // until the test gives it.
  let billing = environment(&core, "billing");
  secret(&core, &billing, "API_KEY", "bill1");
  let billing_config = filesystem(&core, "billing-config");
  let plans = folder(&core, &billing_config, "plans");
  file(
    &core,
    &billing_config,
    plans,
    "billing.yaml",
    "plan: gold\n",
  );
  // A file that is not in the folder of the spec.
  file(&core, &billing_config, ROOT, "other.yaml", "other: 1\n");

  let swarm = Swarm::up().unwrap();
  let image = build_periphery_image(&core.scratch).unwrap();
  swarm.manager.load_image(&image).unwrap();
  checks.note(format!(
    "periphery image {image} loaded into the manager, Core at {address}, {:.1}s after the test began",
    total.elapsed().as_secs_f32()
  ));

  // ==== the driver, with no mount spec ====
  // The shipped stack file, with what a deployment sets: the image
  // built from the tree and the address of Cicada. The stack file
  // has no mount, and gives the socket of the container engine to
  // Periphery.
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
  let clock = wait::Clock::start();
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
    swarm.settled(PERIPHERY, 1, 120 * SECS).unwrap_or_default();
  checks.note(format!(
    "the driver task was healthy {:.1}s after the deploy of its stack began (or was not, in 120s)",
    clock.elapsed().as_secs_f32()
  ));
  let driver = swarm.service(PERIPHERY).unwrap_or_default();
  let driver_container =
    task_container(&swarm.manager, PERIPHERY).unwrap_or_default();
  let driver_started = swarm.manager.started_at(&driver_container);
  let settings =
    driver["Spec"]["TaskTemplate"]["ContainerSpec"]["Env"]
      .as_array()
      .cloned()
      .unwrap_or_default()
      .iter()
      .filter_map(|setting| setting.as_str().map(String::from))
      .collect::<Vec<_>>();
  checks.check(
    "the stack of the driver has the name of the driver and no mount spec",
    settings
      .iter()
      .any(|setting| setting == "CICADA_SWARM_SECRET_DRIVER=cicada")
      && !settings.iter().any(|setting| {
        setting.starts_with("CICADA_ENVIRONMENTS=")
          || setting.starts_with("CICADA_FILESYSTEMS=")
          || setting.starts_with("CICADA_HOOKS=")
      }),
    || format!("{settings:#?}"),
  );
  let logs = service_logs(&swarm, PERIPHERY);
  checks.check(
    "with no mount in its configuration, the driver task is healthy, with the ready marker and no refused marker",
    healthy(&swarm, &first)
      && markers(&swarm) == (true, false)
      && logs.contains(
        "No mounts are configured | the mounts come from what declares them (Swarm secrets)",
      ),
    || {
      format!(
        "markers (ready, refused): {:?}\n{}\n{logs}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  checks.check(
    "the driver task has the socket of the container engine, and no mount before a secret declares one",
    in_driver(&swarm, "test -S /var/run/docker.sock && echo yes")
      == "yes"
      && !logs.contains("has no API of the container engine")
      && in_driver(
        &swarm,
        &format!("find /run/cicada -mindepth 1 -not -path {DECLARED}"),
      )
      .is_empty()
      && in_driver(&swarm, &format!("ls -A {DECLARED} 2>/dev/null; true"))
        .is_empty(),
    || {
      format!(
        "{}\n{logs}",
        in_driver(&swarm, "ls -la /var/run/docker.sock; ls -laR /run/cicada")
      )
    },
  );

  // ==== the stack of the applications ====
  let clock = wait::Clock::start();
  let deployed = deploy(&swarm, "apps", APPS);
  let deploy_took = clock.elapsed();
  let started = wait::until(180 * SECS, SECS / 4, || {
    [APP, API, PLAIN]
      .iter()
      .all(|service| swarm.running(service).len() == 1)
      .then_some(())
  });
  let ran = clock.elapsed();
  let failed = [APP, API, PLAIN]
    .map(|service| without_secret(&swarm, service))
    .iter()
    .sum::<usize>();
  checks.note(format!(
    "the three services ran {:.1}s after their deploy began (or did not, in 180s; the deploy command took {:.1}s), {failed} of their tasks got no secret before",
    ran.as_secs_f32(),
    deploy_took.as_secs_f32()
  ));
  checks.check(
    "the task of the docs example reads one secret of an environment and one file of a filesystem",
    deployed.is_ok()
      && started.is_some()
      && reads(&swarm.worker, APP, "read pw1 | db: postgres://app:pw1@db/app")
      && reads(&swarm.worker, API, "read key1 | key: key1")
      && swarm.manager.task_containers(APP).is_empty(),
    || {
      format!(
        "{deployed:?}\n{}\n{}\n{}\n{}\n{}",
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP),
        service_ps(&swarm, API),
        read_by(&swarm.worker, API),
        log_tail(&swarm, 40)
      )
    },
  );
  let plain_read = reads(&swarm.worker, PLAIN, "read pw1 | ");
  let plain = read_by(&swarm.worker, PLAIN);
  checks.check(
    "a secret with an environment and no file is the `.env` file of the environment",
    plain_read
      && plain.contains("DB_PASSWORD=pw1")
      && plain.contains("API_KEY=key1"),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, PLAIN),
        read_by(&swarm.worker, PLAIN)
      )
    },
  );
  checks.check(
    "each task starts at its first attempt: the driver starts the mount of a source when the first task asks for a secret of it",
    failed == 0,
    || {
      [APP, API, PLAIN]
        .map(|service| service_ps(&swarm, service))
        .join("\n")
    },
  );
  let sources = [
    "swarm:dir:app/prod",
    "swarm:env:app/prod",
    "swarm:filesystem:app-config|env=app/prod",
  ];
  checks.check(
    "the six secrets have three sources, and the driver has one mount for each source, in its declared directory",
    started_since(&swarm, "") == sources
      && in_driver(&swarm, &format!("ls -A {DECLARED} | wc -l")) == "3"
      && in_driver(&swarm, "find /run/cicada -mindepth 1 -maxdepth 1")
        == "/run/cicada/.cicada-declared",
    || {
      format!(
        "started: {:?}\n{}",
        started_since(&swarm, ""),
        in_driver(&swarm, "ls -laR /run/cicada")
      )
    },
  );
  let logs = service_logs(&swarm, PERIPHERY);
  let given = |secret: &str, task: &str, what: &str| {
    logs.lines().any(|line| {
      line.contains(&format!(
        "[SWARM] Secret {secret} given to task {task}.1."
      )) && line.contains(what)
    })
  };
  checks.check(
    "the log of the driver tells each secret that it gives, with the source of the secret",
    given(
      "apps_db_password",
      APP,
      "| secret \"DB_PASSWORD\" of environment app/prod, ",
    ) && given(
      "apps_env_file",
      PLAIN,
      "| the .env file of environment app/prod, ",
    ) && given(
      "apps_app_config",
      APP,
      "| \"config.yaml\" of filesystem app-config|env=app/prod, ",
    ),
    || logs.clone(),
  );
  // A secret that no service uses, with an option in its spec. No
  // task asks for it: the driver finds it in the list of the secrets
  // of the swarm. The test looks for its mount before the kill of
  // the driver task.
  swarm
    .manager
    .docker(&[
      "secret",
      "create",
      "--driver",
      "cicada",
      "-l",
      "cicada.environment=app/prod|sync=120s",
      "idle",
    ])
    .unwrap();
  let idle = wait::Clock::start();
  // The engine tells the new secret in its events, and the driver
  // starts the mount immediately: it does not wait for its next list.
  let idle_mount = wait::until(10 * SECS, SECS / 10, || {
    started_since(&swarm, "")
      .iter()
      .any(|key| key == IDLE)
      .then(|| idle.elapsed())
  });
  checks.check(
    "the driver starts the mount of a new secret when the engine tells the secret, before a task asks for it and before the next list",
    idle_mount.is_some(),
    || format!("started: {:?}\n{}", started_since(&swarm, ""), log_tail(&swarm, 30)),
  );
  checks.note(format!(
    "a secret that no task uses: its mount started {} after the secret was made",
    idle_mount.map_or("not in 10s".to_string(), |after| format!("{:.2}s", after.as_secs_f32())),
  ));

  // ==== a change of a secret with the label cicada.restart ====
  // The password is in the two secrets of `app`: the secret of the
  // environment, and the file that Cicada fills with it.
  let before =
    [APP, API, PLAIN].map(|service| swarm.running(service));
  let clock = wait::Clock::start();
  update_secret(&core, &db_password, "pw2");
  let replaced = new_task(&swarm, APP, &before[0], 60 * SECS);
  checks.note(format!(
    "the new task of the application ran {:.1}s after the change of DB_PASSWORD (or did not, in 60s)",
    clock.elapsed().as_secs_f32()
  ));
  let rolled = swarm.restarted(APP, 1, &before[0], 60 * SECS);
  checks.check(
    "a change of the secret restarts the service that uses it, and the new task gets the new value of its two secrets",
    replaced.is_some()
      && rolled.is_some()
      && reads(&swarm.worker, APP, "read pw2 | db: postgres://app:pw2@db/app"),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP),
        log_tail(&swarm, 30)
      )
    },
  );
  let runs = wait::until(20 * SECS, SECS / 4, || {
    let runs = restarts(&core);
    (!runs.is_empty()).then_some(runs)
  })
  .unwrap_or_default();
  checks.check(
    "the two secrets of the service changed together, and the driver restarted the service one time: one run, for the two secrets",
    swarm.force_update(APP) == 1
      && runs.len() == 1
      && runs[0]["error"].is_null()
      && runs[0]["action"] == format!("service restart {APP}")
      && runs[0]["output"]
        == format!("restart of service {APP} requested")
      && runs[0]["hook"].as_str().is_some_and(|hook| {
        hook.starts_with("restart for ")
          && hook.contains("secret apps_db_password")
          && hook.contains("secret apps_app_config")
      }),
    || {
      format!(
        "ForceUpdate {}, runs {runs:#?}\n{}",
        swarm.force_update(APP),
        log_tail(&swarm, 30)
      )
    },
  );
  // The two secrets of `plain` have the new value in the mounts of
  // the driver: the secret of the environment, and the `.env` file
  // (the mount of the secret `idle` is one more `.env` file).
  let changed = wait::until(30 * SECS, SECS / 4, || {
    (in_driver(
      &swarm,
      &format!("cat {DECLARED}/*/mount/DB_PASSWORD"),
    ) == "pw2"
      && in_driver(
        &swarm,
        &format!(
          "grep -h -d skip DB_PASSWORD= {DECLARED}/*/mount | sort -u"
        ),
      ) == "DB_PASSWORD=pw2")
      .then_some(())
  });
  checks.check(
    "a service with no secret that has the label is not restarted, although its two secrets have a new value",
    changed.is_some()
      && swarm.running(PLAIN) == before[2]
      && swarm.force_update(PLAIN) == 0,
    || {
      format!(
        "ForceUpdate {}\n{}\n{}",
        swarm.force_update(PLAIN),
        service_ps(&swarm, PLAIN),
        in_driver(
          &swarm,
          &format!("grep -r -H '' {DECLARED}; ls -laR {DECLARED}")
        )
      )
    },
  );
  checks.check(
    "the change does not restart the service that uses a different secret of the same environment and a different file of the same filesystem",
    swarm.running(API) == before[1] && swarm.force_update(API) == 0,
    || {
      format!(
        "ForceUpdate {}\n{}\nruns {:#?}",
        swarm.force_update(API),
        service_ps(&swarm, API),
        restarts(&core)
      )
    },
  );

  // ==== a change of a different secret of the environment ====
  let before =
    [APP, API, PLAIN].map(|service| swarm.running(service));
  let clock = wait::Clock::start();
  update_secret(&core, &api_key, "key2");
  let replaced = new_task(&swarm, API, &before[1], 60 * SECS);
  checks.note(format!(
    "the new task of the other service ran {:.1}s after the change of API_KEY (or did not, in 60s)",
    clock.elapsed().as_secs_f32()
  ));
  let rolled = swarm.restarted(API, 1, &before[1], 60 * SECS);
  let runs = wait::until(20 * SECS, SECS / 4, || {
    let runs = restarts(&core);
    (runs.len() >= 2).then_some(runs)
  })
  .unwrap_or_else(|| restarts(&core));
  checks.check(
    "a change of a different secret of the environment restarts the service that uses it, one time, and the new task gets the new values",
    replaced.is_some()
      && rolled.is_some()
      && reads(&swarm.worker, API, "read key2 | key: key2")
      && swarm.force_update(API) == 1
      && runs.len() == 2
      && runs[1]["error"].is_null()
      && runs[1]["action"] == format!("service restart {API}")
      && runs[1]["hook"].as_str().is_some_and(|hook| {
        hook.contains("secret apps_api_key")
          && hook.contains("secret apps_api_config")
      }),
    || {
      format!(
        "ForceUpdate {}, runs {runs:#?}\n{}\n{}\n{}",
        swarm.force_update(API),
        service_ps(&swarm, API),
        read_by(&swarm.worker, API),
        log_tail(&swarm, 30)
      )
    },
  );
  checks.check(
    "that change does not restart the service of the first secret, and does not restart the service with no label",
    swarm.running(APP) == before[0]
      && swarm.force_update(APP) == 1
      && swarm.running(PLAIN) == before[2]
      && swarm.force_update(PLAIN) == 0,
    || {
      format!(
        "ForceUpdate {} and {}\n{}\n{}\nruns {runs:#?}",
        swarm.force_update(APP),
        swarm.force_update(PLAIN),
        service_ps(&swarm, APP),
        service_ps(&swarm, PLAIN)
      )
    },
  );

  // ==== a second stack, for different environments ====
  // The environments and the access to them come while the driver
  // operates. Nothing of the driver changes for the new stack.
  let base = environment(&core, "base");
  secret(&core, &base, "REGION", "eu");
  let shop = environment(&core, "shop");
  let token = secret(&core, &shop, "TOKEN", "tok1");
  grant(&core, "shop", &[&base, &shop], &[]);
  let clock = wait::Clock::start();
  let deployed = deploy(&swarm, "shop", SHOP);
  let started = wait::until(120 * SECS, SECS / 4, || {
    (swarm.running(WEB).len() == 1).then_some(())
  });
  let ran = clock.elapsed();
  let failed = without_secret(&swarm, WEB);
  checks.note(format!(
    "the task of the second stack ran {:.1}s after its deploy began (or did not, in 120s), {failed} of its tasks got no secret before",
    ran.as_secs_f32()
  ));
  let web_read = reads(&swarm.worker, WEB, "read tok1 | eu | ");
  let web = read_by(&swarm.worker, WEB);
  let started_for = |source: &str| {
    started_since(&swarm, "")
      .iter()
      .filter(|key| key.as_str() == source)
      .count()
  };
  checks.check(
    "a stack for two different environments, deployed while the driver operates, gets its secrets at the first attempt, from two new mounts",
    deployed.is_ok()
      && started.is_some()
      && failed == 0
      && web_read
      && web.contains("TOKEN=tok1")
      && web.contains("REGION=eu")
      && started_for("swarm:dir:base,shop") == 1
      && started_for("swarm:env:base,shop") == 1,
    || {
      format!(
        "{deployed:?}\n{}\n{}\nstarted: {:?}\n{}",
        service_ps(&swarm, WEB),
        read_by(&swarm.worker, WEB),
        started_since(&swarm, ""),
        log_tail(&swarm, 30)
      )
    },
  );
  let unchanged = |swarm: &Swarm| {
    let now = swarm.service(PERIPHERY).unwrap_or_default();
    healthy(swarm, &first)
      && task_container(&swarm.manager, PERIPHERY).as_ref()
        == Some(&driver_container)
      && swarm.manager.started_at(&driver_container) == driver_started
      && !driver["Spec"].is_null()
      && now["Spec"] == driver["Spec"]
      && now["Version"] == driver["Version"]
  };
  checks.check(
    "the driver did not change for the new stack: the same task in the same container, and the same service in the swarm",
    unchanged(&swarm),
    || {
      format!(
        "{}\nversion {} (was {})\n{}",
        service_ps(&swarm, PERIPHERY),
        swarm.service(PERIPHERY).unwrap_or_default()["Version"],
        driver["Version"],
        log_tail(&swarm, 30)
      )
    },
  );

  // ==== a change for the second stack ====
  // The stack of the driver has no hook for the new stack: the
  // labels of the secrets ask for the restart.
  let before = swarm.running(WEB);
  let since = newest(&swarm);
  let clock = wait::Clock::start();
  update_secret(&core, &token, "tok2");
  let replaced = new_task(&swarm, WEB, &before, 60 * SECS);
  checks.note(format!(
    "the new task of the second stack ran {:.1}s after the change of TOKEN (or did not, in 60s)",
    clock.elapsed().as_secs_f32()
  ));
  let rolled = swarm.restarted(WEB, 1, &before, 60 * SECS);
  let runs = wait::until(20 * SECS, SECS / 4, || {
    let runs = restarts(&core);
    (runs.len() >= 3).then_some(runs)
  })
  .unwrap_or_else(|| restarts(&core));
  let web_read = reads(&swarm.worker, WEB, "read tok2 | eu | ");
  let web = read_by(&swarm.worker, WEB);
  // The label of the secret gives a wait of 6 seconds and 5 new runs
  // after an error. The label of the `.env` file gives no option,
  // and the restart has the largest value of each option. The wait
  // is the time between two lines in the log of the driver: the
  // change came, and the restart ran.
  let waited = logged_since(
    &swarm,
    &since,
    &format!("changed | 'service restart {WEB}' follows"),
  )
  .first()
  .and_then(|line| seconds(line))
  .zip(
    logged_since(
      &swarm,
      &since,
      &format!("Running 'service restart {WEB}'"),
    )
    .first()
    .and_then(|line| seconds(line)),
  )
  .map(|(changed, ran)| (ran - changed).rem_euclid(86400.0));
  checks.note(match waited {
    Some(waited) => format!(
      "the restart of the second stack ran {waited:.2}s after the change came to the driver, with debounce=6s in the label of one of its two secrets"
    ),
    None => String::from(
      "the log of the driver does not have the two lines of the restart of the second stack",
    ),
  });
  checks.check(
    "a change restarts the service of the second stack one time, for its secret and its `.env` file, with the wait and the number of runs that the label of the secret gives, and the driver did not change",
    replaced.is_some()
      && rolled.is_some()
      && web_read
      && web.contains("TOKEN=tok2")
      && web.contains("REGION=eu")
      && swarm.force_update(WEB) == 1
      && runs.len() == 3
      && runs[2]["error"].is_null()
      && runs[2]["max_attempts"] == 6
      && waited.is_some_and(|waited| {
        (TOKEN_DEBOUNCE..TOKEN_DEBOUNCE + 6.0).contains(&waited)
      })
      && runs[2]["action"] == format!("service restart {WEB}")
      && runs[2]["hook"].as_str().is_some_and(|hook| {
        hook.contains("secret shop_token")
          && hook.contains("secret shop_env")
          && !hook.contains("secret shop_region")
      })
      && unchanged(&swarm),
    || {
      format!(
        "ForceUpdate {}, runs {runs:#?}\n{}\n{}\n{}",
        swarm.force_update(WEB),
        service_ps(&swarm, WEB),
        read_by(&swarm.worker, WEB),
        log_tail(&swarm, 30)
      )
    },
  );

  // ==== sources that Cicada or the driver rejects ====
  let deployed = deploy(&swarm, "billing", BILLING)
    .and(deploy(&swarm, "wrong", WRONG));
  let rejected = [
    (
      "billing_key",
      BILLING_ENV,
      "Core refuses secret directory billing | ",
    ),
    (
      "billing_file",
      BILLING_FS,
      "Core lists no filesystem \"billing-config\" for this device | it is not there, or the device has no access to it",
    ),
    (
      "wrong_nowhere",
      WRONG_UNKNOWN,
      "Core refuses secret directory nowhere | ",
    ),
    (
      "wrong_local",
      WRONG_OPTION,
      "the label cicada.environment has the option 'local', which a secret cannot give | the files of the mount stay in Periphery: set target in the secrets entry of the service for the path of the file in the task",
    ),
  ];
  // The first line of a secret can tell that its mount has no
  // result: the test waits for the line with the cause.
  let causes = rejected.map(|(secret, service, text)| {
    wait::until(60 * SECS, SECS, || {
      refusal(&swarm, secret, service)
        .filter(|line| line.contains(text))
    })
    .or_else(|| refusal(&swarm, secret, service))
    .unwrap_or_default()
  });
  for line in &causes {
    checks.note(format!("rejected: {}", cause(line)));
  }
  checks.check(
    "the driver rejects the secret of an environment that the device cannot read, and its log gives the cause",
    deployed.is_ok() && causes[0].contains(rejected[0].2),
    || format!("{deployed:?}\n{}\n{}", causes[0], log_tail(&swarm, 30)),
  );
  checks.check(
    "the driver rejects the secret of a filesystem that Cicada does not list for the device, and its log gives the cause",
    causes[1].contains(rejected[1].2),
    || format!("{}\n{}", causes[1], log_tail(&swarm, 30)),
  );
  checks.check(
    "the driver rejects the secret of an environment that is not in Cicada, and its log gives the cause",
    causes[2].contains(rejected[2].2),
    || format!("{}\n{}", causes[2], log_tail(&swarm, 30)),
  );
  checks.check(
    "the driver rejects a secret with an option that gives the place of the files, and the message tells the option and where the service sets the path of the file",
    causes[3].contains(rejected[3].2),
    || format!("{}\n{}", causes[3], log_tail(&swarm, 30)),
  );
  // The driver reads the list of the secrets when the engine tells
  // a new secret. It gives a warning for a secret with labels that
  // it rejects at that time, and not only when a task asks.
  let warned = wait::until(90 * SECS, SECS, || {
    Some(logged_since(&swarm, "", LABEL_WARNING).len())
      .filter(|lines| *lines > 0)
  });
  let since_warning = wait::Clock::start();
  checks.check(
    "the driver gives a warning for the secret with the incorrect label when it finds the secret in the swarm, with the cause",
    warned == Some(1),
    || format!("{warned:?}\n{}", log_tail(&swarm, 30)),
  );
  let refused_services =
    [BILLING_ENV, BILLING_FS, WRONG_UNKNOWN, WRONG_OPTION];
  let not_started = wait::until(60 * SECS, SECS, || {
    refused_services
      .iter()
      .all(|service| without_secret(&swarm, service) > 0)
      .then_some(())
  });
  checks.note(format!(
    "a task of a rejected secret: {}",
    service_ps(&swarm, BILLING_ENV)
      .lines()
      .find(|line| line.contains(NO_SECRET))
      .unwrap_or_default()
  ));
  checks.check(
    "the tasks of the rejected secrets do not start, and the driver task stays healthy, with the ready marker and no refused marker",
    not_started.is_some()
      && refused_services
        .iter()
        .all(|service| swarm.running(service).is_empty())
      && !started_since(&swarm, "").iter().any(|key| {
        key.starts_with("swarm:filesystem:billing-config")
          || key.contains("local")
      })
      && unchanged(&swarm)
      && markers(&swarm) == (true, false),
    || {
      format!(
        "markers (ready, refused): {:?}\nstarted: {:?}\n{}\n{}",
        markers(&swarm),
        started_since(&swarm, ""),
        refused_services
          .map(|service| service_ps(&swarm, service))
          .join("\n"),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  // A task of a different service that starts at this time: the
  // values of its secrets are the values of this time.
  let before = swarm.running(PLAIN);
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", PLAIN])
    .unwrap();
  let again = swarm.restarted(PLAIN, 1, &before, 90 * SECS);
  let plain_read = reads(&swarm.worker, PLAIN, "read pw2 | ");
  let plain = read_by(&swarm.worker, PLAIN);
  checks.check(
    "the other secrets stay available: a new task of a different service gets its secrets, with their new values",
    again.is_some()
      && plain_read
      && plain.contains("DB_PASSWORD=pw2")
      && plain.contains("API_KEY=key2"),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, PLAIN),
        read_by(&swarm.worker, PLAIN)
      )
    },
  );

  // ==== the device gets access ====
  let clock = wait::Clock::start();
  grant(&core, "billing", &[&billing], &[&billing_config]);
  let mut ran = [None, None];
  wait::until(120 * SECS, SECS / 4, || {
    for (at, service) in ran.iter_mut().zip([BILLING_ENV, BILLING_FS])
    {
      if at.is_none() && swarm.running(service).len() == 1 {
        *at = Some(clock.elapsed());
      }
    }
    ran.iter().all(Option::is_some).then_some(())
  });
  let after = |ran: Option<Duration>| match ran {
    Some(ran) => format!("ran {:.1}s", ran.as_secs_f32()),
    None => String::from("did not run in 120s"),
  };
  checks.note(format!(
    "the task of the environment secret {} after the device got access, the task of the filesystem secret {}",
    after(ran[0]),
    after(ran[1])
  ));
  checks.check(
    "after the device gets access to the environment, the task gets its secret with no restart of the driver",
    ran[0].is_some()
      && reads(&swarm.worker, BILLING_ENV, "read bill1")
      && unchanged(&swarm),
    || {
      format!(
        "{}\n{}\n{}\n{}",
        service_ps(&swarm, BILLING_ENV),
        read_by(&swarm.worker, BILLING_ENV),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 30)
      )
    },
  );
  checks.check(
    "after the device gets access to the filesystem, the task gets its file with no restart of the driver, from a mount of the one folder of the spec",
    ran[1].is_some()
      && reads(&swarm.worker, BILLING_FS, "read plan: gold")
      && in_driver(
        &swarm,
        &format!("cat {DECLARED}/*/mount/billing.yaml"),
      ) == "plan: gold"
      && in_driver(
        &swarm,
        &format!("cat {DECLARED}/*/mount/other.yaml 2>/dev/null; true"),
      )
      .is_empty()
      && unchanged(&swarm),
    || {
      format!(
        "{}\n{}\n{}\n{}",
        service_ps(&swarm, BILLING_FS),
        read_by(&swarm.worker, BILLING_FS),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 30)
      )
    },
  );
  checks.check(
    "the two secrets that the driver cannot give stay rejected",
    swarm.running(WRONG_UNKNOWN).is_empty()
      && swarm.running(WRONG_OPTION).is_empty(),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, WRONG_UNKNOWN),
        service_ps(&swarm, WRONG_OPTION)
      )
    },
  );
  // The driver reads the list of the secrets at intervals of 60
  // seconds: one more read of the list came after the warning.
  if let Some(rest) = (65 * SECS).checked_sub(since_warning.elapsed())
  {
    std::thread::sleep(rest);
  }
  let warnings = logged_since(&swarm, "", LABEL_WARNING).len();
  checks.check(
    "the warning for the secret with the incorrect label came one time, also after the driver read the list of the secrets again",
    warnings == 1,
    || format!("{warnings} warning(s)\n{}", log_tail(&swarm, 30)),
  );
  // From here, no task asks for a secret until the next change: the
  // services that stay have their tasks.
  swarm.manager.docker(&["stack", "rm", "wrong"]).unwrap();
  let removed = wait::until(60 * SECS, SECS / 2, || {
    (swarm.service(WRONG_UNKNOWN).is_err()
      && swarm.service(WRONG_OPTION).is_err())
    .then_some(())
  });
  checks.check(
    "until this time Swarm made one driver task, which did not start again",
    removed.is_some()
      && driver_tasks(&swarm).len() == 1
      && unchanged(&swarm),
    || {
      format!(
        "{:?}\n{}",
        driver_tasks(&swarm),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );

  // ==== a secret that no task asked for ====
  let waited = wait::Clock::start();
  let listed = wait::until(
    LISTED_IN.saturating_sub(idle.elapsed()),
    SECS / 2,
    || {
      started_since(&swarm, "")
        .iter()
        .any(|key| key == IDLE)
        .then_some(())
    },
  );
  let waited = waited.elapsed();
  // The time from the start of the driver task to the mount, by the
  // times of the two lines in the log of the driver.
  let after_start =
    logged_since(&swarm, "", "[SWARM] Secret driver ")
      .first()
      .and_then(|line| seconds(line))
      .zip(
        logged_since(&swarm, "", &format!(" | {IDLE}"))
          .first()
          .and_then(|line| seconds(line)),
      )
      .map(|(start, mount)| (mount - start).rem_euclid(86400.0));
  checks.note(match after_start {
    Some(after_start) => format!(
      "the mount of the secret that no task asked for started {after_start:.1}s after the start of the driver task, and the test waited {:.1}s for it at this point",
      waited.as_secs_f32()
    ),
    None => format!(
      "the mount of the secret that no task asked for did not start in {}s",
      LISTED_IN.as_secs()
    ),
  });
  let logs = service_logs(&swarm, PERIPHERY);
  checks.check(
    "the driver finds a secret that no task asked for in the list of the secrets of the swarm, and starts its mount with the option of its spec",
    listed.is_some()
      && logs.lines().any(|line| {
        line.contains("[ENV] Mounting environment file app/prod to")
          && line.contains("sync=120s")
      })
      && !logs.contains("[SWARM] Secret idle "),
    || {
      format!(
        "started: {:?}, {:.1}s after the secret was made\n{}",
        started_since(&swarm, ""),
        idle.elapsed().as_secs_f32(),
        log_tail(&swarm, 30)
      )
    },
  );

  // ==== a new driver task ====
  // The new task has no mount when it starts. It reads the secrets
  // of the swarm from the container engine, and starts their mounts.
  let app_task = swarm.running(APP);
  let before_kill = newest(&swarm);
  let clock = wait::Clock::start();
  swarm.manager.docker(&["kill", &driver_container]).unwrap();
  let second = swarm
    .restarted(PERIPHERY, 1, &first, 120 * SECS)
    .unwrap_or_default();
  let healthy_after = clock.elapsed();
  let declared = [
    "swarm:dir:app/prod",
    "swarm:dir:base,shop",
    "swarm:dir:billing",
    "swarm:env:app/prod",
    IDLE,
    "swarm:env:base,shop",
    "swarm:filesystem:app-config|env=app/prod",
    "swarm:filesystem:billing-config|remote=plans",
  ];
  let mounts = wait::until(60 * SECS, SECS / 4, || {
    (started_since(&swarm, &before_kill) == declared).then_some(())
  });
  // The two mounts of `app` completed a sync: a change after this
  // time is not a part of their first sync.
  let synced = wait::until(60 * SECS, SECS / 4, || {
    (in_driver(
      &swarm,
      &format!("cat {DECLARED}/*/mount/DB_PASSWORD"),
    ) == "pw2"
      && in_driver(
        &swarm,
        &format!("cat {DECLARED}/*/mount/config.yaml"),
      ) == "db: postgres://app:pw2@db/app")
      .then_some(())
  });
  checks.note(format!(
    "the next driver task was healthy {:.1}s after the kill of the task before (or was not, in 120s), and the mounts of the application had their files {:.1}s after the kill (or did not, in 60s more)",
    healthy_after.as_secs_f32(),
    clock.elapsed().as_secs_f32()
  ));
  // The secrets that tasks asked for after the kill. A request for
  // a secret of the stack that the test removed can come a short
  // time after the stack is gone.
  let asked = logged_since(&swarm, &before_kill, " to task ")
    .into_iter()
    .filter(|line| !line.contains("Secret wrong_"))
    .collect::<Vec<_>>();
  checks.check(
    "the driver task that Swarm starts after the kill is healthy, and starts the mounts of the secrets of the swarm before a task asks for a secret",
    !before_kill.is_empty()
      && healthy(&swarm, &second)
      && second != first
      && mounts.is_some()
      && synced.is_some()
      && asked.is_empty(),
    || {
      format!(
        "started since {before_kill}: {:?}\nasked: {asked:#?}\n{}\n{}",
        started_since(&swarm, &before_kill),
        service_ps(&swarm, PERIPHERY),
        log_tail(&swarm, 40)
      )
    },
  );
  let clock = wait::Clock::start();
  update_secret(&core, &db_password, "pw3");
  let replaced = new_task(&swarm, APP, &app_task, 90 * SECS);
  checks.note(format!(
    "with the new driver task, the new task of the application ran {:.1}s after the change of DB_PASSWORD (or did not, in 90s)",
    clock.elapsed().as_secs_f32()
  ));
  let rolled = swarm.restarted(APP, 1, &app_task, 60 * SECS);
  checks.check(
    "a change after that restarts the service, and the new task gets the new value from the new driver task",
    replaced.is_some()
      && rolled.is_some()
      && reads(&swarm.worker, APP, "read pw3 | db: postgres://app:pw3@db/app")
      && !logged_since(
        &swarm,
        &before_kill,
        "[SWARM] Secret apps_db_password given to task apps_app.1.",
      )
      .is_empty()
      && healthy(&swarm, &second),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP),
        log_tail(&swarm, 40)
      )
    },
  );

  // ==== a .env file with only the secrets that keys= names ====
  // The spec of the secret of the stack names one secret of the
  // environment (`keys=PICKED`), and the secret has the label for a
  // restart.
  let picked = secret(&core, &prod, "PICKED", "p1");
  let before_picks = newest(&swarm);
  let deployed = deploy(&swarm, "picks", PICKS);
  let started = wait::until(120 * SECS, SECS / 4, || {
    (swarm.running(PICKER).len() == 1).then_some(())
  });
  let first_read = reads(&swarm.worker, PICKER, "read PICKED=p1");
  let own_mount = started_since(&swarm, &before_picks);
  checks.check(
    "the spec of a secret names one secret of its environment with keys=: the task gets a .env file with only that secret, from a mount of its own",
    deployed.is_ok()
      && started.is_some()
      && first_read
      && read_by(&swarm.worker, PICKER).trim() == "read PICKED=p1"
      && own_mount == ["swarm:env:app/prod|keys=PICKED"],
    || {
      format!(
        "{deployed:?}\n{:?}\nstarted: {own_mount:?}\n{}\n{}",
        read_by(&swarm.worker, PICKER),
        service_ps(&swarm, PICKER),
        log_tail(&swarm, 30)
      )
    },
  );
  // `DB_PASSWORD` is a secret that keys= does not name. Its change
  // restarts the service with that secret. The service with the
  // .env file of keys= keeps its task.
  let (app_task, picker_task) =
    (swarm.running(APP), swarm.running(PICKER));
  update_secret(&core, &db_password, "pw4");
  let app_rolled = swarm.restarted(APP, 1, &app_task, 90 * SECS);
  let app_read = reads(
    &swarm.worker,
    APP,
    "read pw4 | db: postgres://app:pw4@db/app",
  );
  // A restart of the second service has the time to come.
  std::thread::sleep(5 * SECS);
  checks.check(
    "a change of a secret that keys= does not name restarts the service with that secret. The service with the .env file of keys= keeps its task, and the driver sends no restart for it",
    app_rolled.is_some()
      && app_read
      && picker_task.len() == 1
      && swarm.running(PICKER) == picker_task
      && swarm.force_update(PICKER) == 0,
    || {
      format!(
        "ForceUpdate {}\n{}\n{}\n{}",
        swarm.force_update(PICKER),
        service_ps(&swarm, PICKER),
        service_ps(&swarm, APP),
        log_tail(&swarm, 30)
      )
    },
  );
  // `PICKED` is the secret that keys= names. Its change restarts the
  // service of the .env file one time, and the new task gets the new
  // value. The service with a different secret keeps its task.
  let app_task = swarm.running(APP);
  update_secret(&core, &picked, "p2");
  let replaced = new_task(&swarm, PICKER, &picker_task, 90 * SECS);
  let rolled = swarm.restarted(PICKER, 1, &picker_task, 60 * SECS);
  let second_read = reads(&swarm.worker, PICKER, "read PICKED=p2");
  // A restart of the other service has the time to come.
  std::thread::sleep(5 * SECS);
  checks.check(
    "a change of the secret that keys= names restarts the service of the .env file one time, and the new task gets the new value. The service with a different secret keeps its task",
    replaced.is_some()
      && rolled.is_some()
      && second_read
      && swarm.force_update(PICKER) == 1
      && app_task.len() == 1
      && swarm.running(APP) == app_task,
    || {
      format!(
        "ForceUpdate {}\n{:?}\n{}\n{}\n{}",
        swarm.force_update(PICKER),
        read_by(&swarm.worker, PICKER),
        service_ps(&swarm, PICKER),
        service_ps(&swarm, APP),
        log_tail(&swarm, 30)
      )
    },
  );

  // ==== a deploy that changes the labels of a secret ====
  // The deploy changes the labels of the secret in place: Swarm keeps
  // the secret and the service, and replaces no task. The new labels
  // name one more secret of the environment, and the secret has the
  // label for a restart. The driver restarts the service one time,
  // after the mount of the new source completed its first sync, and
  // the new task gets the value of the new source.
  let picker_task = swarm.running(PICKER);
  let before_labels = newest(&swarm);
  let redeployed = deploy(
    &swarm,
    "picks",
    &PICKS.replace("keys=PICKED", "keys=PICKED,API_KEY"),
  );
  let replaced = new_task(&swarm, PICKER, &picker_task, 120 * SECS);
  let rolled = swarm.restarted(PICKER, 1, &picker_task, 60 * SECS);
  let third_read = reads(&swarm.worker, PICKER, "API_KEY=key2")
    && read_by(&swarm.worker, PICKER).contains("PICKED=p2");
  let new_mount = started_since(&swarm, &before_labels);
  let follows = logged_since(
    &swarm,
    &before_labels,
    &format!(
      "labels of secret picks_picked_env changed | 'service restart {PICKER}' follows"
    ),
  );
  checks.check(
    "a deploy that changes the labels of a secret with the restart label restarts its service one time, after the first sync of the new source, and the new task gets the value of the new source",
    redeployed.is_ok()
      && replaced.is_some()
      && rolled.is_some()
      && third_read
      && swarm.force_update(PICKER) == 2
      && new_mount == ["swarm:env:app/prod|keys=API_KEY,PICKED"]
      && follows.len() == 1,
    || {
      format!(
        "{redeployed:?}\nForceUpdate {}\nstarted: {new_mount:?}\n{:?}\n{}\n{}",
        swarm.force_update(PICKER),
        read_by(&swarm.worker, PICKER),
        service_ps(&swarm, PICKER),
        log_tail(&swarm, 30)
      )
    },
  );

  // ==== all the restarts of the test ====
  let runs = wait::until(20 * SECS, SECS / 4, || {
    let runs = restarts(&core);
    (runs.len() >= 7).then_some(runs)
  })
  .unwrap_or_else(|| restarts(&core));
  let counters =
    [APP, API, PLAIN, WEB, BILLING_ENV, BILLING_FS, PICKER]
      .map(|service| swarm.force_update(service));
  checks.check(
    "the driver restarted a service one time for each of the six changes and for the new labels, and no other time: the forced update of the test is the one other restart",
    runs
      .iter()
      .map(|run| run["action"].as_str().unwrap_or_default())
      .collect::<Vec<_>>()
      == [
        format!("service restart {APP}"),
        format!("service restart {API}"),
        format!("service restart {WEB}"),
        format!("service restart {APP}"),
        format!("service restart {APP}"),
        format!("service restart {PICKER}"),
        format!("service restart {PICKER}"),
      ]
      && runs[6]["hook"] == "restart for labels of secret picks_picked_env"
      && runs.iter().all(|run| run["error"].is_null())
      && counters == [3, 1, 1, 1, 0, 0, 2],
    || format!("ForceUpdate {counters:?}, runs {runs:#?}"),
  );
  let errors = logged_since(&swarm, "", " ERROR ");
  checks.check(
    "no error lines in the log of the driver tasks",
    errors.is_empty(),
    || errors.join("\n"),
  );
  // The log of the driver tasks goes with the swarm: a copy stays
  // with the log of Cicada.
  let _ = std::fs::write(
    core.scratch.join("periphery.log"),
    logged_since(&swarm, "", "").join("\n"),
  );
  checks.note(format!(
    "the test took {:.1}s to this point",
    total.elapsed().as_secs_f32()
  ));

  drop(swarm);
  drop(core);
  checks.finish();
}
