//! The secret driver with mounts that Cicada rejects, on the swarm.
//!
//! One Periphery is the secret driver of many services. The test
//! makes sure that a mount that Cicada rejects stops only the
//! secrets of that mount:
//!
//! * The driver task is healthy when Cicada rejects some of its
//!   mounts, and Swarm does not replace the task. A service that
//!   uses the other mounts gets its secrets the first time that its
//!   task starts.
//! * A task that uses a secret of a rejected mount does not start,
//!   and the log of Periphery gives the cause.
//! * After the device gets access, an environment mount gives its
//!   secrets without a restart of the driver. For a filesystem, a
//!   restart of the driver task is necessary, because Periphery
//!   looks for a filesystem only when it starts.
//! * When Cicada removes the access to a mount while the driver
//!   operates, the next driver task is healthy too.
//! * The driver task is healthy when the first sync of a mount
//!   stops with a different error. The driver gives the error, and
//!   the mount gets its files when Cicada can give them again.
//! * When Cicada rejects all the mounts, the driver task is not
//!   healthy and Swarm replaces it. This is the same as for a
//!   Periphery that is not a driver.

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

/// The stack of an application that uses the mounts that the
/// device has access to. The task is on `node2`, the worker, and
/// writes the contents of its secrets when it starts.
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
      cicada.file: app/prod/DB_PASSWORD
  app_config:
    driver: cicada
    labels:
      cicada.file: app-config/config.yaml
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

/// Counts the lines in the log of the driver that tell that Cicada
/// rejects the mount with this text in its name.
fn rejections(swarm: &Swarm, mount: &str) -> usize {
  service_logs(swarm, PERIPHERY)
    .lines()
    .filter(|line| {
      line.contains(mount)
        && line
          .contains("Core no longer serves what the mount delivers")
    })
    .count()
}

/// Waits until the log of the driver has more lines than `before`
/// for each of the mounts ([rejections]).
fn rejected_since(
  swarm: &Swarm,
  mounts: [&str; 2],
  before: [usize; 2],
) -> bool {
  wait::until(120 * SECS, SECS, || {
    (rejections(swarm, mounts[0]) > before[0]
      && rejections(swarm, mounts[1]) > before[1])
      .then_some(())
  })
  .is_some()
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

/// Counts the lines in the log of the driver that contain `text`.
fn lines_with(swarm: &Swarm, text: &str) -> usize {
  service_logs(swarm, PERIPHERY)
    .lines()
    .filter(|line| line.contains(text))
    .count()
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

/// Tells if the log of the driver has a line with `text` that is
/// newer than the time `since` ([newest]). The manager keeps the
/// log of only some of the tasks that stopped. As a result, the
/// number of lines with a text can decrease.
fn logged_since(swarm: &Swarm, since: &str, text: &str) -> bool {
  service_logs(swarm, PERIPHERY).lines().any(|line| {
    line.contains(text)
      && line
        .split_whitespace()
        .next()
        .is_some_and(|time| time > since)
  })
}

/// Gets the text that the task of a service on `node` wrote when it
/// started.
fn read_by(node: &Node, service: &str) -> String {
  task_container(node, service)
    .map(|container| node.logs(&container))
    .unwrap_or_default()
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
fn a_rejected_mount_stops_only_its_own_secrets() {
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

  // ==== the driver, with two mounts that Cicada rejects ====
  // The group of the device has a grant for `app/prod` and
  // `app-config`. It has no grant for `billing` and
  // `billing-config`.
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
      CICADA_ENVIRONMENTS: "app/prod|kind=dir; billing|kind=dir; metrics|kind=dir"
      CICADA_FILESYSTEMS: "app-config|env=app/prod; billing-config"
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
  let seen = watch(&swarm, WATCH, &BTreeSet::new());
  checks.note(format!(
    "the manager had {} driver task(s) by the end of the {}s after the driver stack settled (or did not, in 60s)",
    seen.len(),
    WATCH.as_secs()
  ));
  checks.check(
    "with an environment and a filesystem that Cicada rejects, the driver task is healthy with no refused marker, and Swarm does not replace it",
    healthy(&swarm, &first)
      && seen.len() == 1
      && markers(&swarm) == (true, false),
    || {
      format!(
        "{} driver task(s)\n{}\n{}",
        seen.len(),
        service_ps(&swarm, PERIPHERY),
        service_logs(&swarm, PERIPHERY)
          .lines()
          .rev()
          .take(25)
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );
  let logs = service_logs(&swarm, PERIPHERY);
  checks.check(
    "the log of the driver tells which mounts it is ready without",
    logs.lines().any(|line| {
      line.contains("ready without 2 mount(s) that Core refuses")
        && line.contains("secret directory billing")
        && line.contains("billing-config")
    }),
    || logs.clone(),
  );

  // ==== an application on the mounts with a grant ====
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
    "the application on the other mounts starts at its first attempt, and reads its two secrets",
    deployed.is_some()
      && started.is_some()
      && failed == 0
      && read_by(&swarm.worker, APP).contains(APP_READ),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP)
      )
    },
  );

  // ==== the secrets of the rejected mounts ====
  for (name, file) in [
    ("billing-key", "billing/API_KEY"),
    ("billing-file", "billing-config/billing.yaml"),
  ] {
    let created = wait::until(60 * SECS, 2 * SECS, || {
      swarm
        .manager
        .docker(&[
          "secret",
          "create",
          "--driver",
          DRIVER,
          "-l",
          &format!("cicada.file={file}"),
          name,
        ])
        .ok()
    });
    assert!(created.is_some(), "the secret {name} was not made");
  }
  for (service, secret) in [
    ("billing-env", "billing-key"),
    ("billing-fs", "billing-file"),
  ] {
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
  // The newest line: the log of a service has the lines of one task
  // after the lines of another, not in the order of their times,
  // and each line starts with its time.
  let refusal = |secret: &str, service: &str| {
    let wanted =
      format!("Secret {secret} refused to task {service}.1.");
    service_logs(&swarm, PERIPHERY)
      .lines()
      .filter(|line| line.contains(&wanted))
      .max()
      .map(String::from)
  };
  let refused = wait::until(60 * SECS, SECS, || {
    refusal("billing-key", "billing-env")
      .zip(refusal("billing-file", "billing-fs"))
  });
  let (key_refused, file_refused) = refused.unwrap_or_default();
  checks.check(
    "the driver refuses the secret of the rejected environment, and its log gives the cause",
    key_refused.contains(
      "Core refuses secret directory billing, and \"/run/cicada/billing/API_KEY\" is in it",
    ),
    || format!("{key_refused}\n{}", service_logs(&swarm, PERIPHERY)),
  );
  checks.check(
    "the driver refuses the secret of the filesystem that Cicada does not list, and its log gives the cause",
    file_refused.contains(
      "no mount of this Periphery writes \"/run/cicada/billing-config/billing.yaml\"",
    ) && file_refused.contains(
      "Core did not list the filesystem of the mount spec 'billing-config' when this Periphery started",
    ) && file_refused.contains("needs a restart of Periphery"),
    || format!("{file_refused}\n{}", service_logs(&swarm, PERIPHERY)),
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

  // ==== the grant comes later ====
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
    "the task of the environment secret ran {:.1}s after the grant",
    clock.elapsed().as_secs_f32()
  ));
  checks.check(
    "after the grant, the environment mount gives its secret without a restart of the driver",
    environment_task.is_some()
      && read_by(&swarm.worker, "billing-env").contains("read key1")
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
  // The filesystem has its grant too, but Periphery looked for it
  // when it started.
  let refusals_before = service_logs(&swarm, PERIPHERY)
    .matches("Secret billing-file refused to task billing-fs.1.")
    .count();
  let still_refused = wait::until(60 * SECS, SECS, || {
    (service_logs(&swarm, PERIPHERY)
      .matches("Secret billing-file refused to task billing-fs.1.")
      .count()
      > refusals_before)
      .then_some(())
  });
  checks.check(
    "the filesystem that got its grant later stays refused until the driver task starts again",
    still_refused.is_some()
      && swarm.running("billing-fs").is_empty()
      && refusal("billing-file", "billing-fs")
        .is_some_and(|line| line.contains("needs a restart of Periphery")),
    || {
      format!(
        "{}\n{:?}",
        service_ps(&swarm, "billing-fs"),
        refusal("billing-file", "billing-fs")
      )
    },
  );
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", PERIPHERY])
    .unwrap();
  let second = swarm
    .restarted(PERIPHERY, 1, &first, 120 * SECS)
    .unwrap_or_default();
  let filesystem_task = swarm.settled("billing-fs", 1, 120 * SECS);
  checks.check(
    "the next driver task has the filesystem, and gives its secret",
    healthy(&swarm, &second)
      && filesystem_task.is_some()
      && read_by(&swarm.worker, "billing-fs")
        .contains("read plan: gold"),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, PERIPHERY),
        service_ps(&swarm, "billing-fs"),
        read_by(&swarm.worker, "billing-fs")
      )
    },
  );

  // ==== a grant goes away while the driver operates ====
  let mounts =
    ["Secret directory billing", "Filesystem billing-config"];
  let before = mounts.map(|mount| rejections(&swarm, mount));
  enable(&core, &billing_policy, false);
  let revoked = rejected_since(&swarm, mounts, before);
  checks.check(
    "when the grant goes away, the driver clears the two mounts and its task stays healthy, with the ready marker and no refused marker",
    revoked && stays_ready(&swarm, &second),
    || {
      format!(
        "markers (ready, refused): {:?}\n{}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        service_logs(&swarm, PERIPHERY)
          .lines()
          .rev()
          .take(25)
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );
  // A task that starts at this time gets no secret of a mount that
  // lost its grant after a sync.
  let refusals = |secret: &str| {
    lines_with(&swarm, &format!("Secret {secret} refused to task"))
  };
  let before = [refusals("billing-key"), refusals("billing-file")];
  for service in ["billing-env", "billing-fs"] {
    swarm
      .manager
      .docker(&["service", "update", "-q", "-d", "--force", service])
      .unwrap();
  }
  let refused_again = wait::until(60 * SECS, SECS, || {
    (refusals("billing-key") > before[0]
      && refusals("billing-file") > before[1])
      .then_some(())
  });
  let (key_refused, file_refused) = (
    refusal("billing-key", "billing-env").unwrap_or_default(),
    refusal("billing-file", "billing-fs").unwrap_or_default(),
  );
  checks.check(
    "the driver refuses the secrets of the two mounts that lost their grant, and its log gives the cause",
    refused_again.is_some()
      && key_refused.contains(
        "Core refuses secret directory billing, and \"/run/cicada/billing/API_KEY\" is in it",
      )
      && file_refused.contains(
        "Core refuses filesystem billing-config, and \"/run/cicada/billing-config/billing.yaml\" is in it",
      ),
    || format!("{key_refused}\n{file_refused}"),
  );
  let known = driver_tasks(&swarm);
  let third = replace_killed(&swarm, &second).unwrap_or_default();
  let seen = watch(&swarm, WATCH, &known);
  checks.note(format!(
    "Swarm started {} driver task(s) by the end of the {}s after the killed one was replaced (or was not, in 120s)",
    seen.len(),
    WATCH.as_secs()
  ));
  checks.check(
    "the driver task that starts after the grant went away is healthy, and Swarm does not replace it",
    healthy(&swarm, &third) && seen.len() == 1,
    || {
      format!(
        "{} new task(s)\n{}\n{}",
        seen.len(),
        service_ps(&swarm, PERIPHERY),
        service_logs(&swarm, PERIPHERY)
          .lines()
          .rev()
          .take(25)
          .collect::<Vec<_>>()
          .join("\n")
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
    "a new task of the application on the other mounts gets its secrets from that driver task",
    app_again.is_some()
      && read_by(&swarm.worker, APP).contains(APP_READ),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP)
      )
    },
  );

  // ==== the first sync of a mount fails ====
  // After its restart, Cicada cannot read the environment
  // `metrics`. It answers an error for this mount, and does not
  // reject it.
  core.restart().unwrap();
  let reconnected = wait::until(60 * SECS, SECS, || {
    core
      .device_named(DEVICE)
      .filter(|device| device["connected"] == true)
  });
  checks.check(
    "after a restart of Cicada, the driver task stays healthy, with the ready marker and no refused marker",
    reconnected.is_some() && stays_ready(&swarm, &third),
    || {
      format!(
        "markers (ready, refused): {:?}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  let known = driver_tasks(&swarm);
  let clock = wait::Clock::start();
  let fourth = replace_killed(&swarm, &third).unwrap_or_default();
  checks.note(format!(
    "the driver task that starts while Cicada cannot read one environment was healthy {:.1}s after the kill of the task before (or was not, in 120s)",
    clock.elapsed().as_secs_f32()
  ));
  let failed = wait::until(30 * SECS, SECS, || {
    (lines_with(&swarm, "Failed to mount secret directory metrics")
      > 0)
      .then_some(())
  });
  let new_tasks = driver_tasks(&swarm)
    .into_iter()
    .filter(|task| !known.contains(task))
    .count();
  let logs = service_logs(&swarm, PERIPHERY);
  checks.check(
    "with a mount whose first sync fails, the next driver task is healthy with the ready marker and no refused marker, and its log tells the mount",
    failed.is_some()
      && healthy(&swarm, &fourth)
      && markers(&swarm) == (true, false)
      && new_tasks == 1
      && logs.lines().any(|line| {
        line.contains("mount(s) whose first sync failed")
          && line.contains("secret directory metrics")
      }),
    || {
      format!(
        "{new_tasks} new task(s), markers (ready, refused): {:?}\n{}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY),
        logs.lines().rev().take(30).collect::<Vec<_>>().join("\n")
      )
    },
  );
  swarm
    .manager
    .docker(&[
      "secret",
      "create",
      "--driver",
      DRIVER,
      "-l",
      "cicada.file=metrics/TOKEN",
      "metrics-token",
    ])
    .unwrap();
  swarm
    .create_service(
      "metrics",
      &[
        "--constraint",
        "node.role==worker",
        "--secret",
        "metrics-token",
      ],
      &[
        "sh",
        "-c",
        "echo \"read $(cat /run/secrets/metrics-token)\"; sleep 3600",
      ],
    )
    .unwrap();
  let token_refused = wait::until(60 * SECS, SECS, || {
    refusal("metrics-token", "metrics")
  })
  .unwrap_or_default();
  checks.check(
    "the driver refuses the secret of the mount whose first sync failed, and its log gives the cause",
    token_refused.contains(
      "secret directory metrics did not complete its first sync, and \"/run/cicada/metrics/TOKEN\" is in it | Failed to mount secret directory metrics",
    ),
    || format!("{token_refused}\n{}", service_ps(&swarm, "metrics")),
  );
  let clock = wait::Clock::start();
  initialize(&core, &metrics_key, &metrics_material);
  let metrics_task = swarm.settled("metrics", 1, 180 * SECS);
  checks.note(format!(
    "the task of the secret ran {:.1}s after Cicada could read the environment again",
    clock.elapsed().as_secs_f32()
  ));
  checks.check(
    "when Cicada can read the environment again, the mount gets its files without a restart of the driver, and the task starts",
    metrics_task.is_some()
      && read_by(&swarm.worker, "metrics").contains("read token1")
      && healthy(&swarm, &fourth),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, "metrics"),
        read_by(&swarm.worker, "metrics"),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );

  // ==== Cicada rejects all the mounts ====
  let mounts = ["Secret directory app/prod", "Filesystem app-config"];
  let before = mounts.map(|mount| rejections(&swarm, mount));
  let metrics_before = rejections(&swarm, "Secret directory metrics");
  enable(&core, &granted, false);
  enable(&core, &metrics_policy, false);
  let all_revoked = rejected_since(&swarm, mounts, before)
    && wait::until(120 * SECS, SECS, || {
      (rejections(&swarm, "Secret directory metrics")
        > metrics_before)
        .then_some(())
    })
    .is_some();
  checks.check(
    "a driver task that was ready stays healthy when its last grant goes away, with the ready marker and no refused marker",
    all_revoked && stays_ready(&swarm, &fourth),
    || {
      format!(
        "markers (ready, refused): {:?}\n{}",
        markers(&swarm),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  let known = driver_tasks(&swarm);
  // What the log of a driver task has when Core rejects all its
  // mounts: the refused marker, and the cause of each mount.
  let causes = [
    "Wrote refused marker",
    "Secret directory app/prod: Core no longer serves what the mount delivers",
    "Secret directory billing: Core no longer serves what the mount delivers",
    "Secret directory metrics: Core no longer serves what the mount delivers",
    "No filesystem found matching app-config",
    "No filesystem found matching billing-config",
  ];
  let before_the_kill = newest(&swarm);
  if let Some(container) = task_container(&swarm.manager, PERIPHERY) {
    swarm.manager.docker(&["kill", &container]).unwrap();
  }
  let clock = wait::Clock::start();
  let mut replaced = BTreeSet::new();
  let mut ran = false;
  while clock.elapsed() < 70 * SECS {
    replaced.extend(
      driver_tasks(&swarm)
        .into_iter()
        .filter(|task| !known.contains(task)),
    );
    ran |= swarm
      .running(PERIPHERY)
      .iter()
      .any(|task| !known.contains(task));
    std::thread::sleep(SECS);
  }
  let logs = service_logs(&swarm, PERIPHERY);
  let missing = causes
    .iter()
    .filter(|cause| !logged_since(&swarm, &before_the_kill, cause))
    .collect::<Vec<_>>();
  checks.note(format!(
    "with all the mounts rejected, Swarm started {} driver task(s) in 70s",
    replaced.len()
  ));
  checks.check(
    "when Cicada rejects all the mounts, the driver task is not healthy: Swarm replaces it, and the log gives the refused marker and the cause of each mount",
    replaced.len() >= 2
      && !ran
      && !before_the_kill.is_empty()
      && missing.is_empty(),
    || {
      format!(
        "{} task(s), one ran: {ran}, not in the log since {before_the_kill}: {missing:?}\n{}\n{}",
        replaced.len(),
        service_ps(&swarm, PERIPHERY),
        logs.lines().rev().take(40).collect::<Vec<_>>().join("\n")
      )
    },
  );
  // The grant comes back while no driver task operates. A task
  // that reads the list of the filesystems before the grant, and
  // its environment after it, is ready without the filesystem
  // until it starts again.
  let between_tasks = wait::until(60 * SECS, SECS / 4, || {
    swarm
      .manager
      .task_containers(PERIPHERY)
      .is_empty()
      .then_some(())
  });
  enable(&core, &granted, true);
  let recovered = swarm.settled(PERIPHERY, 1, 120 * SECS);
  let before = swarm.running(APP);
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let app_again = swarm.restarted(APP, 1, &before, 120 * SECS);
  checks.check(
    "with one grant back, the next driver task is healthy and gives the application its secrets",
    between_tasks.is_some()
      && recovered.as_ref().is_some_and(|task| healthy(&swarm, task))
      && app_again.is_some()
      && read_by(&swarm.worker, APP).contains(APP_READ),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, PERIPHERY),
        service_ps(&swarm, APP),
        read_by(&swarm.worker, APP)
      )
    },
  );

  drop(swarm);
  drop(core);
  checks.finish();
}
