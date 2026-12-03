//! The stack file `compose/periphery.stack.yaml` on the swarm, with
//! the Periphery image of this tree: Periphery is the secret driver
//! of the swarm, and the stack of an application uses it.
//!
//! The test makes sure of these properties:
//!
//! * Swarm makes a secret only if its driver operates. As a result,
//!   the stack of the driver is necessary before the stack of an
//!   application.
//! * Periphery operates only on the manager node. The task of the
//!   application is on the worker node, and gets its secrets there.
//! * The worker node has no Periphery, no device, and no volume
//!   with the configuration.
//! * The stack of the driver has no mount. Each secret of the
//!   application gives its source in its labels.
//! * A change in Cicada restarts the application one time, because
//!   its secrets have the label `cicada.restart`. The new task gets
//!   the new contents.
//! * When the test deploys the same stack files again, no task
//!   restarts.
//! * A secret that Periphery rejects does not start its task, and
//!   the log of Periphery gives the cause. A secret with only the
//!   path of a file is such a secret: no mount in the configuration
//!   of Periphery gives a secret.
//! * While Periphery is not there, an update of the application
//!   keeps the previous task (`order: start-first`).
//! * On a manager with the availability `drain`, a Periphery that
//!   is a container of the node is the driver. A mount in the
//!   configuration of that Periphery gives no secret.
//! * One more manager node gets a Periphery task and is a different
//!   device. The Periphery of the leader gives the secrets, and a
//!   change restarts the application one time for the two managers.

use std::time::Duration;

use cicada_e2e::{
  core::{Core, CoreOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::json;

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
/// The driver name in the stack file.
const DRIVER: &str = "cicada";
const SOCKET: &str = "/run/docker/plugins/cicada.sock";
/// The device of the manager node.
const DEVICE: &str = "swarm-node1";
/// The stack of the application, and its service.
const APP_STACK_NAME: &str = "apps";
const APP: &str = "apps_app";

/// The stack of an application as the docs page shows it: each
/// secret has the driver and the labels of its source. The task is
/// on `node2`, the worker, and writes the contents of its secrets
/// when it starts.
const APP_STACK: &str = r#"
services:
  app:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /run/secrets/db_password) | $$(cat /run/secrets/config.yaml)\"; stat -c 'mode %a %n' /run/secrets/db_password; grep ' /run/secrets/db_password ' /proc/mounts; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    secrets:
      - source: db_password
        target: db_password
      - source: app_config
        target: config.yaml
    deploy:
      placement:
        constraints: [node.hostname == node2]
      update_config:
        order: start-first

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
"#;

/// The directory of the mounts of the secrets in a Periphery task:
/// each driver name has a directory of its own.
const DECLARED: &str = "/run/cicada/.cicada-declared/cicada";

/// Gets the text that the task of the application on `node` wrote
/// when it started: the contents of its secrets.
fn app_read(node: &Node) -> String {
  task_container(node, APP)
    .map(|container| node.logs(&container))
    .unwrap_or_default()
}

/// Tells if the task of the application on `node` wrote each of
/// `texts` when it started. The engine has the lines a short time
/// after the task starts, and the function waits for them.
fn app_wrote(node: &Node, texts: &[&str]) -> bool {
  wait::until(10 * SECS, SECS / 4, || {
    let read = app_read(node);
    texts.iter().all(|text| read.contains(text)).then_some(())
  })
  .is_some()
}

#[test]
#[ignore]
fn periphery_is_the_secret_driver_of_a_stack() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("swarm_secrets", 9384);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let address = core.container_address.clone().unwrap();
  let swarm = Swarm::up().unwrap();
  let image = build_periphery_image(&core.scratch).unwrap();
  // Periphery runs on the manager alone: the worker never gets its
  // image.
  swarm.manager.load_image(&image).unwrap();
  let (db_password, onboarding_key) = fixtures(&core);
  let worker_id = swarm
    .worker
    .get("/info")
    .ok()
    .and_then(|info| {
      info["Swarm"]["NodeID"].as_str().map(String::from)
    })
    .unwrap_or_default();
  checks.note(format!(
    "periphery image {image} loaded into the manager, Core at {address}, worker {worker_id}"
  ));

  checks.check(
    "the engine of a manager has its plugin directory without any set-up",
    swarm
      .manager
      .container
      .exec(&["test", "-d", "/run/docker/plugins"])
      .is_ok(),
    || {
      swarm
        .manager
        .container
        .exec(&["ls", "-la", "/run/docker"])
        .unwrap_or_default()
    },
  );

  // ==== the application's stack needs its driver first ====
  swarm
    .manager
    .write_file("/app.stack.yaml", APP_STACK)
    .unwrap();
  let deploy_app = || {
    swarm.manager.docker(&[
      "stack",
      "deploy",
      "-d",
      "-c",
      "/app.stack.yaml",
      APP_STACK_NAME,
    ])
  };
  let too_early = deploy_app();
  checks.check(
    "without its driver, the stack of an application is not deployed: Swarm makes no secret of a driver which is not there",
    too_early.as_ref().is_err_and(|e| {
      format!("{e:#}").contains(&format!("plugin \"{DRIVER}\" not found"))
    }) && swarm.service(APP).is_err(),
    || format!("{too_early:?}"),
  );

  // ==== the shipped stack file, with what a deployment sets ====
  // The image built from the tree, and Cicada's address. The stack
  // has no mount and no hook: the secrets of the application give
  // their sources, and ask for the restart.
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
  let deploy = || {
    swarm.manager.docker(&[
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
  };
  let deployed = deploy();
  checks.check(
    "docker stack deploy takes the stack file of the driver",
    deployed.is_ok(),
    || format!("{:#}", deployed.as_ref().unwrap_err()),
  );

  // ==== Periphery on the manager, the application on the worker ====
  let periphery_tasks =
    swarm.settled(PERIPHERY, 1, 120 * SECS).unwrap_or_default();
  checks.check(
    "one Periphery task runs, on the manager, healthy with no mount in its configuration",
    periphery_tasks.len() == 1
      && task_container(&swarm.manager, PERIPHERY).is_some_and(
        |container| swarm.manager.health(&container) == "healthy",
      )
      && swarm.worker.task_containers(PERIPHERY).is_empty(),
    || service_ps(&swarm, PERIPHERY),
  );
  let app_deployed = deploy_app();
  let started = swarm.settled(APP, 1, 90 * SECS);
  checks.check(
    "with the driver up, the stack of the application is deployed: its task starts on the worker and reads its two secrets",
    app_deployed.is_ok()
      && started.is_some()
      && app_wrote(
        &swarm.worker,
        &["read pw1 | db: postgres://app:pw1@db/app"],
      )
      && swarm.manager.task_containers(APP).is_empty(),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, APP),
        app_read(&swarm.worker)
      )
    },
  );
  checks.check(
    "a secret is a file on a tmpfs of the task, with the mode 444",
    app_wrote(
      &swarm.worker,
      &[
        "mode 444 /run/secrets/db_password",
        "tmpfs /run/secrets/db_password tmpfs ro,",
      ],
    ),
    || app_read(&swarm.worker),
  );
  let devices = core
    .read_raw("ListDevices", json!({}))
    .ok()
    .and_then(|devices| devices.as_array().cloned())
    .unwrap_or_default();
  checks.check(
    "the manager is the one device, named after its node, with the group of the key in the swarm secret",
    devices.len() == 1
      && devices[0]["name"] == DEVICE
      && devices[0]["connected"] == true
      && devices[0]["groups"] == json!(["swarm"]),
    || format!("{devices:#?}"),
  );
  let on_worker = |command: &str| {
    swarm
      .worker
      .container
      .exec(&["sh", "-c", command])
      .unwrap_or_else(|e| format!("{e:#}"))
  };
  let worker_volumes = on_worker("docker volume ls -q");
  let worker_images =
    on_worker("docker image ls --format '{{.Repository}}'");
  checks.check(
    "the worker holds nothing of Periphery: no volume, no image, and no mount root",
    worker_volumes.trim().is_empty()
      && !worker_images.contains("periphery")
      && on_worker("test ! -e /run/cicada && echo none").trim() == "none",
    || format!("volumes: {worker_volumes}\nimages: {worker_images}"),
  );
  let in_periphery = |command: &str| {
    task_container(&swarm.manager, PERIPHERY)
      .and_then(|container| {
        swarm
          .manager
          .docker(&["exec", &container, "sh", "-c", command])
          .ok()
      })
      .unwrap_or_default()
  };
  checks.check(
    "the mounts are on a tmpfs of the Periphery task, not on a volume of the node",
    in_periphery("grep ' /run/cicada ' /proc/mounts")
      .starts_with("tmpfs /run/cicada tmpfs ")
      && in_periphery(&format!("cat {DECLARED}/*/mount/DB_PASSWORD"))
        == "pw1"
      && in_periphery(&format!("cat {DECLARED}/*/mount/config.yaml"))
        == "db: postgres://app:pw1@db/app"
      && swarm
        .manager
        .docker(&["volume", "ls", "-q"])
        .unwrap_or_default()
        .trim()
        == "cicada_keys",
    || {
      format!(
        "{}\nvolumes: {}",
        in_periphery(&format!(
          "grep ' /run/cicada ' /proc/mounts; ls -laR {DECLARED}"
        )),
        swarm.manager.docker(&["volume", "ls", "-q"]).unwrap_or_default()
      )
    },
  );
  let logs = service_logs(&swarm, PERIPHERY);
  checks.check(
    "Periphery logs each secret it gives: the secret, the task, its service and its node",
    ["apps_db_password", "apps_app_config"].iter().all(|secret| {
      logs.lines().any(|line| {
        line.contains(&format!("[SWARM] Secret {secret} given to task apps_app.1."))
          && line.contains(&format!("of service {APP} on node {worker_id}"))
      })
    }),
    || logs.clone(),
  );

  // ==== a change: the driver restarts the application, once ====
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw2", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let forced = wait::until(30 * SECS, SECS / 4, || {
    (swarm.force_update(APP) >= 1).then_some(())
  });
  let rolled = swarm.restarted(
    APP,
    1,
    &started.clone().unwrap_or_default(),
    60 * SECS,
  );
  checks.check(
    "a change in Cicada restarts the application, and its new task gets the new contents of both secrets",
    forced.is_some()
      && rolled.is_some()
      && app_read(&swarm.worker)
        .contains("read pw2 | db: postgres://app:pw2@db/app"),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, APP),
        app_read(&swarm.worker),
        service_logs(&swarm, PERIPHERY)
          .lines()
          .rev()
          .take(15)
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );
  wait::until(20 * SECS, SECS / 4, || {
    (!hook_runs(&core, DEVICE).is_empty()).then_some(())
  });
  let runs = hook_runs(&core, DEVICE);
  checks.check(
    "the driver restarted the service once for the change of its two secrets: one run, which names the two",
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
    || format!("ForceUpdate {}, runs {runs:#?}", swarm.force_update(APP)),
  );

  // ==== a second deploy of the same files changes nothing ====
  let before = swarm.running(APP);
  let periphery_before = swarm.running(PERIPHERY);
  let again = deploy().and_then(|_| deploy_app());
  std::thread::sleep(10 * SECS);
  checks.check(
    "a second deploy of the two stack files restarts neither service: the secrets keep their names",
    again.is_ok()
      && swarm.running(APP) == before
      && swarm.running(PERIPHERY) == periphery_before
      && swarm.force_update(APP) == 1,
    || {
      format!(
        "{again:?}\n{}\n{}",
        service_ps(&swarm, APP),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );

  // ==== secrets Periphery refuses ====
  // A secret with only the path of a file had a mount of the
  // configuration as its source. No such mount gives a secret.
  let refused_secrets: [(&str, &[&str]); 6] = [
    (
      "no-file",
      &["cicada.environment=app/prod", "cicada.secret=NOT_THERE"],
    ),
    (
      "outside",
      &[
        "cicada.filesystem=app-config",
        "cicada.file=../../etc/passwd",
      ],
    ),
    (
      "internal",
      &["cicada.filesystem=app-config", "cicada.file=.cicada-base"],
    ),
    ("only-file", &["cicada.file=app/prod/DB_PASSWORD"]),
    (
      "file-option",
      &[
        "cicada.environment=app/prod|uid=1000",
        "cicada.secret=DB_PASSWORD",
      ],
    ),
    ("no-label", &[]),
  ];
  for (name, labels) in refused_secrets {
    let mut create = vec!["secret", "create", "--driver", DRIVER];
    for label in labels {
      create.extend(["-l", label]);
    }
    create.push(name);
    swarm.manager.docker(&create).unwrap();
  }
  let mut with_secrets = vec!["--constraint", "node.role==worker"];
  for (name, _) in refused_secrets {
    with_secrets.extend(["--secret", name]);
  }
  swarm
    .create_service("refused", &with_secrets, &["sleep", "3600"])
    .unwrap();
  let refused = wait::until(40 * SECS, SECS, || {
    let logs = service_logs(&swarm, PERIPHERY);
    refused_secrets
      .iter()
      .all(|(name, _)| {
        logs.contains(&format!(
          "Secret {name} refused to task refused.1."
        ))
      })
      .then_some(logs)
  });
  let why = |secret: &str| {
    refused
      .as_deref()
      .unwrap_or_default()
      .lines()
      .find(|line| line.contains(&format!("Secret {secret} refused")))
      .unwrap_or_default()
      .to_string()
  };
  checks.check(
    "Periphery refuses a secret that its environments do not have, a file outside its mount, and a file of the sync's own, and its log gives each cause",
    why("no-file").contains(
      "the environments app/prod have no secret \"NOT_THERE\"",
    )
      && why("outside").contains("is not a plain path")
      && why("internal").contains("keeps for its own use"),
    || service_logs(&swarm, PERIPHERY),
  );
  checks.check(
    "Periphery refuses a secret which gives no source in its labels, or only the path of a file: no mount of its configuration gives a secret",
    why("no-label").contains(
      "the secret has no label cicada.environment or cicada.filesystem",
    ) && why("only-file").contains(
      "the label cicada.file gives the path of a file in a filesystem, and the secret has no label cicada.filesystem",
    ),
    || service_logs(&swarm, PERIPHERY),
  );
  checks.check(
    "Periphery refuses a label with a mount option for the files on a device, and its log tells where the service sets the same thing",
    why("file-option").contains(
      "the label cicada.environment has the option 'uid', which a secret cannot give | Swarm writes the file of a secret in the task: set uid, gid and mode in the secrets entry of the service",
    ),
    || service_logs(&swarm, PERIPHERY),
  );
  let not_started = wait::until(40 * SECS, SECS, || {
    (service_ps(&swarm, "refused")
      .matches("unable to get secret from secret store")
      .count()
      >= 2)
      .then_some(())
  });
  checks.check(
    "the task of a refused secret does not start, and Swarm tries again",
    not_started.is_some() && swarm.running("refused").is_empty(),
    || service_ps(&swarm, "refused"),
  );
  swarm.manager.docker(&["service", "rm", "refused"]).unwrap();

  // ==== Periphery is replaced: the next one serves the same socket ====
  let old_periphery = swarm.running(PERIPHERY);
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", PERIPHERY])
    .unwrap();
  let replaced =
    swarm.restarted(PERIPHERY, 1, &old_periphery, 120 * SECS);
  let before = swarm.running(APP);
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let after_replace = swarm.restarted(APP, 1, &before, 60 * SECS);
  checks.check(
    "a new Periphery task takes the socket over, and a task which starts after gets its secrets from it",
    replaced.is_some()
      && after_replace.is_some()
      && app_read(&swarm.worker)
        .contains("read pw2 | db: postgres://app:pw2@db/app"),
    || {
      format!(
        "{}\n{}\n{}",
        service_ps(&swarm, PERIPHERY),
        service_ps(&swarm, APP),
        service_logs(&swarm, PERIPHERY)
          .lines()
          .rev()
          .take(20)
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );

  // ==== no Periphery: an update keeps the old task ====
  let serving = swarm.running(APP);
  swarm
    .manager
    .docker(&[
      "service",
      "update",
      "-q",
      "-d",
      "--constraint-add",
      "node.labels.nowhere==true",
      PERIPHERY,
    ])
    .unwrap();
  let gone = wait::until(60 * SECS, SECS, || {
    (swarm.manager.task_containers(PERIPHERY).is_empty()
      && swarm
        .manager
        .container
        .exec(&["test", "!", "-e", SOCKET])
        .is_ok())
    .then_some(())
  });
  checks.check(
    "a Periphery which stops takes its socket with it",
    gone.is_some(),
    || {
      swarm
        .manager
        .container
        .exec(&["ls", "-la", "/run/docker/plugins"])
        .unwrap_or_default()
    },
  );
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let failing = wait::until(60 * SECS, SECS, || {
    service_ps(&swarm, APP)
      .contains("unable to get secret from secret store")
      .then_some(())
  });
  std::thread::sleep(5 * SECS);
  checks.check(
    "without Periphery a new task of the application cannot start, and the task which ran keeps running (order: start-first)",
    failing.is_some() && swarm.running(APP) == serving,
    || service_ps(&swarm, APP),
  );
  swarm
    .manager
    .docker(&[
      "service",
      "update",
      "-q",
      "-d",
      "--constraint-rm",
      "node.labels.nowhere==true",
      PERIPHERY,
    ])
    .unwrap();
  let back = swarm.settled(PERIPHERY, 1, 120 * SECS);
  // The update which failed is paused: asked for again, it goes
  // through.
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let recovered = wait::until(90 * SECS, SECS, || {
    let tasks = swarm.running(APP);
    (tasks.len() == 1
      && tasks != serving
      && swarm.update_state(APP) == "completed")
      .then_some(())
  });
  checks.check(
    "with Periphery back, the application's update goes through",
    back.is_some()
      && recovered.is_some()
      && app_read(&swarm.worker)
        .contains("read pw2 | db: postgres://app:pw2@db/app"),
    || {
      format!(
        "update {}\n{}\n{}",
        swarm.update_state(APP),
        service_ps(&swarm, APP),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );

  // ==== a drained manager: Periphery as a container of the node ====
  swarm
    .manager
    .docker(&["node", "update", "--availability", "drain", "node1"])
    .unwrap();
  let drained = wait::until(60 * SECS, SECS, || {
    (swarm.manager.task_containers(PERIPHERY).is_empty()
      && swarm
        .manager
        .container
        .exec(&["test", "!", "-e", SOCKET])
        .is_ok())
    .then_some(())
  });
  // The settings of the stack file, for a container which is no
  // task of the swarm. This Periphery also has a mount in its own
  // configuration, as a Periphery that writes files for its node
  // has: the mount writes the file which the secret `only-file`
  // names, and gives no secret.
  let plain = swarm.manager.docker(&[
    "run",
    "-d",
    "--name",
    "periphery-plain",
    "-v",
    "plain-keys:/config/keys",
    "--tmpfs",
    "/run/cicada",
    "-v",
    "/run/docker/plugins:/run/docker/plugins",
    "-v",
    "/var/run/docker.sock:/var/run/docker.sock:ro",
    "-e",
    &format!("CICADA_ADDRESS={address}"),
    "-e",
    "CICADA_ENVIRONMENTS=app/prod",
    "-e",
    &format!("CICADA_ONBOARDING_KEY={onboarding_key}"),
    "-e",
    "CICADA_DEVICE_NAME=plain-node1",
    "-e",
    &format!("CICADA_SWARM_SECRET_DRIVER={DRIVER}"),
    "-e",
    "CICADA_LOGGING_ANSI=false",
    &image,
  ]);
  let plain_healthy = wait::until(60 * SECS, SECS, || {
    (swarm.manager.health("periphery-plain") == "healthy")
      .then_some(())
  });
  let before = swarm.running(APP);
  swarm
    .manager
    .docker(&["service", "update", "-q", "-d", "--force", APP])
    .unwrap();
  let with_plain = swarm.restarted(APP, 1, &before, 60 * SECS);
  checks.check(
    "on a drained manager Swarm runs no Periphery task, and a Periphery which is a container of the node is the driver: a new task gets its secrets from it",
    drained.is_some()
      && plain.is_ok()
      && plain_healthy.is_some()
      && with_plain.is_some()
      && swarm
        .manager
        .logs("periphery-plain")
        .contains("[SWARM] Secret apps_db_password given to task apps_app.1.")
      && app_read(&swarm.worker)
        .contains("read pw2 | db: postgres://app:pw2@db/app"),
    || {
      format!(
        "{plain:?}\n{}\n{}\n{}",
        service_ps(&swarm, PERIPHERY),
        service_ps(&swarm, APP),
        swarm.manager.logs("periphery-plain")
      )
    },
  );
  // The removed way: a secret with only the label `cicada.file` got
  // the file of a mount of the configuration. The file is there,
  // and the driver refuses the secret all the same.
  let file_of_mount = swarm
    .manager
    .docker(&[
      "exec",
      "periphery-plain",
      "cat",
      "/run/cicada/app/prod/DB_PASSWORD",
    ])
    .unwrap_or_default();
  // The driver reads the list of the secrets when it starts. It
  // gives a warning for that secret at this time, before a task
  // uses the secret.
  let warned_at_start = wait::until(30 * SECS, SECS, || {
    swarm
      .manager
      .logs("periphery-plain")
      .lines()
      .find(|line| {
        line.contains(
          "The driver gives no value for the secret only-file | the label cicada.file gives the path of a file in a filesystem, and the secret has no label cicada.filesystem",
        )
      })
      .map(String::from)
  });
  swarm
    .create_service(
      "plain-file",
      &["--constraint", "node.role==worker", "--secret", "only-file"],
      &["sleep", "3600"],
    )
    .unwrap();
  let refused_by_plain = wait::until(40 * SECS, SECS, || {
    swarm
      .manager
      .logs("periphery-plain")
      .lines()
      .find(|line| {
        line
          .contains("Secret only-file refused to task plain-file.1.")
      })
      .map(String::from)
  })
  .unwrap_or_default();
  let plain_logs = swarm.manager.logs("periphery-plain");
  checks.check(
    "a mount in the configuration of a driver gives no secret: the driver tells it when it starts, the mount writes its file, and a secret with only the path of that file gets a warning at the start of the driver and is refused",
    plain_logs.contains(
      "This Periphery is a Swarm secret driver, and its configuration has 1 mount spec(s) | these mounts give no secrets",
    ) && file_of_mount == "pw2"
      && warned_at_start.is_some()
      && refused_by_plain.contains(
        "the label cicada.file gives the path of a file in a filesystem, and the secret has no label cicada.filesystem",
      )
      && swarm.running("plain-file").is_empty(),
    || {
      format!(
        "file of the mount: {file_of_mount:?}\n{refused_by_plain}\n{}\n{plain_logs}",
        service_ps(&swarm, "plain-file")
      )
    },
  );
  swarm
    .manager
    .docker(&["service", "rm", "plain-file"])
    .unwrap();
  swarm
    .manager
    .docker(&["rm", "-f", "-v", "periphery-plain"])
    .unwrap();
  swarm
    .manager
    .docker(&["node", "update", "--availability", "active", "node1"])
    .unwrap();
  let active_again = swarm.settled(PERIPHERY, 1, 120 * SECS);
  checks.check(
    "with the manager active again, the Periphery task of the stack comes back",
    active_again.is_some()
      && swarm
        .manager
        .container
        .exec(&["test", "-S", SOCKET])
        .is_ok(),
    || service_ps(&swarm, PERIPHERY),
  );

  // ==== a second manager ====
  swarm.worker.load_image(&image).unwrap();
  swarm.manager.docker(&["node", "promote", "node2"]).unwrap();
  let two = swarm.settled(PERIPHERY, 2, 120 * SECS);
  // The Periphery of the new manager reads the secrets of the swarm
  // from its engine, and starts their mounts. The first sync of a
  // mount restarts nothing, and the change below must come after it.
  // The wait is longer than the interval at which Periphery reads
  // the list of the secrets: the engine of a node that became a
  // manager a moment before can answer the first read with an error.
  let second_synced = wait::until(90 * SECS, SECS, || {
    let read = |file: &str| {
      task_container(&swarm.worker, PERIPHERY)
        .and_then(|container| {
          swarm
            .worker
            .docker(&[
              "exec",
              &container,
              "sh",
              "-c",
              &format!("cat {DECLARED}/*/mount/{file}"),
            ])
            .ok()
        })
        .unwrap_or_default()
    };
    (read("DB_PASSWORD") == "pw2"
      && read("config.yaml") == "db: postgres://app:pw2@db/app")
      .then_some(())
  });
  let second_device = wait::until(30 * SECS, SECS, || {
    core
      .device_named("swarm-node2")
      .filter(|device| device["connected"] == true)
  });
  checks.check(
    "a node which becomes a manager gets a Periphery task, is a device of its own, and has the mounts of the secrets of the swarm before a task asks it for one",
    two.is_some()
      && second_device.is_some()
      && second_synced.is_some()
      && task_container(&swarm.worker, PERIPHERY).is_some(),
    || service_ps(&swarm, PERIPHERY),
  );
  let given = |node: &Node| {
    task_container(node, PERIPHERY)
      .map(|container| node.logs(&container))
      .unwrap_or_default()
      .lines()
      .filter(|line| {
        line.contains("[SWARM] Secret") && line.contains("given to")
      })
      .count()
  };
  let node1_leads = swarm
    .manager
    .docker(&[
      "node",
      "ls",
      "--format",
      "{{.Hostname}} {{.ManagerStatus}}",
    ])
    .unwrap_or_default()
    .lines()
    .any(|line| line.trim() == "node1 Leader");
  let (leader, other) = if node1_leads {
    (&swarm.manager, &swarm.worker)
  } else {
    (&swarm.worker, &swarm.manager)
  };
  let (given_by_leader, given_by_other, serving, forced_before) = (
    given(leader),
    given(other),
    swarm.running(APP),
    swarm.force_update(APP),
  );
  let requested = |runs: &[serde_json::Value]| {
    runs
      .iter()
      .filter(|run| {
        run["output"] == format!("restart of service {APP} requested")
      })
      .count()
  };
  let requested_before = requested(&hook_runs(&core, DEVICE));
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw3", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let rolled = swarm.restarted(APP, 1, &serving, 90 * SECS);
  let both_ran = wait::until(30 * SECS, SECS / 4, || {
    (hook_runs(&core, DEVICE).len() >= 2
      && !hook_runs(&core, "swarm-node2").is_empty())
    .then_some(())
  });
  let runs = hook_runs(&core, DEVICE)
    .into_iter()
    .chain(hook_runs(&core, "swarm-node2"))
    .collect::<Vec<_>>();
  checks.check(
    "with two managers a change restarts the application once: the two drivers ran the restart, and one asked the swarm for it",
    rolled.is_some()
      && both_ran.is_some()
      && swarm.force_update(APP) == forced_before + 1
      && requested(&runs) == requested_before + 1
      && runs
        .iter()
        .filter(|run| {
          run["output"]
            == format!(
              "service {APP} was restarted since the change: nothing to do"
            )
        })
        .count()
        == 1
      && app_read(&swarm.worker)
        .contains("read pw3 | db: postgres://app:pw3@db/app"),
    || {
      format!(
        "ForceUpdate {} (before {forced_before})\n{}\nruns {runs:#?}",
        swarm.force_update(APP),
        app_read(&swarm.worker)
      )
    },
  );
  checks.check(
    "the Periphery of the leader gave the new task its secrets, the other manager's was not asked",
    given(leader) == given_by_leader + 2 && given(other) == given_by_other,
    || {
      format!(
        "leader {} {} (before {given_by_leader}), other manager {} (before {given_by_other})",
        leader.hostname,
        given(leader),
        given(other)
      )
    },
  );

  let errors = service_logs(&swarm, PERIPHERY)
    .lines()
    .filter(|line| line.contains(" ERROR "))
    .map(String::from)
    .collect::<Vec<_>>();
  checks.check(
    "no error lines in the Periphery tasks' logs",
    errors.is_empty(),
    || errors.join("\n"),
  );

  drop(swarm);
  drop(core);
  checks.finish();
}
