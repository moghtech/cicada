//! The stack file `compose/periphery.volume.stack.yaml` on the
//! swarm, with the Periphery image of this tree. The stack contains
//! an application that reads its configuration from files on a
//! volume of each node.
//!
//! The test makes sure of these properties:
//!
//! * With a placement constraint, only the nodes of the stack have
//!   Periphery, a device, and the files.
//! * A node that comes into the stack gets a Periphery task, and
//!   then a task of the application.
//! * Each node is a different device, and the mounts are on a tmpfs
//!   volume of the node that only this stack uses.
//! * A task of the application starts after Periphery writes its
//!   folder.
//! * A task in operation sees a change through its mount, without
//!   a restart.
//! * The application cannot connect to the socket proxy.
//! * A node that goes out of the stack does not keep the files.
//! * A change in Cicada restarts the application one time for the
//!   two nodes, through the socket proxy on the manager.
//! * Swarm does a rollback of a Periphery update that Cicada
//!   rejects, at the first node.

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
const STACK_FILE: &str = "compose/periphery.volume.stack.yaml";
const PROXY_IMAGE: &str = "tecnativa/docker-socket-proxy";
/// The name of the stack in the stack file: its hook, its device
/// names and its volume contain this name.
const STACK: &str = "my-stack";
const APP: &str = "my-stack_app";
const PERIPHERY: &str = "my-stack_cperiphery";
const VOLUME: &str = "my-stack_cicada";
/// The node label of the placement constraint that the stack file
/// shows.
const LABEL: &str = "my-stack=true";
/// The swarm secret from which the stack file reads the onboarding
/// key of the stack.
const KEY_SECRET: &str = "my-stack_onboarding_key";
/// The swarm secret from which the stack of the secret driver reads
/// its onboarding key. This stack must not read it.
const DRIVER_KEY_SECRET: &str = "cicada_onboarding_key";

/// The shipped stack file with its optional proxy service switched
/// on, as an operator does it: the `# ` taken off the block's lines.
fn with_proxy(stack: &str) -> String {
  let mut in_block = false;
  stack
    .lines()
    .map(|line| {
      if line == "  # swarm-proxy:" {
        in_block = true;
      } else if in_block && !line.starts_with("  # ") {
        in_block = false;
      }
      match line.strip_prefix("  # ") {
        Some(rest) if in_block => format!("  {rest}"),
        _ => line.to_string(),
      }
    })
    .collect::<Vec<_>>()
    .join("\n")
}

/// What the application's task on a node read as it started.
fn app_read(node: &Node) -> String {
  task_container(node, APP)
    .map(|container| node.logs(&container))
    .unwrap_or_default()
}

#[test]
#[ignore]
fn periphery_writes_the_files_of_a_stack_on_its_nodes() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("swarm_volume", 9382);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let address = core.container_address.clone().unwrap();
  let swarm = Swarm::up().unwrap();
  let image = build_periphery_image(&core.scratch).unwrap();
  for node in swarm.nodes() {
    node.load_image(&image).unwrap();
  }
  swarm.manager.docker(&["pull", "-q", PROXY_IMAGE]).unwrap();
  let (db_password, onboarding_key) = fixtures(&core);
  checks.note(format!(
    "periphery image {image} loaded into both nodes, Core at {address}"
  ));

  // ==== the shipped stack file, its proxy switched on ====
  let stack =
    std::fs::read_to_string(cicada_e2e::repo_root().join(STACK_FILE))
      .unwrap();
  let stack = with_proxy(&stack);
  checks.check(
    "the stack file carries the proxy service to switch on",
    stack.contains(
      "\n  swarm-proxy:\n    image: tecnativa/docker-socket-proxy\n",
    ) && stack
      .contains("\n        constraints: [node.role == manager]\n"),
    || stack.clone(),
  );
  // What a deployment sets for itself: the image built from the
  // tree, Cicada's address, its mounts, the hook, and the placement
  // constraint the file shows as an option, on both services. The
  // application says what it read as it starts, a task on every
  // node of the stack.
  let own = format!(
    r#"
services:
  app:
    image: alpine:3
    command: ["sh", "-c", "trap 'exit 0' TERM; echo \"read $$(cat /etc/app/config.yaml)\"; while true; do sleep 1 & wait $$!; done"]
    stop_grace_period: 2s
    volumes:
      - type: volume
        source: cicada
        target: /etc/app
        read_only: true
        volume:
          subpath: app-config
    deploy:
      mode: global
      placement:
        constraints: [node.labels.my-stack == true]
      update_config:
        parallelism: 1
        delay: 2s
  cperiphery:
    image: {image}
    environment:
      CICADA_ADDRESS: {address}
      CICADA_ENVIRONMENTS: "app/prod|clear=false"
      CICADA_FILESYSTEMS: "app-config|env=app/prod|clear=false"
      CICADA_HOOKS: "app/prod,app-config|service={APP}"
      CICADA_CONTAINER_HOST: tcp://swarm-proxy:2375
      CICADA_LOGGING_ANSI: "false"
    deploy:
      placement:
        constraints: [node.labels.my-stack == true]
"#
  );
  swarm
    .manager
    .write_file("/periphery.volume.stack.yaml", &stack)
    .unwrap();
  swarm.manager.write_file("/own.yaml", &own).unwrap();
  swarm
    .manager
    .container
    .exec_with_stdin(
      &["docker", "secret", "create", KEY_SECRET, "-"],
      onboarding_key.as_bytes(),
    )
    .unwrap();
  // The swarm has the secret of the secret driver's stack too, with
  // the key of another group, which no policy names: a stack which
  // onboarded with it would get none of its mounts.
  let managers_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "managers", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["managers"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  swarm
    .manager
    .container
    .exec_with_stdin(
      &["docker", "secret", "create", DRIVER_KEY_SECRET, "-"],
      managers_key.as_bytes(),
    )
    .unwrap();

  // ==== the stack on one node of the two ====
  swarm
    .manager
    .docker(&["node", "update", "--label-add", LABEL, "node2"])
    .unwrap();
  let deployed = swarm.manager.docker(&[
    "stack",
    "deploy",
    "-d",
    "--resolve-image",
    "never",
    "-c",
    "/periphery.volume.stack.yaml",
    "-c",
    "/own.yaml",
    STACK,
  ]);
  checks.check(
    "docker stack deploy takes the stack file",
    deployed.is_ok(),
    || format!("{:#}", deployed.as_ref().unwrap_err()),
  );
  // A task runs, to Swarm, once its healthcheck passed.
  let healthy = |node: &Node| {
    task_container(node, PERIPHERY)
      .is_some_and(|container| node.health(&container) == "healthy")
  };
  let scoped = swarm.settled(PERIPHERY, 1, 120 * SECS);
  let app_scoped = swarm.settled(APP, 1, 90 * SECS);
  checks.note(format!(
    "the application's tasks, the ones before its folder was there included:\n{}",
    service_ps(&swarm, APP)
  ));
  let volumes = |node: &Node| {
    node.docker(&["volume", "ls", "-q"]).unwrap_or_default()
  };
  let device_names = || {
    let mut names = core
      .read_raw("ListDevices", json!({}))
      .ok()
      .and_then(|devices| devices.as_array().cloned())
      .unwrap_or_default()
      .iter()
      .filter_map(|device| device["name"].as_str().map(String::from))
      .collect::<Vec<_>>();
    names.sort();
    names
  };
  checks.check(
    "with the placement constraint, Periphery and the application run only on the node with the label",
    scoped.is_some()
      && app_scoped.is_some()
      && healthy(&swarm.worker)
      && swarm.manager.task_containers(PERIPHERY).is_empty()
      && swarm.manager.task_containers(APP).is_empty()
      && app_read(&swarm.worker)
        .contains("read db: postgres://app:pw1@db/app"),
    || {
      format!(
        "{}\n{}",
        service_ps(&swarm, PERIPHERY),
        service_ps(&swarm, APP)
      )
    },
  );
  checks.check(
    "the node outside the stack has no files of it and is no device: no volume of the stack, one device in Cicada",
    !volumes(&swarm.manager).contains("cicada")
      && volumes(&swarm.worker).contains(VOLUME)
      && device_names() == ["my-stack-node2"],
    || {
      format!(
        "manager volumes: {}\nworker volumes: {}\ndevices: {:?}",
        volumes(&swarm.manager),
        volumes(&swarm.worker),
        device_names()
      )
    },
  );

  // ==== the other node comes into the stack ====
  swarm
    .manager
    .docker(&["node", "update", "--label-add", LABEL, "node1"])
    .unwrap();
  let periphery_tasks =
    swarm.settled(PERIPHERY, 2, 120 * SECS).unwrap_or_default();
  checks.check(
    "a node which gets the label gets a Periphery task, healthy once its mounts are in place",
    periphery_tasks.len() == 2
      && swarm.nodes().iter().all(|node| healthy(node)),
    || service_ps(&swarm, PERIPHERY),
  );
  let devices = wait::until(30 * SECS, SECS, || {
    let devices = ["my-stack-node1", "my-stack-node2"]
      .map(|name| core.device_named(name));
    devices
      .iter()
      .all(|device| {
        device.as_ref().is_some_and(|d| d["connected"] == true)
      })
      .then_some(devices)
  });
  checks.check(
    "each node onboarded as a device named after the stack and the node, with the key from the swarm secret of the stack and not with the one of the secret driver's stack, and connected",
    devices.as_ref().is_some_and(|devices| {
      devices.iter().all(|device| {
        device.as_ref().is_some_and(|d| d["groups"] == json!(["swarm"]))
      })
    }),
    || {
      format!(
        "{:?}\n{}",
        core
          .read_raw("ListDevices", json!({}))
          .map(|devices| devices.to_string()),
        swarm
          .manager
          .docker(&["service", "logs", "--tail", "20", PERIPHERY])
          .unwrap_or_default()
      )
    },
  );
  let in_periphery = |node: &Node, command: &str| {
    task_container(node, PERIPHERY)
      .and_then(|container| {
        node.docker(&["exec", &container, "sh", "-c", command]).ok()
      })
      .unwrap_or_default()
  };
  checks.check(
    "the mounts sit on each node's tmpfs volume, the stack's own: the secret directory and the templated file",
    swarm.nodes().iter().all(|node| {
      in_periphery(node, "cat /run/cicada/app/prod/DB_PASSWORD") == "pw1"
        && in_periphery(node, "cat /run/cicada/app-config/config.yaml")
          == "db: postgres://app:pw1@db/app"
        && in_periphery(node, "grep ' /run/cicada ' /proc/mounts")
          .starts_with("tmpfs /run/cicada tmpfs rw,nosuid,nodev,")
        && volumes(node).contains(VOLUME)
    }),
    || {
      format!(
        "{}\nvolumes: {}",
        in_periphery(
          &swarm.manager,
          "grep ' /run/cicada ' /proc/mounts; ls -la /run/cicada /run/cicada/*",
        ),
        volumes(&swarm.manager)
      )
    },
  );

  // ==== the application starts by itself once its files are there ====
  let started = swarm.settled(APP, 2, 60 * SECS);
  checks.check(
    "the application's task on the new node starts once Periphery wrote its folder, and reads the file",
    started.is_some()
      && swarm.nodes().iter().all(|node| {
        app_read(node).contains("read db: postgres://app:pw1@db/app")
      }),
    || format!("{}\n{}", service_ps(&swarm, APP), app_read(&swarm.manager)),
  );
  // A folder Periphery never writes: the task which mounts it.
  swarm
    .create_service(
      "waiting",
      &[
        "--constraint",
        "node.hostname==node1",
        "--mount",
        &format!(
          "type=volume,source={VOLUME},target=/etc/app,readonly,volume-subpath=not-written"
        ),
      ],
      &["sleep", "3600"],
    )
    .unwrap();
  let waiting = wait::until(40 * SECS, SECS, || {
    service_ps(&swarm, "waiting")
      .contains("cannot access path")
      .then_some(())
  });
  checks.check(
    "a task whose folder is not there does not start: it fails on the folder it mounts, and Swarm tries again",
    waiting.is_some() && swarm.running("waiting").is_empty(),
    || service_ps(&swarm, "waiting"),
  );
  swarm.manager.docker(&["service", "rm", "waiting"]).unwrap();
  // A task which mounts the full volume and is no target of the
  // hook: it runs through the change below.
  swarm
    .create_service(
      "watcher",
      &[
        "--constraint",
        "node.hostname==node2",
        "--mount",
        &format!("type=volume,source={VOLUME},target=/cfg,readonly"),
      ],
      &["sleep", "3600"],
    )
    .unwrap();
  let watcher = wait::until(40 * SECS, SECS, || {
    task_container(&swarm.worker, "watcher")
  });
  let watched = || {
    watcher
      .as_ref()
      .and_then(|container| {
        swarm
          .worker
          .docker(&[
            "exec",
            container,
            "cat",
            "/cfg/app-config/config.yaml",
          ])
          .ok()
      })
      .unwrap_or_default()
  };
  checks.check(
    "a task can mount the full volume, and reads the file of a mount below it",
    watched() == "db: postgres://app:pw1@db/app",
    || format!("{watcher:?}: {}", watched()),
  );
  let from_app =
    task_container(&swarm.worker, APP).map(|container| {
      swarm.worker.docker(&[
        "exec",
        &container,
        "wget",
        "-q",
        "-T",
        "3",
        "-O-",
        "http://swarm-proxy:2375/version",
      ])
    });
  checks.check(
    "the application's task cannot connect to the socket proxy: the proxy is on a network of Periphery alone",
    from_app.as_ref().is_some_and(|answer| {
      answer
        .as_ref()
        .is_err_and(|e| format!("{e:#}").contains("bad address"))
    }),
    || format!("{from_app:?}"),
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

  // ==== a change: both nodes ask the manager, the service restarts once ====
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw2", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let forced = wait::until(30 * SECS, SECS / 4, || {
    (swarm.force_update(APP) >= 1).then_some(())
  });
  checks.check(
    "the change restarts the application's service, asked of the manager through the proxy",
    forced.is_some(),
    || {
      service_logs(&swarm, PERIPHERY)
        .lines()
        .rev()
        .take(15)
        .collect::<Vec<_>>()
        .join("\n")
    },
  );
  let rolled = swarm.restarted(
    APP,
    2,
    &started.clone().unwrap_or_default(),
    60 * SECS,
  );
  checks.check(
    "every task of it started after the change, into the new file",
    rolled.is_some()
      && swarm.nodes().iter().all(|node| {
        app_read(node).contains("read db: postgres://app:pw2@db/app")
      }),
    || {
      format!(
        "{}\n{}",
        app_read(&swarm.manager),
        app_read(&swarm.worker)
      )
    },
  );
  checks.check(
    "a task in operation saw the change through its mount: the same container reads the new file",
    watched() == "db: postgres://app:pw2@db/app"
      && watcher.is_some()
      && task_container(&swarm.worker, "watcher") == watcher,
    || format!("{watcher:?}: {}", watched()),
  );
  wait::until(20 * SECS, SECS / 4, || {
    (!hook_runs(&core, "my-stack-node1").is_empty()
      && !hook_runs(&core, "my-stack-node2").is_empty())
    .then_some(())
  });
  let runs = hook_runs(&core, "my-stack-node1")
    .into_iter()
    .chain(hook_runs(&core, "my-stack-node2"))
    .collect::<Vec<_>>();
  let outputs = runs
    .iter()
    .map(|run| run["output"].as_str().unwrap_or_default())
    .collect::<Vec<_>>();
  checks.check(
    "both nodes ran the hook for the change, and the service was restarted once",
    swarm.force_update(APP) == 1
      && runs.len() == 2
      && runs.iter().all(|run| {
        // In the order the two mounts' passes ended.
        let mut mounts = run["mounts"]
          .as_array()
          .cloned()
          .unwrap_or_default();
        mounts.sort_by_key(|mount| mount.to_string());
        run["error"].is_null()
          && run["action"] == format!("service restart {APP}")
          && mounts == [json!("app-config"), json!("app/prod")]
      })
      && outputs
        .iter()
        .filter(|output| {
          **output == format!("restart of service {APP} requested")
        })
        .count()
        == 1
      && outputs
        .iter()
        .filter(|output| {
          **output
            == format!(
              "service {APP} was restarted since the change: nothing to do"
            )
        })
        .count()
        == 1,
    || {
      format!(
        "ForceUpdate {}, runs {runs:#?}",
        swarm.force_update(APP)
      )
    },
  );

  // ==== a change Cicada refuses is taken back at the first node ====
  swarm
    .manager
    .docker(&[
      "service",
      "update",
      "-q",
      "-d",
      "--env-add",
      "CICADA_ENVIRONMENTS=app/nowhere",
      PERIPHERY,
    ])
    .unwrap();
  let taken_back = wait::until(120 * SECS, SECS, || {
    (swarm.update_state(PERIPHERY) == "rollback_completed")
      .then_some(())
  });
  let after =
    swarm.settled(PERIPHERY, 2, 60 * SECS).unwrap_or_default();
  checks.check(
    "an update which leaves the first node's task unhealthy is rolled back, the other node's task never replaced",
    taken_back.is_some()
      && after.len() == 2
      && after
        .iter()
        .filter(|task| periphery_tasks.contains(task))
        .count()
        == 1
      && swarm.nodes().iter().all(|node| healthy(node)),
    || {
      format!(
        "update {}, tasks before {periphery_tasks:?}, after {after:?}\n{}",
        swarm.update_state(PERIPHERY),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  let refilled = wait::until(30 * SECS, SECS, || {
    swarm
      .nodes()
      .iter()
      .all(|node| {
        in_periphery(node, "cat /run/cicada/app-config/config.yaml")
          == "db: postgres://app:pw2@db/app"
      })
      .then_some(())
  });
  // A hook of the refill would run after its debounce.
  std::thread::sleep(4 * SECS);
  checks.check(
    "the node it was taken back on has its files again, and the application was not restarted for them",
    refilled.is_some() && swarm.force_update(APP) == 1,
    || {
      format!(
        "ForceUpdate {}\n{}",
        swarm.force_update(APP),
        in_periphery(&swarm.manager, "ls -la /run/cicada/app-config")
      )
    },
  );

  // ==== a node goes out of the stack ====
  swarm
    .manager
    .docker(&["node", "update", "--label-rm", "my-stack", "node1"])
    .unwrap();
  let left = wait::until(60 * SECS, SECS, || {
    (swarm.manager.task_containers(PERIPHERY).is_empty()
      && swarm.manager.task_containers(APP).is_empty())
    .then_some(())
  });
  // The tmpfs of the volume as the engine of a node has it mounted,
  // and the files below it.
  let tmpfs = |node: &Node| {
    node
      .container
      .exec(&[
        "sh",
        "-c",
        &format!(
          "grep -c ' /var/lib/docker/volumes/{VOLUME}/_data tmpfs ' /proc/mounts; ls -A /var/lib/docker/volumes/{VOLUME}/_data | wc -l"
        ),
      ])
      .unwrap_or_default()
      .split_whitespace()
      .map(String::from)
      .collect::<Vec<_>>()
  };
  let gone = wait::until(30 * SECS, SECS, || {
    (tmpfs(&swarm.manager) == ["0", "0"]).then_some(())
  });
  let disconnected = wait::until(60 * SECS, SECS, || {
    core
      .device_named("my-stack-node1")
      .filter(|device| device["connected"] == false)
  });
  checks.check(
    "a node which loses the label loses its tasks, and the engine takes the tmpfs of the volume away with its files; the other node keeps its own",
    left.is_some()
      && gone.is_some()
      && tmpfs(&swarm.worker).first().is_some_and(|mounted| mounted == "1")
      && tmpfs(&swarm.worker).get(1).is_some_and(|files| files != "0"),
    || {
      format!(
        "node1 {:?}, node2 {:?}\n{}",
        tmpfs(&swarm.manager),
        tmpfs(&swarm.worker),
        service_ps(&swarm, PERIPHERY)
      )
    },
  );
  checks.check(
    "the device of that node stays in Cicada, disconnected, and its key stays in the volume of the node",
    disconnected.is_some() && volumes(&swarm.manager).contains("my-stack_keys"),
    || {
      format!(
        "{:?}\nvolumes: {}",
        core.device_named("my-stack-node1"),
        volumes(&swarm.manager)
      )
    },
  );

  drop(swarm);
  drop(core);
  checks.finish();
}
