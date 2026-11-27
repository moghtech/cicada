//! The swarm of a test: two Docker engines in docker (`docker:dind`),
//! `node1` the manager and `node2` a worker, on the docker bridge.
//! Each engine serves its API in plain TCP on its container's
//! address, which the host and the bridge alone reach: a Periphery
//! on the host talks to either as it would to a socket proxy, and
//! the tests read the swarm's state there. Removed with their
//! containers, and those containers' volumes, when dropped.

#![allow(dead_code)]

use std::{
  path::Path,
  sync::{Mutex, MutexGuard},
  time::Duration,
};

use cicada_client::reqwest::blocking::Client;
use cicada_e2e::{docker::Container, lock::HostLock, process, wait};
use mogh_error::anyhow::{self, Context as _, anyhow};
use serde_json::{Value, json};

const IMAGE: &str = "docker:29-dind";
/// The image of the services the tests deploy, pulled by each node.
pub const APP_IMAGE: &str = "alpine:3";

/// One swarm at a time: the tests share the containers' names. The
/// mutex makes this process's tests wait for each other; the
/// [HostLock] refuses a swarm while another run on the host has its
/// own up under the names.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// One engine of the swarm.
pub struct Node {
  pub container: Container,
  /// Its name in the swarm: `node1`, `node2`.
  pub hostname: String,
  /// The container's address on the docker bridge.
  pub address: String,
  http: Client,
}

impl Node {
  fn run(index: usize) -> anyhow::Result<Node> {
    let name = format!("cicada-e2e-swarm-{index}");
    let hostname = format!("node{index}");
    let http =
      Client::builder().timeout(Duration::from_secs(30)).build()?;
    // A leftover's engine state (its images) is an anonymous volume,
    // which goes only when asked for.
    let _ = process::run("docker", &["rm", "-f", "-v", &name]);
    let container = Container::run(
      &name,
      IMAGE,
      &[
        "--privileged",
        "--hostname",
        &hostname,
        // No TLS: the engine then serves tcp://0.0.0.0:2375.
        "-e",
        "DOCKER_TLS_CERTDIR=",
      ],
      &[],
    )?;
    // A node from here on: whatever fails below, its drop takes the
    // container's volume too.
    let mut node = Node {
      container,
      hostname,
      address: String::new(),
      http,
    };
    node.address = process::run_text(
      "docker",
      &[
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        &name,
      ],
    )?;
    wait::until(
      Duration::from_secs(90),
      Duration::from_secs(1),
      || node.get("/info").ok(),
    )
    .with_context(|| {
      format!("the engine of {} did not come up", node.hostname)
    })?;
    Ok(node)
  }

  /// The engine's API as a `container_host`.
  pub fn api(&self) -> String {
    format!("tcp://{}:2375", self.address)
  }

  /// `docker` inside the node, against its own engine.
  pub fn docker(&self, args: &[&str]) -> anyhow::Result<String> {
    let mut command = vec!["docker"];
    command.extend_from_slice(args);
    self.container.exec(&command)
  }

  /// `GET` of an API path on the node's engine, its answer as json.
  pub fn get(&self, path: &str) -> anyhow::Result<Value> {
    self.get_filtered(path, None)
  }

  /// [Node::get] with the API's `filters` query.
  pub fn get_filtered(
    &self,
    path: &str,
    filters: Option<Value>,
  ) -> anyhow::Result<Value> {
    let mut request =
      self.http.get(format!("http://{}:2375{path}", self.address));
    if let Some(filters) = filters {
      request = request.query(&[("filters", filters.to_string())]);
    }
    let response = request.send()?;
    let status = response.status();
    let body = response.text()?;
    if !status.is_success() {
      return Err(anyhow!("GET {path}: {status} {body}"));
    }
    Ok(serde_json::from_str(&body)?)
  }

  /// The running containers carrying a label (`key=value`) on this
  /// node, as the engine lists them.
  pub fn containers(&self, label: &str) -> Vec<Value> {
    self
      .get_filtered(
        "/containers/json",
        Some(json!({ "label": [label] })),
      )
      .ok()
      .and_then(|list| list.as_array().cloned())
      .unwrap_or_default()
  }

  /// The running containers of a service's tasks on this node.
  pub fn task_containers(&self, service: &str) -> Vec<Value> {
    self
      .containers(&format!("com.docker.swarm.service.name={service}"))
  }

  /// A container's logs so far.
  pub fn logs(&self, container: &str) -> String {
    self
      .container
      .exec(&["sh", "-c", &format!("docker logs {container} 2>&1")])
      .unwrap_or_default()
  }

  /// When a container last started, as the engine tells it.
  pub fn started_at(&self, container: &str) -> String {
    self
      .docker(&["inspect", "-f", "{{.State.StartedAt}}", container])
      .unwrap_or_default()
  }

  /// The health of a container as its image's healthcheck tells it
  /// (`starting`, `healthy`, `unhealthy`).
  pub fn health(&self, container: &str) -> String {
    self
      .docker(&[
        "inspect",
        "-f",
        "{{.State.Health.Status}}",
        container,
      ])
      .unwrap_or_default()
  }

  /// Writes a file inside the node, for its `docker` to read (a
  /// stack file).
  pub fn write_file(
    &self,
    path: &str,
    contents: &str,
  ) -> anyhow::Result<()> {
    self
      .container
      .exec_with_stdin(
        &["sh", "-c", &format!("cat > {path}")],
        contents.as_bytes(),
      )
      .map(|_| ())
  }

  /// Loads an image of the host's engine into this node's.
  pub fn load_image(&self, tag: &str) -> anyhow::Result<()> {
    let image = process::run("docker", &["save", tag])?.stdout;
    self
      .container
      .exec_with_stdin(&["docker", "load"], &image)
      .map(|_| ())
  }
}

impl Drop for Node {
  fn drop(&mut self) {
    // With its volume: the container's own drop removes it without.
    let _ = process::run(
      "docker",
      &["rm", "-f", "-v", &self.container.name],
    );
  }
}

/// Builds the Periphery image as the repository ships it
/// (`bin/periphery/multi-arch.Dockerfile`: its entrypoint, its
/// healthcheck, its paths) around the freshly built binary, on the
/// host's engine, answering its tag. The Dockerfile takes the
/// binaries from an image of each architecture: both names are the
/// one image holding the host's binary.
pub fn build_periphery_image(
  scratch: &Path,
) -> anyhow::Result<String> {
  const BINARIES: &str = "cicada-e2e/binaries:swarm";
  const TAG: &str = "cicada-e2e/periphery:swarm";
  let context = scratch.join("image");
  std::fs::create_dir_all(&context)?;
  let binary = cicada_e2e::binary("cperiphery");
  let stripped = context.join("cperiphery");
  // Without its debug info the image is a quarter of the size, and
  // it is loaded into two engines.
  if process::run(
    "strip",
    &[
      "-o",
      &stripped.display().to_string(),
      &binary.display().to_string(),
    ],
  )
  .is_err()
  {
    std::fs::copy(&binary, &stripped)?;
  }
  std::fs::write(
    context.join("Dockerfile"),
    "FROM scratch\nCOPY cperiphery /cperiphery\n",
  )?;
  process::run(
    "docker",
    &[
      "build",
      "-q",
      "-t",
      &format!("{BINARIES}-x86_64"),
      "-t",
      &format!("{BINARIES}-aarch64"),
      &context.display().to_string(),
    ],
  )?;
  let root = cicada_e2e::repo_root();
  process::run(
    "docker",
    &[
      "build",
      "-q",
      "-f",
      &root
        .join("bin/periphery/multi-arch.Dockerfile")
        .display()
        .to_string(),
      "--build-arg",
      &format!("BINARIES_IMAGE={BINARIES}"),
      "-t",
      TAG,
      &root.display().to_string(),
    ],
  )?;
  Ok(TAG.to_string())
}

/// Builds an image of the loader's `watch` example (see
/// `lib/loader/examples/watch.rs`), an application embedding the
/// loader, on the host's engine: its tag. The example is the
/// image's entrypoint, a service's command its arguments.
pub fn build_loader_image(scratch: &Path) -> anyhow::Result<String> {
  const TAG: &str = "cicada-e2e/watch:swarm";
  cicada_e2e::ensure_loader_example_built();
  let context = scratch.join("watch-image");
  std::fs::create_dir_all(&context)?;
  let binary = cicada_e2e::binary("examples/watch");
  let stripped = context.join("watch");
  if process::run(
    "strip",
    &[
      "-o",
      &stripped.display().to_string(),
      &binary.display().to_string(),
    ],
  )
  .is_err()
  {
    std::fs::copy(&binary, &stripped)?;
  }
  std::fs::write(
    context.join("Dockerfile"),
    // The loader's client reads the system's CA certificates as it
    // is built, whatever the address.
    "FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*\nCOPY watch /usr/local/bin/watch\nENTRYPOINT [\"watch\"]\n",
  )?;
  process::run(
    "docker",
    &["build", "-q", "-t", TAG, &context.display().to_string()],
  )?;
  Ok(TAG.to_string())
}

pub struct Swarm {
  /// `node1`.
  pub manager: Node,
  /// `node2`.
  pub worker: Node,
  /// Declared after the nodes, so it is released once their
  /// containers are gone, and before the mutex: the next test of
  /// this process then finds the host's lock free.
  _host_lock: HostLock,
  _one_at_a_time: MutexGuard<'static, ()>,
}

impl Swarm {
  /// Brings both engines up (leftovers of the names are removed
  /// first), makes the first a swarm and joins the second to it.
  pub fn up() -> anyhow::Result<Swarm> {
    let one_at_a_time = ONE_AT_A_TIME
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    let host_lock = HostLock::acquire("swarm")?;
    let manager = Node::run(1)?;
    let worker = Node::run(2)?;
    manager.docker(&[
      "swarm",
      "init",
      "--advertise-addr",
      &manager.address,
    ])?;
    let token =
      manager.docker(&["swarm", "join-token", "-q", "worker"])?;
    worker.docker(&[
      "swarm",
      "join",
      "--token",
      &token,
      &format!("{}:2377", manager.address),
    ])?;
    for node in [&manager, &worker] {
      node.docker(&["pull", "-q", APP_IMAGE])?;
    }
    Ok(Swarm {
      manager,
      worker,
      _host_lock: host_lock,
      _one_at_a_time: one_at_a_time,
    })
  }

  pub fn nodes(&self) -> [&Node; 2] {
    [&self.manager, &self.worker]
  }

  /// `docker service create` on the manager: detached, the tests
  /// wait for what they need (see [Swarm::running]).
  pub fn create_service(
    &self,
    name: &str,
    options: &[&str],
    command: &[&str],
  ) -> anyhow::Result<()> {
    let mut args =
      vec!["service", "create", "-q", "-d", "--name", name];
    args.extend_from_slice(options);
    args.push(APP_IMAGE);
    args.extend_from_slice(command);
    self.manager.docker(&args).map(|_| ())
  }

  /// A service as the manager has it.
  pub fn service(&self, name: &str) -> anyhow::Result<Value> {
    self.manager.get(&format!("/services/{name}"))
  }

  /// How often a service was restarted by force: the counter of its
  /// task template, which `docker service update --force` raises
  /// and a `service=` hook does.
  pub fn force_update(&self, name: &str) -> u64 {
    self
      .service(name)
      .ok()
      .and_then(|service| {
        service["Spec"]["TaskTemplate"]["ForceUpdate"].as_u64()
      })
      .unwrap_or_default()
  }

  /// The state of a service's update (`updating`, `completed`),
  /// empty when no update replaced a task of it yet.
  pub fn update_state(&self, name: &str) -> String {
    self
      .service(name)
      .ok()
      .and_then(|service| {
        service["UpdateStatus"]["State"].as_str().map(String::from)
      })
      .unwrap_or_default()
  }

  /// Every task of a service the manager still knows, the ones
  /// which ended included.
  pub fn tasks(&self, service: &str) -> Vec<Value> {
    self
      .manager
      .get_filtered("/tasks", Some(json!({ "service": [service] })))
      .ok()
      .and_then(|tasks| tasks.as_array().cloned())
      .unwrap_or_default()
  }

  /// The ids of the tasks of a service which run, sorted.
  pub fn running(&self, service: &str) -> Vec<String> {
    let mut tasks = self
      .manager
      .get_filtered(
        "/tasks",
        Some(json!({
          "service": [service],
          "desired-state": ["running"],
        })),
      )
      .ok()
      .and_then(|tasks| tasks.as_array().cloned())
      .unwrap_or_default()
      .into_iter()
      .filter(|task| task["Status"]["State"] == "running")
      .filter_map(|task| task["ID"].as_str().map(String::from))
      .collect::<Vec<_>>();
    tasks.sort();
    tasks
  }

  /// Waits until a restart of a service went through, for `timeout`
  /// at most: `replicas` tasks run, none of them one of `before`,
  /// and no update goes on. The ids of its tasks then. (Right after
  /// a restart is asked for, the tasks of before still run and no
  /// update has begun: [Swarm::settled] would answer with them.)
  pub fn restarted(
    &self,
    service: &str,
    replicas: usize,
    before: &[String],
    timeout: Duration,
  ) -> Option<Vec<String>> {
    wait::until(timeout, Duration::from_millis(500), || {
      let tasks = self.running(service);
      (tasks.len() == replicas
        && tasks.iter().all(|task| !before.contains(task))
        && self.update_state(service) != "updating")
        .then_some(tasks)
    })
  }

  /// Waits until `replicas` tasks of a service run and no update of
  /// it goes on, for `timeout` at most: the ids of its tasks then.
  pub fn settled(
    &self,
    service: &str,
    replicas: usize,
    timeout: Duration,
  ) -> Option<Vec<String>> {
    wait::until(timeout, Duration::from_millis(500), || {
      let tasks = self.running(service);
      (tasks.len() == replicas
        && self.update_state(service) != "updating")
        .then_some(tasks)
    })
  }
}
