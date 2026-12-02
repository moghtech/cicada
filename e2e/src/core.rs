//! A throwaway Core: the freshly built `target/debug/ccore` on a
//! database of its own (created and dropped by the harness on the
//! Postgres `DATABASE_URL` names), configured with an init admin,
//! logging to the module's scratch directory, with request helpers
//! logged in as that admin.
//!
//! Core has no `/health` route: readiness is the login answering.
//! Pods inside a cluster reach the host Core at the docker bridge
//! gateway address, which a Core started with
//! [CoreOptions::reachable_from_containers] binds and takes as its
//! `host` (the host reaches it there too). Nothing else on the
//! machine's network reaches an e2e Core, whose admin password is in
//! the repository, and none takes sign ups.

use std::{
  path::{Path, PathBuf},
  process::{Child, Command, Stdio},
  time::Duration,
};

use cicada_client::reqwest::blocking::Client;
use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_resolver::HasResponse;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{lock::HostLock, process};

/// The admin the init admin config creates.
pub const ADMIN_USERNAME: &str = "admin";
pub const ADMIN_PASSWORD: &str = "changeme-e2e";

/// The Postgres the suite uses: the database tests' `DATABASE_URL`,
/// or the dev compose's.
pub fn database_url() -> String {
  std::env::var("DATABASE_URL")
    .ok()
    .filter(|url| !url.trim().is_empty())
    .unwrap_or_else(|| {
      String::from(
        "postgres://postgres:postgres@localhost:5432/postgres",
      )
    })
}

/// How a module wants its Core.
pub struct CoreOptions {
  /// The module's name: names the database (`cicada_e2e_{module}`)
  /// and the scratch directory.
  pub module: String,
  /// The port Core listens on; each test its own, so a test's
  /// leftovers never answer another's requests.
  pub port: u16,
  /// Bind the docker bridge gateway address instead of the
  /// loopback, and take it as the `host` signed requests are made
  /// for: what runs inside a container (a pod) then reaches Core at
  /// [Core::container_address], and the host at [Core::address],
  /// the same address. Not every interface: the LAN would reach the
  /// e2e Core too.
  pub reachable_from_containers: bool,
  /// Appended to the config file (TOML), after the generated part.
  pub config_tail: String,
  /// A Core binary that the harness runs, and not the binary of the
  /// tree: an older Core, for a test of a device against it. `None`
  /// runs the binary of the tree ([crate::binary]).
  pub binary: Option<PathBuf>,
}

impl CoreOptions {
  pub fn new(module: &str, port: u16) -> CoreOptions {
    CoreOptions {
      module: module.to_string(),
      port,
      reachable_from_containers: false,
      config_tail: String::new(),
      binary: None,
    }
  }
}

/// The public keys of a device record ([Core::device_named]), as
/// Core lists them.
pub fn device_keys(device: &Value) -> Vec<String> {
  device["public_keys"]
    .as_array()
    .into_iter()
    .flatten()
    .filter_map(|key| key["public_key"].as_str().map(String::from))
    .collect()
}

/// A request Core refused: its status and body, for a test asserting
/// a refusal.
#[derive(Debug)]
pub struct Refused {
  pub status: u16,
  pub body: String,
}

impl std::fmt::Display for Refused {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{} {}", self.status, self.body)
  }
}

impl std::error::Error for Refused {}

/// The status of a refusal, if the error is one.
pub fn refused_status(e: &anyhow::Error) -> Option<u16> {
  e.downcast_ref::<Refused>().map(|refused| refused.status)
}

/// A running Core, stopped and its database dropped when dropped.
pub struct Core {
  /// `http://127.0.0.1:{port}` (`http://<docker bridge
  /// gateway>:{port}` when reachable from containers), as the host
  /// reaches it.
  pub address: String,
  /// Core as a container (a pod in the cluster) reaches it, when
  /// [CoreOptions::reachable_from_containers] was set.
  pub container_address: Option<String>,
  /// Where the config, keys and `core.log` are.
  pub scratch: PathBuf,
  /// The admin's session token.
  pub jwt: String,
  database: String,
  http: Client,
  child: Child,
  /// The Core binary, if it is not the binary of the tree
  /// ([CoreOptions::binary]).
  binary: Option<PathBuf>,
  /// The host-wide lock of the module, released after the database
  /// is dropped (fields drop after [Drop::drop]).
  _lock: HostLock,
}

impl Core {
  pub fn start(options: CoreOptions) -> anyhow::Result<Core> {
    // First: everything below (the database on the shared Postgres,
    // the port) is the module's on the whole host, and taking it
    // would destroy another checkout's run of the module.
    let lock = HostLock::acquire(&options.module)?;
    crate::ensure_built();
    // A run starts from nothing: the logs the processes append to
    // must not carry a previous run's lines. A killed run leaves
    // mount directories behind at their restrictive modes (0500
    // secret dirs), which remove_dir_all cannot descend into:
    // reopen them first.
    let scratch = crate::scratch(&options.module);
    make_removable(&scratch);
    std::fs::remove_dir_all(&scratch)
      .or_else(|e| {
        (e.kind() == std::io::ErrorKind::NotFound)
          .then_some(())
          .ok_or(e)
      })
      .with_context(|| format!("clearing {}", scratch.display()))?;
    std::fs::create_dir_all(&scratch)?;
    // The mount roots of the module's Peripheries, which are on a
    // tmpfs and not in the scratch directory.
    let roots = crate::periphery::mount_roots(&scratch);
    make_removable(&roots);
    std::fs::remove_dir_all(&roots)
      .or_else(|e| {
        (e.kind() == std::io::ErrorKind::NotFound)
          .then_some(())
          .ok_or(e)
      })
      .with_context(|| format!("clearing {}", roots.display()))?;
    let database = format!("cicada_e2e_{}", options.module);
    recreate_database(&database)?;
    let (bind_ip, address, container_address) =
      if options.reachable_from_containers {
        let gateway = process::run_text(
          "docker",
          &[
            "network",
            "inspect",
            "bridge",
            "-f",
            "{{(index .IPAM.Config 0).Gateway}}",
          ],
        )
        .context("the docker bridge gateway")?;
        let address = format!("http://{gateway}:{}", options.port);
        (gateway, address.clone(), Some(address))
      } else {
        let address = format!("http://127.0.0.1:{}", options.port);
        (String::from("127.0.0.1"), address, None)
      };
    let config = format!(
      "host = {address:?}\nbind_ip = {bind_ip:?}\nport = {}\nlocal_auth = true\ndisable_user_registration = true\ninit_admin_username = {ADMIN_USERNAME:?}\ninit_admin_password = {ADMIN_PASSWORD:?}\ndatabase.uri = {:?}\nkey_directory = {:?}\nrepo_cache_directory = {:?}\nui_directory = {:?}\nlogging.ansi = false\n{}",
      options.port,
      database_url_for(&database)?,
      scratch.join("keys").display().to_string(),
      scratch.join("repo-cache").display().to_string(),
      scratch.join("ui").display().to_string(),
      options.config_tail,
    );
    std::fs::create_dir_all(scratch.join("keys"))?;
    let config_path = scratch.join("core.config.toml");
    std::fs::write(&config_path, config)?;
    let log = std::fs::File::create(scratch.join("core.log"))?;
    let child = spawn(&config_path, log, options.binary.as_deref())?;
    let http =
      Client::builder().timeout(Duration::from_secs(30)).build()?;
    let mut core = Core {
      address,
      container_address,
      scratch,
      jwt: String::new(),
      database,
      http,
      child,
      binary: options.binary,
      _lock: lock,
    };
    let jwt = crate::wait::until(
      Duration::from_secs(60),
      Duration::from_millis(250),
      || core.login().ok(),
    )
    .with_context(|| {
      format!("Core did not come up: {}", tail(&core.log()))
    })?;
    core.jwt = jwt;
    core.ensure_own_child()?;
    Ok(core)
  }

  /// [Core::restart] with a different binary: `None` is the binary
  /// of the tree. An older Core then becomes the Core of the tree on
  /// the same config and database, as an upgrade does.
  pub fn restart_with(
    &mut self,
    binary: Option<PathBuf>,
  ) -> anyhow::Result<()> {
    self.binary = binary;
    self.restart()
  }

  /// Stops Core and starts it again on the same config and
  /// database, as an upgrade or a restart does to the devices, and
  /// logs in again.
  pub fn restart(&mut self) -> anyhow::Result<()> {
    process::stop(&mut self.child, Duration::from_secs(30));
    let log = std::fs::OpenOptions::new()
      .append(true)
      .create(true)
      .open(self.scratch.join("core.log"))?;
    self.child = spawn(
      &self.scratch.join("core.config.toml"),
      log,
      self.binary.as_deref(),
    )?;
    let jwt = crate::wait::until(
      Duration::from_secs(60),
      Duration::from_millis(250),
      || self.login().ok(),
    )
    .with_context(|| {
      format!("Core did not come back: {}", tail(&self.log()))
    })?;
    self.jwt = jwt;
    self.ensure_own_child()
  }

  /// Checks that the Core answering on the port is this run's child,
  /// not another process on the same port (a leftover, a run of the
  /// module from another checkout): the child still runs, and the
  /// port answers `GET /id` with the id the child logged at startup.
  /// The id derives from the database's oid, so another Core never
  /// answers it, even one on a recreated database of the same name.
  fn ensure_own_child(&mut self) -> anyhow::Result<()> {
    let port = self.address.rsplit(':').next().unwrap_or_default();
    if let Some(status) = self.child.try_wait()? {
      return Err(anyhow!(
        "ccore exited ({status}), yet {} answers: another process \
        serves port {port}. Its log:\n{}",
        self.address,
        tail(&self.log()),
      ));
    }
    let answered = self
      .http
      .get(format!("{}/id", self.address))
      .send()
      .and_then(|response| response.text())
      .context("GET /id")?;
    let logged = crate::wait::until(
      Duration::from_secs(10),
      Duration::from_millis(100),
      || {
        self.log().lines().rev().find_map(|line| {
          let (_, id) = line.split_once("Core Id: ")?;
          id.split_whitespace().next().map(String::from)
        })
      },
    )
    .with_context(|| {
      format!("ccore never logged its id:\n{}", tail(&self.log()))
    })?;
    if answered.trim() != logged {
      return Err(anyhow!(
        "the Core answering on {} is not this run's (it answers id \
        {}, this run's ccore logged {logged}): another process \
        serves port {port}",
        self.address,
        answered.trim(),
      ));
    }
    Ok(())
  }

  /// A fresh session of the admin (a recent login, for the requests
  /// which need one).
  pub fn login(&self) -> anyhow::Result<String> {
    self.login_as(ADMIN_USERNAME, ADMIN_PASSWORD)
  }

  /// A session of the local user `username`: for a client which is
  /// to act with that user's grants, not the admin's.
  pub fn login_as(
    &self,
    username: &str,
    password: &str,
  ) -> anyhow::Result<String> {
    let response = self
      .http
      .post(format!("{}/auth/login/LoginLocalUser", self.address))
      .json(&json!({ "username": username, "password": password }))
      .send()?;
    let status = response.status().as_u16();
    let body: Value = response.json().context("the login answer")?;
    if status != 200 {
      return Err(anyhow!("login answered {status}: {body}"));
    }
    body["data"]["jwt"]
      .as_str()
      .map(String::from)
      .context("no jwt in the login answer")
  }

  /// Logs in again, so the requests needing a recent login (new
  /// credentials) pass after a long wait.
  pub fn relogin(&mut self) -> anyhow::Result<()> {
    self.jwt = self.login()?;
    Ok(())
  }

  fn post(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
    let response = self
      .http
      .post(format!("{}{path}", self.address))
      .bearer_auth(&self.jwt)
      .json(body)
      .send()
      .with_context(|| format!("POST {path}"))?;
    let status = response.status().as_u16();
    let text = response.text().unwrap_or_default();
    if !(200..300).contains(&status) {
      return Err(anyhow::Error::new(Refused { status, body: text }));
    }
    if text.trim().is_empty() {
      return Ok(Value::Null);
    }
    serde_json::from_str(&text)
      .with_context(|| format!("the answer to {path}: {text}"))
  }

  /// A write request by its type name and params, as the UI sends
  /// one; a refusal is a [Refused] error.
  pub fn write_raw(
    &self,
    kind: &str,
    params: Value,
  ) -> anyhow::Result<Value> {
    self.post("/write", &json!({ "type": kind, "params": params }))
  }

  /// A read request by its type name and params.
  pub fn read_raw(
    &self,
    kind: &str,
    params: Value,
  ) -> anyhow::Result<Value> {
    self.post("/read", &json!({ "type": kind, "params": params }))
  }

  /// A typed write request.
  pub fn write<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + HasResponse,
    T::Response: DeserializeOwned,
  {
    let answer = self
      .write_raw(T::req_type(), serde_json::to_value(&request)?)?;
    serde_json::from_value(answer)
      .with_context(|| format!("the answer to {}", T::req_type()))
  }

  /// A typed read request.
  pub fn read<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + HasResponse,
    T::Response: DeserializeOwned,
  {
    let answer = self
      .read_raw(T::req_type(), serde_json::to_value(&request)?)?;
    serde_json::from_value(answer)
      .with_context(|| format!("the answer to {}", T::req_type()))
  }

  /// A request of the auth management api (`/auth/manage`: login
  /// providers, trusted issuers), as the UI sends one.
  pub fn manage_raw(
    &self,
    kind: &str,
    params: Value,
  ) -> anyhow::Result<Value> {
    self.post(
      "/auth/manage",
      &json!({ "type": kind, "params": params }),
    )
  }

  /// Stores a trusted issuer (`CreateTrustedIssuer`), answering it as
  /// stored: with the ids the auth server generated for it and its
  /// rules, which onboarding keys and Vault logins name.
  pub fn create_trusted_issuer(
    &self,
    issuer: Value,
  ) -> anyhow::Result<Value> {
    let item = self.manage_raw("CreateTrustedIssuer", issuer)?;
    Ok(item["issuer"].clone())
  }

  /// The device of the name, as `ListDevices` lists it for the
  /// admin (with its public keys and its live state), None when
  /// there is none.
  pub fn device_named(&self, name: &str) -> Option<Value> {
    self
      .read_raw("ListDevices", json!({}))
      .ok()?
      .as_array()?
      .iter()
      .find(|device| device["name"] == name)
      .cloned()
  }

  /// The audit log rows targeting `name` (`ListLogs` by target name).
  pub fn logs_targeting(
    &self,
    name: &str,
  ) -> anyhow::Result<Vec<Value>> {
    let logs =
      self.read_raw("ListLogs", json!({ "target_names": [name] }))?;
    Ok(logs.as_array().cloned().unwrap_or_default())
  }

  /// The log so far, for assertions on what Core said.
  pub fn log(&self) -> String {
    std::fs::read_to_string(self.scratch.join("core.log"))
      .unwrap_or_default()
  }
}

impl Drop for Core {
  fn drop(&mut self) {
    process::stop(&mut self.child, Duration::from_secs(30));
    if let Err(e) = drop_database(&self.database) {
      eprintln!("leaving the database {}: {e:#}", self.database);
    }
  }
}

/// The last lines of a log, newest first, for an error.
fn tail(log: &str) -> String {
  log.lines().rev().take(20).collect::<Vec<_>>().join("\n")
}

/// Spawns `ccore` on the config, its output to `log`.
fn spawn(
  config_path: &Path,
  log: std::fs::File,
  binary: Option<&Path>,
) -> anyhow::Result<Child> {
  let mut command = Command::new(
    binary
      .map(Path::to_path_buf)
      .unwrap_or_else(|| crate::binary("ccore")),
  );
  command.env_clear();
  command.envs(
    std::env::vars().filter(|(k, _)| !k.starts_with("CICADA_")),
  );
  command
    .env("CICADA_CONFIG_PATH", config_path)
    .env("CICADA_LOGGING_ANSI", "false")
    .current_dir(crate::repo_root())
    .stdout(Stdio::from(log.try_clone()?))
    .stderr(Stdio::from(log))
    .stdin(Stdio::null());
  process::die_with_parent(&mut command);
  command.spawn().context("Failed to start ccore")
}

/// `DATABASE_URL` with the database name swapped, whatever else the
/// url carries (credentials, a `?host=` socket directory, `sslmode`).
fn database_url_for(database: &str) -> anyhow::Result<String> {
  let mut url = cicada_client::reqwest::Url::parse(&database_url())
    .context("DATABASE_URL is not a url")?;
  url.set_path(&format!("/{database}"));
  Ok(url.to_string())
}

fn recreate_database(database: &str) -> anyhow::Result<()> {
  database_admin(&[
    &format!("DROP DATABASE IF EXISTS \"{database}\" WITH (FORCE)"),
    &format!("CREATE DATABASE \"{database}\""),
  ])
}

fn drop_database(database: &str) -> anyhow::Result<()> {
  database_admin(&[&format!(
    "DROP DATABASE IF EXISTS \"{database}\" WITH (FORCE)"
  )])
}

/// Runs the statements on the maintenance database of
/// [database_url].
fn database_admin(statements: &[&str]) -> anyhow::Result<()> {
  use sqlx::Connection as _;
  let runtime = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()?;
  runtime.block_on(async {
    let mut connection =
      sqlx::PgConnection::connect(&database_url()).await.context(
        "Failed to connect to the suite's Postgres (DATABASE_URL)",
      )?;
    for statement in statements {
      sqlx::query(sqlx::AssertSqlSafe(statement.to_string()))
        .execute(&mut connection)
        .await
        .with_context(|| format!("Failed: {statement}"))?;
    }
    Ok(())
  })
}

/// Walks `root` making every directory traversable and writable by
/// the owner (`u+rwx`) and every file writable, so remove_dir_all
/// can take what a killed run left at restrictive modes. Errors are
/// ignored: whatever stays unopenable fails the removal with its
/// own, clearer error.
fn make_removable(root: &std::path::Path) {
  use std::os::unix::fs::PermissionsExt as _;
  let Ok(metadata) = std::fs::symlink_metadata(root) else {
    return;
  };
  if !metadata.is_dir() {
    return;
  }
  let mut mode = metadata.permissions().mode();
  if mode & 0o700 != 0o700 {
    mode |= 0o700;
    let _ = std::fs::set_permissions(
      root,
      std::fs::Permissions::from_mode(mode),
    );
  }
  let Ok(entries) = std::fs::read_dir(root) else {
    return;
  };
  for entry in entries.flatten() {
    make_removable(&entry.path());
  }
}
