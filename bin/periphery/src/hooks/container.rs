//! The `container=` action: restart a container, or send it a signal,
//! through the container engine's API. That is the Docker Engine
//! API, the one engine API with more than one implementation:
//! Docker's own, and Podman's compatibility API (`podman system
//! service`). OCI standardizes the runtime, the images and the
//! registries, not an engine API; containerd and CRI-O serve none
//! over HTTP (`rollout=` and `exec=` cover them). Built on the same
//! http client as [super::http]: a kill is `POST
//! /containers/{id}/kill?signal=`, a restart `POST
//! /containers/{id}/restart`, a `label:` target a filtered `GET
//! /containers/json`.
//!
//! The API is reached at `container_host` (or the spec's `host=`),
//! found when blank (see [ContainerHost::configured]): the socket
//! itself (`unix:///var/run/docker.sock`,
//! `unix:///run/podman/podman.sock`; root equivalent, since whoever
//! talks to it can start a privileged container) or a socket proxy
//! such as tecnativa/docker-socket-proxy limiting what periphery may
//! do (`POST=1 ALLOW_RESTARTS=1` permits exactly stop, restart and
//! kill by name; `label:` targeting also needs `CONTAINERS=1`, which
//! opens the container list, inspect, create and exec).

use std::{
  fmt, os::unix::fs::FileTypeExt as _, path::PathBuf, sync::OnceLock,
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::reqwest::{self, Client, Response, StatusCode};
use mogh_logger::redact_url_credentials;
use serde::Deserialize;

use super::{
  HookChange, ParseContext, RunOutput,
  http::{body_start, excerpt},
  signal::{Signal, parse_signal},
  spec::HookParams,
};

/// Every request path starts with this. Empty selects the engine's
/// current API version; Docker documents that as deprecated, so a
/// pinned `/v1.41` is a one-line change here (Podman's compatibility
/// API takes the same prefix).
const API_PREFIX: &str = "";
/// The sockets a blank `container_host` looks for, in this order:
/// Docker's (which the `podman-docker` package links to Podman's),
/// rootful Podman's, then rootless Podman's under the runtime
/// directory of Periphery's own user (see [candidate_sockets]).
const DOCKER_SOCKET: &str = "/var/run/docker.sock";
const PODMAN_SOCKET: &str = "/run/podman/podman.sock";
const ROOTLESS_PODMAN_SOCKET: &str = "podman/podman.sock";
/// Every request but a restart: listing and killing answer at once.
#[cfg(not(test))]
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A restart answers once the container stopped and started again:
/// its request may take the stop timeout (`timeout=`) plus this.
#[cfg(not(test))]
const START_MARGIN: Duration = Duration::from_secs(30);
#[cfg(test)]
const START_MARGIN: Duration = Duration::from_secs(3);
/// How long a restart without `timeout=` may take. The container's
/// own stop timeout applies then (compose `stop_grace_period`, 10s
/// when unset), which periphery cannot read without an inspect a
/// socket proxy may deny.
#[cfg(not(test))]
const RESTART_CEILING: Duration = Duration::from_secs(300);
#[cfg(test)]
const RESTART_CEILING: Duration = Duration::from_secs(6);
/// `tcp://host` without a port, as the docker CLI reads it.
const DEFAULT_PORT: u16 = 2375;

#[derive(Debug, Clone)]
pub struct ContainerAction {
  pub target: ContainerTarget,
  /// `signal=`: kill with it instead of restarting.
  pub signal: Option<Signal>,
  /// `timeout=`: seconds a restart waits for the container to stop
  /// before killing it (the API's `t`). Unset, the container's own
  /// stop timeout applies.
  pub stop_timeout: Option<u64>,
  /// `all=`: a label also matches stopped containers, which a
  /// restart then starts.
  pub all: bool,
  pub host: ContainerHost,
  client: Client,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerTarget {
  Name(String),
  Label { key: String, value: Option<String> },
}

impl fmt::Display for ContainerTarget {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      ContainerTarget::Name(name) => f.write_str(name),
      ContainerTarget::Label {
        key,
        value: Some(value),
      } => write!(f, "label:{key}={value}"),
      ContainerTarget::Label { key, value: None } => {
        write!(f, "label:{key}")
      }
    }
  }
}

/// Where the engine's API is: `DOCKER_HOST` / `CONTAINER_HOST`
/// syntax, see [Self::parse].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerHost {
  Unix(PathBuf),
  /// The base url, no trailing slash.
  Http(String),
}

impl ContainerHost {
  /// The configured `container_host`, or blank the first engine
  /// socket of [candidate_sockets] which exists, found and logged
  /// once. None existing, the Docker socket stands: the hook parses,
  /// and each run reports the missing socket.
  pub fn configured(value: &str) -> anyhow::Result<ContainerHost> {
    if !value.trim().is_empty() {
      return ContainerHost::parse(value).context(
        "Invalid container_host in the periphery config or environment",
      );
    }
    static FOUND: OnceLock<ContainerHost> = OnceLock::new();
    Ok(
      FOUND
        .get_or_init(|| {
          let candidates = candidate_sockets(
            std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
          );
          match autodetect(&candidates) {
            Some(path) => {
              info!(
                "[HOOK] container: container_host is unset, using the engine socket at {}",
                path.display()
              );
              ContainerHost::Unix(path)
            }
            None => {
              warn!(
                "[HOOK] container: container_host is unset, and no engine socket exists at {} | set container_host, or bind the socket into the container",
                candidates
                  .iter()
                  .map(|path| path.display().to_string())
                  .collect::<Vec<_>>()
                  .join(", ")
              );
              ContainerHost::Unix(PathBuf::from(DOCKER_SOCKET))
            }
          }
        })
        .clone(),
    )
  }

  /// `DOCKER_HOST` / `CONTAINER_HOST` syntax: `unix:///path.sock` (or
  /// a bare absolute path), `tcp://host[:2375]`, `http(s)://host:port`.
  pub fn parse(host: &str) -> anyhow::Result<ContainerHost> {
    let host = host.trim();
    if let Some(path) = host.strip_prefix("unix://") {
      if path.is_empty() {
        return Err(anyhow!(
          "Invalid container host {host:?} | no socket path"
        ));
      }
      return Ok(ContainerHost::Unix(PathBuf::from(path)));
    }
    if host.starts_with('/') {
      return Ok(ContainerHost::Unix(PathBuf::from(host)));
    }
    if let Some(rest) = host.strip_prefix("tcp://") {
      let rest = rest.trim_end_matches('/');
      if rest.is_empty() {
        return Err(anyhow!(
          "Invalid container host {:?} | no address",
          redact_url_credentials(host)
        ));
      }
      let address = rest.rsplit_once('@').map_or(rest, |(_, a)| a);
      let url = if has_port(address) {
        format!("http://{rest}")
      } else {
        format!("http://{rest}:{DEFAULT_PORT}")
      };
      return http_base(&url, host).map(ContainerHost::Http);
    }
    if host.starts_with("http://") || host.starts_with("https://") {
      return http_base(host, host).map(ContainerHost::Http);
    }
    Err(anyhow!(
      "Invalid container host {:?} | expected unix:///path/to/engine.sock, tcp://host:2375 or http://host:2375",
      redact_url_credentials(host)
    ))
  }

  /// The base of every request url: the host part is ignored on a
  /// unix socket, but the url needs one.
  fn base(&self) -> &str {
    match self {
      ContainerHost::Unix(_) => "http://docker",
      ContainerHost::Http(base) => base,
    }
  }
}

/// The base url of a tcp:// or http(s):// host (`host`, as given,
/// for messages): no trailing slash, no query, and no credentials.
/// Those would end up in log lines, and the daemon takes none, so
/// both schemes drop them alike with a warning.
fn http_base(url: &str, host: &str) -> anyhow::Result<String> {
  let mut url = reqwest::Url::parse(url).map_err(|e| {
    anyhow!(
      "Invalid container host {:?} | {e}",
      redact_url_credentials(host)
    )
  })?;
  if !url.username().is_empty() || url.password().is_some() {
    warn!(
      "Ignoring the credentials in container host {:?} | the engine's API takes none, and they would be logged",
      redact_url_credentials(host)
    );
  }
  let _ = url.set_username("");
  let _ = url.set_password(None);
  url.set_query(None);
  url.set_fragment(None);
  Ok(url.to_string().trim_end_matches('/').to_string())
}

/// Whether `host[:port]` ends in a port, an IPv6 literal in brackets
/// (`[::1]`, `[::1]:2376`) included.
fn has_port(address: &str) -> bool {
  let after_host = match address.rsplit_once(']') {
    Some((_, rest)) => rest,
    None => address,
  };
  matches!(
    after_host.rsplit_once(':'),
    Some((_, port))
      if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
  )
}

/// Docker's container name rule, Podman's too, and what the socket
/// proxy's path filter accepts.
fn valid_container_name(name: &str) -> bool {
  let mut chars = name.chars();
  name.len() >= 2
    && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
    && chars.all(|c| {
      c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
    })
}

#[derive(Deserialize)]
struct ContainerSummary {
  #[serde(rename = "Id")]
  id: String,
  #[serde(rename = "Names", default)]
  names: Vec<String>,
}

#[derive(Deserialize)]
struct ApiError {
  message: String,
}

impl ContainerAction {
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<ContainerAction> {
    let target = match target.strip_prefix("label:") {
      Some(label) => {
        let label = label.trim();
        let (key, value) = match label.split_once('=') {
          Some((key, value)) => {
            (key.trim(), Some(value.trim().to_string()))
          }
          None => (label, None),
        };
        if key.is_empty() {
          return Err(anyhow!(
            "Invalid container=label:{label} | expected label:<key>=<value> or label:<key>"
          ));
        }
        ContainerTarget::Label {
          key: key.to_string(),
          value,
        }
      }
      None => {
        if !valid_container_name(target) {
          return Err(anyhow!(
            "Invalid container={target} | a container name is letters, digits, '_', '.' and '-', or use label:<key>=<value>"
          ));
        }
        ContainerTarget::Name(target.to_string())
      }
    };
    let host = match params.one("host") {
      Some(host) => ContainerHost::parse(host)?,
      None => ContainerHost::configured(ctx.container_host)?,
    };
    let signal =
      params.one("signal").map(parse_signal).transpose()?;
    // Both consumed, so neither is reported as unknown.
    let timeout = params.one("timeout");
    let stop_timeout = match timeout.or(params.one("t")) {
      None => None,
      Some(value) => match crate::options::parse_duration(value) {
        Ok(duration) => Some(duration.as_secs()),
        Err(e) => {
          warn!(
            "Invalid hook spec parameter timeout={value}, using the container's own stop timeout | {e:#}"
          );
          None
        }
      },
    };
    let all = params.bool("all", false);

    let mut builder = Client::builder()
      .timeout(CLIENT_TIMEOUT)
      .connect_timeout(CONNECT_TIMEOUT)
      .redirect(reqwest::redirect::Policy::none());
    if let ContainerHost::Unix(path) = &host {
      builder = builder.unix_socket(path.clone());
    }
    let client = builder
      .build()
      .context("Failed to build the container API client")?;

    Ok(ContainerAction {
      target,
      signal,
      stop_timeout,
      all,
      host,
      client,
    })
  }

  pub fn describe(&self) -> String {
    match &self.signal {
      Some(signal) => {
        format!("container kill -s {signal} {}", self.target)
      }
      None => format!("container restart {}", self.target),
    }
  }

  pub async fn run(
    &self,
    _change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let containers = self.resolve().await?;
    if containers.is_empty() {
      warn!(
        "[HOOK] container: no container matches {} | nothing to {}",
        self.target,
        self.verb()
      );
      output.push(format!(
        "no container matches {}, nothing to {}",
        self.target,
        self.verb()
      ));
      return Ok(());
    }
    // One after another, a rolling restart of label-matched
    // replicas. Each request carries its own timeout, which bounds
    // the attempt (the dispatcher sets none for container).
    let mut failed = None;
    for (id, name) in containers {
      if let Err(e) = self.act(&id, &name, output).await {
        failed.get_or_insert(e);
      }
    }
    // A retry hits the ones that succeeded again: a spare restart
    // beats a container left on stale configuration.
    failed.map_or(Ok(()), Err)
  }

  /// How long a restart request may take: the stop timeout plus
  /// the start, or [RESTART_CEILING] when the container's own stop
  /// timeout applies.
  fn restart_timeout(&self) -> Duration {
    match self.stop_timeout {
      Some(t) => Duration::from_secs(t).saturating_add(START_MARGIN),
      None => RESTART_CEILING,
    }
  }

  fn verb(&self) -> String {
    match &self.signal {
      Some(signal) => format!("send {signal}"),
      None => "restart".to_string(),
    }
  }

  fn url(&self, path: &str) -> String {
    format!("{}{API_PREFIX}{path}", self.host.base())
  }

  /// The containers to act on, as `(id or name, display name)`.
  async fn resolve(&self) -> anyhow::Result<Vec<(String, String)>> {
    let ContainerTarget::Label { key, value } = &self.target else {
      let ContainerTarget::Name(name) = &self.target else {
        unreachable!();
      };
      return Ok(vec![(name.clone(), name.clone())]);
    };
    let filter = match value {
      Some(value) => format!("{key}={value}"),
      None => key.clone(),
    };
    let filters =
      serde_json::json!({ "label": [filter] }).to_string();
    let url = self.url("/containers/json");
    let response = self
      .client
      .get(&url)
      .query(&[
        ("all", if self.all { "true" } else { "false" }),
        ("filters", filters.as_str()),
      ])
      .send()
      .await
      .map_err(|e| {
        anyhow!(
          "container: failed to list containers | {}",
          e.without_url()
        )
      })?;
    let status = response.status();
    if !status.is_success() {
      let message = error_message(response).await;
      return match status.as_u16() {
        403 => {
          warn!(
            "[HOOK] container: listing containers by label denied ({status}: {message}) | a socket proxy must allow it for label targeting (tecnativa/docker-socket-proxy: CONTAINERS=1), or target the container by name"
          );
          Ok(Vec::new())
        }
        400..=499 => {
          warn!(
            "[HOOK] container: listing containers failed ({status}: {message}), not retrying"
          );
          Ok(Vec::new())
        }
        _ => Err(anyhow!(
          "container: listing containers failed | {status}: {message}"
        )),
      };
    }
    let containers = response
      .json::<Vec<ContainerSummary>>()
      .await
      .map_err(|e| {
      anyhow!(
        "container: unexpected container list | {}",
        e.without_url()
      )
    })?;
    Ok(
      containers
        .into_iter()
        .map(|container| {
          let name = container
            .names
            .first()
            .map(|name| name.trim_start_matches('/').to_string())
            .unwrap_or_else(|| {
              container.id.chars().take(12).collect()
            });
          (container.id, name)
        })
        .collect(),
    )
  }

  async fn act(
    &self,
    id: &str,
    name: &str,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let (request, what) = match &self.signal {
      Some(signal) => (
        self.client.post(format!(
          "{}?signal={signal}",
          self.url(&format!("/containers/{id}/kill"))
        )),
        format!("send {signal} to container {name}"),
      ),
      None => {
        let mut url = self.url(&format!("/containers/{id}/restart"));
        if let Some(t) = self.stop_timeout {
          url.push_str(&format!("?t={t}"));
        }
        // The daemon answers once the container is back up.
        (
          self.client.post(url).timeout(self.restart_timeout()),
          format!("restart container {name}"),
        )
      }
    };
    let response = request.send().await.map_err(|e| {
      anyhow!("container: failed to {what} | {}", e.without_url())
    })?;
    let status = response.status();
    match status.as_u16() {
      204 => {
        debug!("[HOOK] container: {what}: done");
        output.push(format!("{what}: done"));
        Ok(())
      }
      304 => {
        info!("[HOOK] container: {what}: already done");
        output.push(format!("{what}: already done"));
        Ok(())
      }
      409 => {
        let message = error_message(response).await;
        info!(
          "[HOOK] container: container {name} is not running, nothing to {} | {message}",
          self.verb(),
        );
        output.push(format!(
          "container {name} is not running, nothing to {}",
          self.verb()
        ));
        Ok(())
      }
      404 => {
        warn!(
          "[HOOK] container: no such container: {name} | check the name / label of the hook"
        );
        output.push(format!("no such container: {name}"));
        Ok(())
      }
      403 => {
        let message = error_message(response).await;
        warn!(
          "[HOOK] container: {what}: denied ({message}) | a socket proxy must allow it (tecnativa/docker-socket-proxy: POST=1 ALLOW_RESTARTS=1, and CONTAINERS=1 for label targeting)"
        );
        output.push(format!("{what}: denied ({message})"));
        Ok(())
      }
      400..=499 => {
        let message = error_message(response).await;
        warn!(
          "[HOOK] container: {what}: {status}, not retrying | {message}"
        );
        output.push(format!(
          "{what}: {status}, not retrying | {message}"
        ));
        Ok(())
      }
      _ => Err(anyhow!(
        "container: {what}: {status} | {}",
        error_message(response).await
      )),
    }
  }
}

/// The engine's `{"message": ...}` error body (Docker's and Podman's
/// alike), or an excerpt of whatever came back.
async fn error_message(response: Response) -> String {
  let status: StatusCode = response.status();
  let body = body_start(response).await;
  match serde_json::from_str::<ApiError>(&body) {
    Ok(error) => error.message,
    Err(_) if body.trim().is_empty() => status.to_string(),
    Err(_) => excerpt(&body),
  }
}

/// The sockets a blank `container_host` looks for, in order: Docker's
/// ([DOCKER_SOCKET], which the `podman-docker` package links to
/// Podman's), rootful Podman's ([PODMAN_SOCKET]), then rootless
/// Podman's under `runtime_dir` (`$XDG_RUNTIME_DIR`, else `/run/user/`
/// of Periphery's own uid).
fn candidate_sockets(runtime_dir: Option<PathBuf>) -> Vec<PathBuf> {
  let runtime_dir = runtime_dir.unwrap_or_else(|| {
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/run/user/{uid}"))
  });
  vec![
    PathBuf::from(DOCKER_SOCKET),
    PathBuf::from(PODMAN_SOCKET),
    runtime_dir.join(ROOTLESS_PODMAN_SOCKET),
  ]
}

/// The first of `candidates` which is a socket. A bind mount of a
/// socket the host never had is a directory, passed over.
fn autodetect(candidates: &[PathBuf]) -> Option<PathBuf> {
  candidates
    .iter()
    .find(|path| {
      std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.file_type().is_socket())
    })
    .cloned()
}

#[cfg(test)]
mod tests {
  use super::{
    super::{
      HookTrigger,
      http::testing::{serve, serve_after},
      spec::HookParams,
    },
    *,
  };

  fn action(target: &str, rest: &str, host: &str) -> ContainerAction {
    let ctx = ParseContext {
      default_mount_root: std::path::Path::new("/run/cicada"),
      container_host: host,
      mountpoints: &[],
    };
    let mut params = HookParams::new(rest);
    ContainerAction::parse(target, &mut params, &ctx).unwrap()
  }

  fn change() -> HookChange {
    HookChange {
      mounts: Vec::new(),
      trigger: HookTrigger::Sync,
    }
  }

  #[test]
  fn hosts_parse_in_docker_host_syntax() {
    assert_eq!(
      ContainerHost::parse("unix:///var/run/docker.sock").unwrap(),
      ContainerHost::Unix(PathBuf::from("/var/run/docker.sock"))
    );
    assert_eq!(
      ContainerHost::parse("/run/podman/podman.sock").unwrap(),
      ContainerHost::Unix(PathBuf::from("/run/podman/podman.sock"))
    );
    assert_eq!(
      ContainerHost::parse("tcp://proxy").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://proxy:2376/").unwrap(),
      ContainerHost::Http("http://proxy:2376".into())
    );
    assert_eq!(
      ContainerHost::parse("http://127.0.0.1:2375/").unwrap(),
      ContainerHost::Http("http://127.0.0.1:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://[::1]").unwrap(),
      ContainerHost::Http("http://[::1]:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://[::1]:2376").unwrap(),
      ContainerHost::Http("http://[::1]:2376".into())
    );
    // Credentials are dropped whatever the scheme: the daemon
    // takes none, and they would be logged.
    assert_eq!(
      ContainerHost::parse("http://u:p@host:2375/?x=1").unwrap(),
      ContainerHost::Http("http://host:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://u:p@proxy:2375").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://u:p@proxy").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://u:2376@proxy").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    let err = ContainerHost::parse("tcp://u:secret@").unwrap_err();
    assert!(!format!("{err:#}").contains("secret"), "{err:#}");
    assert!(ContainerHost::parse("unix://").is_err());
    assert!(ContainerHost::parse("tcp://").is_err());
    assert!(ContainerHost::parse("proxy:2375").is_err());
    assert!(ContainerHost::parse("ssh://host").is_err());

    // The spec's host= overrides the configured one.
    let overridden =
      action("app", "host=tcp://other", "unix:///x.sock");
    assert_eq!(
      overridden.host,
      ContainerHost::Http("http://other:2375".into())
    );
    let configured = action("app", "", "tcp://cfg:2375");
    assert_eq!(
      configured.host,
      ContainerHost::Http("http://cfg:2375".into())
    );
  }

  #[test]
  fn container_names() {
    assert!(valid_container_name("app"));
    assert!(valid_container_name("my_app.v2-x"));
    assert!(valid_container_name("0123abcd"));
    assert!(!valid_container_name("a"));
    assert!(!valid_container_name("-app"));
    assert!(!valid_container_name("app name"));
    assert!(!valid_container_name("app/x"));
  }

  /// A blank `container_host` takes the first of the candidate
  /// sockets which exists and is a socket: a bind mount of a socket
  /// the host never had is a directory, passed over. None, and the
  /// Docker socket stands, the hook parsing either way.
  #[test]
  fn a_blank_host_finds_the_first_engine_socket() {
    let root = crate::tests::util::temp_root("container-autodetect");
    let missing = root.join("missing.sock");
    let dir = root.join("dir.sock");
    std::fs::create_dir(&dir).unwrap();
    let podman = root.join("podman.sock");
    let _podman =
      std::os::unix::net::UnixListener::bind(&podman).unwrap();
    let later = root.join("later.sock");
    let _later =
      std::os::unix::net::UnixListener::bind(&later).unwrap();
    assert_eq!(
      autodetect(&[
        missing.clone(),
        dir.clone(),
        podman.clone(),
        later
      ]),
      Some(podman)
    );
    assert_eq!(autodetect(&[missing, dir]), None);
    assert!(matches!(
      ContainerHost::configured(" ").unwrap(),
      ContainerHost::Unix(_)
    ));
    assert_eq!(
      candidate_sockets(Some(PathBuf::from("/run/user/1000"))),
      [
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/podman/podman.sock"),
        PathBuf::from("/run/user/1000/podman/podman.sock"),
      ]
    );
    let own = candidate_sockets(None);
    assert!(own[2].starts_with("/run/user/"), "{own:?}");
    let _ = std::fs::remove_dir_all(&root);
  }

  #[tokio::test]
  async fn kill_and_restart_by_name() {
    let (base, mut requests) = serve(vec![
      (204, ""),
      (409, r#"{"message":"Container app is not running"}"#),
      (404, r#"{"message":"No such container: app"}"#),
      (403, ""),
      (500, "boom"),
      (204, ""),
    ])
    .await;

    let kill = action("app", "signal=HUP", &base);
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/containers/app/kill?signal=SIGHUP");

    // Not running, missing, denied: done, no retry.
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    // A daemon error is retried.
    let err = kill
      .run(&change(), &RunOutput::new())
      .await
      .unwrap_err()
      .to_string();
    assert!(err.contains("500") && err.contains("boom"), "{err}");
    requests.recv().await.unwrap();

    let restart = action("app", "timeout=5", &base);
    restart.run(&change(), &RunOutput::new()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(request.path, "/containers/app/restart?t=5");
  }

  /// A restart answers once the container is back up: the request
  /// waits for the stop timeout plus the start, not the timeout of
  /// the other requests (which would count it failed, and the retry
  /// restart the container again). The test build shortens the
  /// three constants (a paused clock races the real sockets).
  #[tokio::test]
  async fn a_restart_waits_for_its_stop_timeout() {
    let delay = CLIENT_TIMEOUT + Duration::from_secs(1);
    let (restart_base, mut requests) =
      serve_after(delay, vec![(204, "")]).await;
    let (ceiling_base, _ceiling_requests) =
      serve_after(delay, vec![(204, "")]).await;
    let (kill_base, _kill_requests) =
      serve_after(delay, vec![(204, "")]).await;

    let restart = action("app", "timeout=2", &restart_base);
    assert_eq!(
      restart.restart_timeout(),
      Duration::from_secs(2) + START_MARGIN
    );
    // Without timeout=, the container's own stop timeout applies,
    // bounded by the ceiling.
    let ceiling = action("app", "", &ceiling_base);
    assert_eq!(ceiling.restart_timeout(), RESTART_CEILING);
    // A kill answers at once, and keeps the short timeout.
    let kill = action("app", "signal=HUP", &kill_base);

    let change = change();
    let output = RunOutput::new();
    let (restarted, ceilinged, killed) = tokio::join!(
      restart.run(&change, &output),
      ceiling.run(&change, &output),
      kill.run(&change, &output)
    );
    restarted.unwrap();
    ceilinged.unwrap();
    assert!(killed.is_err());
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/containers/app/restart?t=2"
    );
  }

  #[tokio::test]
  async fn label_targets_resolve_through_the_list() {
    let (base, mut requests) = serve(vec![
      (
        200,
        r#"[{"Id":"aaaa","Names":["/one"]},{"Id":"bbbb","Names":[]}]"#,
      ),
      (204, ""),
      (204, ""),
      (200, "[]"),
      (403, ""),
    ])
    .await;

    let action = action("label:cicada.reload=app", "", &base);
    action.run(&change(), &RunOutput::new()).await.unwrap();
    let list = requests.recv().await.unwrap();
    assert_eq!(list.method, "GET");
    let (path, query) = list.path.split_once('?').unwrap();
    assert_eq!(path, "/containers/json");
    let query = query
      .split('&')
      .map(|kv| kv.split_once('=').unwrap())
      .collect::<Vec<_>>();
    assert_eq!(query[0], ("all", "false"));
    let filters: serde_json::Value =
      serde_json::from_str(&percent_decode(query[1].1)).unwrap();
    assert_eq!(
      filters,
      serde_json::json!({ "label": ["cicada.reload=app"] })
    );
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/containers/aaaa/restart"
    );
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/containers/bbbb/restart"
    );

    // No match: nothing posted. Denied: nothing posted either.
    action.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    action.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    assert!(requests.try_recv().is_err());
  }

  fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
      if bytes[i] == b'%' && i + 2 < bytes.len() + 1 {
        let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
        out.push(u8::from_str_radix(hex, 16).unwrap());
        i += 3;
      } else if bytes[i] == b'+' {
        out.push(b' ');
        i += 1;
      } else {
        out.push(bytes[i]);
        i += 1;
      }
    }
    String::from_utf8(out).unwrap()
  }
}
