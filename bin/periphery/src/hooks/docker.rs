//! The `docker=` action: restart a container, or send it a signal,
//! through the Docker Engine API. Built on the same http client as
//! [super::http]: a kill is `POST /containers/{id}/kill?signal=`, a
//! restart `POST /containers/{id}/restart`.
//!
//! The API is reached at `docker_host` (or the spec's `host=`): the
//! socket itself (`unix:///var/run/docker.sock`, root equivalent,
//! since whoever talks to it can start a privileged container) or a
//! socket proxy such as tecnativa/docker-socket-proxy limiting what
//! periphery may do (`POST=1 ALLOW_RESTARTS=1` permits exactly stop,
//! restart and kill by name; `label:` targeting also needs
//! `CONTAINERS=1`, which opens the container list, inspect, create
//! and exec).

use std::{fmt, path::PathBuf, time::Duration};

use anyhow::{Context as _, anyhow};
use cicada_client::{
  entities::config::periphery::sanitize_url,
  reqwest::{self, Client, Response, StatusCode},
};
use serde::Deserialize;

use super::{
  HookChange, ParseContext,
  http::excerpt,
  signal::{Signal, parse_signal},
  spec::HookParams,
};

/// Every request path starts with this. Empty selects the daemon's
/// current API version; the API documents that as deprecated, so a
/// pinned `/v1.41` is a one-line change here.
const DOCKER_API_PREFIX: &str = "";
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The dispatcher's bound on one attempt: a label may resolve to
/// several containers.
pub(super) const TIMEOUT_BOUND: Duration = Duration::from_secs(60);
/// `tcp://host` without a port, as the docker CLI reads it.
const DEFAULT_PORT: u16 = 2375;

#[derive(Debug, Clone)]
pub struct DockerAction {
  pub target: DockerTarget,
  /// `signal=`: kill with it instead of restarting.
  pub signal: Option<Signal>,
  /// `timeout=`: seconds a restart waits before killing (docker's
  /// `t`, default 10 on the daemon).
  pub stop_timeout: Option<u64>,
  /// `all=`: a label also matches stopped containers, which a
  /// restart then starts.
  pub all: bool,
  pub host: DockerHost,
  client: Client,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerTarget {
  Name(String),
  Label { key: String, value: Option<String> },
}

impl fmt::Display for DockerTarget {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      DockerTarget::Name(name) => f.write_str(name),
      DockerTarget::Label {
        key,
        value: Some(value),
      } => write!(f, "label:{key}={value}"),
      DockerTarget::Label { key, value: None } => {
        write!(f, "label:{key}")
      }
    }
  }
}

/// Where the Docker API is: `DOCKER_HOST` syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerHost {
  Unix(PathBuf),
  /// The base url, no trailing slash.
  Http(String),
}

impl DockerHost {
  pub fn parse(host: &str) -> anyhow::Result<DockerHost> {
    let host = host.trim();
    if let Some(path) = host.strip_prefix("unix://") {
      if path.is_empty() {
        return Err(anyhow!(
          "Invalid docker host {host:?} | no socket path"
        ));
      }
      return Ok(DockerHost::Unix(PathBuf::from(path)));
    }
    if host.starts_with('/') {
      return Ok(DockerHost::Unix(PathBuf::from(host)));
    }
    if let Some(rest) = host.strip_prefix("tcp://") {
      let rest = rest.trim_end_matches('/');
      if rest.is_empty() {
        return Err(anyhow!(
          "Invalid docker host {host:?} | no address"
        ));
      }
      let base = if has_port(rest) {
        format!("http://{rest}")
      } else {
        format!("http://{rest}:{DEFAULT_PORT}")
      };
      return Ok(DockerHost::Http(base));
    }
    if host.starts_with("http://") || host.starts_with("https://") {
      let mut url = reqwest::Url::parse(host).map_err(|e| {
        anyhow!("Invalid docker host {:?} | {e}", sanitize_url(host))
      })?;
      // Credentials would end up in log lines, and the daemon
      // takes none anyway.
      let _ = url.set_username("");
      let _ = url.set_password(None);
      url.set_query(None);
      url.set_fragment(None);
      return Ok(DockerHost::Http(
        url.to_string().trim_end_matches('/').to_string(),
      ));
    }
    Err(anyhow!(
      "Invalid docker host {:?} | expected unix:///path/to/docker.sock, tcp://host:2375 or http://host:2375",
      sanitize_url(host)
    ))
  }

  /// The base of every request url: the host part is ignored on a
  /// unix socket, but the url needs one.
  fn base(&self) -> &str {
    match self {
      DockerHost::Unix(_) => "http://docker",
      DockerHost::Http(base) => base,
    }
  }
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

/// Docker's own container name rule, and what the socket proxy's
/// path filter accepts.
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
struct DockerError {
  message: String,
}

impl DockerAction {
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<DockerAction> {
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
            "Invalid docker=label:{label} | expected label:<key>=<value> or label:<key>"
          ));
        }
        DockerTarget::Label {
          key: key.to_string(),
          value,
        }
      }
      None => {
        if !valid_container_name(target) {
          return Err(anyhow!(
            "Invalid docker={target} | a container name is letters, digits, '_', '.' and '-', or use label:<key>=<value>"
          ));
        }
        DockerTarget::Name(target.to_string())
      }
    };
    let host = match params.one("host") {
      Some(host) => DockerHost::parse(host)?,
      None => DockerHost::parse(ctx.docker_host)
        .context("Invalid docker_host in the periphery config")?,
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
            "Invalid hook spec parameter timeout={value}, using docker's default | {e:#}"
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
    if let DockerHost::Unix(path) = &host {
      builder = builder.unix_socket(path.clone());
    }
    let client = builder
      .build()
      .context("Failed to build the docker client")?;

    Ok(DockerAction {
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
        format!("docker kill -s {signal} {}", self.target)
      }
      None => format!("docker restart {}", self.target),
    }
  }

  pub async fn run(
    &self,
    _change: &HookChange,
  ) -> anyhow::Result<()> {
    let containers = self.resolve().await?;
    if containers.is_empty() {
      warn!(
        "[HOOK] docker: no container matches {} | nothing to {}",
        self.target,
        self.verb()
      );
      return Ok(());
    }
    let mut failed = None;
    for (id, name) in containers {
      if let Err(e) = self.act(&id, &name).await {
        failed.get_or_insert(e);
      }
    }
    // A retry hits the ones that succeeded again: a spare restart
    // beats a container left on stale configuration.
    failed.map_or(Ok(()), Err)
  }

  fn verb(&self) -> String {
    match &self.signal {
      Some(signal) => format!("send {signal}"),
      None => "restart".to_string(),
    }
  }

  fn url(&self, path: &str) -> String {
    format!("{}{DOCKER_API_PREFIX}{path}", self.host.base())
  }

  /// The containers to act on, as `(id or name, display name)`.
  async fn resolve(&self) -> anyhow::Result<Vec<(String, String)>> {
    let DockerTarget::Label { key, value } = &self.target else {
      let DockerTarget::Name(name) = &self.target else {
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
          "docker: failed to list containers | {}",
          e.without_url()
        )
      })?;
    let status = response.status();
    if !status.is_success() {
      let message = error_message(response).await;
      return match status.as_u16() {
        403 => {
          warn!(
            "[HOOK] docker: listing containers by label denied ({status}: {message}) | a docker socket proxy needs CONTAINERS=1 for label targeting, or target the container by name"
          );
          Ok(Vec::new())
        }
        400..=499 => {
          warn!(
            "[HOOK] docker: listing containers failed ({status}: {message}), not retrying"
          );
          Ok(Vec::new())
        }
        _ => Err(anyhow!(
          "docker: listing containers failed | {status}: {message}"
        )),
      };
    }
    let containers = response
      .json::<Vec<ContainerSummary>>()
      .await
      .map_err(|e| {
      anyhow!(
        "docker: unexpected container list | {}",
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

  async fn act(&self, id: &str, name: &str) -> anyhow::Result<()> {
    let (url, what) = match &self.signal {
      Some(signal) => (
        format!(
          "{}?signal={signal}",
          self.url(&format!("/containers/{id}/kill"))
        ),
        format!("send {signal} to container {name}"),
      ),
      None => {
        let mut url = self.url(&format!("/containers/{id}/restart"));
        if let Some(t) = self.stop_timeout {
          url.push_str(&format!("?t={t}"));
        }
        (url, format!("restart container {name}"))
      }
    };
    let response =
      self.client.post(&url).send().await.map_err(|e| {
        anyhow!("docker: failed to {what} | {}", e.without_url())
      })?;
    let status = response.status();
    match status.as_u16() {
      204 => {
        info!("[HOOK] docker: {what}: done");
        Ok(())
      }
      304 => {
        info!("[HOOK] docker: {what}: already done");
        Ok(())
      }
      409 => {
        info!(
          "[HOOK] docker: container {name} is not running, nothing to {} | {}",
          self.verb(),
          error_message(response).await
        );
        Ok(())
      }
      404 => {
        warn!(
          "[HOOK] docker: no such container: {name} | check the name / label of the hook"
        );
        Ok(())
      }
      403 => {
        warn!(
          "[HOOK] docker: {what}: denied ({}) | a docker socket proxy needs POST=1 ALLOW_RESTARTS=1 (and CONTAINERS=1 for label targeting)",
          error_message(response).await
        );
        Ok(())
      }
      400..=499 => {
        warn!(
          "[HOOK] docker: {what}: {status}, not retrying | {}",
          error_message(response).await
        );
        Ok(())
      }
      _ => Err(anyhow!(
        "docker: {what}: {status} | {}",
        error_message(response).await
      )),
    }
  }
}

/// Docker's `{"message": ...}` error body, or an excerpt of
/// whatever came back.
async fn error_message(response: Response) -> String {
  let status: StatusCode = response.status();
  let body = response.text().await.unwrap_or_default();
  match serde_json::from_str::<DockerError>(&body) {
    Ok(error) => error.message,
    Err(_) if body.trim().is_empty() => status.to_string(),
    Err(_) => excerpt(&body),
  }
}

#[cfg(test)]
mod tests {
  use super::{
    super::{HookTrigger, http::testing::serve, spec::HookParams},
    *,
  };

  fn action(target: &str, rest: &str, host: &str) -> DockerAction {
    let ctx = ParseContext {
      default_mount_root: std::path::Path::new("/run/cicada"),
      docker_host: host,
    };
    let mut params = HookParams::new(rest);
    DockerAction::parse(target, &mut params, &ctx).unwrap()
  }

  fn change() -> HookChange {
    HookChange {
      mounts: Vec::new(),
      trigger: HookTrigger::Sync,
    }
  }

  #[test]
  fn hosts_parse_like_docker_host() {
    assert_eq!(
      DockerHost::parse("unix:///var/run/docker.sock").unwrap(),
      DockerHost::Unix(PathBuf::from("/var/run/docker.sock"))
    );
    assert_eq!(
      DockerHost::parse("/run/podman/podman.sock").unwrap(),
      DockerHost::Unix(PathBuf::from("/run/podman/podman.sock"))
    );
    assert_eq!(
      DockerHost::parse("tcp://proxy").unwrap(),
      DockerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      DockerHost::parse("tcp://proxy:2376/").unwrap(),
      DockerHost::Http("http://proxy:2376".into())
    );
    assert_eq!(
      DockerHost::parse("http://127.0.0.1:2375/").unwrap(),
      DockerHost::Http("http://127.0.0.1:2375".into())
    );
    assert_eq!(
      DockerHost::parse("tcp://[::1]").unwrap(),
      DockerHost::Http("http://[::1]:2375".into())
    );
    assert_eq!(
      DockerHost::parse("tcp://[::1]:2376").unwrap(),
      DockerHost::Http("http://[::1]:2376".into())
    );
    assert_eq!(
      DockerHost::parse("http://u:p@host:2375/?x=1").unwrap(),
      DockerHost::Http("http://host:2375".into())
    );
    assert!(DockerHost::parse("unix://").is_err());
    assert!(DockerHost::parse("tcp://").is_err());
    assert!(DockerHost::parse("proxy:2375").is_err());
    assert!(DockerHost::parse("ssh://host").is_err());

    // The spec's host= overrides the configured one.
    let overridden =
      action("app", "host=tcp://other", "unix:///x.sock");
    assert_eq!(
      overridden.host,
      DockerHost::Http("http://other:2375".into())
    );
    let configured = action("app", "", "tcp://cfg:2375");
    assert_eq!(
      configured.host,
      DockerHost::Http("http://cfg:2375".into())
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
    kill.run(&change()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/containers/app/kill?signal=SIGHUP");

    // Not running, missing, denied: done, no retry.
    kill.run(&change()).await.unwrap();
    requests.recv().await.unwrap();
    kill.run(&change()).await.unwrap();
    requests.recv().await.unwrap();
    kill.run(&change()).await.unwrap();
    requests.recv().await.unwrap();
    // A daemon error is retried.
    let err = kill.run(&change()).await.unwrap_err().to_string();
    assert!(err.contains("500") && err.contains("boom"), "{err}");
    requests.recv().await.unwrap();

    let restart = action("app", "timeout=5", &base);
    restart.run(&change()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(request.path, "/containers/app/restart?t=5");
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
    action.run(&change()).await.unwrap();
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
    action.run(&change()).await.unwrap();
    requests.recv().await.unwrap();
    action.run(&change()).await.unwrap();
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
