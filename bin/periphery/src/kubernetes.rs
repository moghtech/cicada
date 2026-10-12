//! The Kubernetes API, for what Periphery does inside a cluster:
//! keeping an environment's secrets written into a `Secret` object
//! (`kind=kubernetes` environment mounts, see [crate::environment])
//! and restarting the workloads reading it (`rollout=` hooks, see
//! [crate::hooks::rollout]).
//!
//! The API is reached the way a pod reaches its own cluster: the
//! server from `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`,
//! the service account token and CA mounted into the pod, the
//! token read on every request so a rotated projected token is
//! always current. The `kubernetes_*` config fields override each
//! piece, for a Periphery outside the cluster (or a test). Nothing
//! here needs a client library: a Secret is one JSON object, a
//! rollout restart one patch.

use std::{
  path::{Path, PathBuf},
  sync::OnceLock,
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::reqwest::{
  self, Certificate, Client, Method, StatusCode, Url,
  header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::{
  config::periphery_config,
  filesystem::{Unrecoverable, safe::WriteOutcome},
  hooks::SyncChanges,
};

const DEFAULT_TOKEN_PATH: &str =
  "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_CA_PATH: &str =
  "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const NAMESPACE_PATH: &str =
  "/var/run/secrets/kubernetes.io/serviceaccount/namespace";

/// The label marking a Secret as Periphery's: one it may bring to
/// hold exactly the mount's secrets. A Secret without it belongs
/// to something else and is never rewritten.
pub const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
pub const MANAGED_BY: &str = "cicada-periphery";
/// The annotation naming the environments a managed Secret holds.
pub const ENVIRONMENTS_ANNOTATION: &str =
  "cicada.moghtech.com/environments";
/// The annotation `kubectl rollout restart` sets on a workload's
/// pod template, which makes the workload roll its pods.
const RESTARTED_AT_ANNOTATION: &str =
  "kubectl.kubernetes.io/restartedAt";

/// Every request's timeout, unless the caller sets one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of a token file read: far more than a token.
const TOKEN_FILE_LIMIT: usize = 64 * 1024;
/// The most of an answer read: a Secret holds at most 1 MiB, which
/// its JSON carries base64 encoded, plus its metadata.
const BODY_READ_LIMIT: usize = 4 << 20;
/// How much of an error answer a log line carries.
const EXCERPT_LEN: usize = 512;

/// The client of the cluster this Periphery talks to, built once
/// from the config (see [client]).
pub struct Kubernetes {
  /// The API server, no trailing slash.
  api: String,
  token_path: PathBuf,
  /// `kubernetes_namespace`, or the namespace of the pod this runs
  /// in, for the targets named without one. None outside a pod
  /// without the setting.
  default_namespace: Option<String>,
  client: Client,
}

/// Never derived: the client is no secret, but says nothing
/// useful either.
impl std::fmt::Debug for Kubernetes {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Kubernetes")
      .field("api", &self.api)
      .field("token_path", &self.token_path)
      .field("default_namespace", &self.default_namespace)
      .finish_non_exhaustive()
  }
}

/// The one client of the process, built on first use. Its error
/// (no API server configured or reachable in the config's sense, an
/// unreadable CA) is the same on every call: configuration, not
/// something a retry fixes.
pub fn client() -> anyhow::Result<&'static Kubernetes> {
  static CLIENT: OnceLock<Result<Kubernetes, String>> =
    OnceLock::new();
  match CLIENT.get_or_init(|| {
    Kubernetes::from_config().map_err(|e| format!("{e:#}"))
  }) {
    Ok(client) => Ok(client),
    Err(e) => Err(anyhow!("{e}")),
  }
}

/// The namespace of targets named without one, see
/// [Kubernetes::default_namespace]: `kubernetes_namespace`, which
/// has to be a namespace name, else the namespace of the pod this
/// runs in, else None. Read without building the client, for the
/// spec parsers.
pub fn default_namespace() -> anyhow::Result<Option<String>> {
  let configured = periphery_config().kubernetes_namespace.trim();
  if !configured.is_empty() {
    if !valid_label(configured) {
      return Err(anyhow!(
        "Invalid kubernetes_namespace {configured:?} | a namespace is a lowercase DNS label (alphanumerics and '-', at most 63 characters)"
      ));
    }
    return Ok(Some(configured.to_string()));
  }
  Ok(
    std::fs::read_to_string(NAMESPACE_PATH)
      .ok()
      .map(|namespace| namespace.trim().to_string())
      .filter(|namespace| valid_label(namespace)),
  )
}

/// The API server of the pod this runs in, from the variables
/// every pod gets: `KUBERNETES_SERVICE_HOST` and
/// `KUBERNETES_SERVICE_PORT` (443 without it).
fn in_cluster_api(
  host: Option<String>,
  port: Option<String>,
) -> Option<String> {
  let host = host?;
  let host = host.trim();
  if host.is_empty() {
    return None;
  }
  let port = port
    .map(|port| port.trim().to_string())
    .filter(|port| !port.is_empty())
    .unwrap_or_else(|| String::from("443"));
  // An IPv6 address needs its brackets in a url.
  let host = if host.contains(':') && !host.starts_with('[') {
    format!("[{host}]")
  } else {
    host.to_string()
  };
  Some(format!("https://{host}:{port}"))
}

impl Kubernetes {
  /// The client from the `kubernetes_*` config fields, the pod's
  /// environment filling in what they leave empty.
  fn from_config() -> anyhow::Result<Kubernetes> {
    let config = periphery_config();
    let api = match config.kubernetes_api.trim() {
      "" => in_cluster_api(
        std::env::var("KUBERNETES_SERVICE_HOST").ok(),
        std::env::var("KUBERNETES_SERVICE_PORT").ok(),
      )
      .context(
        "No Kubernetes API server to talk to | set kubernetes_api (CICADA_KUBERNETES_API) to its url, or run inside a pod, where KUBERNETES_SERVICE_HOST names it",
      )?,
      api => api.to_string(),
    };
    let token_path = match config.kubernetes_token_path.as_os_str() {
      path if path.is_empty() => PathBuf::from(DEFAULT_TOKEN_PATH),
      _ => config.kubernetes_token_path.clone(),
    };
    // The default CA path is a pod's: outside one it is simply
    // absent (a server with a publicly trusted certificate, or
    // plain http to a test). A path the config names has to be
    // there: a typo would otherwise surface as a certificate
    // error on the first request, with no hint.
    let ca_path = match config.kubernetes_ca_path.as_os_str() {
      path if path.is_empty() => PathBuf::from(DEFAULT_CA_PATH),
      _ => config.kubernetes_ca_path.clone(),
    };
    if ca_path != Path::new(DEFAULT_CA_PATH) && !ca_path.is_file() {
      return Err(anyhow!(
        "The Kubernetes CA bundle kubernetes_ca_path={ca_path:?} is not a file"
      ));
    }
    Kubernetes::new(
      &api,
      token_path,
      Some(&ca_path),
      default_namespace()?,
    )
  }

  /// A client of the API server at `api` (a base url), reading its
  /// bearer token from `token_path` on every request, trusting the
  /// CA bundle at `ca_path` when the file exists (a missing one
  /// means a server with a publicly trusted certificate, or plain
  /// http to a test). The bundle is read once, here.
  pub fn new(
    api: &str,
    token_path: PathBuf,
    ca_path: Option<&Path>,
    default_namespace: Option<String>,
  ) -> anyhow::Result<Kubernetes> {
    let url = Url::parse(api.trim()).with_context(|| {
      format!("Invalid Kubernetes API url {api:?}")
    })?;
    if !matches!(url.scheme(), "http" | "https") {
      return Err(anyhow!(
        "Invalid Kubernetes API url {api:?} | expected http:// or https://"
      ));
    }
    if url.username() != "" || url.password().is_some() {
      return Err(anyhow!(
        "Invalid Kubernetes API url | it carries credentials, which the token file replaces"
      ));
    }
    if url.query().is_some() || url.fragment().is_some() {
      return Err(anyhow!(
        "Invalid Kubernetes API url {api:?} | a base url takes no query or fragment"
      ));
    }
    let mut builder = Client::builder()
      .timeout(DEFAULT_TIMEOUT)
      .connect_timeout(CONNECT_TIMEOUT)
      // What the cluster's audit log and the objects' managed
      // fields name as the writer.
      .user_agent(format!(
        "cicada-periphery/{}",
        env!("CARGO_PKG_VERSION")
      ))
      // A redirect would carry the token along: report it instead.
      .redirect(reqwest::redirect::Policy::none());
    if let Some(ca_path) = ca_path {
      match std::fs::read(ca_path) {
        Ok(pem) => {
          let certificates = Certificate::from_pem_bundle(&pem)
            .with_context(|| {
              format!(
                "Invalid PEM in the Kubernetes CA bundle {ca_path:?}"
              )
            })?;
          if certificates.is_empty() {
            return Err(anyhow!(
              "No certificate in the Kubernetes CA bundle {ca_path:?}"
            ));
          }
          for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
          }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
          return Err(e).with_context(|| {
            format!(
              "Failed to read the Kubernetes CA bundle {ca_path:?}"
            )
          });
        }
      }
    }
    Ok(Kubernetes {
      api: url.as_str().trim_end_matches('/').to_string(),
      token_path,
      default_namespace,
      client: builder
        .build()
        .context("Failed to build the Kubernetes http client")?,
    })
  }

  /// See [default_namespace].
  pub fn default_namespace(&self) -> Option<&str> {
    self.default_namespace.as_deref()
  }

  /// The bearer token, read afresh: a projected service account
  /// token rotates, and the kubelet rewrites the file.
  async fn token(&self) -> anyhow::Result<Zeroizing<String>> {
    let path = self.token_path.clone();
    let token = tokio::task::spawn_blocking(move || {
      use std::io::Read as _;
      let file = std::fs::File::open(&path).with_context(|| {
        format!("Failed to open the token file {path:?}")
      })?;
      let mut token = String::new();
      file
        .take(TOKEN_FILE_LIMIT as u64 + 1)
        .read_to_string(&mut token)
        .with_context(|| {
          format!("Failed to read the token file {path:?}")
        })?;
      if token.len() > TOKEN_FILE_LIMIT {
        return Err(anyhow!(
          "The token file {path:?} is over {TOKEN_FILE_LIMIT} bytes"
        ));
      }
      Ok(Zeroizing::new(token.trim().to_string()))
    })
    .await
    .context("The read of the token file was cancelled")??;
    if token.is_empty() {
      return Err(anyhow!(
        "The token file {:?} is empty",
        self.token_path
      ));
    }
    Ok(token)
  }

  /// One request to `path` (under the API server), with the bearer
  /// token, answered as its status and the start of its body (at
  /// most [BODY_READ_LIMIT] bytes). A transport failure names
  /// `what` and not the url.
  async fn send(
    &self,
    method: Method,
    path: &str,
    body: Option<(&'static str, String)>,
    timeout: Duration,
    what: &str,
  ) -> anyhow::Result<(StatusCode, String)> {
    let token = self.token().await?;
    let mut request = self
      .client
      .request(method, format!("{}{path}", self.api))
      .timeout(timeout)
      .header(AUTHORIZATION, format!("Bearer {}", token.as_str()))
      .header(ACCEPT, "application/json");
    if let Some((content_type, body)) = body {
      request = request.header(CONTENT_TYPE, content_type).body(body);
    }
    let response = request.send().await.map_err(|e| {
      anyhow!(
        "{what}: the Kubernetes API request failed | {}",
        e.without_url()
      )
    })?;
    let status = response.status();
    let body = body_start(response).await;
    Ok((status, body))
  }

  /// The Secret `namespace/name`, None when there is none (404).
  /// Any other refusal is an error naming it.
  pub async fn get_secret(
    &self,
    namespace: &str,
    name: &str,
  ) -> anyhow::Result<Option<SecretObject>> {
    let what = format!("read of the Secret {namespace}/{name}");
    let (status, body) = self
      .send(
        Method::GET,
        &secret_path(namespace, name),
        None,
        DEFAULT_TIMEOUT,
        &what,
      )
      .await?;
    match status {
      StatusCode::NOT_FOUND => Ok(None),
      status if status.is_success() => {
        serde_json::from_str(&body).map(Some).with_context(|| {
          format!(
            "{what}: the Kubernetes API answered an unexpected body"
          )
        })
      }
      status => Err(refusal(&what, status, &body)),
    }
  }

  /// Checks what a mount needs before its first sync: the Secret
  /// is readable and, when it exists, Periphery's own to rewrite
  /// ([MANAGED_BY_LABEL]). A Secret belonging to something else is
  /// unrecoverable: the mount gives up rather than retry into the
  /// same answer. A refused request (the service account lacking a
  /// verb) is an ordinary failure, retried like an unreachable
  /// server: a Role fixed afterwards takes effect without a
  /// restart.
  pub async fn check_secret(
    &self,
    target: &SecretTarget,
  ) -> anyhow::Result<()> {
    let what = format!(
      "read of the Secret {}/{}",
      target.namespace, target.name
    );
    let (status, body) = self
      .send(
        Method::GET,
        &secret_path(&target.namespace, &target.name),
        None,
        DEFAULT_TIMEOUT,
        &what,
      )
      .await?;
    match status {
      StatusCode::NOT_FOUND => Ok(()),
      status if status.is_success() => {
        let secret: SecretObject = serde_json::from_str(&body)
          .with_context(|| {
            format!(
              "{what}: the Kubernetes API answered an unexpected body"
            )
          })?;
        ensure_managed(&secret, target)
      }
      status => Err(refusal(&what, status, &body)),
    }
  }

  /// Brings the Secret to hold exactly `entries` (one key per
  /// secret, the value base64 encoded as the API wants it), labeled
  /// as Periphery's, annotated with the mount's environments:
  /// created when missing, patched when any key differs (a merge
  /// patch at the version read, setting the keys and the label and
  /// annotation that are the mount's and removing the keys that
  /// are not, so whatever else the Secret carries — other labels
  /// and annotations, owner references, finalizers — stays),
  /// untouched otherwise. Records what changes into `changes` key
  /// by key, as a secret directory records its files, so the change
  /// hooks' first-sync rule applies: a Secret found holding other
  /// values than the mount's means a change happened while
  /// Periphery was down. Returns whether the Secret was written.
  pub async fn sync_secret(
    &self,
    target: &SecretTarget,
    entries: &[SecretEntry],
    changes: &mut SyncChanges,
  ) -> anyhow::Result<bool> {
    let what = format!(
      "sync of the Secret {}/{}",
      target.namespace, target.name
    );
    let current =
      self.get_secret(&target.namespace, &target.name).await?;
    let mut data = Map::with_capacity(entries.len());
    for entry in entries {
      data.insert(
        entry.key.clone(),
        Value::String(
          data_encoding::BASE64.encode(entry.value.as_bytes()),
        ),
      );
    }
    let (plan, method, path, content_type, body) = match &current {
      None => (
        Plan::create(entries),
        Method::POST,
        secrets_path(&target.namespace),
        "application/json",
        json!({
          "apiVersion": "v1",
          "kind": "Secret",
          "metadata": target.metadata(None),
          "type": target.secret_type,
          "data": data,
        }),
      ),
      Some(current) => {
        ensure_managed(current, target)?;
        if let Some(secret_type) = &current.secret_type
          && *secret_type != target.secret_type
        {
          return Err(anyhow!(
            "{what}: the Secret has type {secret_type:?} and the mount is configured with secret_type={:?} | a Secret's type cannot change: match it, or delete the Secret and let the mount create it",
            target.secret_type
          ).context(Unrecoverable));
        }
        let plan = Plan::replace(entries, &data, &current.data);
        if plan.is_empty() {
          plan.record(changes);
          return Ok(false);
        }
        // The keys the Secret holds and the mount does not: a
        // merge patch removes a key by setting it null.
        for key in current.data.keys() {
          if !data.contains_key(key) {
            data.insert(key.clone(), Value::Null);
          }
        }
        (
          plan,
          Method::PATCH,
          secret_path(&target.namespace, &target.name),
          "application/merge-patch+json",
          json!({
            "metadata": target.metadata(
              current.metadata.resource_version.as_deref(),
            ),
            "type": target.secret_type,
            "data": data,
          }),
        )
      }
    };
    // Recorded before the request goes out: an answer lost on the
    // way (a timeout past a write the API applied) would otherwise
    // leave a change the hooks never hear of, since the next pass
    // finds the Secret already as wanted. A write refused outright
    // keeps the record pending for the pass that lands it (see
    // [crate::mount::run_sync_loop]): a hook may then run once too
    // often, never too rarely.
    plan.record(changes);
    let (status, answer) = self
      .send(
        method,
        &path,
        Some((content_type, body.to_string())),
        DEFAULT_TIMEOUT,
        &what,
      )
      .await?;
    if !status.is_success() {
      return Err(refusal(&what, status, &answer));
    }
    Ok(true)
  }

  /// Restarts the workload the way `kubectl rollout restart` does:
  /// a strategic merge patch stamping its pod template's
  /// [RESTARTED_AT_ANNOTATION], on which the workload rolls its
  /// pods. The answer's status and body are the caller's to judge.
  pub async fn rollout_restart(
    &self,
    kind: WorkloadKind,
    namespace: &str,
    name: &str,
    timeout: Duration,
  ) -> anyhow::Result<(StatusCode, String)> {
    let patch = json!({
      "spec": {
        "template": {
          "metadata": {
            "annotations": {
              RESTARTED_AT_ANNOTATION: chrono::Utc::now()
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            },
          },
        },
      },
    });
    self
      .send(
        Method::PATCH,
        &format!(
          "/apis/apps/v1/namespaces/{namespace}/{}/{name}",
          kind.plural()
        ),
        Some((
          "application/strategic-merge-patch+json",
          patch.to_string(),
        )),
        timeout,
        &format!("rollout restart of {kind}/{name} in {namespace}"),
      )
      .await
  }
}

/// The Secret a `kind=kubernetes` environment mount writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretTarget {
  pub namespace: String,
  pub name: String,
  /// The Secret's `type`, `Opaque` unless configured.
  pub secret_type: String,
  /// The mount's environments as configured, for the annotation.
  pub environments: String,
}

impl SecretTarget {
  /// The metadata the mount owns: its label and annotation, the
  /// name and namespace, and for a patch the resource version it
  /// applies to (the API refuses it with 409 past another write).
  fn metadata(&self, resource_version: Option<&str>) -> Value {
    let mut metadata = json!({
      "name": self.name,
      "namespace": self.namespace,
      "labels": { MANAGED_BY_LABEL: MANAGED_BY },
      "annotations": { ENVIRONMENTS_ANNOTATION: self.environments },
    });
    if let Some(resource_version) = resource_version {
      metadata["resourceVersion"] =
        Value::String(resource_version.to_string());
    }
    metadata
  }
}

/// One secret of a Secret: its key (the secret's name, already
/// checked to be a key, see [secret_key]) and its value.
pub struct SecretEntry {
  pub key: String,
  pub value: Zeroizing<String>,
}

/// A Secret as the API answers it: what the sync compares and
/// keeps.
#[derive(Debug, Deserialize)]
pub struct SecretObject {
  #[serde(default)]
  pub metadata: ObjectMeta,
  /// The keys with their base64 encoded values.
  #[serde(default)]
  pub data: Map<String, Value>,
  #[serde(default, rename = "type")]
  pub secret_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ObjectMeta {
  #[serde(default)]
  pub labels: Map<String, Value>,
  #[serde(default, rename = "resourceVersion")]
  pub resource_version: Option<String>,
}

/// Refuses a Secret that is not Periphery's (see [MANAGED_BY_LABEL])
/// for good: emptying a Secret something else fills would be
/// exactly what a misconfigured name does.
fn ensure_managed(
  secret: &SecretObject,
  target: &SecretTarget,
) -> anyhow::Result<()> {
  let managed = secret
    .metadata
    .labels
    .get(MANAGED_BY_LABEL)
    .and_then(Value::as_str)
    == Some(MANAGED_BY);
  if managed {
    return Ok(());
  }
  Err(
    anyhow!(
      "The Secret {}/{} exists without the label {MANAGED_BY_LABEL}={MANAGED_BY}, so it is not this Periphery's to rewrite | refusing to bring it to hold the mount's secrets: name another Secret with secret=, or delete this one and let the mount create it",
      target.namespace,
      target.name
    )
    .context(Unrecoverable),
  )
}

/// What a sync writes, judged key by key against the Secret as
/// read.
struct Plan {
  written: Vec<(String, WriteOutcome, usize)>,
  removed: Vec<(String, bool)>,
}

impl Plan {
  fn create(entries: &[SecretEntry]) -> Plan {
    Plan {
      written: entries
        .iter()
        .map(|entry| {
          (
            entry.key.clone(),
            WriteOutcome::Created,
            entry.value.len(),
          )
        })
        .collect(),
      removed: Vec::new(),
    }
  }

  /// `encoded` is `entries` as the API holds them, `current` what
  /// the Secret holds.
  fn replace(
    entries: &[SecretEntry],
    encoded: &Map<String, Value>,
    current: &Map<String, Value>,
  ) -> Plan {
    let written = entries
      .iter()
      .map(|entry| {
        let wanted = encoded.get(&entry.key).and_then(Value::as_str);
        let outcome =
          match current.get(&entry.key).and_then(Value::as_str) {
            None => WriteOutcome::Created,
            Some(held) if Some(held) == wanted => {
              WriteOutcome::Unchanged
            }
            Some(held) => WriteOutcome::Replaced {
              previous_empty: held.is_empty(),
            },
          };
        (entry.key.clone(), outcome, entry.value.len())
      })
      .collect();
    let removed = current
      .iter()
      .filter(|(key, _)| !encoded.contains_key(key.as_str()))
      .map(|(key, value)| {
        (
          key.clone(),
          value.as_str().is_some_and(|value| !value.is_empty()),
        )
      })
      .collect();
    Plan { written, removed }
  }

  /// Whether nothing would change.
  fn is_empty(&self) -> bool {
    self.removed.is_empty()
      && self.written.iter().all(|(_, outcome, _)| {
        matches!(outcome, WriteOutcome::Unchanged)
      })
  }

  fn record(self, changes: &mut SyncChanges) {
    for (key, outcome, len) in self.written {
      changes.record(Path::new(&key), outcome, len);
    }
    for (key, held) in self.removed {
      changes.remove_entry(Path::new(&key), held);
    }
  }
}

/// The workloads a `rollout=` hook restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadKind {
  Deployment,
  StatefulSet,
  DaemonSet,
}

impl WorkloadKind {
  pub fn parse(kind: &str) -> Option<WorkloadKind> {
    Some(match kind.trim().to_ascii_lowercase().as_str() {
      "deployment" | "deployments" | "deploy" => {
        WorkloadKind::Deployment
      }
      "statefulset" | "statefulsets" | "sts" => {
        WorkloadKind::StatefulSet
      }
      "daemonset" | "daemonsets" | "ds" => WorkloadKind::DaemonSet,
      _ => return None,
    })
  }

  /// The resource in the API path.
  fn plural(self) -> &'static str {
    match self {
      WorkloadKind::Deployment => "deployments",
      WorkloadKind::StatefulSet => "statefulsets",
      WorkloadKind::DaemonSet => "daemonsets",
    }
  }
}

impl std::fmt::Display for WorkloadKind {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(match self {
      WorkloadKind::Deployment => "deployment",
      WorkloadKind::StatefulSet => "statefulset",
      WorkloadKind::DaemonSet => "daemonset",
    })
  }
}

fn secrets_path(namespace: &str) -> String {
  format!("/api/v1/namespaces/{namespace}/secrets")
}

fn secret_path(namespace: &str, name: &str) -> String {
  format!("/api/v1/namespaces/{namespace}/secrets/{name}")
}

/// The error of a refused request, with the start of the answer.
fn refusal(
  what: &str,
  status: StatusCode,
  body: &str,
) -> anyhow::Error {
  anyhow!(
    "{what}: the Kubernetes API answered {status} | {}",
    excerpt(body)
  )
}

/// The start of `response`'s body, at most [BODY_READ_LIMIT] bytes
/// of it, as text. Empty when it cannot be read.
async fn body_start(mut response: reqwest::Response) -> String {
  let mut body = Vec::new();
  while body.len() < BODY_READ_LIMIT {
    match response.chunk().await {
      Ok(Some(chunk)) => {
        let room = BODY_READ_LIMIT - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
      }
      Ok(None) | Err(_) => break,
    }
  }
  String::from_utf8_lossy(&body).into_owned()
}

/// The start of an answer, escaped, for one log line.
pub fn excerpt(text: &str) -> String {
  let text = text.trim();
  let mut end = text.len().min(EXCERPT_LEN);
  while !text.is_char_boundary(end) {
    end -= 1;
  }
  let excerpt = format!("{:?}", &text[..end]);
  if end < text.len() {
    format!("{excerpt}…")
  } else {
    excerpt
  }
}

/// Whether `name` is a DNS subdomain name as the API requires of a
/// Secret's or a workload's: at most 253 characters of `.`
/// separated DNS labels (see [valid_label]).
pub fn valid_name(name: &str) -> bool {
  !name.is_empty()
    && name.len() <= 253
    && name.split('.').all(valid_label)
}

/// Whether `label` is a DNS label as the API requires of a
/// namespace: lowercase alphanumerics and `-`, starting and ending
/// alphanumeric, at most 63 characters.
pub fn valid_label(label: &str) -> bool {
  !label.is_empty()
    && label.len() <= 63
    && label.bytes().all(|byte| {
      byte.is_ascii_lowercase()
        || byte.is_ascii_digit()
        || byte == b'-'
    })
    && label.starts_with(|c: char| c.is_ascii_alphanumeric())
    && label.ends_with(|c: char| c.is_ascii_alphanumeric())
}

/// The key a secret is written under in a Secret: the secret's
/// name, when it is one the API takes (alphanumerics, `-`, `_` and
/// `.`, at most 253 characters; `.` and `..` cannot be keys). Other
/// names are skipped by the caller, as a secret directory skips
/// names that are no file name.
pub fn secret_key(name: &str) -> Option<String> {
  let valid = !name.is_empty()
    && name.len() <= 253
    && name != "."
    && name != ".."
    && name.bytes().all(|byte| {
      byte.is_ascii_alphanumeric()
        || matches!(byte, b'-' | b'_' | b'.')
    });
  valid.then(|| name.to_string())
}

/// The default name of the Secret a mount writes, from its
/// environments: their references joined with `-`, lowercased, `/`
/// and `_` as `-` (`app/prod` → `app-prod`), when that is a valid
/// name (see [valid_name]).
pub fn default_secret_name(
  environments: &[String],
) -> Option<String> {
  let name = environments
    .iter()
    .map(|environment| {
      environment.to_ascii_lowercase().replace(['/', '_'], "-")
    })
    .collect::<Vec<_>>()
    .join("-");
  valid_name(&name).then_some(name)
}

/// Runs `fut` from a blocking thread (the mount loops run on tokio's
/// blocking pool, where the runtime's handle is in scope).
pub fn block_on<T>(fut: impl std::future::Future<Output = T>) -> T {
  tokio::runtime::Handle::current().block_on(fut)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::hooks::testing::serve;

  fn token_file(name: &str) -> PathBuf {
    let dir =
      crate::test_util::temp_root(&format!("kubernetes-{name}"));
    let path = dir.join("token");
    std::fs::write(&path, "sa-token\n").unwrap();
    path
  }

  fn target() -> SecretTarget {
    SecretTarget {
      namespace: String::from("apps"),
      name: String::from("app-prod"),
      secret_type: String::from("Opaque"),
      environments: String::from("app/prod"),
    }
  }

  fn entries(pairs: &[(&str, &str)]) -> Vec<SecretEntry> {
    pairs
      .iter()
      .map(|(key, value)| SecretEntry {
        key: key.to_string(),
        value: Zeroizing::new(value.to_string()),
      })
      .collect()
  }

  /// A Secret the API would answer, of `secret_type`: managed
  /// unless `managed` is false, the values given plain and encoded
  /// here, carrying metadata of its own.
  fn secret_json(
    managed: bool,
    secret_type: &str,
    data: &[(&str, &str)],
  ) -> &'static str {
    let data = data
      .iter()
      .map(|(key, value)| {
        (
          key.to_string(),
          Value::String(
            data_encoding::BASE64.encode(value.as_bytes()),
          ),
        )
      })
      .collect::<Map<_, _>>();
    let labels = if managed {
      json!({ MANAGED_BY_LABEL: MANAGED_BY, "team": "a" })
    } else {
      json!({ "team": "a" })
    };
    let json = json!({
      "apiVersion": "v1",
      "kind": "Secret",
      "metadata": {
        "name": "app-prod",
        "namespace": "apps",
        "resourceVersion": "42",
        "labels": labels,
        "annotations": { "note": "kept" },
        "ownerReferences": [{ "kind": "Deployment", "name": "app" }],
      },
      "type": secret_type,
      "data": data,
    })
    .to_string();
    Box::leak(json.into_boxed_str())
  }

  fn client(api: &str, name: &str) -> Kubernetes {
    Kubernetes::new(
      api,
      token_file(name),
      None,
      Some(String::from("apps")),
    )
    .unwrap()
  }

  /// Every request carries the token from the file and names the
  /// writer, and a missing Secret is created with the entries
  /// encoded, labeled and annotated: every key recorded as created,
  /// a fresh target for the first-sync rule.
  #[tokio::test]
  async fn creates_a_missing_secret() {
    let (api, mut seen) = serve(vec![
      (404, r#"{"kind":"Status","code":404}"#),
      (201, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "create");
    let mut changes = SyncChanges::default();
    let written = kubernetes
      .sync_secret(
        &target(),
        &entries(&[("DB_PASSWORD", "pw"), ("EMPTY", "")]),
        &mut changes,
      )
      .await
      .unwrap();
    assert!(written);
    let get = seen.recv().await.unwrap();
    assert_eq!(get.method, "GET");
    assert_eq!(get.path, "/api/v1/namespaces/apps/secrets/app-prod");
    assert_eq!(get.header("authorization"), Some("Bearer sa-token"));
    assert_eq!(
      get.header("user-agent"),
      Some(concat!("cicada-periphery/", env!("CARGO_PKG_VERSION")))
    );
    let post = seen.recv().await.unwrap();
    assert_eq!(post.method, "POST");
    assert_eq!(post.path, "/api/v1/namespaces/apps/secrets");
    assert_eq!(post.header("content-type"), Some("application/json"));
    let body: Value = serde_json::from_str(&post.body).unwrap();
    assert_eq!(body["metadata"]["name"], "app-prod");
    assert_eq!(body["metadata"]["namespace"], "apps");
    assert_eq!(
      body["metadata"]["labels"][MANAGED_BY_LABEL],
      MANAGED_BY
    );
    assert_eq!(
      body["metadata"]["annotations"][ENVIRONMENTS_ANNOTATION],
      "app/prod"
    );
    assert_eq!(body["type"], "Opaque");
    assert_eq!(body["data"]["DB_PASSWORD"], "cHc=");
    assert_eq!(body["data"]["EMPTY"], "");
    assert!(body["metadata"].get("resourceVersion").is_none());
    assert_eq!(changes.written, 2);
    assert_eq!(changes.removed, 0);
    assert!(!changes.held_contents);
    assert!(!changes.fires(true));
  }

  /// A Secret already holding the entries is left alone (no write,
  /// nothing changed, but its contents count as held); one holding
  /// other values is patched at the version read with only what
  /// the mount owns (its keys, the stale one removed, its label and
  /// annotation), so the Secret's other metadata stays, with the
  /// stale key recorded removed and the first-sync rule firing the
  /// hooks.
  #[tokio::test]
  async fn patches_a_differing_secret_only() {
    let same = secret_json(true, "Opaque", &[("DB_PASSWORD", "pw")]);
    let differing = secret_json(
      true,
      "Opaque",
      &[("DB_PASSWORD", "old"), ("STALE", "x")],
    );
    let (api, mut seen) =
      serve(vec![(200, same), (200, differing), (200, "{}")]).await;
    let kubernetes = client(&api, "patch");
    let wanted = entries(&[("DB_PASSWORD", "pw")]);

    let mut changes = SyncChanges::default();
    let written = kubernetes
      .sync_secret(&target(), &wanted, &mut changes)
      .await
      .unwrap();
    assert!(!written);
    assert_eq!(changes.changed(), 0);
    assert!(changes.held_contents);
    seen.recv().await.unwrap();

    let mut changes = SyncChanges::default();
    let written = kubernetes
      .sync_secret(&target(), &wanted, &mut changes)
      .await
      .unwrap();
    assert!(written);
    seen.recv().await.unwrap();
    let patch = seen.recv().await.unwrap();
    assert_eq!(patch.method, "PATCH");
    assert_eq!(
      patch.path,
      "/api/v1/namespaces/apps/secrets/app-prod"
    );
    assert_eq!(
      patch.header("content-type"),
      Some("application/merge-patch+json")
    );
    let body: Value = serde_json::from_str(&patch.body).unwrap();
    assert_eq!(
      body["metadata"],
      json!({
        "name": "app-prod",
        "namespace": "apps",
        "resourceVersion": "42",
        "labels": { MANAGED_BY_LABEL: MANAGED_BY },
        "annotations": { ENVIRONMENTS_ANNOTATION: "app/prod" },
      })
    );
    assert_eq!(body["type"], "Opaque");
    assert_eq!(
      body["data"],
      json!({ "DB_PASSWORD": "cHc=", "STALE": null })
    );
    assert_eq!(changes.written, 1);
    assert_eq!(changes.removed, 1);
    assert!(changes.held_contents);
    assert!(changes.fires(true));
  }

  /// A refused write (a conflict here) fails the pass with its
  /// changes recorded, pending for the pass that lands them, and
  /// is no reason to give up; neither is a refusal or a server
  /// error at the check. A Secret of another type is refused for
  /// good before anything is sent, with nothing recorded.
  #[tokio::test]
  async fn refused_writes_stay_pending() {
    let differing =
      secret_json(true, "Opaque", &[("DB_PASSWORD", "old")]);
    let typed = secret_json(
      true,
      "kubernetes.io/basic-auth",
      &[("DB_PASSWORD", "pw")],
    );
    let (api, mut seen) = serve(vec![
      (200, differing),
      (409, r#"{"kind":"Status","code":409}"#),
      (200, typed),
      (500, "{}"),
      (403, r#"{"kind":"Status","code":403}"#),
    ])
    .await;
    let kubernetes = client(&api, "refused");
    let wanted = entries(&[("DB_PASSWORD", "pw")]);

    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync_secret(&target(), &wanted, &mut changes)
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_none(), "{e:#}");
    assert!(format!("{e:#}").contains("409"), "{e:#}");
    assert_eq!(changes.written, 1);
    assert!(changes.held_contents);
    seen.recv().await.unwrap();
    seen.recv().await.unwrap();

    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync_secret(&target(), &wanted, &mut changes)
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert!(format!("{e:#}").contains("secret_type"), "{e:#}");
    assert_eq!(changes.changed(), 0);
    seen.recv().await.unwrap();
    assert!(
      seen.try_recv().is_err(),
      "nothing sent after the refusal"
    );

    for code in ["500", "403"] {
      let e = kubernetes.check_secret(&target()).await.unwrap_err();
      assert!(e.downcast_ref::<Unrecoverable>().is_none(), "{e:#}");
      assert!(format!("{e:#}").contains(code), "{e:#}");
    }
  }

  /// A Secret without the managed-by label is never rewritten, and
  /// the refusal is final; a managed one passes the check.
  #[tokio::test]
  async fn refuses_a_secret_that_is_not_its_own() {
    let foreign = secret_json(false, "Opaque", &[("THEIRS", "x")]);
    let managed = secret_json(true, "Opaque", &[("MINE", "x")]);
    let (api, mut seen) = serve(vec![
      (200, foreign),
      (200, foreign),
      (200, managed),
      (404, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "foreign");
    let e = kubernetes.check_secret(&target()).await.unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert!(format!("{e:#}").contains(MANAGED_BY_LABEL));
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync_secret(&target(), &entries(&[("A", "1")]), &mut changes)
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert_eq!(changes.changed(), 0);
    kubernetes.check_secret(&target()).await.unwrap();
    kubernetes.check_secret(&target()).await.unwrap();
    assert_eq!(seen.recv().await.unwrap().method, "GET");
  }

  /// The token is read from its file on every request, so a
  /// rotated one is sent at once; an empty file is an error.
  #[tokio::test]
  async fn the_token_is_read_on_every_request() {
    let (api, mut seen) = serve(vec![(404, "{}"), (404, "{}")]).await;
    let token = token_file("rotation");
    let kubernetes =
      Kubernetes::new(&api, token.clone(), None, None).unwrap();
    kubernetes.get_secret("apps", "x").await.unwrap();
    std::fs::write(&token, "rotated\n").unwrap();
    kubernetes.get_secret("apps", "x").await.unwrap();
    assert_eq!(
      seen.recv().await.unwrap().header("authorization"),
      Some("Bearer sa-token")
    );
    assert_eq!(
      seen.recv().await.unwrap().header("authorization"),
      Some("Bearer rotated")
    );
    std::fs::write(&token, "").unwrap();
    let e = kubernetes.get_secret("apps", "x").await.unwrap_err();
    assert!(format!("{e:#}").contains("is empty"), "{e:#}");
  }

  /// A rollout restart is kubectl's: a strategic merge patch of the
  /// pod template's restartedAt annotation, on the kind's apps/v1
  /// resource.
  #[tokio::test]
  async fn rollout_restart_patches_the_pod_template() {
    let (api, mut seen) = serve(vec![(200, "{}")]).await;
    let kubernetes = client(&api, "rollout");
    kubernetes
      .rollout_restart(
        WorkloadKind::StatefulSet,
        "apps",
        "db",
        DEFAULT_TIMEOUT,
      )
      .await
      .unwrap();
    let patch = seen.recv().await.unwrap();
    assert_eq!(patch.method, "PATCH");
    assert_eq!(
      patch.path,
      "/apis/apps/v1/namespaces/apps/statefulsets/db"
    );
    assert_eq!(
      patch.header("content-type"),
      Some("application/strategic-merge-patch+json")
    );
    assert_eq!(
      patch.header("authorization"),
      Some("Bearer sa-token")
    );
    let body: Value = serde_json::from_str(&patch.body).unwrap();
    let stamp = body["spec"]["template"]["metadata"]["annotations"]
      [RESTARTED_AT_ANNOTATION]
      .as_str()
      .unwrap();
    assert!(
      chrono::DateTime::parse_from_rfc3339(stamp).is_ok(),
      "{stamp}"
    );
  }

  #[test]
  fn names_follow_the_api_rules() {
    assert!(valid_name("app-prod"));
    assert!(valid_name("a.b-c1"));
    assert!(!valid_name("App"));
    assert!(!valid_name("-app"));
    assert!(!valid_name("app_prod"));
    assert!(!valid_name(""));
    // Every `.` separated label stands on its own.
    assert!(!valid_name("a..b"));
    assert!(!valid_name("a.-b"));
    assert!(!valid_name("a-.b"));
    assert!(!valid_name(&format!("{}.b", "a".repeat(64))));
    assert!(valid_label("apps"));
    assert!(!valid_label("a.b"));
    assert!(!valid_label(&"a".repeat(64)));
    assert_eq!(
      secret_key("DB_PASSWORD").as_deref(),
      Some("DB_PASSWORD")
    );
    assert_eq!(
      secret_key("db.password").as_deref(),
      Some("db.password")
    );
    assert_eq!(secret_key("a/b"), None);
    assert_eq!(secret_key(".."), None);
    assert_eq!(secret_key("a b"), None);
    assert_eq!(
      default_secret_name(&["app/prod".to_string()]).as_deref(),
      Some("app-prod")
    );
    assert_eq!(
      default_secret_name(&[
        "App".to_string(),
        "env_01K".to_string()
      ])
      .as_deref(),
      Some("app-env-01k")
    );
    assert_eq!(default_secret_name(&["app/".to_string()]), None);
    assert_eq!(
      WorkloadKind::parse("deploy"),
      Some(WorkloadKind::Deployment)
    );
    assert_eq!(
      WorkloadKind::parse("sts"),
      Some(WorkloadKind::StatefulSet)
    );
    assert_eq!(WorkloadKind::parse("pod"), None);
    assert_eq!(
      in_cluster_api(Some("10.96.0.1".into()), Some("443".into()))
        .as_deref(),
      Some("https://10.96.0.1:443")
    );
    assert_eq!(
      in_cluster_api(Some("fd00::1".into()), None).as_deref(),
      Some("https://[fd00::1]:443")
    );
    assert_eq!(in_cluster_api(Some(" ".into()), None), None);
    assert_eq!(in_cluster_api(None, Some("443".into())), None);
  }

  /// The API url is a bare base url; a CA bundle is read when
  /// there: garbage and an empty bundle are errors, a missing file
  /// means the system roots.
  #[test]
  fn api_urls_and_ca_bundles_are_checked() {
    let token = token_file("urls");
    assert!(
      Kubernetes::new("ftp://x", token.clone(), None, None).is_err()
    );
    assert!(
      Kubernetes::new(
        "https://u:p@host:6443",
        token.clone(),
        None,
        None
      )
      .is_err()
    );
    assert!(
      Kubernetes::new(
        "https://host:6443/?x=1",
        token.clone(),
        None,
        None
      )
      .is_err()
    );
    let client = Kubernetes::new(
      "https://host:6443/",
      token.clone(),
      None,
      None,
    )
    .unwrap();
    assert_eq!(client.api, "https://host:6443");

    let dir = token.parent().unwrap().to_path_buf();
    let garbage = dir.join("garbage.crt");
    std::fs::write(&garbage, "not a certificate").unwrap();
    let e = Kubernetes::new(
      "https://host:6443",
      token.clone(),
      Some(&garbage),
      None,
    )
    .unwrap_err();
    // The bundle parser skips what is not PEM, so garbage reads as
    // a bundle with nothing in it.
    assert!(format!("{e:#}").contains("No certificate"), "{e:#}");
    let empty = dir.join("empty.crt");
    std::fs::write(&empty, "").unwrap();
    let e = Kubernetes::new(
      "https://host:6443",
      token.clone(),
      Some(&empty),
      None,
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("No certificate"), "{e:#}");
    Kubernetes::new(
      "https://host:6443",
      token,
      Some(&dir.join("missing.crt")),
      None,
    )
    .unwrap();
  }
}
