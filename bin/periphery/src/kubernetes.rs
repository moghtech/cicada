//! The Kubernetes API, for what Periphery does inside a cluster:
//! keeping an environment's secrets written into a `Secret` object
//! (`kind=kubernetes` environment mounts, see [crate::environment]),
//! a filesystem's files into a `Secret` or a `ConfigMap`
//! (`kind=kubernetes` filesystem mounts, see
//! [crate::filesystem::kubernetes]), and restarting the workloads
//! reading them (`rollout=` hooks, see [crate::hooks::rollout]).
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

/// The label marking a Secret or ConfigMap as Periphery's: one it
/// may bring to hold exactly the mount's entries. An object without
/// it belongs to something else and is never rewritten.
pub const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
pub const MANAGED_BY: &str = "cicada-periphery";
/// The annotation naming the environments a managed object holds,
/// or interpolates its files with.
pub const ENVIRONMENTS_ANNOTATION: &str =
  "cicada.moghtech.com/environments";
/// The annotations naming the filesystem (and the path in it) a
/// managed object holds the files of.
pub const FILESYSTEM_ANNOTATION: &str =
  "cicada.moghtech.com/filesystem";
pub const PATH_ANNOTATION: &str = "cicada.moghtech.com/path";
/// The annotation of an object a revocation emptied ([clear_revoked]):
/// the record that tells the refill after a Periphery restart from
/// the first sync of an object nobody reads yet, so the refill runs
/// the change hooks (see [crate::mount::Revocation::cleared]). The
/// object's own metadata, never among the keys a pod reads: a
/// Secret's or ConfigMap's annotations reach neither an `envFrom`
/// nor a volume. Being Periphery's (its prefix), it goes with the
/// next sync that writes the object, which writes the mount's own
/// annotations and drops any other of Periphery's.
pub const REVOKED_ANNOTATION: &str = "cicada.moghtech.com/revoked";
/// What every annotation of Periphery's starts with: one an object
/// carries that its mount no longer sets (a dropped `remote=`) is
/// removed along with a sync.
const ANNOTATION_PREFIX: &str = "cicada.moghtech.com/";
/// The most an object's values may hold together: the API's limit
/// on a Secret or ConfigMap (`MaxSecretSize`, which its validation
/// sums the decoded values against, keys not counted, a Secret's
/// base64 neither), checked before anything is sent.
pub const MAX_OBJECT_BYTES: usize = 1 << 20;
/// The annotation `kubectl rollout restart` sets on a workload's
/// pod template, which makes the workload roll its pods.
const RESTARTED_AT_ANNOTATION: &str =
  "kubectl.kubernetes.io/restartedAt";

/// Every request's timeout, unless the caller sets one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of a token file read: far more than a token.
const TOKEN_FILE_LIMIT: usize = 64 * 1024;
/// The most of an answer read: a Secret or ConfigMap holds at most
/// 1 MiB, which a Secret's JSON carries base64 encoded, plus its
/// metadata.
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
  ///
  /// A bundle is the only trust root, as it is for kubectl and
  /// client-go: the platform's roots (the public ones and every
  /// custom CA under `SSL_CERT_DIR`) would otherwise each vouch
  /// for the server the service account token is sent to, a token
  /// that may rewrite Secrets and workloads, or answer token
  /// reviews. The platform's roots apply only without a bundle.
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
          builder = builder.tls_certs_only(certificates);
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
  /// token rotates, and the kubelet rewrites the file. A regular
  /// file only, at most [TOKEN_FILE_LIMIT] bytes, the open never
  /// waiting (see [crate::bounded::read_regular_file]); the path
  /// may go through a symlink, as a projected token's does.
  async fn token(&self) -> anyhow::Result<Zeroizing<String>> {
    let path = self.token_path.clone();
    let token = tokio::task::spawn_blocking(move || {
      let (contents, _) = crate::bounded::read_regular_file(
        &path,
        TOKEN_FILE_LIMIT,
        true,
      )
      .with_context(|| {
        format!("Failed to read the token file {path:?}")
      })?;
      let contents = Zeroizing::new(contents);
      let token =
        std::str::from_utf8(&contents).with_context(|| {
          format!("The token file {path:?} is not UTF-8")
        })?;
      anyhow::Ok(Zeroizing::new(token.trim().to_string()))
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

  /// The object `target` names, None when there is none (404). Any
  /// other refusal is an error naming it.
  pub async fn get_object(
    &self,
    target: &ObjectTarget,
  ) -> anyhow::Result<Option<ObjectJson>> {
    let what = format!("read of the {target}");
    let (status, body) = self
      .send(Method::GET, &target.path(), None, DEFAULT_TIMEOUT, &what)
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

  /// Checks what a mount needs before its first sync: the object
  /// is readable and, when it exists, Periphery's own to rewrite
  /// ([MANAGED_BY_LABEL]). An object belonging to something else is
  /// unrecoverable: the mount gives up rather than retry into the
  /// same answer. A refused request (the service account lacking a
  /// verb) is an ordinary failure, retried like an unreachable
  /// server: a Role fixed afterwards takes effect without a
  /// restart. Returns whether the object carries the record of a
  /// revocation clear ([REVOKED_ANNOTATION]).
  pub async fn check_object(
    &self,
    target: &ObjectTarget,
  ) -> anyhow::Result<bool> {
    let what = format!("read of the {target}");
    let (status, body) = self
      .send(Method::GET, &target.path(), None, DEFAULT_TIMEOUT, &what)
      .await?;
    match status {
      StatusCode::NOT_FOUND => Ok(false),
      status if status.is_success() => {
        let object: ObjectJson = serde_json::from_str(&body)
          .with_context(|| {
            format!(
              "{what}: the Kubernetes API answered an unexpected body"
            )
          })?;
        ensure_managed(&object, target)?;
        Ok(
          object
            .metadata
            .annotations
            .contains_key(REVOKED_ANNOTATION),
        )
      }
      status => Err(refusal(&what, status, &body)),
    }
  }

  /// Brings the object to hold exactly `entries` (one key per
  /// entry, a Secret's values base64 encoded as the API wants
  /// them), labeled as Periphery's and annotated with its source:
  /// created when missing, patched when any key differs (a merge
  /// patch at the version read, setting the keys and the label and
  /// annotations that are the mount's and removing the keys that
  /// are not, so whatever else the object carries — other labels
  /// and annotations, owner references, finalizers — stays),
  /// untouched otherwise. Records what changes into `changes` key
  /// by key, as a secret directory records its files, so the change
  /// hooks' first-sync rule applies: an object found holding other
  /// values than the mount's means a change happened while
  /// Periphery was down. An object holding the entries but not the
  /// mount's label and annotations as they are now gets them, a
  /// write that changes no key. Returns whether the object was
  /// written.
  pub async fn sync_object(
    &self,
    target: &ObjectTarget,
    entries: &[ObjectEntry],
    changes: &mut SyncChanges,
  ) -> anyhow::Result<bool> {
    let what = format!("sync of the {target}");
    let mut data = Map::with_capacity(entries.len());
    let mut size = 0;
    for entry in entries {
      // The bytes the API counts: the value itself, the same for
      // both kinds (a Secret's base64 decoded), never its key.
      size += entry.value.len();
      data.insert(
        entry.key.clone(),
        Value::String(target.kind.encode(&entry.value)),
      );
    }
    // Checked before anything is sent: the API refuses an oversize
    // object (422) on every attempt, each carrying it whole.
    if size > MAX_OBJECT_BYTES {
      return Err(anyhow!(
        "{what}: the values hold {size} bytes, over the {MAX_OBJECT_BYTES} a Secret or ConfigMap holds | leave some out (a filesystem mount with remote=), or split them over several mounts"
      ));
    }
    let current = self.get_object(target).await?;
    let (plan, method, path, content_type, body) = match &current {
      None => {
        let mut body = json!({
          "apiVersion": "v1",
          "kind": target.kind.api_kind(),
          "metadata": target.metadata(None, None),
          "data": data,
        });
        if target.kind == ObjectKind::Secret {
          body["type"] = Value::String(target.secret_type.clone());
        }
        (
          Plan::create(entries),
          Method::POST,
          target.collection_path(),
          "application/json",
          body,
        )
      }
      Some(current) => {
        ensure_managed(current, target)?;
        if target.kind == ObjectKind::Secret
          && let Some(secret_type) = &current.secret_type
          && *secret_type != target.secret_type
        {
          return Err(anyhow!(
            "{what}: the Secret has type {secret_type:?} and the mount is configured with secret_type={:?} | a Secret's type cannot change: match it, or delete the Secret and let the mount create it",
            target.secret_type
          ).context(Unrecoverable));
        }
        let plan = Plan::replace(
          entries,
          &data,
          &current.data,
          &current.binary_data,
        );
        // Stale metadata alone (the mount's remote= or env= changed,
        // the files did not) is brought current by a write that
        // runs no hook, nothing in it having changed.
        if plan.is_empty()
          && target.metadata_current(&current.metadata)
        {
          plan.record(changes);
          return Ok(false);
        }
        // An immutable object's keys never change again: the API
        // refuses every attempt, so the mount gives up rather than
        // retry for good. Its metadata still takes a write.
        if current.immutable && !plan.is_empty() {
          return Err(anyhow!(
            "{what}: the {} is immutable and holds other entries than the mount's | delete it and let the mount create it again, or leave it be and drop the mount",
            target.kind
          ).context(Unrecoverable));
        }
        // The keys the object holds and the mount does not: a
        // merge patch removes a key by setting it null. A
        // ConfigMap's `binaryData` holds no key of the mount's (its
        // files are text), and a key may not be in both maps, so
        // every binary key goes.
        for key in current.data.keys() {
          if !data.contains_key(key) {
            data.insert(key.clone(), Value::Null);
          }
        }
        let mut body = json!({
          "metadata": target.metadata(
            current.metadata.resource_version.as_deref(),
            Some(&current.metadata),
          ),
          "data": data,
        });
        if target.kind == ObjectKind::Secret {
          body["type"] = Value::String(target.secret_type.clone());
        }
        if !current.binary_data.is_empty() {
          body["binaryData"] = Value::Object(
            current
              .binary_data
              .keys()
              .map(|key| (key.clone(), Value::Null))
              .collect(),
          );
        }
        (
          plan,
          Method::PATCH,
          target.path(),
          "application/merge-patch+json",
          body,
        )
      }
    };
    // Recorded before the request goes out: an answer lost on the
    // way (a timeout past a write the API applied) would otherwise
    // leave a change the hooks never hear of, since the next pass
    // finds the object already as wanted. A write refused outright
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

  /// Empties the object of a mount Core no longer serves what it
  /// delivers to: written without a key, as a sync of nothing
  /// writes it ([Self::sync_object], recording each key removed),
  /// and with its record ([REVOKED_ANNOTATION]) in the same write,
  /// so an emptied object always carries it. The shutdown leaves
  /// the object as it is, for the pods to keep their contents
  /// across a restart; a refusal is no restart.
  ///
  /// An object which is not there, or holds no key, has nothing to
  /// empty: it is left as it is, without the record, and nothing is
  /// recorded. A mount refused from its start so makes no object:
  /// the pods naming it wait for it, as before any first sync,
  /// rather than start on an empty one.
  pub async fn clear_revoked(
    &self,
    target: &ObjectTarget,
    changes: &mut SyncChanges,
  ) -> anyhow::Result<()> {
    let holds_keys =
      self.get_object(target).await?.is_some_and(|object| {
        !object.data.is_empty() || !object.binary_data.is_empty()
      });
    if !holds_keys {
      debug!("Nothing to empty in the {target}");
      return Ok(());
    }
    if self.sync_object(&revoked(target), &[], changes).await? {
      info!("Emptied the {target}");
    }
    Ok(())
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

  /// Asks the cluster whether `token` is valid for one of
  /// `audiences`, through the TokenReview API, with this
  /// periphery's own service account (which needs the
  /// `system:auth-delegator` cluster role): the verification of a
  /// TokenReview trusted issuer naming this device. Returns the
  /// TokenReview's `status`: `authenticated` with the username, or
  /// the cluster's `error`.
  pub async fn review_token(
    &self,
    token: &str,
    audiences: &[String],
  ) -> anyhow::Result<serde_json::Value> {
    let review = json!({
      "apiVersion": "authentication.k8s.io/v1",
      "kind": "TokenReview",
      "spec": { "token": token, "audiences": audiences },
    });
    let (status, body) = self
      .send(
        Method::POST,
        "/apis/authentication.k8s.io/v1/tokenreviews",
        Some(("application/json", review.to_string())),
        DEFAULT_TIMEOUT,
        "token review",
      )
      .await?;
    if !status.is_success() {
      return Err(refusal("token review", status, &body));
    }
    let review: serde_json::Value = serde_json::from_str(&body)
      .map_err(|e| {
        anyhow!("token review: the answer is not json | {e}")
      })?;
    Ok(review["status"].clone())
  }
}

/// What a mount writes into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
  Secret,
  ConfigMap,
}

impl ObjectKind {
  /// The resource in the API path.
  fn plural(self) -> &'static str {
    match self {
      ObjectKind::Secret => "secrets",
      ObjectKind::ConfigMap => "configmaps",
    }
  }

  /// The `kind` of the object's JSON.
  fn api_kind(self) -> &'static str {
    match self {
      ObjectKind::Secret => "Secret",
      ObjectKind::ConfigMap => "ConfigMap",
    }
  }

  /// A value as the object's `data` holds it: base64 in a Secret,
  /// the text itself in a ConfigMap.
  fn encode(self, value: &str) -> String {
    match self {
      ObjectKind::Secret => {
        data_encoding::BASE64.encode(value.as_bytes())
      }
      ObjectKind::ConfigMap => value.to_string(),
    }
  }
}

impl std::fmt::Display for ObjectKind {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.api_kind())
  }
}

/// The Secret or ConfigMap a `kind=kubernetes` mount writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectTarget {
  pub kind: ObjectKind,
  pub namespace: String,
  pub name: String,
  /// A Secret's `type`, `Opaque` unless configured; unused by a
  /// ConfigMap.
  pub secret_type: String,
  /// What the object holds, as the mount is configured
  /// ([ENVIRONMENTS_ANNOTATION], [FILESYSTEM_ANNOTATION],
  /// [PATH_ANNOTATION]).
  pub annotations: Vec<(&'static str, String)>,
}

impl ObjectTarget {
  fn collection_path(&self) -> String {
    format!(
      "/api/v1/namespaces/{}/{}",
      self.namespace,
      self.kind.plural()
    )
  }

  fn path(&self) -> String {
    format!("{}/{}", self.collection_path(), self.name)
  }

  /// The metadata the mount owns: its label and annotations, the
  /// name and namespace, and for a patch of `current` the resource
  /// version it applies to (the API refuses it with 409 past
  /// another write) and the removal (null, in a merge patch) of the
  /// annotations of Periphery's the mount no longer sets.
  fn metadata(
    &self,
    resource_version: Option<&str>,
    current: Option<&ObjectMeta>,
  ) -> Value {
    let mut annotations = self
      .annotations
      .iter()
      .map(|(key, value)| {
        (key.to_string(), Value::String(value.clone()))
      })
      .collect::<Map<_, _>>();
    for key in current
      .into_iter()
      .flat_map(|current| current.annotations.keys())
      .filter(|key| key.starts_with(ANNOTATION_PREFIX))
    {
      annotations.entry(key.clone()).or_insert(Value::Null);
    }
    let mut metadata = json!({
      "name": self.name,
      "namespace": self.namespace,
      "labels": { MANAGED_BY_LABEL: MANAGED_BY },
      "annotations": annotations,
    });
    if let Some(resource_version) = resource_version {
      metadata["resourceVersion"] =
        Value::String(resource_version.to_string());
    }
    metadata
  }

  /// Whether `current` carries the mount's annotations as they
  /// are, and no other of Periphery's (the label was checked by
  /// [ensure_managed]).
  fn metadata_current(&self, current: &ObjectMeta) -> bool {
    let ours = |key: &str| {
      self.annotations.iter().find(|(ours, _)| *ours == key)
    };
    self.annotations.iter().all(|(key, value)| {
      current.annotations.get(*key).and_then(Value::as_str)
        == Some(value.as_str())
    }) && current
      .annotations
      .keys()
      .filter(|key| key.starts_with(ANNOTATION_PREFIX))
      .all(|key| ours(key).is_some())
  }
}

impl std::fmt::Display for ObjectTarget {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{} {}/{}", self.kind, self.namespace, self.name)
  }
}

/// One entry of an object: its key (a file's name checked to be a
/// key, see [secret_key], or a secret's name folded into one) and
/// its value.
pub struct ObjectEntry {
  pub key: String,
  pub value: Zeroizing<String>,
}

/// A Secret or ConfigMap as the API answers it: what the sync
/// compares and keeps.
#[derive(Debug, Deserialize)]
pub struct ObjectJson {
  #[serde(default)]
  pub metadata: ObjectMeta,
  /// The keys with their values, base64 encoded in a Secret.
  #[serde(default)]
  pub data: Map<String, Value>,
  /// A ConfigMap's binary keys, base64 encoded.
  #[serde(default, rename = "binaryData")]
  pub binary_data: Map<String, Value>,
  #[serde(default, rename = "type")]
  pub secret_type: Option<String>,
  /// Set, the keys never change again (the metadata still may).
  #[serde(default)]
  pub immutable: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct ObjectMeta {
  #[serde(default)]
  pub labels: Map<String, Value>,
  #[serde(default)]
  pub annotations: Map<String, Value>,
  #[serde(default, rename = "resourceVersion")]
  pub resource_version: Option<String>,
}

/// Refuses an object that is not Periphery's (see
/// [MANAGED_BY_LABEL]) for good: emptying one something else fills
/// would be exactly what a misconfigured name does.
fn ensure_managed(
  object: &ObjectJson,
  target: &ObjectTarget,
) -> anyhow::Result<()> {
  let managed = object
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
      "The {target} exists without the label {MANAGED_BY_LABEL}={MANAGED_BY}, so it is not this Periphery's to rewrite | refusing to bring it to hold the mount's entries: name another object, or delete this one and let the mount create it"
    )
    .context(Unrecoverable),
  )
}

/// What a sync writes, judged key by key against the object as
/// read.
struct Plan {
  written: Vec<(String, WriteOutcome, usize)>,
  removed: Vec<(String, bool)>,
}

impl Plan {
  fn create(entries: &[ObjectEntry]) -> Plan {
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
  /// the object holds, `binary` what a ConfigMap holds as binary
  /// keys (none of the mount's: an entry under such a key replaces
  /// it, any other goes).
  fn replace(
    entries: &[ObjectEntry],
    encoded: &Map<String, Value>,
    current: &Map<String, Value>,
    binary: &Map<String, Value>,
  ) -> Plan {
    let written = entries
      .iter()
      .map(|entry| {
        let wanted = encoded.get(&entry.key).and_then(Value::as_str);
        let outcome =
          match current.get(&entry.key).and_then(Value::as_str) {
            None if binary.contains_key(&entry.key) => {
              WriteOutcome::Replaced {
                previous_empty: false,
              }
            }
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
      .chain(
        binary
          .keys()
          .filter(|key| !encoded.contains_key(key.as_str()))
          .map(|key| (key.clone(), true)),
      )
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
/// of it, see [crate::bounded::body_start].
async fn body_start(response: reqwest::Response) -> String {
  crate::bounded::body_start(response, BODY_READ_LIMIT).await
}

/// The start of an answer, escaped, for one log line: at most
/// [EXCERPT_LEN] bytes, see [crate::bounded::excerpt].
pub fn excerpt(text: &str) -> String {
  crate::bounded::excerpt(text, EXCERPT_LEN)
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

/// Whether `c` may appear in an object key: alphanumerics, `-`,
/// `_` and `.`.
pub(crate) fn is_key_char(c: char) -> bool {
  c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

/// The key a file (or a secret) is written under in an object: its
/// name, when it is one the API takes (made of [is_key_char]s, at
/// most 253 characters; `.` and `..` cannot be keys). A file with
/// another name is skipped by the caller; a secret's name is folded
/// into a key instead (`secret_key_name` in `environment`).
pub fn secret_key(name: &str) -> Option<String> {
  let valid = !name.is_empty()
    && name.len() <= 253
    && name != "."
    && name != ".."
    && name.chars().all(is_key_char);
  valid.then(|| name.to_string())
}

/// The default name of the object a mount writes, from its
/// environments (or its filesystem's name): the references joined
/// with `-`, lowercased, `/` and `_` as `-` (`app/prod` →
/// `app-prod`), when that is a valid name (see [valid_name]).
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

/// The clear of a mount Core no longer serves what it delivers to
/// (see [crate::mount::Revocation] and [Kubernetes::clear_revoked]).
/// A failed read or write is the error, for the next refused pass
/// to try again.
pub fn clear_revoked(
  kubernetes: &Kubernetes,
  target: &ObjectTarget,
  changes: &mut SyncChanges,
) -> anyhow::Result<()> {
  block_on(kubernetes.clear_revoked(target, changes))
}

/// `target` as its revocation clear writes it: with
/// [REVOKED_ANNOTATION], valued with when (RFC 3339, UTC), for an
/// operator reading the object.
fn revoked(target: &ObjectTarget) -> ObjectTarget {
  let mut revoked = target.clone();
  revoked.annotations.push((
    REVOKED_ANNOTATION,
    chrono::Utc::now()
      .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
  ));
  revoked
}

/// Runs `fut` from a blocking thread (the mount loops run on tokio's
/// blocking pool, where the runtime's handle is in scope).
pub fn block_on<T>(fut: impl std::future::Future<Output = T>) -> T {
  tokio::runtime::Handle::current().block_on(fut)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    hooks::testing::{serve, serve_tls},
    tests::util::tls::{
      PLATFORM_ROOT_B_CHILD, ROOT_A, ROOT_B, run_trusting_root_b,
    },
  };

  fn token_file(name: &str) -> PathBuf {
    let dir =
      crate::tests::util::temp_root(&format!("kubernetes-{name}"));
    let path = dir.join("token");
    std::fs::write(&path, "sa-token\n").unwrap();
    path
  }

  fn target() -> ObjectTarget {
    ObjectTarget {
      kind: ObjectKind::Secret,
      namespace: String::from("apps"),
      name: String::from("app-prod"),
      secret_type: String::from("Opaque"),
      annotations: vec![(
        ENVIRONMENTS_ANNOTATION,
        String::from("app/prod"),
      )],
    }
  }

  fn configmap() -> ObjectTarget {
    ObjectTarget {
      kind: ObjectKind::ConfigMap,
      namespace: String::from("apps"),
      name: String::from("app-config"),
      secret_type: String::from("Opaque"),
      annotations: vec![
        (FILESYSTEM_ANNOTATION, String::from("app-config")),
        (PATH_ANNOTATION, String::from("conf")),
      ],
    }
  }

  fn entries(pairs: &[(&str, &str)]) -> Vec<ObjectEntry> {
    pairs
      .iter()
      .map(|(key, value)| ObjectEntry {
        key: key.to_string(),
        value: Zeroizing::new(value.to_string()),
      })
      .collect()
  }

  /// A Secret the API would answer, of `secret_type`: managed
  /// (labeled and annotated as the mount of [target] writes it)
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
        "annotations": {
          "note": "kept",
          ENVIRONMENTS_ANNOTATION: "app/prod",
        },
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
      .sync_object(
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
      .sync_object(&target(), &wanted, &mut changes)
      .await
      .unwrap();
    assert!(!written);
    assert_eq!(changes.changed(), 0);
    assert!(changes.held_contents);
    seen.recv().await.unwrap();

    let mut changes = SyncChanges::default();
    let written = kubernetes
      .sync_object(&target(), &wanted, &mut changes)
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
      .sync_object(&target(), &wanted, &mut changes)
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
      .sync_object(&target(), &wanted, &mut changes)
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
      let e = kubernetes.check_object(&target()).await.unwrap_err();
      assert!(e.downcast_ref::<Unrecoverable>().is_none(), "{e:#}");
      assert!(format!("{e:#}").contains(code), "{e:#}");
    }
  }

  /// A revocation empties the object and annotates it in the same
  /// write ([REVOKED_ANNOTATION]): the record the check of the next
  /// start finds, so the refill runs the change hooks (it holds no
  /// key the object held, so the first-sync rule alone would run
  /// none). The sync that refills the object drops the annotation,
  /// which a check then no longer finds.
  #[tokio::test]
  async fn a_revocation_annotates_the_object_it_empties() {
    let filled =
      secret_json(true, "Opaque", &[("DB_PASSWORD", "pw")]);
    let emptied: &'static str = Box::leak(
      json!({
        "metadata": {
          "name": "app-prod",
          "namespace": "apps",
          "resourceVersion": "43",
          "labels": { MANAGED_BY_LABEL: MANAGED_BY },
          "annotations": {
            ENVIRONMENTS_ANNOTATION: "app/prod",
            REVOKED_ANNOTATION: "2026-11-16T00:00:00Z",
          },
        },
        "type": "Opaque",
        "data": {},
      })
      .to_string()
      .into_boxed_str(),
    );
    let (api, mut seen) = serve(vec![
      (200, filled),
      (200, "{}"),
      (200, emptied),
      (200, emptied),
      (200, "{}"),
      (200, filled),
      (404, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "revoked");

    // The clear: no key, the record in the same write.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync_object(&revoked(&target()), &[], &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(changes.removed, 1);
    seen.recv().await.unwrap();
    let patch = seen.recv().await.unwrap();
    let body: Value = serde_json::from_str(&patch.body).unwrap();
    assert_eq!(body["data"], json!({ "DB_PASSWORD": null }));
    let annotations = &body["metadata"]["annotations"];
    assert_eq!(annotations[ENVIRONMENTS_ANNOTATION], "app/prod");
    assert!(annotations[REVOKED_ANNOTATION].is_string(), "{body}");

    // The next start's check finds the record.
    assert!(kubernetes.check_object(&target()).await.unwrap());
    seen.recv().await.unwrap();

    // The refill: every key created (no hook by the first-sync rule
    // alone), and the record dropped with the write.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync_object(
          &target(),
          &entries(&[("DB_PASSWORD", "pw")]),
          &mut changes
        )
        .await
        .unwrap()
    );
    assert!(changes.changed() > 0 && !changes.fires(true));
    seen.recv().await.unwrap();
    let patch = seen.recv().await.unwrap();
    let body: Value = serde_json::from_str(&patch.body).unwrap();
    assert_eq!(
      body["metadata"]["annotations"],
      json!({
        ENVIRONMENTS_ANNOTATION: "app/prod",
        REVOKED_ANNOTATION: null,
      })
    );

    // Refilled, or missing: no record.
    assert!(!kubernetes.check_object(&target()).await.unwrap());
    assert!(!kubernetes.check_object(&target()).await.unwrap());
  }

  /// A revocation clear empties an object which holds keys, and
  /// writes nothing where there is nothing to empty: no object (a
  /// mount refused from its start makes none, so the pods naming it
  /// wait for it rather than start on an empty one), or one without
  /// a key. Neither gets the record then, and nothing is recorded
  /// for the change hooks: the sync which fills the object later is
  /// the mount's first.
  #[tokio::test]
  async fn a_revocation_clear_writes_nothing_where_nothing_is_to_empty()
   {
    let empty = secret_json(true, "Opaque", &[]);
    let filled =
      secret_json(true, "Opaque", &[("DB_PASSWORD", "pw")]);
    let (api, mut seen) = serve(vec![
      // No object, then one without a key: read, and left.
      (404, r#"{"kind":"Status","code":404}"#),
      (200, empty),
      // One holding a key: read, then emptied (its own read, and
      // the write).
      (200, filled),
      (200, filled),
      (200, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "clear-nothing");
    for what in ["no object", "no key"] {
      let mut changes = SyncChanges::default();
      kubernetes
        .clear_revoked(&target(), &mut changes)
        .await
        .unwrap();
      assert_eq!(changes, SyncChanges::default(), "{what}");
      // The read alone: a write would be the next request seen.
      assert_eq!(seen.recv().await.unwrap().method, "GET", "{what}");
    }
    let mut changes = SyncChanges::default();
    kubernetes
      .clear_revoked(&target(), &mut changes)
      .await
      .unwrap();
    assert_eq!(changes.removed, 1);
    assert!(changes.fires(true), "a key which held a value");
    assert_eq!(seen.recv().await.unwrap().method, "GET");
    assert_eq!(seen.recv().await.unwrap().method, "GET");
    let patch = seen.recv().await.unwrap();
    assert_eq!(patch.method, "PATCH");
    let body: Value = serde_json::from_str(&patch.body).unwrap();
    assert_eq!(body["data"], json!({ "DB_PASSWORD": null }));
    assert!(
      body["metadata"]["annotations"][REVOKED_ANNOTATION].is_string(),
      "{body}"
    );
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
    let e = kubernetes.check_object(&target()).await.unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert!(format!("{e:#}").contains(MANAGED_BY_LABEL));
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync_object(&target(), &entries(&[("A", "1")]), &mut changes)
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert_eq!(changes.changed(), 0);
    kubernetes.check_object(&target()).await.unwrap();
    kubernetes.check_object(&target()).await.unwrap();
    assert_eq!(seen.recv().await.unwrap().method, "GET");
  }

  /// A ConfigMap holds its values as text, has no type, and a
  /// binary key it carries is replaced (when the mount has the
  /// key) or removed, since a key may not be in both maps.
  #[tokio::test]
  async fn configmaps_hold_text() {
    let current = json!({
      "apiVersion": "v1",
      "kind": "ConfigMap",
      "metadata": {
        "name": "app-config",
        "namespace": "apps",
        "resourceVersion": "7",
        "labels": { MANAGED_BY_LABEL: MANAGED_BY },
      },
      "data": { "config.yaml": "old", "stale.yaml": "x" },
      "binaryData": { "blob": "AAA=", "config.toml": "AAA=" },
    })
    .to_string();
    let current: &'static str = Box::leak(current.into_boxed_str());
    let (api, mut seen) = serve(vec![
      (404, "{}"),
      (201, "{}"),
      (200, current),
      (200, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "configmap");
    let wanted =
      entries(&[("config.yaml", "new"), ("config.toml", "k = 1")]);

    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync_object(&configmap(), &wanted, &mut changes)
        .await
        .unwrap()
    );
    let get = seen.recv().await.unwrap();
    assert_eq!(
      get.path,
      "/api/v1/namespaces/apps/configmaps/app-config"
    );
    let post = seen.recv().await.unwrap();
    assert_eq!(post.path, "/api/v1/namespaces/apps/configmaps");
    let body: Value = serde_json::from_str(&post.body).unwrap();
    assert_eq!(body["kind"], "ConfigMap");
    assert!(body.get("type").is_none());
    assert_eq!(
      body["data"],
      json!({ "config.yaml": "new", "config.toml": "k = 1" })
    );
    assert_eq!(
      body["metadata"]["annotations"],
      json!({
        FILESYSTEM_ANNOTATION: "app-config",
        PATH_ANNOTATION: "conf",
      })
    );
    assert_eq!(changes.written, 2);

    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync_object(&configmap(), &wanted, &mut changes)
        .await
        .unwrap()
    );
    seen.recv().await.unwrap();
    let patch = seen.recv().await.unwrap();
    assert_eq!(patch.method, "PATCH");
    let body: Value = serde_json::from_str(&patch.body).unwrap();
    assert!(body.get("type").is_none());
    assert_eq!(
      body["data"],
      json!({
        "config.yaml": "new",
        "config.toml": "k = 1",
        "stale.yaml": null,
      })
    );
    assert_eq!(
      body["binaryData"],
      json!({ "blob": null, "config.toml": null })
    );
    assert_eq!(changes.written, 2);
    assert_eq!(changes.removed, 2);
    assert!(changes.held_contents);
  }

  /// The size check counts what the API counts: the values (a
  /// Secret's decoded), never the keys nor the base64. A Secret of
  /// 900 KiB used to be refused, its base64 alone over 1 MiB. Up
  /// to exactly [MAX_OBJECT_BYTES] is sent, one byte more is not,
  /// for either kind.
  #[tokio::test]
  async fn the_size_check_counts_the_values() {
    let missing = r#"{"kind":"Status","code":404}"#;
    for target in [target(), configmap()] {
      let (api, mut seen) = serve(vec![
        (404, missing),
        (201, "{}"),
        (404, missing),
        (201, "{}"),
      ])
      .await;
      let kubernetes = client(&api, &format!("size-{}", target.kind));
      for size in [900 << 10, MAX_OBJECT_BYTES] {
        let wanted = entries(&[
          ("tls.crt", &"x".repeat(size - 100)),
          ("tls.key", &"x".repeat(100)),
        ]);
        assert!(
          kubernetes
            .sync_object(
              &target,
              &wanted,
              &mut SyncChanges::default()
            )
            .await
            .unwrap(),
          "{target} {size}"
        );
        assert_eq!(seen.recv().await.unwrap().method, "GET");
        assert_eq!(seen.recv().await.unwrap().method, "POST");
      }
      let over = entries(&[
        ("a", &"x".repeat(MAX_OBJECT_BYTES / 2)),
        ("b", &"x".repeat(MAX_OBJECT_BYTES / 2 + 1)),
      ]);
      let e = kubernetes
        .sync_object(&target, &over, &mut SyncChanges::default())
        .await
        .unwrap_err();
      assert!(
        format!("{e:#}").contains(&format!(
          "the values hold {} bytes",
          MAX_OBJECT_BYTES + 1
        )),
        "{e:#}"
      );
      assert!(seen.try_recv().is_err(), "nothing sent for {target}");
    }
  }

  /// An immutable object holding other entries than the mount's is
  /// refused for good before anything is sent; one holding the
  /// entries under stale annotations of Periphery's gets a patch
  /// of its metadata (the keys untouched, a dropped annotation
  /// removed, one that is not Periphery's left alone) that runs no
  /// hook; an oversize set of entries is refused before the read;
  /// no entries at all make an empty object.
  #[tokio::test]
  async fn immutable_objects_and_stale_annotations() {
    let immutable = json!({
      "apiVersion": "v1",
      "kind": "Secret",
      "metadata": {
        "name": "app-prod",
        "namespace": "apps",
        "resourceVersion": "8",
        "labels": { MANAGED_BY_LABEL: MANAGED_BY },
        "annotations": { ENVIRONMENTS_ANNOTATION: "app/prod" },
      },
      "type": "Opaque",
      "immutable": true,
      "data": { "DB_PASSWORD": "b2xk" },
    })
    .to_string();
    let stale = json!({
      "apiVersion": "v1",
      "kind": "Secret",
      "metadata": {
        "name": "app-prod",
        "namespace": "apps",
        "resourceVersion": "9",
        "labels": { MANAGED_BY_LABEL: MANAGED_BY },
        "annotations": {
          ENVIRONMENTS_ANNOTATION: "app/old",
          PATH_ANNOTATION: "gone",
          "note": "kept",
        },
      },
      "type": "Opaque",
      "data": { "DB_PASSWORD": "cHc=" },
    })
    .to_string();
    let (api, mut seen) = serve(vec![
      (200, Box::leak(immutable.into_boxed_str())),
      (200, Box::leak(stale.into_boxed_str())),
      (200, "{}"),
      (404, "{}"),
      (201, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "immutable");
    let wanted = entries(&[("DB_PASSWORD", "pw")]);

    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync_object(&target(), &wanted, &mut changes)
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert!(format!("{e:#}").contains("immutable"), "{e:#}");
    assert_eq!(changes.changed(), 0);
    assert_eq!(seen.recv().await.unwrap().method, "GET");

    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync_object(&target(), &wanted, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(changes.changed(), 0);
    assert!(changes.held_contents);
    assert!(!changes.fires(true));
    seen.recv().await.unwrap();
    let patch = seen.recv().await.unwrap();
    assert_eq!(patch.method, "PATCH");
    let body: Value = serde_json::from_str(&patch.body).unwrap();
    assert_eq!(
      body["metadata"]["annotations"],
      json!({ ENVIRONMENTS_ANNOTATION: "app/prod", PATH_ANNOTATION: null })
    );
    assert_eq!(body["metadata"]["resourceVersion"], "9");
    assert_eq!(body["data"], json!({ "DB_PASSWORD": "cHc=" }));

    let big = entries(&[("BIG", &"x".repeat(MAX_OBJECT_BYTES + 1))]);
    let e = kubernetes
      .sync_object(&target(), &big, &mut changes)
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_none());
    assert!(format!("{e:#}").contains("over the"), "{e:#}");
    assert!(
      seen.try_recv().is_err(),
      "nothing sent for an oversize object"
    );

    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync_object(&target(), &[], &mut changes)
        .await
        .unwrap()
    );
    seen.recv().await.unwrap();
    let post = seen.recv().await.unwrap();
    assert_eq!(post.method, "POST");
    let body: Value = serde_json::from_str(&post.body).unwrap();
    assert_eq!(body["data"], json!({}));
    assert_eq!(changes.changed(), 0);
  }

  /// The token file is read as a small regular file, through a
  /// symlink (a projected token's path goes through one): a FIFO
  /// at the path used to block a blocking-pool thread on every
  /// request, a device or a directory to be read as a token.
  #[tokio::test]
  async fn the_token_file_is_a_small_regular_file() {
    let dir = crate::tests::util::temp_root("kubernetes-token-kinds");
    let client = |path: PathBuf| {
      Kubernetes::new("http://127.0.0.1:1", path, None, None).unwrap()
    };
    let fifo = dir.join("fifo");
    let path =
      std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
        .unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let e = tokio::time::timeout(
      Duration::from_secs(10),
      client(fifo).token(),
    )
    .await
    .expect("reading a FIFO token file blocked")
    .unwrap_err();
    assert!(format!("{e:#}").contains("not a regular file"), "{e:#}");
    let e = client(dir.clone()).token().await.unwrap_err();
    assert!(format!("{e:#}").contains("not a regular file"), "{e:#}");

    let token = dir.join("token");
    std::fs::write(&token, "sa-token\n").unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&token, &link).unwrap();
    assert_eq!(
      client(link).token().await.unwrap().as_str(),
      "sa-token"
    );
    std::fs::write(&token, "x".repeat(TOKEN_FILE_LIMIT + 1)).unwrap();
    let e = client(token).token().await.unwrap_err();
    assert!(format!("{e:#}").contains("larger than"), "{e:#}");
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// The token is read from its file on every request, so a
  /// rotated one is sent at once; an empty file is an error.
  #[tokio::test]
  async fn the_token_is_read_on_every_request() {
    let (api, mut seen) = serve(vec![(404, "{}"), (404, "{}")]).await;
    let token = token_file("rotation");
    let kubernetes =
      Kubernetes::new(&api, token.clone(), None, None).unwrap();
    kubernetes.get_object(&target()).await.unwrap();
    std::fs::write(&token, "rotated\n").unwrap();
    kubernetes.get_object(&target()).await.unwrap();
    assert_eq!(
      seen.recv().await.unwrap().header("authorization"),
      Some("Bearer sa-token")
    );
    assert_eq!(
      seen.recv().await.unwrap().header("authorization"),
      Some("Bearer rotated")
    );
    std::fs::write(&token, "").unwrap();
    let e = kubernetes.get_object(&target()).await.unwrap_err();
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

  /// A CA bundle is the only trust root of the client, as for
  /// kubectl: a server whose certificate a root of the platform's
  /// (a public one, a custom CA) vouches for is refused before the
  /// token is sent, when the bundle names another root. Without a
  /// bundle, the platform's roots apply. Runs in a process whose
  /// platform trusts root B, see [run_trusting_root_b].
  #[test]
  fn a_ca_bundle_is_the_only_trust_root() {
    run_trusting_root_b(&format!(
      "{}::a_ca_bundle_is_the_only_trust_root_child",
      module_path!().split_once("::").unwrap().1
    ));
  }

  /// See [a_ca_bundle_is_the_only_trust_root].
  #[tokio::test]
  #[ignore = "run by a_ca_bundle_is_the_only_trust_root"]
  async fn a_ca_bundle_is_the_only_trust_root_child() {
    let Some(dir) = std::env::var_os(PLATFORM_ROOT_B_CHILD) else {
      return;
    };
    let dir = PathBuf::from(dir);
    let root_a = dir.join("root-a.pem");
    std::fs::write(&root_a, ROOT_A).unwrap();
    let root_b = dir.join("root-b.pem");
    std::fs::write(&root_b, ROOT_B).unwrap();
    let token = token_file("ca-only");
    let missing = r#"{"kind":"Status","code":404}"#;
    // One answer more than the reached clients take: a client
    // trusting what it should not gets one too, and a 404.
    let (api, mut seen) = serve_tls(vec![(404, missing); 3]).await;
    let client = |ca: &Path| {
      Kubernetes::new(&api, token.clone(), Some(ca), None).unwrap()
    };

    // No bundle: the platform's root B vouches for the server.
    let platform = client(&dir.join("missing.crt"));
    assert!(platform.get_object(&target()).await.unwrap().is_none());
    assert!(seen.recv().await.is_some());
    // A bundle holding B: reached.
    let bundle_b = client(&root_b);
    assert!(bundle_b.get_object(&target()).await.unwrap().is_none());
    assert!(seen.recv().await.is_some());
    // A bundle holding A only: refused at the handshake though the
    // platform trusts B, and the token never sent.
    let bundle_a = client(&root_a);
    let e = bundle_a.get_object(&target()).await.unwrap_err();
    assert!(format!("{e:#}").contains("request failed"), "{e:#}");
    assert!(seen.try_recv().is_err());
  }
}
