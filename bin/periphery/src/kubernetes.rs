//! The Kubernetes API, for what Periphery does inside a cluster:
//! keeping an environment's secrets written into a `Secret` object
//! (`kind=kubernetes` environment mounts, see [crate::environment]),
//! a filesystem's files into a `Secret` or a `ConfigMap`
//! (`kind=kubernetes` filesystem mounts, see
//! [crate::filesystem::kubernetes]), and restarting the workloads
//! reading them (`rollout=` hooks, see
//! [crate::hooks::RolloutAction]).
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
  collections::HashMap,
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
  ready::Token,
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
/// The annotation with the names of the secrets that a Secret of
/// Periphery gets, if its mount spec gives them (`keys=`). Without
/// this annotation, the Secret gets each secret of its environments.
pub const KEYS_ANNOTATION: &str = "cicada.moghtech.com/keys";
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
/// The number of items that one request of a list gets, unless a
/// page of this size is larger than [LIST_LIMIT]
/// ([Kubernetes::list_pages]).
const LIST_PAGE: usize = 100;
/// The largest answer of a list request that Periphery reads, in
/// bytes. One object is far smaller: the store of the API server
/// takes about 1.5 MiB for an object, and its JSON can have six
/// bytes for one byte of it (a control character as `\u0001`).
const LIST_LIMIT: usize = 32 << 20;
/// The time after which the API server ends a watch. Periphery then
/// watches again from the last resource version of the watch
/// ([Kubernetes::watch_workloads]).
const WATCH_SECONDS: u64 = 300;
/// The largest event of a watch that Periphery reads, in bytes.
const WATCH_EVENT_LIMIT: usize = 4 << 20;
/// The annotation that Periphery writes to a pod that waited for an
/// object in its environment. The kubelet tries a pod again after a
/// change of the pod. The value is the time of the write, with its
/// microseconds: a write of the value that the pod has changes
/// nothing.
const READY_ANNOTATION: &str = "cicada.moghtech.com/objects-ready";
/// The types of volume that each node gives to a pod without an
/// attach step. A new pod on a different node gets these volumes as
/// fast as the pod that Periphery deletes.
const LOCAL_VOLUMES: [&str; 6] = [
  "configMap",
  "secret",
  "projected",
  "emptyDir",
  "downwardAPI",
  "hostPath",
];
/// Periphery deletes a pod that waits for a volume only after the
/// pod was on its node for this time. Before that time, the next try
/// of the kubelet comes as fast as a new pod. The kubelet tries a
/// volume again after 0.5 seconds. Each subsequent interval is two
/// times as long. On k3s v1.31, a pod that waited 75 seconds started
/// 61 seconds after its ConfigMap was made, and a new pod started
/// after 2 seconds.
const VOLUME_WAIT: Duration = Duration::from_secs(5);
/// The media type of an object with its metadata only.
const METADATA_ONLY: &str =
  "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
/// The media type of a list of objects with their metadata only.
const METADATA_LIST_ONLY: &str =
  "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
/// The most an object's values may hold together: the API's limit
/// on a Secret or ConfigMap (`MaxSecretSize`, which its validation
/// sums the decoded values against, keys not counted, a Secret's
/// base64 neither), checked before anything is sent.
pub const MAX_OBJECT_BYTES: usize = 1 << 20;
/// The annotation `kubectl rollout restart` sets on a workload's
/// pod template, which makes the workload roll its pods.
const RESTARTED_AT_ANNOTATION: &str =
  "kubectl.kubernetes.io/restartedAt";

/// The waits before the tries to make an object that the sync
/// deleted ([Kubernetes::make_again]). The first try has no wait.
#[cfg(not(test))]
const MAKE_AGAIN_WAITS: [Duration; 4] = [
  Duration::from_millis(250),
  Duration::from_millis(500),
  Duration::from_secs(1),
  Duration::from_secs(2),
];
/// The tests do not wait.
#[cfg(test)]
const MAKE_AGAIN_WAITS: [Duration; 4] = [Duration::from_millis(1); 4];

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
  ///
  /// The sync adds an owner to an object only if each owner that the
  /// object has is in the cluster ([ObjectTarget::adds_owner]). If
  /// one of them is gone, the sync deletes the object and makes it
  /// again ([Self::make_again]). The new object has only the label,
  /// the annotations, and the owners of the mount.
  ///
  /// `mount` is the token of the mount. A mount that was told to
  /// stop ([Token::stopped]) starts no write, and the result is
  /// `false`. When the workloads declare an object differently, the
  /// mount of the object stops, and a new mount starts. At that time,
  /// a sync of the first mount is possibly not complete. It must not
  /// write after the new mount, and it must not delete the object
  /// that the new mount made.
  ///
  /// The sync reads the token after it read the object, and again
  /// after it read the owners of the object. If the object that it
  /// read has a write of the new mount, the first mount was told to
  /// stop before that read. A change of an object that the sync read
  /// has the version of that read as its condition. After its own
  /// write, the sync does not read the token: it completes its work
  /// on the object that it wrote.
  pub async fn sync_object(
    &self,
    target: &ObjectTarget,
    entries: &[ObjectEntry],
    changes: &mut SyncChanges,
    mount: &Token,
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
    // The object as the sync makes it with a `POST`.
    let as_new = || {
      let mut body = json!({
        "apiVersion": "v1",
        "kind": target.kind.api_kind(),
        "metadata": target.metadata(None, None),
        "data": &data,
      });
      if target.kind == ObjectKind::Secret {
        body["type"] = Value::String(target.secret_type.clone());
      }
      body
    };
    let stops = || {
      let stops = mount.stopped();
      if stops {
        debug!(
          "The mount of the {target} was told to stop: no write"
        );
      }
      stops
    };
    // Each plan is recorded before its request goes out: an answer
    // lost on the way (a timeout past a write the API applied) would
    // otherwise leave a change the hooks never hear of, since the
    // next pass finds the object already as wanted. A write refused
    // outright keeps the record pending for the pass that lands it
    // (see [crate::mount::run_sync_loop]): a hook may then run once
    // too often, never too rarely.
    let Some(current) = &current else {
      if stops() {
        return Ok(false);
      }
      Plan::create(entries).record(changes);
      let (status, answer) = self
        .send(
          Method::POST,
          &target.collection_path(),
          Some(("application/json", as_new().to_string())),
          DEFAULT_TIMEOUT,
          &what,
        )
        .await?;
      if !status.is_success() {
        return Err(refusal(&what, status, &answer));
      }
      // The pods that use the object waited for it (see
      // [Self::start_waiting_pods]). Recorded only after the API
      // made the object, unlike the keys: the pods get their help
      // in this pass, while none of them can have the object.
      changes.made_target();
      return Ok(true);
    };
    ensure_managed(current, target)?;
    let owners = &current.metadata.owner_references;
    // The sync adds an owner to the object. If an owner that the
    // object has is gone, Kubernetes possibly deletes the object,
    // also after the write of the new owner. A new object has a new
    // id. An object with no owners has no owner that is gone.
    let adds = target.adds_owner(&current.metadata);
    if adds {
      if stops() {
        return Ok(false);
      }
      let missing =
        self.missing_owner(&target.namespace, owners).await?;
      // The read of the owners takes time: the mount was possibly
      // told to stop in that time.
      if stops() {
        return Ok(false);
      }
      if let Some(why) = missing {
        Plan::replace(
          entries,
          &data,
          &current.data,
          &current.binary_data,
        )
        .record(changes);
        self
          .make_again(target, &current.metadata, as_new(), &why)
          .await?;
        changes.made_target();
        return Ok(true);
      }
    }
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
    if plan.is_empty() && target.metadata_current(&current.metadata) {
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
    if stops() {
      return Ok(false);
    }
    let mut body = json!({
      "metadata": target.metadata(
        current.metadata.resource_version.as_deref(),
        Some(&current.metadata),
      ),
      "data": &data,
    });
    // The keys the object holds and the mount does not: a
    // merge patch removes a key by setting it null. A
    // ConfigMap's `binaryData` holds no key of the mount's (its
    // files are text), and a key may not be in both maps, so
    // every binary key goes.
    for key in current.data.keys() {
      if !data.contains_key(key) {
        body["data"][key.as_str()] = Value::Null;
      }
    }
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
    plan.record(changes);
    let (status, answer) = self
      .send(
        Method::PATCH,
        &target.path(),
        Some(("application/merge-patch+json", body.to_string())),
        DEFAULT_TIMEOUT,
        &what,
      )
      .await?;
    if !status.is_success() {
      return Err(refusal(&what, status, &answer));
    }
    if adds {
      // The write added an owner. If an owner that the object had
      // before the write is gone after it, the garbage collector
      // possibly read the object before the write: the sync makes
      // the object again. An error of this read stops the sync, and
      // the object stays: an error does not tell that an owner is
      // gone. The sync does not read the token of the mount here
      // (refer to the doc comment).
      if let Some(why) =
        self.missing_owner(&target.namespace, owners).await?
      {
        // The id of the object that the sync read, and the version
        // that the write gave to it.
        let written = ObjectMeta {
          uid: current.metadata.uid.clone(),
          resource_version: serde_json::from_str::<ObjectJson>(
            &answer,
          )
          .ok()
          .and_then(|object| object.metadata.resource_version),
          ..Default::default()
        };
        self.make_again(target, &written, as_new(), &why).await?;
        changes.made_target();
      }
    }
    Ok(true)
  }

  /// Deletes the object of `target` and makes it again with `body`
  /// ([ObjectTarget::adds_owner]). `previous` has the id and the
  /// version of the object, as the sync read it or wrote it. `why`
  /// tells the cause for the log ([Self::missing_owner]).
  ///
  /// The object is not there between the two requests. If Kubernetes
  /// rejects the new object, the function tries again after each
  /// wait of [MAKE_AGAIN_WAITS]. A quota of the namespace can count
  /// the deleted object for a short time. The function does not try
  /// again if a subsequent try cannot have a different result
  /// ([tries_again]). An object with the same name
  /// ([exists_already]) also stops the tries, and the next sync
  /// reads that object.
  async fn make_again(
    &self,
    target: &ObjectTarget,
    previous: &ObjectMeta,
    body: Value,
    why: &str,
  ) -> anyhow::Result<()> {
    self.delete_to_make_again(target, previous, why).await?;
    let what = format!("sync of the {target}");
    let body = body.to_string();
    let gone = |error: anyhow::Error| {
      error.context(format!(
        "The {target} is not there, and Periphery cannot make it again"
      ))
    };
    let mut waits = MAKE_AGAIN_WAITS.iter();
    loop {
      let error = match self
        .send(
          Method::POST,
          &target.collection_path(),
          Some(("application/json", body.clone())),
          DEFAULT_TIMEOUT,
          &what,
        )
        .await
      {
        Ok((status, _)) if status.is_success() => return Ok(()),
        Ok((status, answer)) if exists_already(status, &answer) => {
          return Err(refusal(&what, status, &answer));
        }
        Ok((status, answer)) if !tries_again(status, &answer) => {
          return Err(gone(refusal(&what, status, &answer)));
        }
        Ok((status, answer)) => refusal(&what, status, &answer),
        Err(e) => e,
      };
      let Some(wait) = waits.next() else {
        return Err(gone(error));
      };
      info!(
        "The create of the {target} failed after its delete: Periphery tries it again after {wait:?} | {error:#}"
      );
      tokio::time::sleep(*wait).await;
    }
  }

  /// Deletes the object of `target` before the sync makes the object
  /// again ([Self::make_again]). `previous` has the id and the
  /// version of the object. They are the conditions of the delete:
  /// it applies only to the object as the sync read it or wrote it.
  /// An object that is not there is not an error: Kubernetes deleted
  /// it.
  ///
  /// Kubernetes does not delete an object that has a finalizer. It
  /// only starts the deletion, and the object stays until the
  /// finalizer is removed. The result is then an error.
  async fn delete_to_make_again(
    &self,
    target: &ObjectTarget,
    previous: &ObjectMeta,
    why: &str,
  ) -> anyhow::Result<()> {
    let what = format!("delete of the {target}");
    let mut preconditions = Map::new();
    if let Some(uid) = &previous.uid {
      preconditions
        .insert("uid".to_string(), Value::String(uid.clone()));
    }
    if let Some(version) = &previous.resource_version {
      preconditions.insert(
        "resourceVersion".to_string(),
        Value::String(version.clone()),
      );
    }
    let options = json!({
      "kind": "DeleteOptions",
      "apiVersion": "v1",
      "preconditions": preconditions,
    });
    let (status, answer) = self
      .send(
        Method::DELETE,
        &target.path(),
        Some(("application/json", options.to_string())),
        DEFAULT_TIMEOUT,
        &what,
      )
      .await?;
    if status.is_success() {
      // The answer has the object if the object stays.
      let held =
        serde_json::from_str::<Value>(&answer).is_ok_and(|answer| {
          answer["metadata"]["finalizers"]
            .as_array()
            .is_some_and(|finalizers| !finalizers.is_empty())
        });
      if held {
        return Err(anyhow!(
          "{what}: the object has a finalizer, and Kubernetes deletes it only after the finalizer is removed | Periphery makes the object again after that"
        ));
      }
      info!(
        "Deleted the {target} to make it again with the owners of its mount: {why}"
      );
      return Ok(());
    }
    if status == StatusCode::NOT_FOUND {
      debug!("The {target} is not there: Kubernetes deleted it");
      return Ok(());
    }
    Err(refusal(&what, status, &answer))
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
  ///
  /// `mount` is the token of the mount. A mount that was told to
  /// stop does not change the object and does not delete it
  /// ([Self::sync_object]).
  ///
  /// `cause` is the cause of the clear for the log: [CORE_REJECTS],
  /// or the words for a secret that `keys=` names and the
  /// environments do not have ([crate::mount::MISSING_SECRET]).
  pub async fn clear_refused(
    &self,
    target: &ObjectTarget,
    changes: &mut SyncChanges,
    mount: &Token,
    cause: &str,
  ) -> anyhow::Result<()> {
    if !target.owners.is_empty() {
      return self
        .delete_revoked(target, changes, mount, cause)
        .await;
    }
    let holds_keys =
      self.get_object(target).await?.is_some_and(|object| {
        !object.data.is_empty() || !object.binary_data.is_empty()
      });
    if !holds_keys {
      debug!("Nothing to empty in the {target}");
      return Ok(());
    }
    if self
      .sync_object(&revoked(target), &[], changes, mount)
      .await?
    {
      info!("Emptied the {target}");
    }
    Ok(())
  }

  /// Deletes the object of a mount that a workload declares. Core
  /// rejected its source, or the environments do not have a secret
  /// that `keys=` names (`cause`). Pods in operation keep the keys
  /// that they have, and a new pod waits for the object. A pod does
  /// not start on an object with no keys. Periphery makes the object
  /// again when Core gives the source again.
  ///
  /// The function deletes only an object that Periphery made
  /// ([MANAGED_BY_LABEL]), at the version that it read. It records
  /// each key of the object as removed.
  ///
  /// `mount` is the token of the mount. A mount that was told to
  /// stop does not delete the object: the mount that comes after it
  /// possibly made the object.
  async fn delete_revoked(
    &self,
    target: &ObjectTarget,
    changes: &mut SyncChanges,
    mount: &Token,
    cause: &str,
  ) -> anyhow::Result<()> {
    let what = format!("delete of the {target}");
    let Some(object) = self.get_object(target).await? else {
      debug!("The {target} is not there: nothing to delete");
      return Ok(());
    };
    ensure_managed(&object, target)?;
    if mount.stopped() {
      debug!("The mount of the {target} was told to stop: no delete");
      return Ok(());
    }
    for (key, value) in &object.data {
      changes.remove_entry(
        Path::new(key),
        value.as_str().is_some_and(|value| !value.is_empty()),
      );
    }
    for key in object.binary_data.keys() {
      changes.remove_entry(Path::new(key), true);
    }
    let (status, answer) = self
      .delete_at(
        target,
        object.metadata.resource_version.as_deref(),
        &what,
      )
      .await?;
    if status.is_success() || status == StatusCode::NOT_FOUND {
      info!("Deleted the {target}: {cause}");
      return Ok(());
    }
    Err(refusal(&what, status, &answer))
  }

  /// Deletes the object of `target`, which no workload declares any
  /// more. A workload that declared it is possibly still in the
  /// cluster, as an owner of the object: Kubernetes then does not
  /// delete the object, and the object keeps the keys of a source
  /// that Periphery does not sync any more. A revocation in Cicada
  /// does not get to it (refer to [crate::declared::kubernetes]).
  ///
  /// The function deletes only an object that Periphery made for
  /// workloads: it has the label of Periphery ([MANAGED_BY_LABEL]),
  /// and a workload as an owner ([OwnerKind]). An object of a mount
  /// of the configuration has no such owner. The delete has the
  /// version that the function read as its condition. The mount of
  /// the object was told to stop before, and a sync of it that was in
  /// progress possibly wrote the object after the read: the function
  /// then reads the object again, [UNDECLARED_TRIES] times at most.
  pub async fn delete_undeclared(
    &self,
    target: &ObjectTarget,
  ) -> anyhow::Result<Undeclared> {
    let what = format!("delete of the {target}");
    for _ in 0..UNDECLARED_TRIES {
      let Some(object) = self.get_object(target).await? else {
        return Ok(Undeclared::Absent);
      };
      if ensure_managed(&object, target).is_err() {
        return Ok(Undeclared::Kept("Periphery did not make it"));
      }
      let of_a_workload = object
        .metadata
        .owner_references
        .iter()
        .any(|reference| OwnerKind::of(reference).is_some());
      if !of_a_workload {
        return Ok(Undeclared::Kept(
          "it has no workload as its owner",
        ));
      }
      let (status, answer) = self
        .delete_at(
          target,
          object.metadata.resource_version.as_deref(),
          &what,
        )
        .await?;
      match status {
        status if status.is_success() => {
          return Ok(Undeclared::Deleted);
        }
        StatusCode::NOT_FOUND => return Ok(Undeclared::Absent),
        // A write after the read: the version is different.
        StatusCode::CONFLICT => {}
        status => return Err(refusal(&what, status, &answer)),
      }
    }
    Err(anyhow!(
      "{what}: the object changed before each of {UNDECLARED_TRIES} deletes"
    ))
  }

  /// Sends the delete of the object of `target`, with the resource
  /// version `version` as its condition: the delete applies only to
  /// the object as Periphery read it. The result is the status and
  /// the start of the answer.
  async fn delete_at(
    &self,
    target: &ObjectTarget,
    version: Option<&str>,
    what: &str,
  ) -> anyhow::Result<(StatusCode, String)> {
    let mut options =
      json!({ "kind": "DeleteOptions", "apiVersion": "v1" });
    if let Some(version) = version {
      options["preconditions"] =
        json!({ "resourceVersion": version });
    }
    self
      .send(
        Method::DELETE,
        &target.path(),
        Some(("application/json", options.to_string())),
        DEFAULT_TIMEOUT,
        what,
      )
      .await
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
  /// The workloads that declare the object ([Owner]). A mount of the
  /// configuration has no owners. Periphery adds these owners to the
  /// object, and keeps the other owners that the object has.
  pub owners: Vec<Owner>,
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
    if !self.owners.is_empty() {
      // A merge patch replaces a list: the list has the owners that
      // the object has, and the owners of the mount.
      let mut references = current
        .map(|current| current.owner_references.clone())
        .unwrap_or_default();
      for owner in &self.owners {
        if !owner.is_in(&references) {
          references.push(owner.reference());
        }
      }
      metadata["ownerReferences"] = Value::Array(references);
    }
    if let Some(resource_version) = resource_version {
      metadata["resourceVersion"] =
        Value::String(resource_version.to_string());
    }
    metadata
  }

  /// Tells if a sync of this mount adds an owner to the object
  /// `current`: the mount has an owner that the object does not
  /// have. A mount of the configuration has no owners, and the
  /// result is `false` for it.
  ///
  /// Kubernetes deletes an object after all its owners are deleted.
  /// After an owner is deleted, the garbage collector reads the
  /// object, then reads each owner, and then deletes the object. The
  /// id of the object is the only condition of that delete. An owner
  /// that Periphery adds after the read of the object does not stop
  /// the delete, and Periphery gets no message of the delete. A
  /// workload that is deleted and made again with the same name
  /// immediately gives this sequence.
  ///
  /// Because of this, the sync adds an owner to an object only if
  /// each owner that the object has is in the cluster. The sync
  /// reads those owners before the write and after it
  /// ([Kubernetes::missing_owner]). An owner that is gone tells
  /// that the garbage collector possibly examines the object at this
  /// time.
  ///
  /// If an owner is gone, the sync deletes the object and makes it
  /// again ([Kubernetes::make_again]). A new object has a new id,
  /// and the delete of the garbage collector does not apply to it.
  fn adds_owner(&self, current: &ObjectMeta) -> bool {
    self
      .owners
      .iter()
      .any(|owner| !owner.is_in(&current.owner_references))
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
      && self
        .owners
        .iter()
        .all(|owner| owner.is_in(&current.owner_references))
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
  /// The id that the cluster gave to the object. A new object with
  /// the same name has a different id.
  #[serde(default)]
  pub uid: Option<String>,
  #[serde(default, rename = "resourceVersion")]
  pub resource_version: Option<String>,
  #[serde(default, rename = "ownerReferences")]
  pub owner_references: Vec<Value>,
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

/// What [Kubernetes::delete_undeclared] did with an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undeclared {
  /// Periphery deleted the object.
  Deleted,
  /// The object is not there.
  Absent,
  /// The object stays, for this cause.
  Kept(&'static str),
}

/// The most reads and deletes of an object that no workload declares
/// any more ([Kubernetes::delete_undeclared]).
const UNDECLARED_TRIES: usize = 3;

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

/// The types of workload that can declare an object in their
/// annotations (refer to [crate::declared::kubernetes]). A workload
/// that declares an object is an owner of it ([Owner]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
  Deployment,
  StatefulSet,
  DaemonSet,
  CronJob,
  Job,
}

impl OwnerKind {
  /// All the types. Periphery has one task for each of them.
  pub const ALL: [OwnerKind; 5] = [
    OwnerKind::Deployment,
    OwnerKind::StatefulSet,
    OwnerKind::DaemonSet,
    OwnerKind::CronJob,
    OwnerKind::Job,
  ];

  /// The type of the workload in an entry of `ownerReferences`. The
  /// result is `None` for a type that Periphery does not read.
  fn of(reference: &Value) -> Option<OwnerKind> {
    OwnerKind::ALL.into_iter().find(|kind| {
      reference["apiVersion"].as_str() == Some(kind.api_version())
        && reference["kind"].as_str() == Some(kind.api_kind())
    })
  }

  /// The API group of the workload, with its version.
  fn api_version(self) -> &'static str {
    match self {
      OwnerKind::Deployment
      | OwnerKind::StatefulSet
      | OwnerKind::DaemonSet => "apps/v1",
      OwnerKind::CronJob | OwnerKind::Job => "batch/v1",
    }
  }

  /// The resource in the API path.
  fn plural(self) -> &'static str {
    match self {
      OwnerKind::Deployment => "deployments",
      OwnerKind::StatefulSet => "statefulsets",
      OwnerKind::DaemonSet => "daemonsets",
      OwnerKind::CronJob => "cronjobs",
      OwnerKind::Job => "jobs",
    }
  }

  /// The `kind` of the workload in the API.
  fn api_kind(self) -> &'static str {
    match self {
      OwnerKind::Deployment => "Deployment",
      OwnerKind::StatefulSet => "StatefulSet",
      OwnerKind::DaemonSet => "DaemonSet",
      OwnerKind::CronJob => "CronJob",
      OwnerKind::Job => "Job",
    }
  }

  /// The workload as a `rollout=` hook restarts it. The result is
  /// `None` for a CronJob and a Job. They have no rollout: each new
  /// pod of them reads the objects when it starts.
  pub fn rollout(self) -> Option<WorkloadKind> {
    match self {
      OwnerKind::Deployment => Some(WorkloadKind::Deployment),
      OwnerKind::StatefulSet => Some(WorkloadKind::StatefulSet),
      OwnerKind::DaemonSet => Some(WorkloadKind::DaemonSet),
      OwnerKind::CronJob | OwnerKind::Job => None,
    }
  }

  /// Tells if the rule for this type is optional in the Role of
  /// Periphery. Without the rule, Periphery does not read the
  /// annotations of the type, and does all its other work.
  pub fn optional(self) -> bool {
    matches!(self, OwnerKind::CronJob | OwnerKind::Job)
  }

  /// Tells if `error` shows that the Role of Periphery has no rule
  /// for this type, and the rule is optional ([Self::optional]).
  /// `error` is the result of a list of the type.
  pub fn not_permitted(self, error: &anyhow::Error) -> bool {
    self.optional() && is_forbidden(error)
  }
}

impl std::fmt::Display for OwnerKind {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(match self {
      OwnerKind::Deployment => "deployment",
      OwnerKind::StatefulSet => "statefulset",
      OwnerKind::DaemonSet => "daemonset",
      OwnerKind::CronJob => "cronjob",
      OwnerKind::Job => "job",
    })
  }
}

/// Tells if Kubernetes rejected a new object because an object with
/// the same name is there. Kubernetes then gives the status 409, and
/// the value `AlreadyExists` in the field `reason` of its answer.
/// The status 409 has other causes ([tries_again]).
fn exists_already(status: StatusCode, answer: &str) -> bool {
  status == StatusCode::CONFLICT
    && serde_json::from_str::<Value>(answer)
      .is_ok_and(|answer| answer["reason"] == "AlreadyExists")
}

/// Tells if a new try can have a different result, after Kubernetes
/// rejected a new object with `status` ([Kubernetes::make_again]).
/// This is so for an error of the API server and for too many
/// requests. It is also so for a quota of the namespace that counts
/// a deleted object. It is also so for the status 409 with a
/// different cause: for example, the quota of the namespace changed
/// at the same time. The caller examines [exists_already] first.
fn tries_again(status: StatusCode, answer: &str) -> bool {
  status.is_server_error()
    || status == StatusCode::TOO_MANY_REQUESTS
    || status == StatusCode::CONFLICT
    || (status == StatusCode::FORBIDDEN
      && answer.contains("exceeded quota"))
}

/// The error of a refused request, with the start of the answer.
fn refusal(
  what: &str,
  status: StatusCode,
  body: &str,
) -> anyhow::Error {
  anyhow::Error::new(Refusal {
    status,
    message: format!(
      "{what}: the Kubernetes API answered {status} | {}",
      excerpt(body)
    ),
  })
}

/// Makes the error of a request that the Kubernetes API rejected
/// with `status`, for the tests of the code that reads the status.
#[cfg(test)]
pub(crate) fn rejected(status: u16) -> anyhow::Error {
  refusal("list", StatusCode::from_u16(status).unwrap(), "{}")
}

/// A request that the Kubernetes API refused ([refusal]), with its
/// status.
#[derive(Debug)]
struct Refusal {
  status: StatusCode,
  message: String,
}

impl std::fmt::Display for Refusal {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.message)
  }
}

impl std::error::Error for Refusal {}

/// Tells if `error` is a request that the Kubernetes API rejected
/// with the status 403: the Role of Periphery does not give the
/// verb.
pub(crate) fn is_forbidden(error: &anyhow::Error) -> bool {
  error
    .downcast_ref::<Refusal>()
    .is_some_and(|refusal| refusal.status == StatusCode::FORBIDDEN)
}

/// The start of `response`'s body, at most [BODY_READ_LIMIT] bytes
/// of it, see [crate::bounded::body_start].
async fn body_start(response: reqwest::Response) -> String {
  crate::bounded::body_start(response, BODY_READ_LIMIT).await
}

/// The body of `response` if it has `limit` bytes at most, and
/// `None` if it is larger. Periphery then stops the read: the caller
/// asks for less ([Kubernetes::list_pages]). Unlike
/// [crate::bounded::body_start], a body is never cut: a part of a
/// list must not look as a list. An answer that stops before its
/// end is an error that names `what`.
async fn body_within(
  mut response: reqwest::Response,
  limit: usize,
  what: &str,
) -> anyhow::Result<Option<String>> {
  let mut body = Vec::new();
  while let Some(chunk) = response.chunk().await.map_err(|e| {
    anyhow!("{what}: the answer stopped | {}", e.without_url())
  })? {
    if body.len() + chunk.len() > limit {
      return Ok(None);
    }
    body.extend_from_slice(&chunk);
  }
  Ok(Some(String::from_utf8_lossy(&body).into_owned()))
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
///
/// The API also rejects a key that starts with `..` ("must not
/// start with '..'", measured on k3s v1.31.6). One such key makes
/// the API reject each write of the object.
pub fn secret_key(name: &str) -> Option<String> {
  let valid = !name.is_empty()
    && name.len() <= 253
    && name != "."
    && !name.starts_with("..")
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

/// The cause of a clear in the log, for a source that Core rejects
/// ([Kubernetes::clear_refused]).
pub const CORE_REJECTS: &str = "Core rejects its source";

/// The clear of a mount Core no longer serves what it delivers to
/// (see [crate::mount::Revocation] and [Kubernetes::clear_refused]).
/// A failed read or write is the error, for the next refused pass
/// to try again.
pub fn clear_revoked(
  kubernetes: &Kubernetes,
  target: &ObjectTarget,
  changes: &mut SyncChanges,
  mount: &Token,
) -> anyhow::Result<()> {
  clear_refused(kubernetes, target, changes, mount, CORE_REJECTS)
}

/// [clear_revoked], with the cause of the clear for the log
/// ([Kubernetes::clear_refused]).
pub fn clear_refused(
  kubernetes: &Kubernetes,
  target: &ObjectTarget,
  changes: &mut SyncChanges,
  mount: &Token,
  cause: &str,
) -> anyhow::Result<()> {
  block_on(kubernetes.clear_refused(target, changes, mount, cause))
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

/// A workload that owns a Secret or ConfigMap. Kubernetes deletes
/// an object after all its owners are gone. Periphery makes each
/// workload that declares an object an owner of it (refer to
/// [crate::declared::kubernetes]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
  pub kind: OwnerKind,
  pub name: String,
  /// The id that the cluster gave to the workload.
  pub uid: String,
}

impl Owner {
  /// The owner as an entry of `ownerReferences`. The entry does not
  /// stop the deletion of the workload.
  fn reference(&self) -> Value {
    json!({
      "apiVersion": self.kind.api_version(),
      "kind": self.kind.api_kind(),
      "name": self.name,
      "uid": self.uid,
    })
  }

  /// Tells if `references` has an entry for this owner.
  fn is_in(&self, references: &[Value]) -> bool {
    references
      .iter()
      .any(|reference| reference["uid"].as_str() == Some(&self.uid))
  }
}

/// A workload of one of the types of [OwnerKind], as a list or a
/// watch gives it. Periphery gets only the metadata of the workloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadMeta {
  pub kind: OwnerKind,
  pub namespace: String,
  pub name: String,
  /// The id that the cluster gave to the workload.
  pub uid: String,
  /// The time when the cluster made the workload
  /// (`creationTimestamp`). The value is `None` if the API server
  /// gave no time that Periphery can read. Of two workloads that
  /// declare one object differently, the older workload gives the
  /// spec (refer to [crate::declared::kubernetes]): a workload
  /// cannot choose this time.
  pub created: Option<chrono::DateTime<chrono::Utc>>,
  /// The workload is in its deletion (`deletionTimestamp`): it goes
  /// after its finalizers. Kubernetes deletes the objects of a
  /// deleted workload, or keeps them for an orphan delete. A
  /// declaration that such a workload drops does not delete its object
  /// (refer to [crate::declared::kubernetes]).
  pub deleting: bool,
  pub annotations: HashMap<String, String>,
}

/// One event of a watch of workloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchEvent {
  /// The workload is new, or it changed.
  Present(WorkloadMeta),
  /// The workload was deleted.
  Gone(WorkloadMeta),
}

/// The metadata of a list.
#[derive(Debug, Default, Deserialize)]
struct ListMeta {
  #[serde(default, rename = "resourceVersion")]
  resource_version: Option<String>,
  #[serde(default, rename = "continue")]
  continue_token: Option<String>,
}

/// One object of a list, as far as Periphery reads its metadata.
#[derive(Debug, Deserialize)]
struct MetadataItem {
  #[serde(default)]
  metadata: ItemMeta,
}

#[derive(Debug, Default, Deserialize)]
struct ItemMeta {
  #[serde(default)]
  name: String,
  #[serde(default)]
  namespace: String,
  #[serde(default)]
  uid: String,
  /// The time when the cluster made the object.
  #[serde(default, rename = "creationTimestamp")]
  creation_timestamp: Option<String>,
  /// The time when the deletion of the object started.
  #[serde(default, rename = "deletionTimestamp")]
  deletion_timestamp: Option<String>,
  #[serde(default)]
  annotations: Option<HashMap<String, String>>,
}

impl MetadataItem {
  fn workload(self, kind: OwnerKind) -> WorkloadMeta {
    WorkloadMeta {
      kind,
      namespace: self.metadata.namespace,
      name: self.metadata.name,
      uid: self.metadata.uid,
      created: self.metadata.creation_timestamp.as_deref().and_then(
        |time| {
          chrono::DateTime::parse_from_rfc3339(time)
            .ok()
            .map(|time| time.with_timezone(&chrono::Utc))
        },
      ),
      deleting: self.metadata.deletion_timestamp.is_some(),
      // Periphery reads only its own annotations of a workload (refer
      // to crate::declared::kubernetes). The others, for example
      // `kubectl.kubernetes.io/last-applied-configuration`, do not
      // stay in its memory.
      annotations: self
        .metadata
        .annotations
        .unwrap_or_default()
        .into_iter()
        .filter(|(key, _)| key.starts_with(ANNOTATION_PREFIX))
        .collect(),
    }
  }
}

/// One page of a list, with its items as they come.
#[derive(Debug, Deserialize)]
struct ItemList {
  #[serde(default)]
  metadata: ListMeta,
  /// The API server gives `null` for a list of metadata with no
  /// items.
  #[serde(default)]
  items: Option<Vec<Value>>,
}

/// A list that Periphery read to its end ([Kubernetes::list_items]).
struct Listed {
  items: Vec<Value>,
  /// The time of the API server at its answer ([server_time]).
  at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Reads the time of the API server from the `Date` header of an
/// answer. The times in the status of a pod come from the control
/// plane, not from the clock of Periphery.
fn server_time(
  headers: &reqwest::header::HeaderMap,
) -> Option<chrono::DateTime<chrono::Utc>> {
  let date = headers.get(reqwest::header::DATE)?.to_str().ok()?;
  chrono::DateTime::parse_from_rfc2822(date)
    .ok()
    .map(|time| time.with_timezone(&chrono::Utc))
}

/// What Periphery does for a pod that waited for an object
/// ([Kubernetes::start_waiting_pods]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
  /// The pod uses the object in the environment of a container. The
  /// kubelet tries a pod again after a change of the pod: Periphery
  /// changes one annotation of the pod.
  Environment,
  /// The pod waits for the object in a volume. The kubelet tries a
  /// volume again at intervals that increase to a minute and more,
  /// and a change of the pod does not help. Periphery deletes the
  /// pod: its controller makes a new pod, which starts immediately.
  Volume,
}

/// A pod that did not start and uses an object that Periphery made
/// ([Kubernetes::waiting_pods]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingPod {
  pub name: String,
  /// The id that the cluster gave to the pod.
  pub uid: String,
  /// The pod uses the object in the environment of a container.
  pub in_environment: bool,
  /// The pod uses the object in a volume, and a new start is
  /// possible by its status ([can_start_again]). The events of the
  /// pod tell if the pod waits for the volume ([waits_for_volume]).
  pub can_start_again: bool,
}

/// The pods that Periphery started after it made an object
/// ([Kubernetes::start_waiting_pods]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Started {
  /// The pods that Periphery changed.
  pub changed: Vec<String>,
  /// The pods that Periphery deleted.
  pub deleted: Vec<String>,
  /// The requests that the Kubernetes API rejected with the status
  /// 403, each of them one time. The Role of Periphery does not give
  /// the verb.
  pub rejected: Vec<&'static str>,
}

impl Started {
  fn reject(&mut self, request: &'static str) {
    if !self.rejected.contains(&request) {
      self.rejected.push(request);
    }
  }
}

/// The items of a JSON array. A value that is not an array has no
/// items.
fn items(value: &Value) -> &[Value] {
  value.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// Tells if `reference` refers to the object `name`, and the pod
/// cannot start without the object. A pod starts without an object
/// that it refers to with `optional: true`.
fn is_necessary(reference: &Value, key: &str, name: &str) -> bool {
  reference[key].as_str() == Some(name)
    && reference["optional"].as_bool() != Some(true)
}

/// The containers and the init containers of the pod spec `pod`.
fn containers(pod: &Value) -> impl Iterator<Item = &Value> {
  ["containers", "initContainers"]
    .iter()
    .flat_map(|containers| items(&pod[*containers]))
}

/// Tells if the pod spec `pod` uses the Secret or the ConfigMap
/// `name` in the environment of a container or of an init container.
/// A container uses it with `envFrom`, or with the `valueFrom` of one
/// variable.
fn uses_in_environment(
  pod: &Value,
  kind: ObjectKind,
  name: &str,
) -> bool {
  let (env_from, key_ref) = match kind {
    ObjectKind::Secret => ("secretRef", "secretKeyRef"),
    ObjectKind::ConfigMap => ("configMapRef", "configMapKeyRef"),
  };
  containers(pod).any(|container| {
    items(&container["envFrom"])
      .iter()
      .any(|from| is_necessary(&from[env_from], "name", name))
      || items(&container["env"]).iter().any(|variable| {
        is_necessary(&variable["valueFrom"][key_ref], "name", name)
      })
  })
}

/// Tells if the pod spec `pod` uses the Secret or the ConfigMap
/// `name` as a volume that a container mounts. The object can also
/// be in a projected volume. The kubelet does not make a volume that
/// no container mounts: the pod does not wait for it.
fn uses_as_volume(pod: &Value, kind: ObjectKind, name: &str) -> bool {
  let (volume, volume_name, projected) = match kind {
    ObjectKind::Secret => ("secret", "secretName", "secret"),
    ObjectKind::ConfigMap => ("configMap", "name", "configMap"),
  };
  let mounted = |entry: &Value| {
    entry["name"].as_str().is_some_and(|volume| {
      containers(pod)
        .flat_map(|container| items(&container["volumeMounts"]))
        .any(|mount| mount["name"].as_str() == Some(volume))
    })
  };
  items(&pod["volumes"]).iter().any(|entry| {
    (is_necessary(&entry[volume], volume_name, name)
      || items(&entry["projected"]["sources"])
        .iter()
        .any(|source| is_necessary(&source[projected], "name", name)))
      && mounted(entry)
  })
}

/// The condition `name` in the status of a pod.
fn condition<'a>(status: &'a Value, name: &str) -> Option<&'a Value> {
  items(&status["conditions"])
    .iter()
    .find(|condition| condition["type"].as_str() == Some(name))
}

/// Finds the pods in `listed` that did not start and use the object
/// `kind` `name`, which Periphery made a moment before. The time of
/// the API server is the time of the list.
fn waiting_in(
  listed: &Listed,
  kind: ObjectKind,
  name: &str,
) -> Vec<WaitingPod> {
  let now = listed.at.unwrap_or_else(chrono::Utc::now);
  listed
    .items
    .iter()
    .filter_map(|pod| waiting_pod(pod, kind, name, now))
    .collect()
}

/// Tells how the pod `pod` uses the object `kind` `name`, which
/// Periphery made a moment before `now`. The result is `None` for a
/// pod that does not use the object, and for a pod that Periphery
/// cannot help:
///
/// * A pod that is not `Pending`, that has no node, or that
///   Kubernetes deletes at this time. One container or more of a
///   `Pending` pod did not start.
/// * A pod with the object only in a volume, which Periphery must
///   not delete ([can_start_again]).
///
/// The rule for the environment does not read the status of the
/// containers: the kubelet tells late that it could not make a
/// container. A change of a pod that does not wait has no effect.
fn waiting_pod(
  pod: &Value,
  kind: ObjectKind,
  name: &str,
  now: chrono::DateTime<chrono::Utc>,
) -> Option<WaitingPod> {
  let (metadata, spec, status) =
    (&pod["metadata"], &pod["spec"], &pod["status"]);
  if !metadata["deletionTimestamp"].is_null()
    || status["phase"].as_str() != Some("Pending")
    || spec["nodeName"].as_str().is_none_or(str::is_empty)
  {
    return None;
  }
  let in_environment = uses_in_environment(spec, kind, name);
  let can_start_again =
    uses_as_volume(spec, kind, name) && can_start_again(pod, now);
  if !in_environment && !can_start_again {
    return None;
  }
  Some(WaitingPod {
    name: metadata["name"].as_str()?.to_string(),
    uid: metadata["uid"].as_str()?.to_string(),
    in_environment,
    can_start_again,
  })
}

/// Tells if Periphery can delete the pod `pod` for a new start, as
/// far as its status shows. The pod uses an object in a volume, and
/// Periphery made the object a moment before `now`. All of these
/// conditions are necessary:
///
/// * The status shows no container and no sandbox. The status is
///   not sufficient: it shows the same while the kubelet makes the
///   sandbox and pulls the first image. The events of the pod tell
///   the two apart ([waits_for_volume]).
/// * A ReplicaSet, a StatefulSet, or a DaemonSet makes the pod
///   again. A deleted pod of a Job counts for the `backoffLimit` of
///   the Job, and nothing makes a pod without a controller again.
/// * A different node can give all the volumes of the pod
///   immediately ([LOCAL_VOLUMES]). The node of the pod possibly has
///   a disk for the pod, and the new pod can get a different node.
/// * The pod was on its node for [VOLUME_WAIT] or longer.
fn can_start_again(
  pod: &Value,
  now: chrono::DateTime<chrono::Utc>,
) -> bool {
  let (metadata, spec, status) =
    (&pod["metadata"], &pod["spec"], &pod["status"]);
  let statuses = ["containerStatuses", "initContainerStatuses"]
    .iter()
    .flat_map(|statuses| items(&status[*statuses]))
    .collect::<Vec<_>>();
  let none_made = !statuses.is_empty()
    && statuses.iter().all(|container| {
      matches!(
        container["state"]["waiting"]["reason"].as_str(),
        Some("ContainerCreating" | "PodInitializing")
      ) && container["restartCount"].as_u64().unwrap_or_default() == 0
        && container["lastState"]
          .as_object()
          .is_none_or(Map::is_empty)
    });
  let has_sandbox = condition(status, "PodReadyToStartContainers")
    .is_some_and(|condition| {
      condition["status"].as_str() == Some("True")
    });
  let made_again =
    items(&metadata["ownerReferences"]).iter().any(|owner| {
      owner["controller"].as_bool() == Some(true)
        && owner["apiVersion"]
          .as_str()
          .is_some_and(|version| version.starts_with("apps/"))
        && matches!(
          owner["kind"].as_str(),
          Some("ReplicaSet" | "StatefulSet" | "DaemonSet")
        )
    });
  let local = items(&spec["volumes"]).iter().all(|volume| {
    volume.as_object().is_some_and(|fields| {
      fields.keys().all(|field| {
        field == "name" || LOCAL_VOLUMES.contains(&field.as_str())
      })
    })
  });
  let waited = condition(status, "PodScheduled")
    .filter(|condition| condition["status"].as_str() == Some("True"))
    .and_then(|condition| condition["lastTransitionTime"].as_str())
    .and_then(|time| chrono::DateTime::parse_from_rfc3339(time).ok())
    .and_then(|since| now.signed_duration_since(since).to_std().ok())
    .is_some_and(|waited| waited >= VOLUME_WAIT);
  none_made && !has_sandbox && made_again && local && waited
}

/// Tells if the events of a pod show that the pod waits for the
/// object `kind` `name` in a volume. Two conditions are necessary:
///
/// * The kubelet reported that it could not mount the object for
///   the pod: an event `FailedMount` with the name of the object.
/// * No event is about a container or about the sandbox. The kubelet
///   mounts the volumes before all other steps: an event of a
///   container (`Pulling`) shows that the pod has its volumes. That
///   pod does not wait, although Periphery made the object again a
///   moment before.
fn waits_for_volume(
  events: &[Value],
  kind: ObjectKind,
  name: &str,
) -> bool {
  let resource = match kind {
    ObjectKind::Secret => "secret",
    ObjectKind::ConfigMap => "configmap",
  };
  // The kubelet names the resource in the singular, and the
  // Kubernetes API names it in the plural.
  let not_found = [
    format!("{resource} \"{name}\" not found"),
    format!("{resource}s \"{name}\" not found"),
  ];
  let could_not_mount = events.iter().any(|event| {
    event["reason"].as_str() == Some("FailedMount")
      && event["message"].as_str().is_some_and(|message| {
        not_found.iter().any(|text| message.contains(text.as_str()))
      })
  });
  let after_volumes = events.iter().any(|event| {
    event["involvedObject"]["fieldPath"]
      .as_str()
      .is_some_and(|container| !container.is_empty())
      || event["reason"].as_str().is_some_and(|reason| {
        reason.to_ascii_lowercase().contains("sandbox")
      })
  });
  could_not_mount && !after_volumes
}

/// One line of a watch.
#[derive(Debug, Deserialize)]
struct WatchLine {
  #[serde(default, rename = "type")]
  event: String,
  #[serde(default)]
  object: Value,
}

impl Kubernetes {
  /// Sends a `GET` request for `path` with `query`, and gives the
  /// response before its body is read. [Self::send] reads only a
  /// small body, and it does not read a stream. A transport error
  /// names `what` and not the url.
  async fn get(
    &self,
    path: &str,
    query: &[(&str, &str)],
    accept: &str,
    timeout: Duration,
    what: &str,
  ) -> anyhow::Result<reqwest::Response> {
    let token = self.token().await?;
    self
      .client
      .get(format!("{}{path}", self.api))
      .query(query)
      .timeout(timeout)
      .header(AUTHORIZATION, format!("Bearer {}", token.as_str()))
      .header(ACCEPT, accept)
      .send()
      .await
      .map_err(|e| {
        anyhow!(
          "{what}: the Kubernetes API request failed | {}",
          e.without_url()
        )
      })
  }

  /// The path of the workloads of `kind` in `namespace`, or in all
  /// namespaces.
  fn workloads_path(
    namespace: Option<&str>,
    kind: OwnerKind,
  ) -> String {
    let (group, resource) = (kind.api_version(), kind.plural());
    match namespace {
      Some(namespace) => {
        format!("/apis/{group}/namespaces/{namespace}/{resource}")
      }
      None => format!("/apis/{group}/{resource}"),
    }
  }

  /// Lists the workloads of `kind` in `namespace`, or in all
  /// namespaces, page after page. The result has the workloads and
  /// the resource version of the list, which a watch starts from
  /// ([Self::watch_workloads]).
  pub async fn list_workloads(
    &self,
    namespace: Option<&str>,
    kind: OwnerKind,
  ) -> anyhow::Result<(Vec<WorkloadMeta>, String)> {
    let what = format!(
      "list of the {kind}s in {}",
      namespace.unwrap_or("all namespaces")
    );
    // Each page becomes workloads as it comes: the result keeps only
    // the annotations of Periphery, and not the JSON of all the pages.
    let mut workloads = Vec::new();
    let (version, _) = self
      .list_pages(
        &Self::workloads_path(namespace, kind),
        &[],
        METADATA_LIST_ONLY,
        &what,
        LIST_LIMIT,
        |items| {
          workloads.extend(
            items
              .into_iter()
              .filter_map(|item| {
                serde_json::from_value::<MetadataItem>(item).ok()
              })
              .map(|item| item.workload(kind)),
          )
        },
      )
      .await?;
    Ok((workloads, version))
  }

  /// Finds an owner of an object that is not a workload in the
  /// cluster at this time. `references` are the owners of the object
  /// in `namespace`. A workload in the cluster has the id of its
  /// entry, and it is not in its deletion. The result is `None` if
  /// each owner is such a workload, and for an object with no
  /// owners. If the function finds an owner, the result tells which
  /// owner it is, for the log.
  ///
  /// Periphery reads only the types of [OwnerKind]. The function
  /// also finds an owner of a different type, and an owner of a type
  /// that the Role of Periphery gives no list for. Periphery cannot
  /// tell if such an owner is there.
  ///
  /// The function sends one request for each owner. A read can stop
  /// with an error. The function then reads the other owners. The
  /// result is the error only if the function found no owner: an
  /// error does not tell that an owner is gone.
  async fn missing_owner(
    &self,
    namespace: &str,
    references: &[Value],
  ) -> anyhow::Result<Option<String>> {
    let mut failed = None;
    for reference in references {
      let (Some(kind), Some(name), Some(uid)) = (
        OwnerKind::of(reference),
        reference["name"].as_str(),
        reference["uid"].as_str(),
      ) else {
        return Ok(Some(format!(
          "Periphery does not read the type of its owner {} {}",
          reference["kind"].as_str().unwrap_or_default(),
          reference["name"].as_str().unwrap_or_default()
        )));
      };
      let what = format!("read of the {kind} {namespace}/{name}");
      let selector = format!("metadata.name={name}");
      let listed = match self
        .list_items(
          &Self::workloads_path(Some(namespace), kind),
          &[("fieldSelector", selector.as_str())],
          METADATA_LIST_ONLY,
          &what,
        )
        .await
      {
        Ok(listed) => listed,
        Err(e) if is_forbidden(&e) => {
          return Ok(Some(format!(
            "the Role of Periphery gives no list of the {kind}s, and Periphery cannot tell if its owner {kind} {name} is there"
          )));
        }
        Err(e) => {
          failed.get_or_insert(e);
          continue;
        }
      };
      let found = listed
        .items
        .into_iter()
        .filter_map(|item| {
          serde_json::from_value::<MetadataItem>(item).ok()
        })
        .find(|item| {
          item.metadata.name == name && item.metadata.uid == uid
        });
      match found {
        Some(item) if item.metadata.deletion_timestamp.is_none() => {}
        Some(_) => {
          return Ok(Some(format!(
            "its owner {kind} {name} is in its deletion"
          )));
        }
        None => {
          return Ok(Some(format!(
            "its owner {kind} {name} is not in the cluster"
          )));
        }
      }
    }
    match failed {
      Some(e) => Err(e),
      None => Ok(None),
    }
  }

  /// Reads all the pages of the list at `path`
  /// ([Self::list_pages]), and keeps their items.
  async fn list_items(
    &self,
    path: &str,
    query: &[(&str, &str)],
    accept: &str,
    what: &str,
  ) -> anyhow::Result<Listed> {
    let mut items = Vec::new();
    let (_, at) = self
      .list_pages(path, query, accept, what, LIST_LIMIT, |page| {
        items.extend(page)
      })
      .await?;
    Ok(Listed { items, at })
  }

  /// Reads all the pages of the list at `path`, and gives the items
  /// of each page to `on_page` as the page comes. The result has the
  /// resource version of the list, and the time of the API server at
  /// its last answer ([server_time]).
  ///
  /// A page has [LIST_PAGE] items at most, and Periphery reads
  /// `limit` bytes of an answer at most. A valid page can be larger:
  /// a workload can have 256 KiB of annotations, and the API server
  /// writes some characters of them with six bytes. Such a page is
  /// not an error, else the workloads of one namespace could stop
  /// Periphery from reading each list of their type. Periphery asks
  /// for the same page again with half the number of items, to one
  /// item. The page after it has [LIST_PAGE] items again.
  async fn list_pages(
    &self,
    path: &str,
    query: &[(&str, &str)],
    accept: &str,
    what: &str,
    limit: usize,
    mut on_page: impl FnMut(Vec<Value>),
  ) -> anyhow::Result<(String, Option<chrono::DateTime<chrono::Utc>>)>
  {
    let mut page = LIST_PAGE;
    let mut continue_token = None::<String>;
    loop {
      let page_text = page.to_string();
      let mut query = query.to_vec();
      query.push(("limit", page_text.as_str()));
      if let Some(token) = &continue_token {
        query.push(("continue", token));
      }
      let response = self
        .get(path, &query, accept, DEFAULT_TIMEOUT, what)
        .await?;
      let status = response.status();
      let at = server_time(response.headers());
      if !status.is_success() {
        let body = crate::bounded::body_start(response, limit).await;
        return Err(refusal(what, status, &body));
      }
      let Some(body) = body_within(response, limit, what).await?
      else {
        if page == 1 {
          return Err(anyhow!(
            "{what}: one item of the list is larger than {limit} bytes"
          ));
        }
        page = (page / 2).max(1);
        debug!(
          "[K8S] A page of the {what} is larger than {limit} bytes: Periphery asks for {page} items"
        );
        continue;
      };
      let list = serde_json::from_str::<ItemList>(&body)
        .with_context(|| {
          format!(
            "{what}: the Kubernetes API answered an unexpected body ({} bytes)",
            body.len()
          )
        })?;
      drop(body);
      on_page(list.items.unwrap_or_default());
      page = LIST_PAGE;
      match list
        .metadata
        .continue_token
        .filter(|token| !token.is_empty())
      {
        Some(token) => continue_token = Some(token),
        None => {
          return Ok((
            list.metadata.resource_version.unwrap_or_default(),
            at,
          ));
        }
      }
    }
  }

  /// Finds the pods of `namespace` that did not start and use the
  /// object `kind` `name` ([waiting_pod]). Periphery made the object
  /// a moment before. The list has only the pods that are `Pending`.
  pub async fn waiting_pods(
    &self,
    kind: ObjectKind,
    namespace: &str,
    name: &str,
  ) -> anyhow::Result<Vec<WaitingPod>> {
    let what = format!("list of the pods that wait in {namespace}");
    let listed = self
      .list_items(
        &format!("/api/v1/namespaces/{namespace}/pods"),
        &[("fieldSelector", "status.phase=Pending")],
        "application/json",
        &what,
      )
      .await?;
    Ok(waiting_in(&listed, kind, name))
  }

  /// Reads the events of `pod`, and tells if they show that the pod
  /// waits for the object of `target` in a volume
  /// ([waits_for_volume]).
  async fn pod_waits_for_volume(
    &self,
    pod: &WaitingPod,
    target: &ObjectTarget,
  ) -> anyhow::Result<bool> {
    let selector = format!("involvedObject.uid={}", pod.uid);
    let listed = self
      .list_items(
        &format!("/api/v1/namespaces/{}/events", target.namespace),
        &[("fieldSelector", selector.as_str())],
        "application/json",
        &format!("list of the events of the pod {}", pod.name),
      )
      .await?;
    Ok(waits_for_volume(&listed.items, target.kind, &target.name))
  }

  /// Makes the kubelet try `pod` again immediately: the kubelet
  /// does this after each change of a pod, and Periphery changes
  /// one annotation ([READY_ANNOTATION]). This starts a pod that
  /// waited for an object in its environment. The kubelet does not
  /// try the volumes of a pod again for it.
  async fn try_pod_again(
    &self,
    namespace: &str,
    pod: &WaitingPod,
  ) -> anyhow::Result<StatusCode> {
    let patch = json!({ "metadata": { "annotations": {
      READY_ANNOTATION: chrono::Utc::now()
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    } } });
    self
      .send(
        Method::PATCH,
        &format!("/api/v1/namespaces/{namespace}/pods/{}", pod.name),
        Some(("application/merge-patch+json", patch.to_string())),
        DEFAULT_TIMEOUT,
        &format!("change of the pod {}", pod.name),
      )
      .await
      .map(|(status, _)| status)
  }

  /// Deletes `pod`, for which the kubelet made no container
  /// ([can_start_again]). The controller of the pod makes a new
  /// pod, which finds its volumes immediately. The delete applies
  /// only to the pod that Periphery read, not to a new pod with the
  /// same name.
  async fn delete_pod(
    &self,
    namespace: &str,
    pod: &WaitingPod,
  ) -> anyhow::Result<StatusCode> {
    let options = json!({
      "kind": "DeleteOptions",
      "apiVersion": "v1",
      "preconditions": { "uid": pod.uid },
    });
    self
      .send(
        Method::DELETE,
        &format!("/api/v1/namespaces/{namespace}/pods/{}", pod.name),
        Some(("application/json", options.to_string())),
        DEFAULT_TIMEOUT,
        &format!("delete of the pod {}", pod.name),
      )
      .await
      .map(|(status, _)| status)
  }

  /// Makes the pods that waited for the object of `target` start
  /// immediately. Periphery made the object a moment before. Without
  /// this, a pod starts at the next try of the kubelet. The kubelet
  /// tries a container again after some seconds, and a volume at
  /// intervals that increase to a minute and more.
  ///
  /// Periphery deletes a pod that waits for the object in a volume,
  /// if the events of the pod show this
  /// ([Self::pod_waits_for_volume]). It changes each other pod that
  /// uses the object in its environment ([Wait]).
  ///
  /// The Role of Periphery gives the verbs for this or not. Without
  /// a verb, the Kubernetes API rejects the request
  /// ([Started::rejected]), and the pods start at the next try of
  /// the kubelet. An error is only for the list of the pods.
  pub async fn start_waiting_pods(
    &self,
    target: &ObjectTarget,
  ) -> anyhow::Result<Started> {
    let namespace = &target.namespace;
    let pods = self
      .waiting_pods(target.kind, namespace, &target.name)
      .await?;
    let mut started = Started::default();
    for pod in pods {
      let waits_for_volume = pod.can_start_again
        && match self.pod_waits_for_volume(&pod, target).await {
          Ok(waits) => waits,
          Err(e) if is_forbidden(&e) => {
            started.reject("the list of the events of a pod");
            false
          }
          Err(e) => {
            debug!(
              "[K8S] No events of the pod {namespace}/{} | {e:#}",
              pod.name
            );
            false
          }
        };
      let (wait, done, request) = if waits_for_volume {
        (
          Wait::Volume,
          self.delete_pod(namespace, &pod).await,
          "the delete of a pod",
        )
      } else if pod.in_environment {
        (
          Wait::Environment,
          self.try_pod_again(namespace, &pod).await,
          "the change of a pod",
        )
      } else {
        continue;
      };
      match done {
        Ok(status) if status.is_success() => match wait {
          Wait::Environment => {
            info!(
              "[K8S] Changed the pod {namespace}/{}: it did not start and uses the new {target}, and the kubelet tries it again",
              pod.name
            );
            started.changed.push(pod.name);
          }
          Wait::Volume => {
            info!(
              "[K8S] Deleted the pod {namespace}/{}: it waited for the volume of the new {target}, and its controller makes it again",
              pod.name
            );
            started.deleted.push(pod.name);
          }
        },
        Ok(StatusCode::FORBIDDEN) => started.reject(request),
        // The pod is not there, or it is a new pod with the name.
        Ok(status) => debug!(
          "[K8S] The pod {namespace}/{} uses the new {target}, and the Kubernetes API answered {status} to {request}",
          pod.name
        ),
        Err(e) => debug!(
          "[K8S] The pod {namespace}/{} uses the new {target} | {e:#}",
          pod.name
        ),
      }
    }
    Ok(started)
  }

  /// Watches the workloads of `kind` in `namespace`, or in all
  /// namespaces, from the resource version `version`: the version of
  /// a list, or the result of the watch before. `on_event` gets each
  /// event. The function ends without an error when the API server
  /// ends the watch, which it does after [WATCH_SECONDS]. The result
  /// is then the last resource version of the watch: the next watch
  /// starts from it, with no list. The watch asks for bookmarks: with
  /// no change of a workload, a bookmark gives a new version.
  ///
  /// An error tells the caller to read the list again. The API server
  /// keeps the versions of a short time only: for an older version,
  /// the error is [Expired].
  pub async fn watch_workloads(
    &self,
    namespace: Option<&str>,
    kind: OwnerKind,
    version: &str,
    mut on_event: impl AsyncFnMut(WatchEvent),
  ) -> anyhow::Result<String> {
    let what = format!(
      "watch of the {kind}s in {}",
      namespace.unwrap_or("all namespaces")
    );
    let seconds = WATCH_SECONDS.to_string();
    let mut response = self
      .get(
        &Self::workloads_path(namespace, kind),
        &[
          ("watch", "1"),
          ("resourceVersion", version),
          ("timeoutSeconds", &seconds),
          ("allowWatchBookmarks", "true"),
        ],
        METADATA_ONLY,
        Duration::from_secs(WATCH_SECONDS + 30),
        &what,
      )
      .await?;
    let status = response.status();
    if !status.is_success() {
      let body = body_start(response).await;
      let refused = refusal(&what, status, &body);
      return Err(if status == StatusCode::GONE {
        refused.context(Expired)
      } else {
        refused
      });
    }
    let mut version = version.to_string();
    // The events come as lines of JSON.
    let mut buffer = Vec::<u8>::new();
    loop {
      let chunk = response.chunk().await.map_err(|e| {
        anyhow!("{what}: the stream stopped | {}", e.without_url())
      })?;
      let Some(chunk) = chunk else {
        return Ok(version);
      };
      buffer.extend_from_slice(&chunk);
      while let Some(end) =
        buffer.iter().position(|byte| *byte == b'\n')
      {
        let line = buffer.drain(..=end).collect::<Vec<_>>();
        if line.iter().all(u8::is_ascii_whitespace) {
          continue;
        }
        let line = serde_json::from_slice::<WatchLine>(&line)
          .with_context(|| {
            format!("{what}: an event is not valid JSON")
          })?;
        // The version of an event and of a bookmark. The version of
        // an error is not one of the workloads.
        let seen = (line.event != "ERROR")
          .then(|| {
            line.object["metadata"]["resourceVersion"].as_str()
          })
          .flatten()
          .filter(|seen| !seen.is_empty())
          .map(str::to_string);
        match watch_event(line, kind) {
          Ok(Some(event)) => on_event(event).await,
          Ok(None) => {}
          Err(WatchError::Expired(why)) => {
            return Err(anyhow!("{what}: {why}").context(Expired));
          }
          Err(WatchError::Other(why)) => {
            return Err(anyhow!("{what}: {why}"));
          }
        }
        if let Some(seen) = seen {
          version = seen;
        }
      }
      if buffer.len() > WATCH_EVENT_LIMIT {
        return Err(anyhow!(
          "{what}: an event is larger than {WATCH_EVENT_LIMIT} bytes"
        ));
      }
    }
  }
}

/// The API server does not have the resource version of a watch any
/// more: the status 410 (`Expired`, `Gone`). This is not a fault: the
/// API server keeps the versions of a short time only. The caller
/// reads the list again, which gives a version that the API server
/// has ([Kubernetes::watch_workloads]).
#[derive(Debug)]
pub struct Expired;

impl std::fmt::Display for Expired {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("the resource version of the watch is too old")
  }
}

/// Tells if `error` is the end of a watch from a version that the API
/// server does not have any more ([Expired]).
pub fn is_expired(error: &anyhow::Error) -> bool {
  error.downcast_ref::<Expired>().is_some()
}

/// Tells if `error` is an answer of the API server with a status that
/// is not a success ([refusal]): for a watch, the status of its
/// start.
pub fn is_refusal(error: &anyhow::Error) -> bool {
  error.downcast_ref::<Refusal>().is_some()
}

/// Why a line of a watch ends the watch ([watch_event]).
#[derive(Debug, PartialEq, Eq)]
enum WatchError {
  /// An `ERROR` event with the status 410 ([Expired]).
  Expired(String),
  /// Each other cause.
  Other(String),
}

/// Reads one line of a watch. The result is `None` for an event that
/// Periphery does not use (a bookmark). An `ERROR` event is an
/// error: the caller reads the list again.
fn watch_event(
  line: WatchLine,
  kind: OwnerKind,
) -> Result<Option<WatchEvent>, WatchError> {
  let workload = || {
    serde_json::from_value::<MetadataItem>(line.object.clone())
      .map(|item| item.workload(kind))
      .map_err(|e| {
        WatchError::Other(format!(
          "an event has no object metadata | {e}"
        ))
      })
  };
  match line.event.as_str() {
    "ADDED" | "MODIFIED" => {
      workload().map(WatchEvent::Present).map(Some)
    }
    "DELETED" => workload().map(WatchEvent::Gone).map(Some),
    "BOOKMARK" => Ok(None),
    "ERROR" => {
      let why = format!(
        "the API server ended the watch with the status {} | {}",
        line.object["code"],
        excerpt(line.object["message"].as_str().unwrap_or_default())
      );
      Err(if line.object["code"].as_u64() == Some(410) {
        WatchError::Expired(why)
      } else {
        WatchError::Other(why)
      })
    }
    other => Err(WatchError::Other(format!(
      "an event has the type {other:?}"
    ))),
  }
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
    hooks::testing::{received, serve, serve_tls},
    tests::util::{
      TestDir,
      tls::{
        PLATFORM_ROOT_B_CHILD, ROOT_A, ROOT_B, run_trusting_root_b,
      },
    },
  };

  /// A token file in a new directory. The directory stays until the
  /// [TestDir] drops.
  fn token_file(name: &str) -> (TestDir, PathBuf) {
    let dir = TestDir::new(&format!("kubernetes-{name}"));
    let path = dir.join("token");
    std::fs::write(&path, "sa-token\n").unwrap();
    (dir, path)
  }

  impl Kubernetes {
    /// [Kubernetes::sync_object] for a mount that was not told to
    /// stop.
    async fn sync(
      &self,
      target: &ObjectTarget,
      entries: &[ObjectEntry],
      changes: &mut SyncChanges,
    ) -> anyhow::Result<bool> {
      self
        .sync_object(target, entries, changes, operating())
        .await
    }

    /// [Kubernetes::clear_refused] for a source that Core rejects.
    async fn clear_revoked(
      &self,
      target: &ObjectTarget,
      changes: &mut SyncChanges,
      mount: &Token,
    ) -> anyhow::Result<()> {
      self
        .clear_refused(target, changes, mount, CORE_REJECTS)
        .await
    }
  }

  /// The token of a mount that was not told to stop.
  fn operating() -> &'static Token {
    Token::reported("operates")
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
      owners: Vec::new(),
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
      owners: Vec::new(),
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

  /// A [Kubernetes] client of a test, with the directory of its
  /// token file. The directory stays until the client drops, because
  /// the client reads the token at each request.
  struct TestClient {
    kubernetes: Kubernetes,
    _token: TestDir,
  }

  impl std::ops::Deref for TestClient {
    type Target = Kubernetes;

    fn deref(&self) -> &Kubernetes {
      &self.kubernetes
    }
  }

  fn client(api: &str, name: &str) -> TestClient {
    let (dir, token) = token_file(name);
    TestClient {
      kubernetes: Kubernetes::new(
        api,
        token,
        None,
        Some(String::from("apps")),
      )
      .unwrap(),
      _token: dir,
    }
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
      .sync(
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
      .sync(&target(), &wanted, &mut changes)
      .await
      .unwrap();
    assert!(!written);
    assert_eq!(changes.changed(), 0);
    assert!(changes.held_contents);
    seen.recv().await.unwrap();

    let mut changes = SyncChanges::default();
    let written = kubernetes
      .sync(&target(), &wanted, &mut changes)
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
      .sync(&target(), &wanted, &mut changes)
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
      .sync(&target(), &wanted, &mut changes)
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
        .sync(&revoked(&target()), &[], &mut changes)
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
        .sync(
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
        .clear_revoked(&target(), &mut changes, operating())
        .await
        .unwrap();
      assert_eq!(changes, SyncChanges::default(), "{what}");
      // The read alone: a write would be the next request seen.
      assert_eq!(seen.recv().await.unwrap().method, "GET", "{what}");
    }
    let mut changes = SyncChanges::default();
    kubernetes
      .clear_revoked(&target(), &mut changes, operating())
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
      .sync(&target(), &entries(&[("A", "1")]), &mut changes)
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
        .sync(&configmap(), &wanted, &mut changes)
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
        .sync(&configmap(), &wanted, &mut changes)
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
            .sync(&target, &wanted, &mut SyncChanges::default())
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
        .sync(&target, &over, &mut SyncChanges::default())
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
      .sync(&target(), &wanted, &mut changes)
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert!(format!("{e:#}").contains("immutable"), "{e:#}");
    assert_eq!(changes.changed(), 0);
    assert_eq!(seen.recv().await.unwrap().method, "GET");

    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&target(), &wanted, &mut changes)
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
      .sync(&target(), &big, &mut changes)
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
      kubernetes.sync(&target(), &[], &mut changes).await.unwrap()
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
    let dir = TestDir::new("kubernetes-token-kinds");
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
    let e = client(dir.to_path_buf()).token().await.unwrap_err();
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
  }

  /// The token is read from its file on every request, so a
  /// rotated one is sent at once; an empty file is an error.
  #[tokio::test]
  async fn the_token_is_read_on_every_request() {
    let (api, mut seen) = serve(vec![(404, "{}"), (404, "{}")]).await;
    let (_dir, token) = token_file("rotation");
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
    // The API rejects a key that starts with two dots.
    assert_eq!(secret_key("..x"), None);
    assert_eq!(secret_key("..."), None);
    assert_eq!(secret_key(".x").as_deref(), Some(".x"));
    assert_eq!(secret_key("x..y").as_deref(), Some("x..y"));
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
    let (_dir, token) = token_file("urls");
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
    let (_dir, token) = token_file("ca-only");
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

  fn owner(name: &str, uid: &str) -> Owner {
    Owner {
      kind: OwnerKind::Deployment,
      name: name.to_string(),
      uid: uid.to_string(),
    }
  }

  /// An entry of `ownerReferences` for a workload of the type `kind`.
  fn reference(kind: &str, name: &str, uid: &str) -> Value {
    let api_version = match kind {
      "CronJob" | "Job" => "batch/v1",
      _ => "apps/v1",
    };
    json!({ "apiVersion": api_version, "kind": kind, "name": name, "uid": uid })
  }

  /// A Secret of Periphery with the id `uid-secret`, the version
  /// `42`, and `owners` as its owners.
  fn owned_secret(owners: Value) -> Value {
    let mut secret: Value = serde_json::from_str(secret_json(
      true,
      "Opaque",
      &[("DB_PASSWORD", "hunter2")],
    ))
    .unwrap();
    secret["metadata"]["uid"] = json!("uid-secret");
    secret["metadata"]["ownerReferences"] = owners;
    secret
  }

  /// The answer of a list of workloads that has their metadata only
  /// ([Kubernetes::missing_owner]). `item` has the name and the id
  /// of one workload, and the time of its deletion. The list has no
  /// items for `None`.
  fn listed(
    item: Option<(&str, &str, Option<&str>)>,
  ) -> &'static str {
    let items = match item {
      Some((name, uid, deleted)) => {
        let mut item = json!({
          "kind": "PartialObjectMetadata",
          "apiVersion": "meta.k8s.io/v1",
          "metadata": {
            "name": name,
            "namespace": "apps",
            "uid": uid,
            "resourceVersion": "5",
          },
        });
        if let Some(deleted) = deleted {
          item["metadata"]["deletionTimestamp"] = json!(deleted);
        }
        json!([item])
      }
      // The API server gives `null` for a list with no items.
      None => Value::Null,
    };
    leak(
      json!({
        "kind": "PartialObjectMetadataList",
        "apiVersion": "meta.k8s.io/v1",
        "metadata": { "resourceVersion": "7" },
        "items": items,
      })
      .to_string(),
    )
  }

  /// The next `count` requests, each as its method and its path with
  /// the query.
  async fn requests(
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<
      crate::hooks::testing::Captured,
    >,
    count: usize,
  ) -> Vec<(String, String)> {
    let mut requests = Vec::new();
    for _ in 0..count {
      let request = received(seen).await;
      requests.push((request.method, request.path));
    }
    requests
  }

  /// The methods of the next `count` requests.
  async fn methods(
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<
      crate::hooks::testing::Captured,
    >,
    count: usize,
  ) -> Vec<String> {
    requests(seen, count)
      .await
      .into_iter()
      .map(|(method, _)| method)
      .collect()
  }

  const GONE: &str = r#"{"kind":"Status","code":404}"#;
  const DELETED: &str = r#"{"kind":"Status","status":"Success"}"#;
  const SECRET_PATH: &str =
    "/api/v1/namespaces/apps/secrets/app-prod";

  /// Periphery makes the object of a workload with the workload as
  /// its owner: Kubernetes then deletes the object with the workload.
  /// An object that has each owner of the mount keeps its other
  /// owners, and gets no write. An object with no owners gets the
  /// owners of the mount in one write.
  #[tokio::test]
  async fn the_workload_of_an_object_is_its_owner() {
    let owned = ObjectTarget {
      owners: vec![owner("app", "uid-app")],
      ..target()
    };
    let with_both = leak(
      owned_secret(json!([
        reference("StatefulSet", "other", "uid-other"),
        reference("Deployment", "app", "uid-app"),
      ]))
      .to_string(),
    );
    let no_owner = leak(owned_secret(json!([])).to_string());
    let (api, mut seen) = serve(vec![
      (404, GONE),
      (201, "{}"),
      (200, with_both),
      (200, no_owner),
      (200, "{}"),
      (200, with_both),
    ])
    .await;
    let kubernetes = client(&api, "owners");
    let secret = entries(&[("DB_PASSWORD", "hunter2")]);

    // The object is not there: Periphery makes it with its owner.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    received(&mut seen).await;
    let created = received(&mut seen).await;
    assert_eq!(created.method, "POST");
    let body: Value = serde_json::from_str(&created.body).unwrap();
    assert_eq!(
      body["metadata"]["ownerReferences"],
      json!([reference("Deployment", "app", "uid-app")])
    );

    // The object was not there: the changes tell that the sync made
    // it, for the pods that waited.
    assert!(changes.made());

    // The API did not make the object: no record for the pods, and
    // no second try. The sync did not delete an object before.
    let (failing, mut failed_requests) =
      serve(vec![(404, GONE), (500, "{}"), (201, "{}")]).await;
    let mut failed = SyncChanges::default();
    client(&failing, "owner-create-fails")
      .sync(&owned, &secret, &mut failed)
      .await
      .unwrap_err();
    assert!(failed.changed() > 0);
    assert!(!failed.made());
    assert_eq!(
      methods(&mut failed_requests, 2).await,
      ["GET", "POST"]
    );
    assert!(failed_requests.try_recv().is_err());

    // The object has the owner of the mount and a different owner:
    // nothing to write, and no read of a workload.
    let mut changes = SyncChanges::default();
    assert!(
      !kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(methods(&mut seen, 1).await, ["GET"]);

    // An object with no owners: Kubernetes does not delete it. One
    // write adds the owner of the mount, with no read of a workload.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert!(!changes.made());
    assert_eq!(received(&mut seen).await.method, "GET");
    let patched = received(&mut seen).await;
    assert_eq!(patched.method, "PATCH");
    let body: Value = serde_json::from_str(&patched.body).unwrap();
    assert_eq!(
      body["metadata"]["ownerReferences"],
      json!([reference("Deployment", "app", "uid-app")])
    );

    // A mount of the configuration has no owners: it adds no owner,
    // and it does not read the owners that the object has.
    let mut changes = SyncChanges::default();
    assert!(
      !kubernetes
        .sync(&target(), &secret, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(methods(&mut seen, 1).await, ["GET"]);
    assert!(seen.try_recv().is_err());
  }

  /// A second workload declares an object. The sync adds it to the
  /// owners only if each owner that the object has is in the
  /// cluster, before the write and after it. If an owner is gone
  /// after the write, the sync makes the object again. An error of a
  /// read does not tell that an owner is gone: the sync stops, and
  /// the object stays.
  #[tokio::test]
  async fn an_object_gets_a_new_owner_if_each_owner_is_in_the_cluster()
   {
    let shared = ObjectTarget {
      owners: vec![
        owner("app", "uid-app"),
        owner("twin", "uid-twin"),
      ],
      ..target()
    };
    let with_both = leak(
      owned_secret(json!([
        reference("StatefulSet", "other", "uid-other"),
        reference("Deployment", "app", "uid-app"),
      ]))
      .to_string(),
    );
    let other = listed(Some(("other", "uid-other", None)));
    let app = listed(Some(("app", "uid-app", None)));
    let none = listed(None);
    let written =
      r#"{"metadata":{"uid":"uid-secret","resourceVersion":"43"}}"#;
    let (api, mut seen) = serve(vec![
      // Each owner of the object is in the cluster.
      (200, with_both),
      (200, other),
      (200, app),
      (200, written),
      (200, other),
      (200, app),
      // An owner is gone after the write.
      (200, with_both),
      (200, other),
      (200, app),
      (200, written),
      (200, other),
      (200, none),
      (200, DELETED),
      (201, "{}"),
      // No answer for an owner after the write.
      (200, with_both),
      (200, other),
      (200, app),
      (200, written),
      (500, "{}"),
      (200, app),
      // No answer for an owner before the write.
      (200, with_both),
      (500, "{}"),
      (200, app),
      // No answer for an owner, and the second owner is gone.
      (200, with_both),
      (500, "{}"),
      (200, none),
      (200, DELETED),
      (201, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "new-owner");
    let secret = entries(&[("DB_PASSWORD", "hunter2")]);
    let changed = entries(&[("DB_PASSWORD", "changed")]);
    let statefulsets = "/apis/apps/v1/namespaces/apps/statefulsets?fieldSelector=metadata.name%3Dother&limit=100";
    let deployments = "/apis/apps/v1/namespaces/apps/deployments?fieldSelector=metadata.name%3Dapp&limit=100";
    let pair = |method: &str, path: &str| {
      (method.to_string(), path.to_string())
    };

    // One write adds the workload to the owners, keeps the other
    // owners, and changes no key. The sync reads each owner of the
    // object before the write, and one more time after it.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&shared, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(changes.changed(), 0);
    assert!(!changes.made());
    assert_eq!(
      requests(&mut seen, 3).await,
      [
        pair("GET", SECRET_PATH),
        pair("GET", statefulsets),
        pair("GET", deployments),
      ]
    );
    let patched = received(&mut seen).await;
    assert_eq!(patched.method, "PATCH");
    let body: Value = serde_json::from_str(&patched.body).unwrap();
    let references =
      body["metadata"]["ownerReferences"].as_array().unwrap();
    assert_eq!(
      references
        .iter()
        .map(|reference| reference["uid"].as_str().unwrap())
        .collect::<Vec<_>>(),
      ["uid-other", "uid-app", "uid-twin"]
    );
    assert_eq!(body["metadata"]["resourceVersion"], "42");
    assert_eq!(
      requests(&mut seen, 2).await,
      [pair("GET", statefulsets), pair("GET", deployments)]
    );

    // Each owner was in the cluster before the write, and an owner is
    // gone after it: Kubernetes possibly deletes the object. The
    // sync deletes the object as its write made it, and makes it
    // again with the owners of the mount only.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&shared, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(changes.changed(), 0);
    assert!(changes.made());
    assert_eq!(
      methods(&mut seen, 6).await,
      ["GET", "GET", "GET", "PATCH", "GET", "GET"]
    );
    let deleted = received(&mut seen).await;
    assert_eq!(deleted.method, "DELETE");
    let options: Value = serde_json::from_str(&deleted.body).unwrap();
    assert_eq!(
      options["preconditions"],
      json!({ "uid": "uid-secret", "resourceVersion": "43" })
    );
    let created = received(&mut seen).await;
    assert_eq!(created.method, "POST");
    let body: Value = serde_json::from_str(&created.body).unwrap();
    assert_eq!(
      body["metadata"]["ownerReferences"],
      json!([
        reference("Deployment", "app", "uid-app"),
        reference("Deployment", "twin", "uid-twin"),
      ])
    );

    // The read of an owner after the write has no answer, and the
    // other owner is there. An error does not tell that an owner is
    // gone: the sync stops with the error, and does not delete the
    // object. The record has the change of the key from the write.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync(&shared, &changed, &mut changes)
      .await
      .unwrap_err();
    assert!(format!("{e:#}").contains("500"), "{e:#}");
    assert_eq!(changes.changed(), 1);
    assert!(!changes.made());
    assert_eq!(
      methods(&mut seen, 6).await,
      ["GET", "GET", "GET", "PATCH", "GET", "GET"]
    );

    // The read of an owner before the write has no answer, and the
    // other owner is there: the sync stops with the error, and
    // writes nothing.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync(&shared, &changed, &mut changes)
      .await
      .unwrap_err();
    assert!(format!("{e:#}").contains("500"), "{e:#}");
    assert_eq!(changes.changed(), 0);
    assert!(!changes.made());
    assert_eq!(methods(&mut seen, 3).await, ["GET", "GET", "GET"]);

    // The read of an owner has no answer, and the other owner is
    // gone: the sync makes the object again.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&shared, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert!(changes.made());
    assert_eq!(
      methods(&mut seen, 5).await,
      ["GET", "GET", "GET", "DELETE", "POST"]
    );
    assert!(seen.try_recv().is_err());
  }

  /// A workload declares an object, and an owner that the object has
  /// is gone: a workload that declared it before is deleted.
  /// Kubernetes possibly deletes such an object, also after Periphery
  /// adds an owner to it. The sync deletes the object as it read it,
  /// and makes it again with the owners of the mount. The new object
  /// has a new id.
  #[tokio::test]
  async fn an_object_with_an_owner_that_is_gone_is_made_again() {
    let owned = ObjectTarget {
      owners: vec![owner("app", "uid-new")],
      ..target()
    };
    let previous = leak(
      owned_secret(json!([reference(
        "Deployment",
        "app",
        "uid-previous"
      )]))
      .to_string(),
    );
    // A second owner of the object is in the cluster.
    let with_a_live_owner = leak(
      owned_secret(json!([
        reference("StatefulSet", "other", "uid-other"),
        reference("Deployment", "app", "uid-previous"),
      ]))
      .to_string(),
    );
    let of_a_job = leak(
      owned_secret(json!([
        reference("Job", "migrate", "uid-job"),
        reference("StatefulSet", "other", "uid-other"),
      ]))
      .to_string(),
    );
    let of_a_different_type = leak(
      owned_secret(json!([
        { "apiVersion": "example.com/v1", "kind": "Deployment", "name": "app", "uid": "uid-foreign" },
        reference("StatefulSet", "other", "uid-other"),
      ]))
      .to_string(),
    );
    // An object that a sync cannot change to the object of the mount:
    // its keys do not change, and it has a different type.
    let mut fixed = owned_secret(json!([reference(
      "Deployment",
      "app",
      "uid-previous"
    )]));
    fixed["immutable"] = json!(true);
    fixed["type"] = json!("kubernetes.io/basic-auth");
    fixed["data"] = json!({ "username": "YQ==" });
    let fixed = leak(fixed.to_string());
    let mut not_managed = owned_secret(json!([reference(
      "Deployment",
      "app",
      "uid-previous"
    )]));
    not_managed["metadata"]["labels"] = json!({ "team": "a" });
    let not_managed = leak(not_managed.to_string());
    // A new workload has the name of the owner, with a different id.
    let renewed = listed(Some(("app", "uid-new", None)));
    let in_deletion = listed(Some((
      "app",
      "uid-previous",
      Some("2026-11-29T10:00:00Z"),
    )));
    let other = listed(Some(("other", "uid-other", None)));
    let none = listed(None);
    let forbidden =
      r#"{"kind":"Status","code":403,"message":"forbidden"}"#;
    let (api, mut seen) = serve(vec![
      (200, previous),
      (200, renewed),
      (200, DELETED),
      (201, "{}"),
      // Kubernetes deletes the object before Periphery.
      (200, previous),
      (200, none),
      (404, GONE),
      (201, "{}"),
      // The object changed after the read.
      (200, previous),
      (200, none),
      (409, r#"{"kind":"Status","code":409,"message":"the object has been modified"}"#),
      // A new secret value at the same time.
      (200, previous),
      (200, none),
      (200, DELETED),
      (201, "{}"),
      // The owner is in its deletion.
      (200, previous),
      (200, in_deletion),
      (200, DELETED),
      (201, "{}"),
      // One owner is in the cluster, and one owner is gone.
      (200, with_a_live_owner),
      (200, other),
      (200, none),
      (200, DELETED),
      (201, "{}"),
      // The Role gives no list of the type of an owner.
      (200, of_a_job),
      (403, forbidden),
      (200, DELETED),
      (201, "{}"),
      // An owner of a type that Periphery does not read.
      (200, of_a_different_type),
      (200, DELETED),
      (201, "{}"),
      // An object that a write cannot change.
      (200, fixed),
      (200, none),
      (200, DELETED),
      (201, "{}"),
      // An object that Periphery did not make.
      (200, not_managed),
    ])
    .await;
    let kubernetes = client(&api, "previous-owners");
    let secret = entries(&[("DB_PASSWORD", "hunter2")]);
    let changed = entries(&[("DB_PASSWORD", "changed")]);

    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(
      requests(&mut seen, 2).await,
      [
        ("GET".to_string(), SECRET_PATH.to_string()),
        (
          "GET".to_string(),
          "/apis/apps/v1/namespaces/apps/deployments?fieldSelector=metadata.name%3Dapp&limit=100"
            .to_string()
        ),
      ]
    );
    let deleted = received(&mut seen).await;
    assert_eq!(deleted.method, "DELETE");
    assert_eq!(deleted.path, SECRET_PATH);
    let options: Value = serde_json::from_str(&deleted.body).unwrap();
    assert_eq!(
      options["preconditions"],
      json!({ "uid": "uid-secret", "resourceVersion": "42" })
    );
    let created = received(&mut seen).await;
    assert_eq!(created.method, "POST");
    assert_eq!(created.path, "/api/v1/namespaces/apps/secrets");
    let body: Value = serde_json::from_str(&created.body).unwrap();
    assert_eq!(
      body["metadata"]["ownerReferences"],
      json!([reference("Deployment", "app", "uid-new")])
    );
    assert!(body["metadata"]["resourceVersion"].is_null());
    assert_eq!(
      body["data"]["DB_PASSWORD"],
      data_encoding::BASE64.encode(b"hunter2")
    );
    // No key changed. The pods that waited get their help.
    assert_eq!(changes.changed(), 0);
    assert!(changes.made());

    // Kubernetes deleted the object between the read and the delete
    // of Periphery: this is not an error.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(
      methods(&mut seen, 4).await,
      ["GET", "GET", "DELETE", "POST"]
    );
    assert!(changes.made());

    // The object changed after the read: Periphery makes no object,
    // and the next sync reads the object again. The record has the
    // change of the key before the delete, as for a write.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync(&owned, &changed, &mut changes)
      .await
      .unwrap_err();
    assert!(format!("{e:#}").contains("409"), "{e:#}");
    assert_eq!(changes.changed(), 1);
    assert!(!changes.made());
    assert_eq!(methods(&mut seen, 3).await, ["GET", "GET", "DELETE"]);

    // The secret has a new value in the same sync: the change is in
    // the record, as for a write to the object.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &changed, &mut changes)
        .await
        .unwrap()
    );
    assert_eq!(changes.changed(), 1);
    assert!(changes.made());
    assert_eq!(
      methods(&mut seen, 4).await,
      ["GET", "GET", "DELETE", "POST"]
    );

    // The owner is in its deletion: Kubernetes deletes the object
    // after that. Such an owner is not in the cluster for the sync.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert!(changes.made());
    assert_eq!(
      methods(&mut seen, 4).await,
      ["GET", "GET", "DELETE", "POST"]
    );

    // One owner of the object is in the cluster, and one owner is
    // gone. The garbage collector possibly examines the object at
    // this time: the sync adds no owner, and makes the object again.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert!(changes.made());
    assert_eq!(
      methods(&mut seen, 5).await,
      ["GET", "GET", "GET", "DELETE", "POST"]
    );

    // The Role of Periphery gives no list of the Jobs: Periphery
    // cannot tell if the owner is there. The sync does not read the
    // owner that comes after it, and makes the object again.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert!(changes.made());
    let read = requests(&mut seen, 4).await;
    assert_eq!(
      read[1],
      (
        "GET".to_string(),
        "/apis/batch/v1/namespaces/apps/jobs?fieldSelector=metadata.name%3Dmigrate&limit=100"
          .to_string()
      )
    );
    assert_eq!(read[2].0, "DELETE");
    assert_eq!(read[3].0, "POST");

    // Periphery cannot tell if an owner of a type that it does not
    // read is there. The kind `Deployment` of a different API group
    // is such a type. The sync sends no request for an owner, and
    // makes the object again.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert!(changes.made());
    assert_eq!(
      methods(&mut seen, 3).await,
      ["GET", "DELETE", "POST"]
    );

    // The object has a different type, and its keys cannot change. A
    // write to it is an error, and a new object is not: the sync
    // makes it with the type and the keys of the mount.
    let mut changes = SyncChanges::default();
    assert!(
      kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap()
    );
    assert!(changes.made());
    assert_eq!(methods(&mut seen, 3).await, ["GET", "GET", "DELETE"]);
    let created = received(&mut seen).await;
    assert_eq!(created.method, "POST");
    let body: Value = serde_json::from_str(&created.body).unwrap();
    assert_eq!(body["type"], "Opaque");
    assert!(body["immutable"].is_null());
    assert_eq!(
      body["data"],
      json!({ "DB_PASSWORD": data_encoding::BASE64.encode(b"hunter2") })
    );

    // Periphery does not delete an object that it did not make.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync(&owned, &secret, &mut changes)
      .await
      .unwrap_err();
    assert!(format!("{e:#}").contains(MANAGED_BY_LABEL), "{e:#}");
    assert_eq!(methods(&mut seen, 1).await, ["GET"]);
    assert!(seen.try_recv().is_err());
  }

  /// The sync deletes an object and makes it again in two requests,
  /// and the object is not there between them. If Kubernetes rejects
  /// the new object, the sync tries again: a quota of the namespace
  /// can count the deleted object for a short time. The sync does
  /// not try again after an answer that a new try cannot change. An
  /// object with a finalizer stays after the delete, and the sync
  /// does not try to make it again.
  #[tokio::test]
  async fn a_create_after_a_delete_is_tried_again() {
    let owned = ObjectTarget {
      owners: vec![owner("app", "uid-new")],
      ..target()
    };
    let previous = leak(
      owned_secret(json!([reference(
        "Deployment",
        "app",
        "uid-previous"
      )]))
      .to_string(),
    );
    let mut held = owned_secret(json!([reference(
      "Deployment",
      "app",
      "uid-previous"
    )]));
    held["metadata"]["deletionTimestamp"] =
      json!("2026-11-29T10:00:00Z");
    held["metadata"]["finalizers"] = json!(["example.com/hold"]);
    let held = leak(held.to_string());
    let none = listed(None);
    let quota = r#"{"kind":"Status","code":403,"message":"secrets \"app-prod\" is forbidden: exceeded quota: secrets, requested: secrets=1, used: secrets=2, limited: secrets=2"}"#;
    let no_verb = r#"{"kind":"Status","code":403,"message":"secrets is forbidden: User cannot create resource"}"#;
    let exists =
      r#"{"kind":"Status","code":409,"reason":"AlreadyExists"}"#;
    let changed_quota = r#"{"kind":"Status","code":409,"reason":"Conflict","message":"Operation cannot be fulfilled on resourcequotas \"secrets\": the object has been modified"}"#;
    let mut answers = vec![
      // The quota counts the deleted object at the first create.
      (200, previous),
      (200, none),
      (200, DELETED),
      (403, quota),
      (201, "{}"),
      // The answer to the first create is not an HTTP answer: the
      // request has an error.
      (200, previous),
      (200, none),
      (200, DELETED),
      (0, ""),
      (201, "{}"),
      // The API server has too many requests at the first create.
      (200, previous),
      (200, none),
      (200, DELETED),
      (429, "{}"),
      (201, "{}"),
      // The quota of the namespace changed at the same time.
      (200, previous),
      (200, none),
      (200, DELETED),
      (409, changed_quota),
      (201, "{}"),
      // An object with the name is there.
      (200, previous),
      (200, none),
      (200, DELETED),
      (409, exists),
      // A finalizer holds the object.
      (200, previous),
      (200, none),
      (200, held),
      // The Role does not give the create.
      (200, previous),
      (200, none),
      (200, DELETED),
      (403, no_verb),
      // The API does not accept the object.
      (200, previous),
      (200, none),
      (200, DELETED),
      (422, "{}"),
      // Each create has an error of the API server.
      (200, previous),
      (200, none),
      (200, DELETED),
    ];
    let tries = MAKE_AGAIN_WAITS.len() + 1;
    answers.extend(vec![(500, "{}"); tries]);
    // One answer more than the sync takes.
    answers.push((201, "{}"));
    let (api, mut seen) = serve(answers).await;
    let kubernetes = client(&api, "create-again");
    let secret = entries(&[("DB_PASSWORD", "hunter2")]);
    let changed = entries(&[("DB_PASSWORD", "changed")]);

    // The quota, a request with an error, too many requests, and a
    // conflict that is not about the object: one more try makes the
    // object.
    for _ in 0..4 {
      let mut changes = SyncChanges::default();
      assert!(
        kubernetes
          .sync(&owned, &secret, &mut changes)
          .await
          .unwrap()
      );
      assert!(changes.made());
      assert_eq!(
        methods(&mut seen, 5).await,
        ["GET", "GET", "DELETE", "POST", "POST"]
      );
    }

    // An object with the name is there: no second create, and the
    // next sync reads that object.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync(&owned, &secret, &mut changes)
      .await
      .unwrap_err();
    let text = format!("{e:#}");
    assert!(text.contains("409"), "{text}");
    assert!(!text.contains("is not there"), "{text}");
    assert!(!changes.made());
    assert_eq!(
      methods(&mut seen, 4).await,
      ["GET", "GET", "DELETE", "POST"]
    );

    // Kubernetes does not delete an object that has a finalizer: the
    // sync tells this, and sends no create.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync(&owned, &secret, &mut changes)
      .await
      .unwrap_err();
    assert!(format!("{e:#}").contains("finalizer"), "{e:#}");
    assert!(!changes.made());
    assert_eq!(methods(&mut seen, 3).await, ["GET", "GET", "DELETE"]);

    // A new try cannot change these two answers: one create, and
    // the error tells that the object is not there.
    for status in ["403", "422"] {
      let mut changes = SyncChanges::default();
      let e = kubernetes
        .sync(&owned, &secret, &mut changes)
        .await
        .unwrap_err();
      let text = format!("{e:#}");
      assert!(text.contains("is not there"), "{text}");
      assert!(text.contains(status), "{text}");
      assert!(!changes.made());
      assert_eq!(
        methods(&mut seen, 4).await,
        ["GET", "GET", "DELETE", "POST"]
      );
    }

    // Each create has an error of the API server: the error tells
    // that the object is not there. The record keeps the change of
    // the key for the sync that makes the object.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .sync(&owned, &changed, &mut changes)
      .await
      .unwrap_err();
    let text = format!("{e:#}");
    assert!(text.contains("is not there"), "{text}");
    assert!(text.contains("500"), "{text}");
    assert_eq!(changes.changed(), 1);
    assert!(!changes.made());
    assert_eq!(
      methods(&mut seen, 3 + tries).await,
      [vec!["GET", "GET", "DELETE"], vec!["POST"; tries]].concat()
    );
    assert!(seen.try_recv().is_err());
  }

  /// A mount that was told to stop starts no write: the mount that
  /// comes after it possibly wrote the object. It reads the object,
  /// and sends no other request. A mount that is told to stop while
  /// the sync reads the owners of the object sends no delete.
  #[tokio::test]
  async fn a_mount_that_was_told_to_stop_writes_nothing() {
    let owned = ObjectTarget {
      owners: vec![owner("app", "uid-new")],
      ..target()
    };
    let previous = leak(
      owned_secret(json!([reference(
        "Deployment",
        "app",
        "uid-previous"
      )]))
      .to_string(),
    );
    let current = leak(
      owned_secret(json!([reference(
        "Deployment",
        "app",
        "uid-new"
      )]))
      .to_string(),
    );
    let (api, mut seen) = serve(vec![
      (404, GONE),
      (200, current),
      (200, previous),
      (200, current),
      (200, current),
      (200, current),
      // One answer more than the mount takes.
      (200, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "stops");
    let secret = entries(&[("DB_PASSWORD", "hunter2")]);
    let changed = entries(&[("DB_PASSWORD", "changed")]);
    let stops = Token::reported("stops");
    stops.stop();

    // The object is not there: no create.
    let mut changes = SyncChanges::default();
    assert!(
      !kubernetes
        .sync_object(&owned, &secret, &mut changes, stops)
        .await
        .unwrap()
    );
    assert_eq!(changes.changed(), 0);
    assert!(!changes.made());
    assert_eq!(methods(&mut seen, 1).await, ["GET"]);

    // The object has a different value: no write, and no record.
    let mut changes = SyncChanges::default();
    assert!(
      !kubernetes
        .sync_object(&owned, &changed, &mut changes, stops)
        .await
        .unwrap()
    );
    assert_eq!(changes.changed(), 0);
    assert_eq!(methods(&mut seen, 1).await, ["GET"]);

    // The object has a different owner: no read of that owner, and
    // no delete.
    let mut changes = SyncChanges::default();
    assert!(
      !kubernetes
        .sync_object(&owned, &secret, &mut changes, stops)
        .await
        .unwrap()
    );
    assert_eq!(changes.changed(), 0);
    assert!(!changes.made());
    assert_eq!(methods(&mut seen, 1).await, ["GET"]);

    // Core rejects the source: no delete of the object of a workload.
    let mut changes = SyncChanges::default();
    kubernetes
      .clear_revoked(&owned, &mut changes, stops)
      .await
      .unwrap();
    assert_eq!(changes.changed(), 0);
    assert_eq!(methods(&mut seen, 1).await, ["GET"]);

    // Core rejects the source: a mount of the configuration does not
    // remove the keys of its object.
    let mut changes = SyncChanges::default();
    kubernetes
      .clear_revoked(&target(), &mut changes, stops)
      .await
      .unwrap();
    assert_eq!(changes.changed(), 0);
    assert_eq!(methods(&mut seen, 2).await, ["GET", "GET"]);
    assert!(seen.try_recv().is_err());

    // The mount is told to stop while the sync reads the owner of
    // the object. The owner is gone, and the sync sends no delete.
    // Each answer of this API comes after a short time.
    let (slow, mut slow_seen) = crate::hooks::testing::serve_after(
      Duration::from_millis(100),
      vec![
        (200, previous),
        (200, listed(None)),
        // One answer more than the mount takes.
        (200, "{}"),
      ],
    )
    .await;
    let slow = client(&slow, "stops-in-the-read");
    let told = Token::reported("stops in the read");
    let mut changes = SyncChanges::default();
    let (written, ()) = tokio::join!(
      slow.sync_object(&owned, &changed, &mut changes, told),
      async {
        // The read of the object, and then the read of the owner.
        received(&mut slow_seen).await;
        received(&mut slow_seen).await;
        told.stop();
      }
    );
    assert!(!written.unwrap());
    assert_eq!(changes.changed(), 0);
    assert!(!changes.made());
    assert!(slow_seen.try_recv().is_err());
  }

  /// The sync finds an owner of an object that is not a workload in
  /// the cluster ([Kubernetes::missing_owner]). It tells which owner
  /// it is, and why. The log line of the delete has this text.
  #[tokio::test]
  async fn the_sync_tells_which_owner_is_not_in_the_cluster() {
    let forbidden =
      r#"{"kind":"Status","code":403,"message":"forbidden"}"#;
    let (api, mut seen) = serve(vec![
      (200, listed(Some(("app", "uid-app", None)))),
      // A new workload has the name.
      (200, listed(Some(("app", "uid-new", None)))),
      (200, listed(None)),
      (
        200,
        listed(Some((
          "app",
          "uid-app",
          Some("2026-11-29T10:00:00Z"),
        ))),
      ),
      (403, forbidden),
    ])
    .await;
    let kubernetes = client(&api, "missing-owner");
    let app = [reference("Deployment", "app", "uid-app")];
    let missing = async |references: &[Value]| {
      kubernetes.missing_owner("apps", references).await.unwrap()
    };

    assert_eq!(missing(&app).await, None);
    for _ in 0..2 {
      assert_eq!(
        missing(&app).await.as_deref(),
        Some("its owner deployment app is not in the cluster")
      );
    }
    assert_eq!(
      missing(&app).await.as_deref(),
      Some("its owner deployment app is in its deletion")
    );
    assert_eq!(
      missing(&[reference("Job", "migrate", "uid-job")])
        .await
        .as_deref(),
      Some(
        "the Role of Periphery gives no list of the jobs, and Periphery cannot tell if its owner job migrate is there"
      )
    );
    // No request for an owner of a type that Periphery does not read,
    // and none for an object with no owners.
    assert_eq!(
      missing(&[json!({ "apiVersion": "example.com/v1", "kind": "App", "name": "shop", "uid": "uid-shop" })])
        .await
        .as_deref(),
      Some("Periphery does not read the type of its owner App shop")
    );
    assert_eq!(missing(&[]).await, None);
    assert_eq!(methods(&mut seen, 5).await, ["GET"; 5]);
    assert!(seen.try_recv().is_err());
  }

  fn workload_item(name: &str, annotations: Value) -> Value {
    json!({
      "kind": "PartialObjectMetadata",
      "apiVersion": "meta.k8s.io/v1",
      "metadata": {
        "name": name,
        "namespace": "apps",
        "uid": format!("uid-{name}"),
        "resourceVersion": "5",
        "creationTimestamp": "2026-11-27T09:08:07Z",
        "annotations": annotations,
        "managedFields": [{ "manager": "kubectl" }],
      },
    })
  }

  fn leak(json: String) -> &'static str {
    Box::leak(json.into_boxed_str())
  }

  /// The list gets the metadata of the workloads, page after page.
  /// The watch starts at the version of the list and gives each
  /// event. An `ERROR` event, and a line that is not an event, end
  /// the watch with an error.
  #[tokio::test]
  async fn lists_and_watches_the_workloads() {
    let first = leak(
      json!({
        "kind": "PartialObjectMetadataList",
        "metadata": { "resourceVersion": "10", "continue": "next=" },
        "items": [workload_item(
          "app",
          json!({ "cicada.moghtech.com/environments": "app/prod" }),
        )],
      })
      .to_string(),
    );
    let second = leak(
      json!({
        "metadata": { "resourceVersion": "11", "continue": "" },
        "items": [workload_item("bare", Value::Null)],
      })
      .to_string(),
    );
    let events = leak(format!(
      "{}\n{}\n\n{}\n{}\n",
      json!({ "type": "ADDED", "object": workload_item("new", json!({ "cicada.moghtech.com/filesystems": "app-config|configmap=app-config" })) }),
      json!({ "type": "MODIFIED", "object": workload_item("app", json!({ "cicada.moghtech.com/environments": "app/staging" })) }),
      json!({ "type": "BOOKMARK", "object": { "metadata": { "resourceVersion": "15" } } }),
      json!({ "type": "DELETED", "object": workload_item("bare", Value::Null) }),
    ));
    let too_old = leak(format!(
      "{}\n",
      json!({ "type": "ERROR", "object": { "kind": "Status", "code": 410, "message": "too old resource version: 11 (20)" } }),
    ));
    let (api, mut seen) = serve(vec![
      (200, first),
      (200, second),
      (200, events),
      (200, too_old),
      (200, "not json\n"),
      (403, r#"{"kind":"Status","code":403,"message":"forbidden"}"#),
    ])
    .await;
    let kubernetes = client(&api, "workloads-list");

    let (workloads, version) = kubernetes
      .list_workloads(Some("apps"), OwnerKind::Deployment)
      .await
      .unwrap();
    assert_eq!(version, "11");
    assert_eq!(
      workloads
        .iter()
        .map(|workload| (
          workload.name.as_str(),
          workload.uid.as_str(),
          workload.annotations.len()
        ))
        .collect::<Vec<_>>(),
      [("app", "uid-app", 1), ("bare", "uid-bare", 0)]
    );
    assert_eq!(workloads[0].kind, OwnerKind::Deployment);
    assert_eq!(workloads[0].namespace, "apps");
    // The time when the cluster made the workload decides which
    // workload gives the spec of an object that two of them declare
    // differently (refer to crate::declared::kubernetes).
    assert_eq!(
      workloads[0].created,
      chrono::DateTime::from_timestamp(1_795_770_487, 0)
    );
    let listed = received(&mut seen).await;
    assert_eq!(listed.method, "GET");
    assert_eq!(
      listed.path,
      "/apis/apps/v1/namespaces/apps/deployments?limit=100"
    );
    assert!(
      listed
        .header("accept")
        .unwrap()
        .contains("PartialObjectMetadataList"),
    );
    assert_eq!(
      listed.header("authorization"),
      Some("Bearer sa-token")
    );
    let next = received(&mut seen).await;
    assert!(
      next.path.ends_with("&continue=next%3D"),
      "{}",
      next.path
    );

    let mut got = Vec::new();
    kubernetes
      .watch_workloads(
        None,
        OwnerKind::StatefulSet,
        &version,
        async |event| got.push(event),
      )
      .await
      .unwrap();
    let watched = received(&mut seen).await;
    assert!(
      watched.path.starts_with(
        "/apis/apps/v1/statefulsets?watch=1&resourceVersion=11&timeoutSeconds="
      ),
      "{}",
      watched.path
    );
    assert_eq!(got.len(), 3);
    assert!(matches!(
      &got[0],
      WatchEvent::Present(workload)
        if workload.name == "new" && workload.kind == OwnerKind::StatefulSet
    ));
    assert!(matches!(
      &got[1],
      WatchEvent::Present(workload)
        if workload.annotations["cicada.moghtech.com/environments"] == "app/staging"
    ));
    assert!(matches!(
      &got[2],
      WatchEvent::Gone(workload) if workload.name == "bare"
    ));

    for want in ["410", "not valid JSON", "403"] {
      let e = kubernetes
        .watch_workloads(
          None,
          OwnerKind::Deployment,
          "11",
          async |_| panic!("an event"),
        )
        .await
        .unwrap_err();
      assert!(format!("{e:#}").contains(want), "{e:#}");
    }
  }

  /// A watch gives the last resource version of its events and of
  /// its bookmarks: the next watch starts from it, with no list. The
  /// watch asks for bookmarks. A version that the API server does not
  /// have any more ends the watch with [Expired]: as an `ERROR` event
  /// with the status 410, or as the status 410 of the answer. The
  /// other errors are not [Expired].
  #[tokio::test]
  async fn a_watch_gives_the_version_for_the_next_watch() {
    let of = |name: &str, version: &str| {
      let mut item = workload_item(name, Value::Null);
      item["metadata"]["resourceVersion"] = json!(version);
      item
    };
    let events = leak(format!(
      "{}\n{}\n{}\n",
      json!({ "type": "ADDED", "object": of("a", "20") }),
      json!({ "type": "MODIFIED", "object": of("a", "21") }),
      json!({ "type": "BOOKMARK", "object": { "metadata": { "resourceVersion": "30" } } }),
    ));
    let deleted = leak(format!(
      "{}\n",
      json!({ "type": "DELETED", "object": of("a", "40") }),
    ));
    let error = |code: u16| {
      leak(format!(
        "{}\n",
        json!({ "type": "ERROR", "object": { "kind": "Status", "code": code, "message": "too old resource version" } }),
      ))
    };
    let (api, mut seen) = serve(vec![
      (200, events),
      (200, deleted),
      (200, ""),
      (200, error(410)),
      (410, r#"{"kind":"Status","code":410,"reason":"Expired"}"#),
      (200, error(500)),
      (403, r#"{"kind":"Status","code":403}"#),
    ])
    .await;
    let kubernetes = client(&api, "watch-versions");
    async fn from(
      kubernetes: &Kubernetes,
      version: &str,
    ) -> anyhow::Result<String> {
      kubernetes
        .watch_workloads(
          Some("apps"),
          OwnerKind::Deployment,
          version,
          async |_| {},
        )
        .await
    }
    assert_eq!(from(&kubernetes, "10").await.unwrap(), "30");
    let watched = received(&mut seen).await;
    assert_eq!(
      watched.path,
      "/apis/apps/v1/namespaces/apps/deployments?watch=1&resourceVersion=10&timeoutSeconds=300&allowWatchBookmarks=true"
    );
    assert_eq!(from(&kubernetes, "30").await.unwrap(), "40");
    // No event: the version that the watch started from.
    assert_eq!(from(&kubernetes, "40").await.unwrap(), "40");
    for expired in [true, true, false, false] {
      let e = from(&kubernetes, "40").await.unwrap_err();
      assert_eq!(is_expired(&e), expired, "{e:#}");
    }
  }

  /// A page of a list that is larger than the limit of a read is not
  /// an error, and it is not cut: Periphery asks for the same page
  /// again with half the number of items. The page after it has the
  /// usual number of items again. Only one item that is larger than
  /// the limit is an error. A workload keeps only the annotations of
  /// Periphery.
  #[tokio::test]
  async fn a_page_larger_than_the_limit_comes_again_with_fewer_items()
  {
    const LIMIT: usize = 1200;
    let page = |names: &[&str], next: &str| {
      json!({
        "metadata": { "resourceVersion": "21", "continue": next },
        "items": names
          .iter()
          .map(|name| workload_item(name, json!({
            "cicada.moghtech.com/environments": "app/prod",
            "kubectl.kubernetes.io/last-applied-configuration": "{}",
          })))
          .collect::<Vec<_>>(),
      })
      .to_string()
    };
    let large = page(&["a", "b", "c", "d"], "after-a");
    let first = page(&["a"], "after-a");
    let last = page(&["b", "c"], "");
    assert!(large.len() > LIMIT, "{}", large.len());
    assert!(first.len() <= LIMIT && last.len() <= LIMIT);
    let (api, mut seen) = serve(vec![
      (200, leak(large.clone())),
      (200, leak(first)),
      (200, leak(last)),
    ])
    .await;
    let kubernetes = client(&api, "large-page");
    let path = "/apis/apps/v1/namespaces/apps/deployments";
    let mut names = Vec::new();
    let (version, _) = kubernetes
      .list_pages(
        path,
        &[],
        METADATA_LIST_ONLY,
        "test",
        LIMIT,
        |items| {
          names.extend(items.into_iter().map(|item| {
            let workload =
              serde_json::from_value::<MetadataItem>(item)
                .unwrap()
                .workload(OwnerKind::Deployment);
            assert_eq!(
              workload.annotations.keys().collect::<Vec<_>>(),
              ["cicada.moghtech.com/environments"]
            );
            workload.name
          }))
        },
      )
      .await
      .unwrap();
    assert_eq!(version, "21");
    assert_eq!(names, ["a", "b", "c"]);
    let mut paths = Vec::new();
    for _ in 0..3 {
      paths.push(received(&mut seen).await.path);
    }
    assert_eq!(
      paths,
      [
        format!("{path}?limit=100"),
        format!("{path}?limit=50"),
        format!("{path}?limit=100&continue=after-a"),
      ]
    );

    // An item larger than the limit: the pages of 100, 50, 25, 12,
    // 6, 3 and 1 items are all too large.
    let (api, mut seen) = serve(vec![(200, leak(large)); 7]).await;
    let kubernetes = client(&api, "large-item");
    let e = kubernetes
      .list_pages(
        path,
        &[],
        METADATA_LIST_ONLY,
        "test",
        LIMIT,
        |_| panic!("a page"),
      )
      .await
      .unwrap_err();
    assert!(
      format!("{e:#}").contains("one item of the list is larger"),
      "{e:#}"
    );
    let mut limits = Vec::new();
    for _ in 0..7 {
      limits.push(received(&mut seen).await.path);
    }
    assert_eq!(
      limits,
      [100, 50, 25, 12, 6, 3, 1].map(|n| format!("{path}?limit={n}"))
    );
  }

  /// The CronJobs and the Jobs are in the API group `batch`. The
  /// rule for them is optional in the Role. A list that the API
  /// rejects with the status 403 tells that the Role has no rule
  /// for them. The rule for the other types is necessary. A list
  /// with no items is not an error. A CronJob and a Job have no
  /// rollout.
  #[tokio::test]
  async fn cronjobs_and_jobs_are_in_the_batch_group() {
    let list = leak(
      json!({
        "metadata": { "resourceVersion": "7", "continue": "" },
        "items": [workload_item(
          "report",
          json!({ "cicada.moghtech.com/environments": "app/prod" }),
        )],
      })
      .to_string(),
    );
    let forbidden = r#"{"kind":"Status","code":403,"message":"jobs.batch is forbidden"}"#;
    // The API server gives this for a list of metadata with no items.
    let no_items = r#"{"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1","metadata":{"resourceVersion":"9"},"items":null}"#;
    let (api, mut seen) = serve(vec![
      (200, list),
      (403, forbidden),
      (403, forbidden),
      (500, "the server has a problem"),
      (200, no_items),
    ])
    .await;
    let kubernetes = client(&api, "workloads-batch");

    let (workloads, version) = kubernetes
      .list_workloads(Some("apps"), OwnerKind::CronJob)
      .await
      .unwrap();
    assert_eq!(version, "7");
    assert_eq!(workloads.len(), 1);
    assert_eq!(workloads[0].kind, OwnerKind::CronJob);
    assert_eq!(workloads[0].name, "report");
    assert_eq!(
      received(&mut seen).await.path,
      "/apis/batch/v1/namespaces/apps/cronjobs?limit=100"
    );

    // Without the rule in the Role, the API rejects the list.
    let rejected = kubernetes
      .list_workloads(None, OwnerKind::Job)
      .await
      .unwrap_err();
    assert_eq!(
      received(&mut seen).await.path,
      "/apis/batch/v1/jobs?limit=100"
    );
    assert!(OwnerKind::Job.not_permitted(&rejected), "{rejected:#}");
    assert!(OwnerKind::CronJob.not_permitted(&rejected));
    // The rule for the other types is necessary.
    let rejected = kubernetes
      .list_workloads(Some("apps"), OwnerKind::Deployment)
      .await
      .unwrap_err();
    assert_eq!(
      received(&mut seen).await.path,
      "/apis/apps/v1/namespaces/apps/deployments?limit=100"
    );
    for kind in [
      OwnerKind::Deployment,
      OwnerKind::StatefulSet,
      OwnerKind::DaemonSet,
    ] {
      assert!(!kind.not_permitted(&rejected), "{kind}");
    }
    // A different error does not come from the Role.
    let failed = kubernetes
      .list_workloads(Some("apps"), OwnerKind::Job)
      .await
      .unwrap_err();
    assert!(!OwnerKind::Job.not_permitted(&failed), "{failed:#}");
    received(&mut seen).await;

    // A namespace with no workload of a type: the list has the
    // version for the watch.
    let (workloads, version) = kubernetes
      .list_workloads(Some("apps"), OwnerKind::StatefulSet)
      .await
      .unwrap();
    assert!(workloads.is_empty(), "{workloads:?}");
    assert_eq!(version, "9");
    assert_eq!(
      received(&mut seen).await.path,
      "/apis/apps/v1/namespaces/apps/statefulsets?limit=100"
    );

    // The owner of an object has the API group of its type.
    let of = |kind| Owner {
      kind,
      name: "x".to_string(),
      uid: "uid-x".to_string(),
    };
    assert_eq!(
      of(OwnerKind::CronJob).reference(),
      json!({ "apiVersion": "batch/v1", "kind": "CronJob", "name": "x", "uid": "uid-x" })
    );
    assert_eq!(
      of(OwnerKind::Job).reference(),
      json!({ "apiVersion": "batch/v1", "kind": "Job", "name": "x", "uid": "uid-x" })
    );
    assert_eq!(
      of(OwnerKind::DaemonSet).reference(),
      json!({ "apiVersion": "apps/v1", "kind": "DaemonSet", "name": "x", "uid": "uid-x" })
    );

    assert_eq!(
      OwnerKind::ALL.map(|kind| (
        kind.to_string(),
        kind.rollout(),
        kind.optional()
      )),
      [
        (
          "deployment".to_string(),
          Some(WorkloadKind::Deployment),
          false
        ),
        (
          "statefulset".to_string(),
          Some(WorkloadKind::StatefulSet),
          false
        ),
        (
          "daemonset".to_string(),
          Some(WorkloadKind::DaemonSet),
          false
        ),
        ("cronjob".to_string(), None, true),
        ("job".to_string(), None, true),
      ]
    );
  }

  /// An object that no workload declares any more goes: Periphery
  /// deletes it at the version that it read. A write after the read
  /// gives a new read and a new delete. Periphery does not delete an
  /// object that it did not make, nor an object with no workload as
  /// its owner (the object of a mount of the configuration).
  #[tokio::test]
  async fn an_object_that_no_workload_declares_goes() {
    let owned = leak(
      owned_secret(json!([reference(
        "Deployment",
        "web",
        "uid-web"
      )]))
      .to_string(),
    );
    let mut later = serde_json::from_str::<Value>(owned).unwrap();
    later["metadata"]["resourceVersion"] = json!("43");
    let later = leak(later.to_string());
    let unowned = leak(owned_secret(json!([])).to_string());
    let conflict =
      r#"{"kind":"Status","code":409,"reason":"Conflict"}"#;
    let (api, mut seen) = serve(vec![
      // Deleted at the version read.
      (200, owned),
      (200, r#"{"kind":"Status","status":"Success"}"#),
      // A write after the read: read again, delete again.
      (200, owned),
      (409, conflict),
      (200, later),
      (200, r#"{"kind":"Status","status":"Success"}"#),
      // Not there.
      (404, r#"{"kind":"Status","code":404}"#),
      // Not made by Periphery, and with no workload as its owner.
      (
        200,
        secret_json(false, "Opaque", &[("DB_PASSWORD", "theirs")]),
      ),
      (200, unowned),
      // The Role has no delete.
      (200, owned),
      (403, r#"{"kind":"Status","code":403}"#),
    ])
    .await;
    let kubernetes = client(&api, "undeclared");
    let gone = target();
    assert_eq!(
      kubernetes.delete_undeclared(&gone).await.unwrap(),
      Undeclared::Deleted
    );
    assert_eq!(received(&mut seen).await.method, "GET");
    let deleted = received(&mut seen).await;
    assert_eq!(deleted.method, "DELETE");
    assert_eq!(
      deleted.path,
      "/api/v1/namespaces/apps/secrets/app-prod"
    );
    let options: Value = serde_json::from_str(&deleted.body).unwrap();
    assert_eq!(options["preconditions"]["resourceVersion"], "42");

    assert_eq!(
      kubernetes.delete_undeclared(&gone).await.unwrap(),
      Undeclared::Deleted
    );
    assert_eq!(
      methods(&mut seen, 4).await,
      ["GET", "DELETE", "GET", "DELETE"]
    );

    assert_eq!(
      kubernetes.delete_undeclared(&gone).await.unwrap(),
      Undeclared::Absent
    );
    assert_eq!(
      kubernetes.delete_undeclared(&gone).await.unwrap(),
      Undeclared::Kept("Periphery did not make it")
    );
    assert_eq!(
      kubernetes.delete_undeclared(&gone).await.unwrap(),
      Undeclared::Kept("it has no workload as its owner")
    );
    let e = kubernetes.delete_undeclared(&gone).await.unwrap_err();
    assert!(format!("{e:#}").contains("403"), "{e:#}");
    assert_eq!(
      methods(&mut seen, 5).await,
      ["GET", "GET", "GET", "GET", "DELETE"]
    );
  }

  /// After Core rejected the source of an object that a workload
  /// declares, Periphery deletes the object, at the version that it
  /// read. A new pod then waits for the object. Periphery does not
  /// delete an object that it did not make.
  #[tokio::test]
  async fn a_revocation_deletes_the_object_of_a_workload() {
    let owned = ObjectTarget {
      owners: vec![owner("app", "uid-app")],
      ..target()
    };
    let (api, mut seen) = serve(vec![
      (
        200,
        secret_json(
          true,
          "Opaque",
          &[("DB_PASSWORD", "hunter2"), ("EMPTY", "")],
        ),
      ),
      (200, r#"{"kind":"Status","status":"Success"}"#),
      (404, r#"{"kind":"Status","code":404}"#),
      (
        200,
        secret_json(false, "Opaque", &[("DB_PASSWORD", "theirs")]),
      ),
    ])
    .await;
    let kubernetes = client(&api, "owned-revoked");

    let mut changes = SyncChanges::default();
    kubernetes
      .clear_revoked(&owned, &mut changes, operating())
      .await
      .unwrap();
    assert_eq!(changes.removed, 2);
    assert!(changes.held_contents);
    assert_eq!(received(&mut seen).await.method, "GET");
    let deleted = received(&mut seen).await;
    assert_eq!(deleted.method, "DELETE");
    assert_eq!(
      deleted.path,
      "/api/v1/namespaces/apps/secrets/app-prod"
    );
    let options: Value = serde_json::from_str(&deleted.body).unwrap();
    assert_eq!(options["preconditions"]["resourceVersion"], "42");

    // The object is not there: nothing to delete, nothing recorded.
    let mut changes = SyncChanges::default();
    kubernetes
      .clear_revoked(&owned, &mut changes, operating())
      .await
      .unwrap();
    assert_eq!(changes.changed(), 0);
    assert_eq!(received(&mut seen).await.method, "GET");

    // An object of something else stays.
    let mut changes = SyncChanges::default();
    let e = kubernetes
      .clear_revoked(&owned, &mut changes, operating())
      .await
      .unwrap_err();
    assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
    assert_eq!(changes.changed(), 0);
    assert_eq!(received(&mut seen).await.method, "GET");
  }

  /// A pod as the API of a k3s gives it (v1.31). `spec` has the
  /// containers and the volumes. The status shows no container and
  /// no sandbox, and the pod got its node at `scheduled`.
  fn pod(name: &str, spec: Value, scheduled: &str) -> Value {
    let mut spec = spec;
    spec["nodeName"] = json!("node1");
    let waiting = |container: &Value| {
      json!({
        "name": container["name"],
        "restartCount": 0,
        "started": false,
        "state": { "waiting": { "reason": "ContainerCreating" } },
        "lastState": {},
      })
    };
    let statuses = |containers: &Value| {
      items(containers).iter().map(waiting).collect::<Vec<_>>()
    };
    json!({
      "metadata": {
        "name": name,
        "uid": format!("uid-{name}"),
        "ownerReferences": [{
          "apiVersion": "apps/v1", "kind": "ReplicaSet",
          "name": "app-5d8f", "controller": true,
        }],
      },
      "status": {
        "phase": "Pending",
        "conditions": [
          { "type": "PodReadyToStartContainers", "status": "False", "lastTransitionTime": scheduled },
          { "type": "Initialized", "status": "True", "lastTransitionTime": scheduled },
          { "type": "PodScheduled", "status": "True", "lastTransitionTime": scheduled },
        ],
        "containerStatuses": statuses(&spec["containers"]),
        "initContainerStatuses": statuses(&spec["initContainers"]),
      },
      "spec": spec,
    })
  }

  /// The kubelet could not make the container `index` of `pod`: an
  /// object in its environment was not there. The pod has a sandbox.
  fn refused(mut pod: Value, index: usize) -> Value {
    pod["status"]["containerStatuses"][index]["state"] = json!({
      "waiting": {
        "reason": "CreateContainerConfigError",
        "message": "secret \"app\" not found",
      },
    });
    pod["status"]["conditions"][0]["status"] = json!("True");
    pod
  }

  fn at(time: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(time)
      .unwrap()
      .with_timezone(&chrono::Utc)
  }

  const LONG_BEFORE: &str = "2026-11-27T10:00:00Z";
  const A_MOMENT_BEFORE: &str = "2026-11-27T10:00:28Z";
  const NOW: &str = "2026-11-27T10:00:30Z";

  /// A pod spec with the Secret `name` in the environment of its
  /// container.
  fn env_from(name: &str) -> Value {
    json!({ "containers": [
      { "name": "app", "envFrom": [{ "secretRef": { "name": name } }] },
    ] })
  }

  /// A pod spec with `volumes`, and a container that mounts the
  /// volume `mounted`.
  fn with_volumes(mounted: &str, volumes: Value) -> Value {
    json!({
      "containers": [{
        "name": "app",
        "volumeMounts": [{ "name": mounted, "mountPath": "/etc/app" }],
      }],
      "volumes": volumes,
    })
  }

  /// A pod spec with the ConfigMap `name` in a volume that its
  /// container mounts.
  fn volume(name: &str) -> Value {
    with_volumes(
      "config",
      json!([{ "name": "config", "configMap": { "name": name } }]),
    )
  }

  /// What [waiting_pod] gives for `pod` at the time [NOW]. The first
  /// value tells if the pod uses the object in its environment. The
  /// second value tells if a new start is possible by its status.
  fn uses(
    pod: &Value,
    kind: ObjectKind,
    name: &str,
  ) -> Option<(bool, bool)> {
    waiting_pod(pod, kind, name, at(NOW))
      .map(|pod| (pod.in_environment, pod.can_start_again))
  }

  const CHANGE: Option<(bool, bool)> = Some((true, false));
  const NEW_START: Option<(bool, bool)> = Some((false, true));

  /// A change helps each pod that uses a new object in its
  /// environment and has a container that did not start. The status
  /// of the containers is not important: the kubelet tells late
  /// that it could not make a container.
  #[test]
  fn a_pod_with_the_object_in_its_environment_waits() {
    let secret = |pod: &Value| uses(pod, ObjectKind::Secret, "app");

    // A new pod, before the kubelet told of a problem, and after it.
    let new = pod("app", env_from("app"), A_MOMENT_BEFORE);
    assert_eq!(secret(&new), CHANGE);
    assert_eq!(secret(&refused(new, 0)), CHANGE);
    // The key of a Secret, in an init container.
    let key = pod(
      "app",
      json!({
        "containers": [{ "name": "app" }],
        "initContainers": [{ "name": "init", "env": [
          { "name": "PLAIN", "value": "1" },
          { "name": "A", "valueFrom": { "secretKeyRef": { "name": "app", "key": "A" } } },
        ] }],
      }),
      LONG_BEFORE,
    );
    assert_eq!(secret(&key), CHANGE);
    // An init container ended, and the container that uses the
    // Secret did not start: the pod is `Pending`.
    let mut after_init = pod(
      "app",
      json!({
        "containers": [{ "name": "app", "envFrom": [{ "secretRef": { "name": "app" } }] }],
        "initContainers": [{ "name": "init" }],
      }),
      LONG_BEFORE,
    );
    after_init["status"]["initContainerStatuses"][0]["state"] = json!({ "terminated": { "exitCode": 0, "reason": "Completed" } });
    assert_eq!(secret(&refused(after_init, 0)), CHANGE);
    // One container operates, and the container that uses the
    // Secret did not start: the pod is `Pending`.
    let mut beside = pod(
      "app",
      json!({ "containers": [
        { "name": "app", "envFrom": [{ "secretRef": { "name": "app" } }] },
        { "name": "side" },
      ] }),
      LONG_BEFORE,
    );
    beside["status"]["containerStatuses"][1]["state"] =
      json!({ "running": { "startedAt": LONG_BEFORE } });
    assert_eq!(secret(&refused(beside, 0)), CHANGE);

    // A different object, a different type of object, and an object
    // that the pod starts without.
    let other = pod("app", env_from("other"), LONG_BEFORE);
    assert_eq!(secret(&other), None);
    let used = pod("app", env_from("app"), LONG_BEFORE);
    assert_eq!(uses(&used, ObjectKind::ConfigMap, "app"), None);
    let optional = pod(
      "app",
      json!({ "containers": [{ "name": "app",
        "envFrom": [{ "secretRef": { "name": "app", "optional": true } }],
        "env": [{ "name": "A", "valueFrom": { "secretKeyRef": { "name": "app", "key": "A", "optional": true } } }],
      }] }),
      LONG_BEFORE,
    );
    assert_eq!(secret(&optional), None);

    // A pod that operates, a pod that Kubernetes deletes, and a pod
    // with no node.
    let mut operates = used.clone();
    operates["status"]["phase"] = json!("Running");
    assert_eq!(secret(&operates), None);
    let mut deleted = used.clone();
    deleted["metadata"]["deletionTimestamp"] = json!(NOW);
    assert_eq!(secret(&deleted), None);
    let mut no_node = used.clone();
    no_node["spec"]["nodeName"] = Value::Null;
    assert_eq!(secret(&no_node), None);
  }

  /// Four conditions are necessary for a new start of a pod. The
  /// status shows no container and no sandbox. The pod waited. A
  /// controller of a workload makes the pod again. Each node can
  /// give the volumes of the pod.
  #[test]
  fn the_status_of_a_pod_permits_a_new_start() {
    let configmap =
      |pod: &Value| uses(pod, ObjectKind::ConfigMap, "app-config");
    let waits = pod("app", volume("app-config"), LONG_BEFORE);
    assert_eq!(configmap(&waits), NEW_START);
    // A Secret, also in a projected volume.
    for volumes in [
      json!([{ "name": "s", "secret": { "secretName": "app" } }]),
      json!([{ "name": "s", "projected": { "sources": [
        { "serviceAccountToken": { "path": "token" } },
        { "secret": { "name": "app" } },
      ] } }]),
    ] {
      let secret =
        pod("app", with_volumes("s", volumes), LONG_BEFORE);
      assert_eq!(uses(&secret, ObjectKind::Secret, "app"), NEW_START);
      // The name of a Secret is not the name of a ConfigMap.
      assert_eq!(uses(&secret, ObjectKind::ConfigMap, "app"), None);
    }
    // A StatefulSet and a DaemonSet make their pods again.
    for kind in ["StatefulSet", "DaemonSet"] {
      let mut owned = waits.clone();
      owned["metadata"]["ownerReferences"][0]["kind"] = json!(kind);
      assert_eq!(configmap(&owned), NEW_START);
    }
    // A pod with an init container: the kubelet gives a different
    // cause for its containers. The init container mounts the volume.
    let mut initializing = pod(
      "app",
      json!({
        "containers": [{ "name": "app" }],
        "initContainers": [{
          "name": "init",
          "volumeMounts": [{ "name": "config", "mountPath": "/etc/app" }],
        }],
        "volumes": [{ "name": "config", "configMap": { "name": "app-config" } }],
      }),
      LONG_BEFORE,
    );
    for statuses in ["containerStatuses", "initContainerStatuses"] {
      initializing["status"][statuses][0]["state"] =
        json!({ "waiting": { "reason": "PodInitializing" } });
    }
    assert_eq!(configmap(&initializing), NEW_START);
    // The volumes that each node gives.
    let mut local = volume("app-config");
    local["volumes"] = json!([
      { "name": "config", "configMap": { "name": "app-config" } },
      { "name": "tmp", "emptyDir": {} },
      { "name": "info", "downwardAPI": { "items": [] } },
      { "name": "host", "hostPath": { "path": "/var/log" } },
      { "name": "token", "projected": { "sources": [] } },
      { "name": "other", "secret": { "secretName": "other" } },
    ]);
    assert_eq!(configmap(&pod("app", local, LONG_BEFORE)), NEW_START);

    // The next try of the kubelet comes quickly for a new pod.
    let new = pod("app", volume("app-config"), A_MOMENT_BEFORE);
    assert_eq!(configmap(&new), None);
    // The time of the pod is after the time of the API server.
    let later =
      pod("app", volume("app-config"), "2026-11-27T10:01:00Z");
    assert_eq!(configmap(&later), None);
    // A deleted pod of a Job counts for its `backoffLimit`. A
    // controller with the same name from a different API is not
    // known. Nothing makes a pod without a controller again.
    let mut of_job = waits.clone();
    of_job["metadata"]["ownerReferences"] = json!([{
      "apiVersion": "batch/v1", "kind": "Job", "name": "job", "controller": true,
    }]);
    assert_eq!(configmap(&of_job), None);
    let mut foreign = waits.clone();
    foreign["metadata"]["ownerReferences"][0]["apiVersion"] =
      json!("example.com/v1");
    assert_eq!(configmap(&foreign), None);
    let mut not_controlled = waits.clone();
    not_controlled["metadata"]["ownerReferences"][0]["controller"] =
      json!(false);
    assert_eq!(configmap(&not_controlled), None);
    let mut alone = waits.clone();
    alone["metadata"]["ownerReferences"] = Value::Null;
    assert_eq!(configmap(&alone), None);
    // The pod starts without the volume.
    let optional = pod(
      "app",
      with_volumes(
        "config",
        json!([{ "name": "config", "configMap": { "name": "app-config", "optional": true } }]),
      ),
      LONG_BEFORE,
    );
    assert_eq!(configmap(&optional), None);
    // No container mounts the volume: the kubelet does not make it,
    // and the pod does not wait for it.
    let not_mounted = pod(
      "app",
      with_volumes(
        "other",
        json!([
          { "name": "config", "configMap": { "name": "app-config" } },
          { "name": "other", "emptyDir": {} },
        ]),
      ),
      LONG_BEFORE,
    );
    assert_eq!(configmap(&not_mounted), None);
    // The node possibly has a disk for the pod.
    let mut with_claim = volume("app-config");
    with_claim["volumes"].as_array_mut().unwrap().push(
      json!({ "name": "data", "persistentVolumeClaim": { "claimName": "data" } }),
    );
    assert_eq!(configmap(&pod("app", with_claim, LONG_BEFORE)), None);
    // The status shows a sandbox, or a container with a different
    // problem: the volumes are there.
    let mut has_sandbox = waits.clone();
    has_sandbox["status"]["conditions"][0]["status"] = json!("True");
    assert_eq!(configmap(&has_sandbox), None);
    let mut no_image = waits.clone();
    no_image["status"]["containerStatuses"][0]["state"] =
      json!({ "waiting": { "reason": "ImagePullBackOff" } });
    assert_eq!(configmap(&no_image), None);
    // A container started before.
    let mut restarted = waits.clone();
    restarted["status"]["containerStatuses"][0]["restartCount"] =
      json!(1);
    assert_eq!(configmap(&restarted), None);
    let mut ended = waits.clone();
    ended["status"]["containerStatuses"][0]["lastState"] =
      json!({ "terminated": { "exitCode": 1 } });
    assert_eq!(configmap(&ended), None);
    // The kubelet told nothing about the pod.
    let mut silent = waits.clone();
    silent["status"]["containerStatuses"] = json!([]);
    silent["status"]["initContainerStatuses"] = json!([]);
    assert_eq!(configmap(&silent), None);
    // An older cluster does not have the condition of the sandbox.
    let mut older = waits.clone();
    older["status"]["conditions"]
      .as_array_mut()
      .unwrap()
      .remove(0);
    assert_eq!(configmap(&older), NEW_START);

    // The Secret in the environment and the ConfigMap in a volume.
    let mut both = volume("app-config");
    both["containers"][0]["envFrom"] =
      json!([{ "secretRef": { "name": "app" } }]);
    let both = pod("app", both, LONG_BEFORE);
    assert_eq!(uses(&both, ObjectKind::Secret, "app"), CHANGE);
    assert_eq!(configmap(&both), NEW_START);
    // One object in the environment and in a volume.
    let mut twice = with_volumes(
      "s",
      json!([{ "name": "s", "secret": { "secretName": "app" } }]),
    );
    twice["containers"][0]["envFrom"] =
      json!([{ "secretRef": { "name": "app" } }]);
    let old = pod("app", twice.clone(), LONG_BEFORE);
    assert_eq!(
      uses(&old, ObjectKind::Secret, "app"),
      Some((true, true))
    );
    let new = pod("app", twice, A_MOMENT_BEFORE);
    assert_eq!(uses(&new, ObjectKind::Secret, "app"), CHANGE);
  }

  /// An event of the pod `app`, as the API of a k3s gives it. An
  /// event about a container names the container.
  fn event(reason: &str, container: &str, message: &str) -> Value {
    let mut event = json!({
      "reason": reason,
      "message": message,
      "involvedObject": { "kind": "Pod", "name": "app", "uid": "uid-app" },
    });
    if !container.is_empty() {
      event["involvedObject"]["fieldPath"] =
        json!(format!("spec.containers{{{container}}}"));
    }
    event
  }

  /// The event of the kubelet for an object that is not there for a
  /// volume. `resource` is `secret` or `configmap`.
  fn could_not_mount(resource: &str, name: &str) -> Value {
    event(
      "FailedMount",
      "",
      &format!(
        "MountVolume.SetUp failed for volume \"v\" : {resource} \"{name}\" not found"
      ),
    )
  }

  /// The events of a pod tell that it waits for an object in a
  /// volume. The kubelet could not mount the object, and it did no
  /// work for a container or for the sandbox after that. A pod that
  /// pulls its image has the same status, and different events.
  #[test]
  fn the_events_of_a_pod_tell_that_it_waits_for_a_volume() {
    let scheduled = event(
      "Scheduled",
      "",
      "Successfully assigned apps/app to node1",
    );
    let no_configmap = could_not_mount("configmap", "app-config");
    let no_secret = could_not_mount("secret", "app");
    let configmap = |events: &[Value]| {
      waits_for_volume(events, ObjectKind::ConfigMap, "app-config")
    };
    assert!(configmap(&[scheduled.clone(), no_configmap.clone()]));
    assert!(waits_for_volume(
      std::slice::from_ref(&no_secret),
      ObjectKind::Secret,
      "app"
    ));
    // The Kubernetes API names the resource in the plural.
    assert!(configmap(&[could_not_mount(
      "configmaps",
      "app-config"
    )]));

    // The kubelet reported nothing about the object.
    assert!(!configmap(&[]));
    assert!(!configmap(std::slice::from_ref(&scheduled)));
    // A different object, an object of the other type with the same
    // name, and a name that has the name of the object in it.
    assert!(!configmap(std::slice::from_ref(&no_secret)));
    assert!(!waits_for_volume(
      std::slice::from_ref(&no_configmap),
      ObjectKind::Secret,
      "app-config"
    ));
    assert!(!waits_for_volume(
      std::slice::from_ref(&no_configmap),
      ObjectKind::ConfigMap,
      "config"
    ));
    assert!(!configmap(&[could_not_mount(
      "configmap",
      "my-app-config"
    )]));
    // A different problem with a volume.
    assert!(!configmap(&[event(
      "FailedMount",
      "",
      "Unable to attach or mount volumes: unmounted volumes=[config]: timed out waiting for the condition",
    )]));

    // The kubelet pulls the image: the pod has its volumes.
    assert!(!configmap(&[
      scheduled.clone(),
      no_configmap.clone(),
      event("Pulling", "app", "Pulling image \"nginx:1.27\""),
    ]));
    // The kubelet could not make a container.
    assert!(!configmap(&[
      no_configmap.clone(),
      event("Failed", "app", "Error: secret \"app\" not found"),
    ]));
    // The kubelet could not make the sandbox.
    assert!(!configmap(&[
      no_configmap.clone(),
      event(
        "FailedCreatePodSandBox",
        "",
        "Failed to create pod sandbox: rpc error",
      ),
    ]));
  }

  /// The time of the API server comes from the `Date` header of its
  /// answer, and the time that a pod waited is from that time.
  #[test]
  fn reads_the_time_of_the_api_server() {
    let mut headers = reqwest::header::HeaderMap::new();
    assert_eq!(server_time(&headers), None);
    headers.insert(
      reqwest::header::DATE,
      "Fri, 27 Nov 2026 10:00:30 GMT".parse().unwrap(),
    );
    assert_eq!(server_time(&headers), Some(at(NOW)));
    headers
      .insert(reqwest::header::DATE, "not a date".parse().unwrap());
    assert_eq!(server_time(&headers), None);

    // The pod got its node at 10:00:00. The clock of this test is
    // much later, and does not count.
    let listed = |time: Option<&str>| Listed {
      items: vec![pod("app", volume("app-config"), LONG_BEFORE)],
      at: time.map(at),
    };
    let waiting = |time: Option<&str>| {
      waiting_in(&listed(time), ObjectKind::ConfigMap, "app-config")
        .len()
    };
    assert_eq!(waiting(Some("2026-11-27T10:00:03Z")), 0);
    assert_eq!(waiting(Some("2026-11-27T10:00:05Z")), 1);
    // Without the header, the clock of Periphery gives the time.
    assert_eq!(waiting(None), 1);
  }

  fn list_of(kind: &str, items: Vec<Value>) -> &'static str {
    leak(
      json!({
        "kind": kind,
        "metadata": { "resourceVersion": "9" },
        "items": items,
      })
      .to_string(),
    )
  }

  const LONG_AGO: &str = "2020-01-01T00:00:00Z";

  /// After Periphery made an object, it reads the pods that did not
  /// start. It deletes a pod if the events of the pod show that it
  /// waits for the object in a volume. It changes each other pod
  /// that uses the object in its environment. The delete names the
  /// pod that Periphery read.
  #[tokio::test]
  async fn starts_the_pods_that_waited_for_an_object() {
    let in_volume = || {
      with_volumes(
        "s",
        json!([{ "name": "s", "secret": { "secretName": "app-prod" } }]),
      )
    };
    let twice = || {
      let mut spec = in_volume();
      spec["containers"][0]["envFrom"] =
        json!([{ "secretRef": { "name": "app-prod" } }]);
      spec
    };
    let pods = list_of(
      "PodList",
      vec![
        refused(
          pod("by-environment", env_from("app-prod"), LONG_AGO),
          0,
        ),
        pod("other-secret", env_from("other"), LONG_AGO),
        pod("by-volume", twice(), LONG_AGO),
        pod("pulls", in_volume(), LONG_AGO),
        pod("pulls-and-uses", twice(), LONG_AGO),
      ],
    );
    let waits = list_of(
      "EventList",
      vec![could_not_mount("secret", "app-prod")],
    );
    let pulls = list_of(
      "EventList",
      vec![
        could_not_mount("secret", "app-prod"),
        event("Pulling", "app", "Pulling image \"nginx:1.27\""),
      ],
    );
    let (api, mut seen) = serve(vec![
      (200, pods),
      (200, "{}"),
      (200, waits),
      (200, "{}"),
      (200, pulls),
      (200, pulls),
      (200, "{}"),
    ])
    .await;
    let kubernetes = client(&api, "waiting-pods");
    let started =
      kubernetes.start_waiting_pods(&target()).await.unwrap();
    assert_eq!(
      started,
      Started {
        changed: vec![
          String::from("by-environment"),
          String::from("pulls-and-uses"),
        ],
        deleted: vec![String::from("by-volume")],
        rejected: Vec::new(),
      }
    );

    let listed = received(&mut seen).await;
    assert_eq!(listed.method, "GET");
    assert_eq!(
      listed.path,
      "/api/v1/namespaces/apps/pods?fieldSelector=status.phase%3DPending&limit=100"
    );
    assert_eq!(
      listed.header("authorization"),
      Some("Bearer sa-token")
    );

    let changed = received(&mut seen).await;
    assert_eq!(changed.method, "PATCH");
    assert_eq!(
      changed.path,
      "/api/v1/namespaces/apps/pods/by-environment"
    );
    assert_eq!(
      changed.header("content-type"),
      Some("application/merge-patch+json")
    );
    let body: Value = serde_json::from_str(&changed.body).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1);
    let annotations =
      body["metadata"]["annotations"].as_object().unwrap();
    assert_eq!(
      annotations.keys().collect::<Vec<_>>(),
      [READY_ANNOTATION]
    );
    // The value has parts of a second: two changes of one pod in one
    // second are different.
    let value = annotations[READY_ANNOTATION].as_str().unwrap();
    assert!(value.contains('.') && value.ends_with('Z'), "{value}");

    let events = received(&mut seen).await;
    assert_eq!(events.method, "GET");
    assert_eq!(
      events.path,
      "/api/v1/namespaces/apps/events?fieldSelector=involvedObject.uid%3Duid-by-volume&limit=100"
    );
    let deleted = received(&mut seen).await;
    assert_eq!(deleted.method, "DELETE");
    assert_eq!(
      deleted.path,
      "/api/v1/namespaces/apps/pods/by-volume"
    );
    let options: Value = serde_json::from_str(&deleted.body).unwrap();
    assert_eq!(options["preconditions"]["uid"], "uid-by-volume");

    // The pod that pulls its image stays. The pod that pulls and
    // uses the object in its environment gets a change.
    let events = received(&mut seen).await;
    assert!(
      events.path.contains("uid%3Duid-pulls&"),
      "{}",
      events.path
    );
    let events = received(&mut seen).await;
    assert!(
      events.path.contains("uid%3Duid-pulls-and-uses&"),
      "{}",
      events.path
    );
    let changed = received(&mut seen).await;
    assert_eq!(changed.method, "PATCH");
    assert_eq!(
      changed.path,
      "/api/v1/namespaces/apps/pods/pulls-and-uses"
    );
  }

  /// The Role of Periphery gives the verbs for the pods and the
  /// events or not. Without the list of the pods, Periphery does
  /// nothing more. Without a different verb, the result names the
  /// request one time, and the other pods get their help.
  #[tokio::test]
  async fn starts_no_pod_without_the_verbs() {
    let forbidden = r#"{"kind":"Status","code":403,"reason":"Forbidden","message":"pods is forbidden"}"#;
    let (api, mut seen) = serve(vec![(403, forbidden)]).await;
    let kubernetes = client(&api, "waiting-pods-no-list");
    let error =
      kubernetes.start_waiting_pods(&target()).await.unwrap_err();
    assert!(is_forbidden(&error));
    let error = format!("{error:#}");
    assert!(
      error.contains("list of the pods that wait in apps")
        && error.contains("403 Forbidden"),
      "{error}"
    );
    received(&mut seen).await;
    // A different error is not about the Role.
    let (api, _seen) = serve(vec![(500, "{}")]).await;
    let error = client(&api, "waiting-pods-error")
      .start_waiting_pods(&target())
      .await
      .unwrap_err();
    assert!(!is_forbidden(&error));

    let both = || {
      let mut spec = volume("app-config");
      spec["containers"][0]["envFrom"] =
        json!([{ "configMapRef": { "name": "app-config" } }]);
      spec
    };
    let only_environment = || {
      let mut spec = env_from("x");
      spec["containers"][0]["envFrom"] =
        json!([{ "configMapRef": { "name": "app-config" } }]);
      spec
    };
    let pods = list_of(
      "PodList",
      vec![
        pod("volume-1", volume("app-config"), LONG_AGO),
        pod("volume-2", both(), LONG_AGO),
        pod("volume-3", volume("app-config"), LONG_AGO),
        pod("environment", only_environment(), LONG_AGO),
      ],
    );
    let waits = list_of(
      "EventList",
      vec![could_not_mount("configmap", "app-config")],
    );
    let (api, mut seen) = serve(vec![
      (200, pods),
      // No events of the first two pods: the second one uses the
      // object in its environment too, and gets a change.
      (403, forbidden),
      (403, forbidden),
      (200, "{}"),
      // The third pod waits, and Periphery cannot delete it.
      (200, waits),
      (403, forbidden),
      // Periphery cannot change the last pod.
      (403, forbidden),
    ])
    .await;
    let kubernetes = client(&api, "waiting-pods-no-verbs");
    let started =
      kubernetes.start_waiting_pods(&configmap()).await.unwrap();
    assert_eq!(
      started,
      Started {
        changed: vec![String::from("volume-2")],
        deleted: Vec::new(),
        rejected: vec![
          "the list of the events of a pod",
          "the delete of a pod",
          "the change of a pod",
        ],
      }
    );
    let methods =
      ["GET", "GET", "GET", "PATCH", "GET", "DELETE", "PATCH"];
    for method in methods {
      assert_eq!(received(&mut seen).await.method, method);
    }
  }
}
