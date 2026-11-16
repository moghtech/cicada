//! The k3s cluster of a test, and what the tests take from it: the
//! API on 127.0.0.1 at a port docker picks (the kubeconfig copied
//! out and pointed at it), the token
//! issuer and key set (`kubectl get --raw`), service account tokens
//! for Core's audience, the cluster CA for a Periphery on the host,
//! and a locally built Periphery image imported for the in-cluster
//! tests. Removed with its container when dropped.

#![allow(dead_code)]

use std::{
  collections::BTreeMap,
  path::{Path, PathBuf},
  sync::{Mutex, MutexGuard},
  time::Duration,
};

use cicada_e2e::{
  core::Core, docker::Container, lock::HostLock, process, wait,
};
use mogh_error::anyhow::{self, Context as _};
use serde_json::{Value, json};

/// The namespace the tests' objects live in.
pub const NAMESPACE: &str = "cicada-e2e";
const IMAGE: &str = "rancher/k3s:v1.31.6-k3s1";
const CONTAINER: &str = "cicada-e2e-k3s";

/// One cluster at a time: the tests share the container's name. The
/// mutex makes this process's tests wait for each other; the
/// [HostLock] refuses a cluster while another run on the host (another
/// checkout's) has its own up under the name.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

pub struct Cluster {
  pub container: Container,
  pub kubeconfig: PathBuf,
  pub scratch: PathBuf,
  /// The API as the host reaches it, `https://127.0.0.1:<port>` on
  /// the port docker picked.
  pub api: String,
  _one_at_a_time: MutexGuard<'static, ()>,
  /// Declared after `container`, so it is released once the
  /// container is gone.
  _host_lock: HostLock,
}

impl Cluster {
  /// Brings a cluster up (a leftover of the name is removed first)
  /// and waits for its API.
  pub fn up(scratch: &Path) -> anyhow::Result<Cluster> {
    let one_at_a_time = ONE_AT_A_TIME
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    let host_lock = HostLock::acquire("k3s")?;
    let container = Container::run(
      CONTAINER,
      IMAGE,
      &["--privileged", "-p", "127.0.0.1:0:6443"],
      &[
        "server",
        "--disable",
        "traefik,servicelb,metrics-server",
        "--tls-san",
        "127.0.0.1",
      ],
    )?;
    // A CSI driver needs the kubelet's directories on a shared mount,
    // which a container's root is not by default.
    container.exec(&["mount", "--make-rshared", "/"])?;
    let port =
      process::run_text("docker", &["port", CONTAINER, "6443/tcp"])?;
    let port = port
      .lines()
      .find_map(|line| {
        line
          .rsplit_once(':')
          .map(|(_, port)| port.trim().to_string())
      })
      .context("the port docker mapped for the API")?;
    let cluster = Cluster {
      container,
      kubeconfig: scratch.join("kubeconfig"),
      scratch: scratch.to_path_buf(),
      api: format!("https://127.0.0.1:{port}"),
      _one_at_a_time: one_at_a_time,
      _host_lock: host_lock,
    };
    wait::until(
      Duration::from_secs(120),
      Duration::from_secs(2),
      || {
        cluster
          .container
          .copy_out("/etc/rancher/k3s/k3s.yaml", &cluster.kubeconfig)
          .ok()?;
        let kubeconfig =
          std::fs::read_to_string(&cluster.kubeconfig).ok()?;
        std::fs::write(
          &cluster.kubeconfig,
          kubeconfig.replace("https://127.0.0.1:6443", &cluster.api),
        )
        .ok()?;
        cluster.kubectl(&["get", "--raw", "/openid/v1/jwks"]).ok()
      },
    )
    .context("k3s did not come up")?;
    Ok(cluster)
  }

  fn env(&self) -> Vec<(String, String)> {
    vec![(
      String::from("KUBECONFIG"),
      self.kubeconfig.display().to_string(),
    )]
  }

  fn run(
    &self,
    program: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
  ) -> anyhow::Result<String> {
    let env = self.env();
    let env = env
      .iter()
      .map(|(k, v)| (k.as_str(), v.as_str()))
      .collect::<Vec<_>>();
    let output = process::run_with(program, args, &env, stdin)?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
  }

  /// `kubectl` against the cluster, stdout as text.
  pub fn kubectl(&self, args: &[&str]) -> anyhow::Result<String> {
    self.run("kubectl", args, None)
  }

  /// `kubectl -n {namespace}`.
  pub fn kubectl_in(
    &self,
    namespace: &str,
    args: &[&str],
  ) -> anyhow::Result<String> {
    let mut all = vec!["-n", namespace];
    all.extend_from_slice(args);
    self.kubectl(&all)
  }

  /// `kubectl apply` of a manifest.
  pub fn apply(&self, manifest: &str) -> anyhow::Result<String> {
    self.run(
      "kubectl",
      &["apply", "-f", "-"],
      Some(manifest.as_bytes()),
    )
  }

  /// `helm` against the cluster.
  pub fn helm(&self, args: &[&str]) -> anyhow::Result<String> {
    self.run("helm", args, None)
  }

  /// The cluster's token issuer, as its tokens' `iss`.
  pub fn issuer(&self) -> anyhow::Result<String> {
    let discovery: Value =
      serde_json::from_str(&self.kubectl(&[
        "get",
        "--raw",
        "/.well-known/openid-configuration",
      ])?)?;
    discovery["issuer"]
      .as_str()
      .map(String::from)
      .context("no issuer in the discovery document")
  }

  /// The cluster's public key set, as json: a trusted issuer's
  /// `Static` keys.
  pub fn jwks(&self) -> anyhow::Result<String> {
    self.kubectl(&["get", "--raw", "/openid/v1/jwks"])
  }

  /// A token of the service account, as a projected volume would
  /// hold one, written to a file: for `audience` (Core's, when Core
  /// is to accept it), or for the cluster's own audiences (the API
  /// server's, when the token is to call the API).
  pub fn token(
    &self,
    namespace: &str,
    service_account: &str,
    audience: Option<&str>,
    duration: &str,
    to: &Path,
  ) -> anyhow::Result<String> {
    let mut args = vec![
      "create",
      "token",
      service_account,
      "--duration",
      duration,
    ];
    if let Some(audience) = audience {
      args.extend_from_slice(&["--audience", audience]);
    }
    let token = self.kubectl_in(namespace, &args)?;
    std::fs::write(to, format!("{token}\n"))?;
    Ok(token)
  }

  /// The cluster's CA, for a Periphery on the host reaching the API.
  pub fn ca_file(&self) -> anyhow::Result<PathBuf> {
    let to = self.scratch.join("ca.crt");
    self.container.copy_out(
      "/var/lib/rancher/k3s/server/tls/server-ca.crt",
      &to,
    )?;
    Ok(to)
  }

  /// The host as the cluster's pods reach it.
  pub fn host_address(&self) -> anyhow::Result<String> {
    self.container.host_address()
  }

  /// An object as json, None when it does not exist.
  pub fn get_json(
    &self,
    namespace: &str,
    kind: &str,
    name: &str,
  ) -> anyhow::Result<Option<Value>> {
    match self
      .kubectl_in(namespace, &["get", kind, name, "-o", "json"])
    {
      Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
      Err(e) if format!("{e:#}").contains("NotFound") => Ok(None),
      Err(e) => Err(e),
    }
  }

  /// A Secret's object and its data decoded.
  pub fn secret(
    &self,
    namespace: &str,
    name: &str,
  ) -> anyhow::Result<Option<(Value, BTreeMap<String, String>)>> {
    let Some(object) = self.get_json(namespace, "secret", name)?
    else {
      return Ok(None);
    };
    let decoded = self.kubectl_in(
      namespace,
      &[
        "get",
        "secret",
        name,
        "-o",
        "go-template={{range $k, $v := .data}}{{printf \"%s\\x1f%s\\x1e\" $k ($v | base64decode)}}{{end}}",
      ],
    )?;
    let data = decoded
      .split('\x1e')
      .filter(|entry| !entry.is_empty())
      .filter_map(|entry| entry.split_once('\x1f'))
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect();
    Ok(Some((object, data)))
  }

  /// A ConfigMap's object and its `data`.
  pub fn configmap(
    &self,
    namespace: &str,
    name: &str,
  ) -> anyhow::Result<Option<(Value, BTreeMap<String, String>)>> {
    let Some(object) = self.get_json(namespace, "configmap", name)?
    else {
      return Ok(None);
    };
    let data = object["data"]
      .as_object()
      .map(|map| {
        map
          .iter()
          .filter_map(|(k, v)| {
            v.as_str().map(|v| (k.clone(), v.to_string()))
          })
          .collect()
      })
      .unwrap_or_default();
    Ok(Some((object, data)))
  }

  /// The `kubectl rollout restart` stamp of a Deployment's pod
  /// template, empty when never restarted.
  pub fn restarted_at(
    &self,
    namespace: &str,
    deployment: &str,
  ) -> String {
    self
      .kubectl_in(
        namespace,
        &[
          "get",
          "deployment",
          deployment,
          "-o",
          "jsonpath={.spec.template.metadata.annotations.kubectl\\.kubernetes\\.io/restartedAt}",
        ],
      )
      .unwrap_or_default()
  }

  /// Builds the Periphery image from the freshly built binary and
  /// imports it into the cluster, answering its tag.
  pub fn import_periphery_image(&self) -> anyhow::Result<String> {
    let tag = "cicada-e2e/periphery:dev";
    let context = self.scratch.join("image");
    std::fs::create_dir_all(&context)?;
    std::fs::copy(
      cicada_e2e::binary("cperiphery"),
      context.join("cperiphery"),
    )?;
    std::fs::write(
      context.join("Dockerfile"),
      "FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*\nCOPY cperiphery /usr/local/bin/cperiphery\nENTRYPOINT [\"cperiphery\"]\n",
    )?;
    process::run(
      "docker",
      &["build", "-q", "-t", tag, &context.display().to_string()],
    )?;
    let image = process::run("docker", &["save", tag])?.stdout;
    self
      .container
      .exec_with_stdin(&["ctr", "images", "import", "-"], &image)?;
    Ok(tag.to_string())
  }

  /// The logs of the pods of a selector, in a namespace.
  pub fn pod_logs(&self, namespace: &str, selector: &str) -> String {
    self
      .kubectl_in(namespace, &["logs", "-l", selector, "--tail=-1"])
      .unwrap_or_default()
  }

  /// Waits for the Deployment to roll out.
  pub fn rollout_ok(
    &self,
    namespace: &str,
    deployment: &str,
    timeout: Duration,
  ) -> bool {
    self
      .kubectl_in(
        namespace,
        &[
          "rollout",
          "status",
          &format!("deployment/{deployment}"),
          &format!("--timeout={}s", timeout.as_secs()),
        ],
      )
      .is_ok()
  }
}

/// Stores the cluster as a trusted issuer of Core: its token issuer
/// and key set, `audience` accepted, with one rule `rule_name` for
/// the service account, whose user is in `groups`. The rule's id,
/// which an onboarding key binds to and a Vault login names as its
/// role.
pub fn trust_cluster(
  core: &Core,
  cluster: &Cluster,
  audience: &str,
  namespace: &str,
  service_account: &str,
  rule_name: &str,
  groups: &[&str],
) -> anyhow::Result<String> {
  let issuer = core.create_trusted_issuer(json!({
    "name": "k3s", "enabled": true,
    "issuer": cluster.issuer()?,
    "keys": { "source": "Static", "params": cluster.jwks()? },
    "audiences": [audience], "max_token_age_secs": 0,
    "rules": [{
      "id": "", "name": rule_name, "enabled": true,
      "claims": [{ "claim": "sub", "pattern": format!("system:serviceaccount:{namespace}:{service_account}") }],
      "groups": groups, "admin": false, "token_ttl_secs": 900,
    }],
  }))?;
  issuer["rules"][0]["id"]
    .as_str()
    .map(String::from)
    .context("the stored issuer's rule has no id")
}
