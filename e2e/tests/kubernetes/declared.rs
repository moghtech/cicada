//! The Secrets and ConfigMaps that workloads declare
//! (`kubernetes_discover`). A Deployment, a StatefulSet or a
//! DaemonSet gives the objects that it uses in its annotations, as
//! mount specs. Periphery makes each object with the workload as
//! its owner, and keeps it in sync. Kubernetes starts a pod only
//! after its objects are there: a pod does not start without its
//! configuration. With the annotation for a restart, Periphery
//! restarts the workload each time the contents of its objects
//! change.
//!
//! A CronJob and a Job give their objects in the same annotations.
//! The rule for them is optional in the Role of Periphery, and they
//! do not restart.

use std::{
  collections::{BTreeMap, BTreeSet},
  path::Path,
  process::{Child, Command, Stdio},
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cicada_e2e::{
  core::{Core, CoreOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

use crate::cluster::{Cluster, NAMESPACE, trust_cluster};

const SECS: Duration = Duration::from_secs(1);

/// A namespace that is not in `kubernetes_discover`.
const OTHER_NAMESPACE: &str = "cicada-e2e-other";

/// The service account of Periphery, as the API server names it.
const PERIPHERY_USER: &str =
  "system:serviceaccount:cicada-e2e:cicada-periphery";

/// The time in which a change of the access in Cicada must be in
/// the cluster. With an event of Cicada, it is there in one second.
const GRANT_DEADLINE: Duration = Duration::from_secs(30);

/// While the mount of an object did not start, Periphery tries it
/// again after this time, with no list of the workloads
/// (`RETRY_UNRESOLVED` in Periphery).
const RETRY_PERIOD: Duration = Duration::from_secs(15);

/// The time `hook_debounce_ms` of the pods of Periphery that come
/// after the first one. A restart waits for this time, and
/// Periphery can get the signal to stop in it.
const LONG_DEBOUNCE: Duration = Duration::from_secs(5);

/// The longest time that the test gives to a pod that waited for an
/// object. The kubelet tries a pod again after an interval that
/// increases with each try.
const KUBELET_DEADLINE: Duration = Duration::from_secs(240);

/// The number of times that the second test deletes a Job and makes
/// it again with one command.
const REPLACE_ROUNDS: usize = 5;

/// The rules of the Role of Periphery, for a Periphery that makes
/// the objects of the workloads. Each rule has an API group, its
/// resources, and the verbs.
///
/// The third rule and the fourth rule are for the pods that waited
/// for a new object. The last rule is for the CronJobs and the Jobs.
/// Periphery does all its other work without these three rules.
const RULES: [Rule; 5] = [
  (
    "",
    &["secrets", "configmaps"],
    &["get", "create", "patch", "delete"],
  ),
  (
    "apps",
    &["deployments", "statefulsets", "daemonsets"],
    &["list", "watch", "patch"],
  ),
  ("", &["pods"], &["list", "patch", "delete"]),
  ("", &["events"], &["list"]),
  ("batch", &["cronjobs", "jobs"], &["list", "watch"]),
];

/// One rule of a Role: an API group, its resources, and the verbs.
type Rule = (
  &'static str,
  &'static [&'static str],
  &'static [&'static str],
);

/// The time that the first pods wait with no Periphery. Periphery
/// deletes a pod that waits for a volume only if the pod was on its
/// node for 5 seconds or more (`VOLUME_WAIT` in Periphery).
const FIRST_WAIT: Duration = Duration::from_secs(12);

/// The two namespaces and the service account of Periphery. The
/// account has the Role in the namespace of the test. It has the
/// same Role in the other namespace: only the setting
/// `kubernetes_discover` keeps Periphery out of that namespace. The
/// ConfigMap `foreign` and the Secret `theirs` are not objects of
/// Periphery.
const SETUP: &str = r#"
apiVersion: v1
kind: Namespace
metadata: { name: cicada-e2e }
---
apiVersion: v1
kind: Namespace
metadata: { name: cicada-e2e-other }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: cicada-periphery, namespace: cicada-e2e }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: cicada-periphery, namespace: cicada-e2e }
rules:
{rules}---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: cicada-periphery, namespace: cicada-e2e }
subjects:
  - { kind: ServiceAccount, name: cicada-periphery, namespace: cicada-e2e }
roleRef: { kind: Role, name: cicada-periphery, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: cicada-periphery, namespace: cicada-e2e-other }
rules:
{rules}---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: cicada-periphery, namespace: cicada-e2e-other }
subjects:
  - { kind: ServiceAccount, name: cicada-periphery, namespace: cicada-e2e }
roleRef: { kind: Role, name: cicada-periphery, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: v1
kind: ConfigMap
metadata: { name: foreign, namespace: cicada-e2e }
data: { THEIRS: "x" }
---
apiVersion: v1
kind: Secret
metadata: { name: theirs, namespace: cicada-e2e }
stringData: { THEIRS: "x" }
"#;

/// The first workloads. Each of them declares its objects in its
/// annotations, and its pods use them.
///
/// * The Deployment `app` has a Secret with `envFrom` and a
///   ConfigMap as a volume, and the annotation for a restart.
/// * The StatefulSet `cache` has one key of its Secret in an init
///   container, and the annotation for a restart.
/// * The DaemonSet `agent` has its ConfigMap in a projected volume,
///   and the annotation for a restart.
/// * The Deployment `quiet` has a Secret with `envFrom`, and no
///   annotation for a restart.
const APPS: &str = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: "app/prod|secret=app"
    cicada.moghtech.com/filesystems: "app-config|configmap=app-config|path=conf|env=app/prod"
    cicada.moghtech.com/restart: "true|retries=5|timeout=20s"
spec:
  replicas: 1
  selector: { matchLabels: { app: app } }
  template:
    metadata: { labels: { app: app } }
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: app
          image: busybox:1.36
          command: ["sleep", "86400"]
          envFrom:
            - secretRef: { name: app }
          volumeMounts:
            - { name: config, mountPath: /etc/app, readOnly: true }
      volumes:
        - name: config
          configMap: { name: app-config }
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: cache
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: "app/prod|secret=cache"
    cicada.moghtech.com/restart: "true"
spec:
  serviceName: cache
  replicas: 1
  selector: { matchLabels: { app: cache } }
  template:
    metadata: { labels: { app: cache } }
    spec:
      terminationGracePeriodSeconds: 1
      initContainers:
        - name: init
          image: busybox:1.36
          command: ["true"]
          env:
            - name: DB_PASSWORD
              valueFrom: { secretKeyRef: { name: cache, key: DB_PASSWORD } }
      containers:
        - { name: cache, image: rancher/mirrored-pause:3.6 }
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: agent
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/filesystems: "app-config|env=app/prod|path=conf|configmap=agent-config"
    cicada.moghtech.com/restart: "true"
spec:
  selector: { matchLabels: { app: agent } }
  template:
    metadata: { labels: { app: agent } }
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: agent
          image: rancher/mirrored-pause:3.6
          volumeMounts:
            - { name: config, mountPath: /etc/agent, readOnly: true }
      volumes:
        - name: config
          projected:
            sources:
              - configMap: { name: agent-config }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: quiet
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: "app/prod|secret=quiet"
spec:
  replicas: 1
  selector: { matchLabels: { app: quiet } }
  template:
    metadata: { labels: { app: quiet } }
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: quiet
          image: busybox:1.36
          command: ["sleep", "86400"]
          envFrom:
            - secretRef: { name: quiet }
"#;

/// The Deployment of Periphery. The pod has a token for the
/// audience of Cicada, and Periphery uses the API of the cluster
/// with the service account of the pod. The setting
/// `CICADA_KUBERNETES_DISCOVER` gives the namespace of the test.
/// There is no `CICADA_ENVIRONMENTS`, no `CICADA_FILESYSTEMS` and no
/// `CICADA_HOOKS`. The readiness probe reads the ready marker. The
/// log level `debug` gives the line of a sync that Cicada rejects
/// again.
const PERIPHERY: &str = r#"
apiVersion: apps/v1
kind: Deployment
metadata: { name: periphery, namespace: cicada-e2e }
spec:
  replicas: 1
  selector: { matchLabels: { app: periphery } }
  template:
    metadata: { labels: { app: periphery } }
    spec:
      serviceAccountName: cicada-periphery
      containers:
        - name: cperiphery
          image: {image}
          imagePullPolicy: Never
          env:
            - { name: CICADA_ADDRESS, value: "{core}" }
            - { name: CICADA_ONBOARDING_TOKEN, value: "file:/var/run/secrets/cicada/token" }
            - { name: CICADA_DEVICE_NAME, valueFrom: { fieldRef: { fieldPath: metadata.name } } }
            - { name: CICADA_PRIVATE_KEY, value: "file:/tmp/cperiphery.key" }
            - { name: CICADA_READY_MARKER, value: "/tmp/ready" }
            - { name: CICADA_REFUSED_MARKER, value: "/tmp/refused" }
            - { name: CICADA_KUBERNETES_DISCOVER, value: "cicada-e2e" }
            - { name: CICADA_LOGGING_LEVEL, value: "debug" }
            - { name: CICADA_LOGGING_ANSI, value: "false" }
          readinessProbe:
            exec: { command: ["test", "-f", "/tmp/ready"] }
            periodSeconds: 1
          volumeMounts:
            - { name: cicada-token, mountPath: /var/run/secrets/cicada, readOnly: true }
      volumes:
        - name: cicada-token
          projected:
            sources:
              - serviceAccountToken: { path: token, audience: "{core}", expirationSeconds: 600 }
"#;

/// A Deployment that comes while Periphery operates. Its manifest
/// has no Secret and no ConfigMap: the annotations give them, and
/// the pod uses them.
const WEB: &str = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: "{environments}"
    cicada.moghtech.com/filesystems: "app-config|configmap=web-config|path=conf|env=app/prod"
    cicada.moghtech.com/restart: "true"
spec:
  replicas: 1
  selector: { matchLabels: { app: web } }
  template:
    metadata: { labels: { app: web } }
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: web
          image: busybox:1.36
          command: ["sleep", "86400"]
          envFrom:
            - secretRef: { name: web }
          volumeMounts:
            - { name: config, mountPath: /etc/app, readOnly: true }
      volumes:
        - name: config
          configMap: { name: web-config }
"#;

/// A Deployment that declares the Secret of the Deployment `app`
/// with the same spec, written differently. It has no annotation
/// for a restart.
const TWIN: &str = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: twin
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: " app/prod | secret = app "
spec:
  replicas: 1
  selector: { matchLabels: { app: twin } }
  template:
    metadata: { labels: { app: twin } }
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: twin
          image: busybox:1.36
          command: ["sleep", "86400"]
          envFrom:
            - secretRef: { name: app }
"#;

/// A Deployment with an environment and a filesystem that the
/// device cannot read at the start, and the annotation for a
/// restart.
const LATE: &str = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: late
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: "private|secret=late"
    cicada.moghtech.com/filesystems: "late-config|configmap=late-config"
    cicada.moghtech.com/restart: "true"
spec:
  replicas: 1
  selector: { matchLabels: { app: late } }
  template:
    metadata: { labels: { app: late } }
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: late
          image: busybox:1.36
          command: ["sleep", "86400"]
          envFrom:
            - secretRef: { name: late }
          volumeMounts:
            - { name: config, mountPath: /etc/late, readOnly: true }
      volumes:
        - name: config
          configMap: { name: late-config }
"#;

/// A CronJob that declares a Secret and a ConfigMap. The pod of a
/// Job of it shows the secret of its environment and the file of its
/// volume, and then it completes. The CronJob is suspended: its
/// schedule gives no Job, and the test makes the Jobs. The
/// annotation for a restart has no effect on a CronJob.
const CRONJOB: &str = r#"
apiVersion: batch/v1
kind: CronJob
metadata:
  name: report
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: "app/prod|secret=report"
    cicada.moghtech.com/filesystems: "app-config|configmap=report-config|path=conf|env=app/prod"
    cicada.moghtech.com/restart: "true"
spec:
  schedule: "0 0 1 1 *"
  suspend: true
  jobTemplate:
    spec:
      backoffLimit: 0
      template:
        metadata: { labels: { app: report } }
        spec:
          restartPolicy: Never
          terminationGracePeriodSeconds: 1
          containers:
            - name: report
              image: busybox:1.36
              command:
                - sh
                - -c
                - |
                  echo "${DB_PASSWORD-unset}"; cat /etc/app/config.yaml 2>/dev/null || echo absent
              envFrom:
                - secretRef: { name: report }
              volumeMounts:
                - { name: config, mountPath: /etc/app, readOnly: true }
          volumes:
            - name: config
              configMap: { name: report-config }
"#;

/// A Job that declares a Secret and a ConfigMap of its own. Its pod
/// shows the secret of its environment and the file of its volume,
/// and then it completes.
const JOB: &str = r#"
apiVersion: batch/v1
kind: Job
metadata:
  name: migrate
  namespace: cicada-e2e
  annotations:
    cicada.moghtech.com/environments: "app/prod|secret=migrate"
    cicada.moghtech.com/filesystems: "app-config|configmap=migrate-config|path=conf|env=app/prod"
spec:
  backoffLimit: 0
  template:
    metadata: { labels: { app: migrate } }
    spec:
      restartPolicy: Never
      terminationGracePeriodSeconds: 1
      containers:
        - name: migrate
          image: busybox:1.36
          command:
            - sh
            - -c
            - |
              echo "${DB_PASSWORD-unset}"; cat /etc/app/config.yaml 2>/dev/null || echo absent
          envFrom:
            - secretRef: { name: migrate }
          volumeMounts:
            - { name: config, mountPath: /etc/app, readOnly: true }
      volumes:
        - name: config
          configMap: { name: migrate-config }
"#;

/// Shows, in a pod of the Deployment `app` or `web`, the secret of
/// its environment and the file of its volume.
const VIEW: &str = "echo \"${DB_PASSWORD-unset}\"; cat /etc/app/config.yaml 2>/dev/null || echo absent";

/// Shows, in a pod of the Deployment `late`, the secret of its
/// environment and the file of its volume.
const LATE_VIEW: &str = "echo \"${TOKEN-unset}\"; cat /etc/late/late.txt 2>/dev/null || echo absent";

/// The Role of Periphery in the namespace of the test, with `rules`.
fn role(rules: &[Rule]) -> String {
  format!(
    "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {{ name: cicada-periphery, namespace: cicada-e2e }}\nrules:\n{}",
    rules_yaml(rules)
  )
}

/// Tells if the API server lets the service account of Periphery
/// list the pods of the namespace of the test.
fn can_list_pods(cluster: &Cluster) -> bool {
  can_list(cluster, "pods")
}

/// Tells if the API server lets the service account of Periphery
/// list a resource (`cronjobs`) in the namespace of the test.
fn can_list(cluster: &Cluster, resource: &str) -> bool {
  cluster
    .kubectl_in(
      NAMESPACE,
      &["auth", "can-i", "list", resource, "--as", PERIPHERY_USER],
    )
    .is_ok_and(|answer| answer.trim() == "yes")
}

/// One pod of the namespace of the test.
#[derive(Debug, Clone, Default, PartialEq)]
struct Pod {
  name: String,
  /// The id that the cluster gave to the pod.
  uid: String,
  /// The time at which Periphery changed the pod: the annotation
  /// `cicada.moghtech.com/objects-ready`.
  changed: Option<String>,
  /// The pod has the phase `Running`.
  operates: bool,
}

/// The pods with the label `app=<app>` that Kubernetes does not
/// delete at this time.
fn pods_of(cluster: &Cluster, app: &str) -> Vec<Pod> {
  let text =
    |value: &Value| value.as_str().unwrap_or_default().to_string();
  cluster
    .kubectl_in(
      NAMESPACE,
      &["get", "pods", "-l", &format!("app={app}"), "-o", "json"],
    )
    .ok()
    .and_then(|list| serde_json::from_str::<Value>(&list).ok())
    .unwrap_or_default()["items"]
    .as_array()
    .into_iter()
    .flatten()
    .filter(|pod| pod["metadata"]["deletionTimestamp"].is_null())
    .map(|pod| {
      Pod {
      name: text(&pod["metadata"]["name"]),
      uid: text(&pod["metadata"]["uid"]),
      changed: pod["metadata"]["annotations"]
        ["cicada.moghtech.com/objects-ready"]
        .as_str()
        .map(String::from),
      operates: pod["status"]["phase"] == "Running",
    }
    })
    .collect()
}

/// The pod of [pods_of], if the list has only one pod.
fn pod_of(cluster: &Cluster, app: &str) -> Option<Pod> {
  let mut pods = pods_of(cluster, app);
  (pods.len() == 1).then(|| pods.remove(0))
}

/// The line of the log of Periphery for a pod that it changed.
fn changed_line(pod: &Pod, object: &str) -> String {
  format!(
    "[K8S] Changed the pod cicada-e2e/{}: it did not start and uses the new {object}, and the kubelet tries it again",
    pod.name
  )
}

/// The line of the log of Periphery for a pod that it deleted.
fn deleted_line(pod: &Pod, object: &str) -> String {
  format!(
    "[K8S] Deleted the pod cicada-e2e/{}: it waited for the volume of the new {object}, and its controller makes it again",
    pod.name
  )
}

/// The rules as the YAML of a Role.
fn rules_yaml(rules: &[Rule]) -> String {
  rules
    .iter()
    .map(|(group, resources, verbs)| {
      format!(
        "  - apiGroups: [{group:?}]\n    resources: {resources:?}\n    verbs: {verbs:?}\n"
      )
    })
    .collect()
}

/// The manifest of a Deployment with `annotations`. Its pod uses no
/// object.
fn plain(
  namespace: &str,
  name: &str,
  annotations: &[(&str, &str)],
) -> String {
  let annotations = annotations
    .iter()
    .map(|(key, value)| {
      format!("    cicada.moghtech.com/{key}: {value:?}\n")
    })
    .collect::<String>();
  format!(
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n  namespace: {namespace}\n  annotations:\n{annotations}spec:\n  replicas: 1\n  selector: {{ matchLabels: {{ app: {name} }} }}\n  template:\n    metadata: {{ labels: {{ app: {name} }} }}\n    spec:\n      terminationGracePeriodSeconds: 1\n      containers:\n        - {{ name: {name}, image: \"rancher/mirrored-pause:3.6\" }}\n"
  )
}

/// Tells if an object (`secret/app`) is in the namespace of the
/// test.
fn exists(cluster: &Cluster, object: &str) -> bool {
  cluster
    .kubectl_in(NAMESPACE, &["get", object, "-o", "name"])
    .is_ok()
}

/// One event of the namespace of the test: the name of the object
/// that it is about, its reason, and its message.
struct Event {
  name: String,
  reason: String,
  message: String,
}

impl std::fmt::Display for Event {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{} | {} | {}", self.name, self.reason, self.message)
  }
}

/// Reads the events of the namespace of the test.
fn events(cluster: &Cluster) -> Vec<Event> {
  let text =
    |value: &Value| value.as_str().unwrap_or_default().to_string();
  cluster
    .kubectl_in(NAMESPACE, &["get", "events", "-o", "json"])
    .ok()
    .and_then(|list| serde_json::from_str::<Value>(&list).ok())
    .unwrap_or_default()["items"]
    .as_array()
    .into_iter()
    .flatten()
    .map(|event| Event {
      name: text(&event["involvedObject"]["name"]),
      reason: text(&event["reason"]),
      message: text(&event["message"]),
    })
    .collect()
}

/// Tells if the kubelet used an object for the pod `pod` before the
/// object was there: `no`, or `yes` with the events of the kubelet.
fn kubelet_trouble(cluster: &Cluster, pod: &str) -> String {
  let trouble = events(cluster)
    .iter()
    .filter(|event| {
      event.name == pod
        && (event.reason == "FailedMount" || event.reason == "Failed")
    })
    .map(|event| format!("{}: {}", event.reason, event.message))
    .collect::<Vec<_>>();
  if trouble.is_empty() {
    String::from("no")
  } else {
    format!("yes ({})", trouble.join(" | "))
  }
}

/// A workload (`deployment/app`) as an owner of an object: its
/// type, its name, and the id that the cluster gave to it.
fn owner(
  cluster: &Cluster,
  workload: &str,
) -> (String, String, String) {
  let text = cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        workload,
        "-o",
        "jsonpath={.kind} {.metadata.name} {.metadata.uid}",
      ],
    )
    .unwrap_or_default();
  let mut parts = text.split(' ').map(String::from);
  (
    parts.next().unwrap_or_default(),
    parts.next().unwrap_or_default(),
    parts.next().unwrap_or_default(),
  )
}

/// The owners of an object (`secret/app`), each as [owner] gives a
/// workload. The result is `None` if the object is not there, or if
/// an entry is not as Periphery writes it. Periphery writes an entry
/// with the API of the type, the type, the name and the id, and with
/// no other field. The API is `batch/v1` for a CronJob and a Job, and
/// `apps/v1` for the other types.
fn owners(
  cluster: &Cluster,
  object: &str,
) -> Option<BTreeSet<(String, String, String)>> {
  let text =
    |value: &Value| value.as_str().unwrap_or_default().to_string();
  let object: Value = serde_json::from_str(
    &cluster
      .kubectl_in(NAMESPACE, &["get", object, "-o", "json"])
      .ok()?,
  )
  .ok()?;
  object["metadata"]["ownerReferences"]
    .as_array()
    .into_iter()
    .flatten()
    .map(|reference| {
      let api = match reference["kind"].as_str()? {
        "CronJob" | "Job" => "batch/v1",
        _ => "apps/v1",
      };
      (reference.as_object()?.len() == 4
        && reference["apiVersion"] == api)
        .then(|| {
          (
            text(&reference["kind"]),
            text(&reference["name"]),
            text(&reference["uid"]),
          )
        })
    })
    .collect()
}

/// The number of ReplicaSets of the Deployment with the label
/// `app=<app>`: one for a Deployment that did not restart.
fn replica_sets(cluster: &Cluster, app: &str) -> usize {
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        "replicasets",
        "-l",
        &format!("app={app}"),
        "-o",
        "name",
      ],
    )
    .map(|names| {
      names.lines().filter(|name| !name.trim().is_empty()).count()
    })
    .unwrap_or_default()
}

/// Tells if Cicada has a mount for each of `objects`
/// (`<namespace>/<name>`) in the declaration of the device.
fn declared_to_cicada(
  core: &Core,
  device: &str,
  objects: &[&str],
) -> bool {
  core.device_named(device).is_some_and(|device| {
    device["mounts"].as_array().is_some_and(|mounts| {
      objects.iter().all(|object| {
        mounts.iter().any(|mount| mount["mountpoint"] == *object)
      })
    })
  })
}

/// The ids that the test changes or gives access to subsequently.
struct Fixtures {
  /// The environment `app/prod`.
  prod: Value,
  /// The secret `DB_PASSWORD` of the environment `app/prod`.
  db_password: String,
  /// The secret `API_KEY` of the environment `app/prod`.
  api_key: String,
  /// The secret `STAGING_ONLY` of the environment `app/staging`.
  staging_only: String,
  /// The environment `private`. No policy gives it at the start.
  private: Value,
  /// The filesystem `late-config`. No policy gives it at the start.
  late_config: Value,
}

/// Makes the data of the test in Cicada.
///
/// * The environment `app` has `SHARED`. The environments
///   `app/prod` and `app/staging` are in it, and each has its
///   secrets.
/// * The filesystem `app-config` has one file at its root, and the
///   folder `conf` with a template and a plain file.
/// * The policy `k8s` gives the two child environments and that
///   filesystem to the group `k8s`.
/// * The environment `private` and the filesystem `late-config` are
///   in no policy.
fn fixtures(core: &Core) -> Fixtures {
  let environment = |name: &str, parent: Option<&Value>| {
    let mut params = json!({ "name": name, "encryption_key": null });
    if let Some(parent) = parent {
      params["parent"] = parent.clone();
    }
    core.write_raw("CreateEnvironment", params).unwrap()["id"].clone()
  };
  let secret = |name: &str, environment: &Value, data: &str| {
    core
      .write_raw(
        "CreateSecret",
        json!({ "name": name, "environment": environment, "data": data }),
      )
      .unwrap()["id"]
      .as_str()
      .unwrap()
      .to_string()
  };
  let filesystem = |name: &str| {
    core
      .write_raw(
        "CreateFilesystem",
        json!({ "name": name, "checkpointing": null, "interpolation": null, "encryption_key": null,
                "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
      )
      .unwrap()["id"]
      .clone()
  };
  let node = |filesystem: &Value,
              parent: u64,
              name: &str,
              kind: &str,
              data: Option<&str>| {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": filesystem, "parent": parent, "name": name, "perm": null, "kind": kind,
                "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap()
  };
  let app = environment("app", None);
  let prod = environment("prod", Some(&app));
  let staging = environment("staging", Some(&app));
  let private = environment("private", None);
  secret("SHARED", &app, "parent");
  let db_password = secret("DB_PASSWORD", &prod, "pw1");
  let api_key = secret("API_KEY", &prod, "k1");
  secret("DB_PASSWORD", &staging, "stg1");
  let staging_only = secret("STAGING_ONLY", &staging, "s1");
  secret("TOKEN", &private, "t1");
  let app_config = filesystem("app-config");
  node(&app_config, 1, "root.txt", "File", Some("not in conf\n"));
  let conf = node(&app_config, 1, "conf", "Folder", None)["inode"]
    .as_u64()
    .unwrap();
  node(
    &app_config,
    conf,
    "config.yaml",
    "File",
    Some("db: postgres://app:[[DB_PASSWORD]]@db/app\n"),
  );
  node(&app_config, conf, "plain.txt", "File", Some("plain\n"));
  let late_config = filesystem("late-config");
  node(&late_config, 1, "late.txt", "File", Some("late\n"));
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "k8s", "enabled": true, "groups": ["k8s"], "filesystems": [app_config], "roles": ["reader"],
              "environments": [prod, staging] }),
    )
    .unwrap();
  Fixtures {
    prod,
    db_password,
    api_key,
    staging_only,
    private,
    late_config,
  }
}

fn update_secret(core: &Core, id: &str, data: &str) {
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": id, "data": data, "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
}

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
  pairs
    .iter()
    .map(|(key, value)| (key.to_string(), value.to_string()))
    .collect()
}

/// The keys of a Secret of the namespace of the test. The result is
/// `None` if the Secret is not there.
fn secret_data(
  cluster: &Cluster,
  name: &str,
) -> Option<BTreeMap<String, String>> {
  cluster
    .secret(NAMESPACE, name)
    .ok()
    .flatten()
    .map(|(_, data)| data)
}

/// The keys of a ConfigMap of the namespace of the test. The result
/// is `None` if the ConfigMap is not there.
fn configmap_data(
  cluster: &Cluster,
  name: &str,
) -> Option<BTreeMap<String, String>> {
  cluster
    .configmap(NAMESPACE, name)
    .ok()
    .flatten()
    .map(|(_, data)| data)
}

/// One key of a Secret, with one request: empty if the key or the
/// Secret is not there.
fn secret_value(cluster: &Cluster, name: &str, key: &str) -> String {
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        "secret",
        name,
        "-o",
        &format!(
          "go-template={{{{with .data}}}}{{{{with index . {key:?}}}}}{{{{. | base64decode}}}}{{{{end}}}}{{{{end}}}}"
        ),
      ],
    )
    .unwrap_or_default()
}

/// The resource version of an object (`secret/app`): it changes
/// with each write to the object.
fn resource_version(cluster: &Cluster, object: &str) -> String {
  cluster
    .kubectl_in(
      NAMESPACE,
      &["get", object, "-o", "jsonpath={.metadata.resourceVersion}"],
    )
    .unwrap_or_default()
}

/// The annotation that `kubectl rollout restart` writes in the pod
/// template of a workload (`deployment/app`): empty before the
/// first restart.
fn restarted_at(cluster: &Cluster, workload: &str) -> String {
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        workload,
        "-o",
        "jsonpath={.spec.template.metadata.annotations.kubectl\\.kubernetes\\.io/restartedAt}",
      ],
    )
    .unwrap_or_default()
}

/// The number of versions of the pod template of a workload
/// (`deployment/app`): 1 for a new workload, and one more for each
/// restart. For a Deployment, this is its revision: the generation
/// of a Deployment also increases with each change of its
/// annotations.
fn rollouts(cluster: &Cluster, workload: &str) -> u64 {
  let field = if workload.starts_with("deployment/") {
    "jsonpath={.metadata.annotations.deployment\\.kubernetes\\.io/revision}"
  } else {
    "jsonpath={.metadata.generation}"
  };
  cluster
    .kubectl_in(NAMESPACE, &["get", workload, "-o", field])
    .ok()
    .and_then(|rollouts| rollouts.parse().ok())
    .unwrap_or_default()
}

/// Waits for the end of the rollout of a workload
/// (`deployment/app`).
fn rolled_out(
  cluster: &Cluster,
  workload: &str,
  timeout: Duration,
) -> bool {
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "rollout",
        "status",
        workload,
        &format!("--timeout={}s", timeout.as_secs()),
      ],
    )
    .is_ok()
}

/// The newest pod with the label `app=<app>` that operates and is
/// not in its shutdown: its name, and the number of restarts of its
/// container.
fn running_pod(
  cluster: &Cluster,
  app: &str,
) -> Option<(String, u64)> {
  let pods: Value = serde_json::from_str(
    &cluster
      .kubectl_in(
        NAMESPACE,
        &["get", "pods", "-l", &format!("app={app}"), "-o", "json"],
      )
      .ok()?,
  )
  .ok()?;
  pods["items"]
    .as_array()?
    .iter()
    .filter(|pod| {
      pod["metadata"]["deletionTimestamp"].is_null()
        && pod["status"]["phase"] == "Running"
    })
    .max_by_key(|pod| {
      pod["metadata"]["creationTimestamp"]
        .as_str()
        .unwrap_or_default()
        .to_string()
    })
    .map(|pod| {
      (
        pod["metadata"]["name"]
          .as_str()
          .unwrap_or_default()
          .to_string(),
        pod["status"]["containerStatuses"][0]["restartCount"]
          .as_u64()
          .unwrap_or_default(),
      )
    })
}

/// The time when the pod of [running_pod] became ready, as the
/// seconds from `since` to that time. The cluster gives this time
/// in full seconds.
fn became_ready(
  cluster: &Cluster,
  app: &str,
  since: f64,
) -> Option<f64> {
  let pods: Value = serde_json::from_str(
    &cluster
      .kubectl_in(
        NAMESPACE,
        &["get", "pods", "-l", &format!("app={app}"), "-o", "json"],
      )
      .ok()?,
  )
  .ok()?;
  pods["items"]
    .as_array()?
    .iter()
    .filter(|pod| {
      pod["metadata"]["deletionTimestamp"].is_null()
        && pod["status"]["phase"] == "Running"
    })
    .filter_map(|pod| {
      pod["status"]["conditions"].as_array()?.iter().find(
        |condition| {
          condition["type"] == "Ready"
            && condition["status"] == "True"
        },
      )?["lastTransitionTime"]
        .as_str()
        .and_then(unix_seconds)
    })
    .reduce(f64::max)
    .map(|at| at - since)
}

/// Starts a shell script in the pod of [running_pod]. The result
/// is the output of the script, or the error.
fn in_pod(cluster: &Cluster, app: &str, script: &str) -> String {
  let Some((pod, _)) = running_pod(cluster, app) else {
    return format!("no pod of {app} operates");
  };
  cluster
    .kubectl_in(NAMESPACE, &["exec", &pod, "--", "sh", "-c", script])
    .unwrap_or_else(|e| format!("{e:#}"))
}

/// Starts to write the log of a pod to a file. The write continues
/// until the pod stops. The file then has the lines of the
/// shutdown, and the cluster does not keep these lines.
fn follow_log(
  cluster: &Cluster,
  pod: &str,
  to: &Path,
) -> Option<Child> {
  let file = std::fs::File::create(to).ok()?;
  Command::new("kubectl")
    .env("KUBECONFIG", &cluster.kubeconfig)
    .args(["-n", NAMESPACE, "logs", "-f", "--tail=-1", pod])
    .stdin(Stdio::null())
    .stdout(file)
    .stderr(Stdio::null())
    .spawn()
    .ok()
}

/// Reads the file of [follow_log] after its pod stopped.
fn copied_log(copy: Option<Child>, from: &Path) -> String {
  if let Some(mut copy) = copy {
    // kubectl stops when the log of the pod stops.
    let stopped = wait::until(10 * SECS, SECS / 10, || {
      copy.try_wait().ok().flatten()
    });
    if stopped.is_none() {
      let _ = copy.kill();
      let _ = copy.wait();
    }
  }
  std::fs::read_to_string(from).unwrap_or_default()
}

/// The last `lines` lines of a log.
fn tail(log: &str, lines: usize) -> String {
  let all = log.lines().collect::<Vec<_>>();
  all[all.len().saturating_sub(lines)..].join("\n")
}

/// The time of the system clock, in seconds since 1970.
fn now() -> f64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs_f64()
}

/// Reads a time in UTC as a line of the log of Periphery starts
/// with it (`2026-11-27T09:08:08.613473Z`): the seconds since 1970.
fn unix_seconds(timestamp: &str) -> Option<f64> {
  let (date, time) = timestamp.strip_suffix('Z')?.split_once('T')?;
  let mut date = date.splitn(3, '-').map(str::parse::<i64>);
  let (year, month, day) =
    (date.next()?.ok()?, date.next()?.ok()?, date.next()?.ok()?);
  let mut time = time.splitn(3, ':').map(str::parse::<f64>);
  let (hour, minute, second) =
    (time.next()?.ok()?, time.next()?.ok()?, time.next()?.ok()?);
  // The days from 1970-01-01 to a date of the Gregorian calendar,
  // with the years counted from March.
  let year = if month <= 2 { year - 1 } else { year };
  let era = year.div_euclid(400);
  let year_of_era = year.rem_euclid(400);
  let month_from_march =
    if month > 2 { month - 3 } else { month + 9 };
  let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
  let day_of_era = year_of_era * 365 + year_of_era / 4
    - year_of_era / 100
    + day_of_year;
  let days = era * 146_097 + day_of_era - 719_468;
  Some(
    days as f64 * 86_400.0 + hour * 3_600.0 + minute * 60.0 + second,
  )
}

/// The time of the first line of `log` with `needle` that is not
/// before `since`, as the seconds from `since` to that line.
fn logged_after(log: &str, since: f64, needle: &str) -> Option<f64> {
  log
    .lines()
    .filter(|line| line.contains(needle))
    .filter_map(|line| unix_seconds(line.split_whitespace().next()?))
    .find(|at| *at >= since)
    .map(|at| at - since)
}

/// Writes a number of seconds, or `?` if there is no number.
fn secs(seconds: Option<f64>) -> String {
  seconds
    .map(|seconds| format!("{seconds:.2}s"))
    .unwrap_or_else(|| String::from("?"))
}

/// One request of the service account of Periphery, as the audit
/// log of the API server has it.
struct Request {
  verb: String,
  group: String,
  resource: String,
  namespace: String,
  name: String,
  /// The status of the response.
  code: u64,
}

impl std::fmt::Display for Request {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "{} {}/{} {}/{} -> {}",
      self.verb,
      self.group,
      self.resource,
      self.namespace,
      self.name,
      self.code
    )
  }
}

/// Reads the requests of the service account of Periphery from the
/// audit log.
fn audited_requests(
  cluster: &Cluster,
) -> mogh_error::anyhow::Result<Vec<Request>> {
  let text =
    |value: &Value| value.as_str().unwrap_or_default().to_string();
  Ok(
    cluster
      .audit()?
      .iter()
      .filter(|event| event["user"]["username"] == PERIPHERY_USER)
      .map(|event| {
        let object = &event["objectRef"];
        Request {
          verb: text(&event["verb"]),
          group: text(&object["apiGroup"]),
          resource: text(&object["resource"]),
          namespace: text(&object["namespace"]),
          name: text(&object["name"]),
          code: event["responseStatus"]["code"]
            .as_u64()
            .unwrap_or_default(),
        }
      })
      .collect(),
  )
}

/// A Periphery in the cluster with `kubernetes_discover` and no
/// mount in its configuration. The test makes sure of these things:
///
/// * The pods of a workload wait while its objects are not there.
///   Periphery makes the objects, and the pods start with their
///   configuration, with no restart.
/// * Periphery starts the pods that waited. It changes a pod that
///   uses a new object in its environment, and deletes a pod that
///   waited for a new object in a volume. Without the rule for the
///   pods in its Role, it tells one time that it cannot do this.
/// * A change in Cicada changes the objects, and restarts each
///   workload that has the annotation for a restart one time.
/// * Workloads that declare one object with the same spec are the
///   owners of it. Kubernetes deletes an object with its workload.
///   Periphery makes the object again for a new workload with the
///   same name.
/// * A spec that is not correct, an object that Periphery did not
///   make, and a workload in a different namespace give no write.
///   After the object that Periphery did not make is deleted,
///   Periphery makes the object of the spec.
/// * A new spec, a new name, and no annotation change the mounts.
///   An object that no workload declares any more goes: Periphery
///   deletes it, and its workload stays.
/// * An object with a source that the device cannot read is not
///   there. Periphery makes it after Cicada gives access, and
///   deletes it when Cicada stops the access.
/// * A new pod of Periphery writes and restarts nothing, if nothing
///   changed in Cicada. If something changed, it writes the change
///   and restarts the workloads. A Periphery that stops does the
///   restarts that wait.
/// * The Role is sufficient, and Periphery uses each verb of it.
#[test]
#[ignore]
fn workloads_that_declare_their_objects() {
  skip_unless_enabled!();
  let began = Instant::now();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("k8s_declared", 9401);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let core_in_cluster = core.container_address.clone().unwrap();
  let cluster =
    Cluster::up_audited(&core.scratch, &[PERIPHERY_USER]).unwrap();
  cluster
    .apply(&format!(
      "{}---\n{}",
      SETUP.replace("{rules}", &rules_yaml(&RULES)),
      plain(
        OTHER_NAMESPACE,
        "elsewhere",
        &[("environments", "app/prod|secret=elsewhere")]
      ),
    ))
    .unwrap();
  let foreign_version =
    resource_version(&cluster, "configmap/foreign");
  let theirs_version = resource_version(&cluster, "secret/theirs");
  let fx = fixtures(&core);
  let rule_id = trust_cluster(
    &core,
    &cluster,
    &core_in_cluster,
    NAMESPACE,
    "cicada-periphery",
    "periphery",
    &[],
  )
  .unwrap();
  core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "pods", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "device_delete_after_disconnect_secs": 600, "rule_id": rule_id, "groups": ["k8s"], "cidr_whitelist": null }),
    )
    .unwrap();
  let image = cluster.import_periphery_image().unwrap();
  let logs = || cluster.pod_logs(NAMESPACE, "app=periphery");
  // The first line of the log of Periphery with `needle`.
  let logged = |needle: &str| {
    wait::until(30 * SECS, SECS / 4, || {
      logs()
        .lines()
        .find(|line| line.contains(needle))
        .map(String::from)
    })
  };
  let prod = |password: &str| {
    map(&[
      ("API_KEY", "k1"),
      ("DB_PASSWORD", password),
      ("SHARED", "parent"),
    ])
  };
  let staging = |only: &str| {
    map(&[
      ("DB_PASSWORD", "stg1"),
      ("SHARED", "parent"),
      ("STAGING_ONLY", only),
    ])
  };
  let merged = |password: &str, only: &str| {
    map(&[
      ("API_KEY", "k1"),
      ("DB_PASSWORD", password),
      ("SHARED", "parent"),
      ("STAGING_ONLY", only),
    ])
  };
  let config = |password: &str| {
    let file = format!("db: postgres://app:{password}@db/app\n");
    map(&[("config.yaml", file.as_str()), ("plain.txt", "plain\n")])
  };
  let owned_by = |object: &str, workloads: &[&str]| {
    owners(&cluster, object)
      == Some(
        workloads
          .iter()
          .map(|workload| owner(&cluster, workload))
          .collect(),
      )
  };
  let env = |app: &str, variable: &str| {
    in_pod(&cluster, app, &format!("echo \"${{{variable}-unset}}\""))
  };

  // ==== the workloads are there before Periphery ====
  let clock = Instant::now();
  cluster.apply(APPS).unwrap();
  let workloads = [
    "deployment/app",
    "deployment/quiet",
    "statefulset/cache",
    "daemonset/agent",
  ];
  let first_objects = [
    "secret/app",
    "secret/cache",
    "secret/quiet",
    "configmap/app-config",
    "configmap/agent-config",
  ];
  let missing = [
    "secret \"quiet\" not found",
    "secret \"cache\" not found",
    "configmap \"app-config\" not found",
    "configmap \"agent-config\" not found",
  ];
  let named = wait::until(120 * SECS, SECS / 2, || {
    let events = events(&cluster);
    missing
      .iter()
      .all(|what| {
        events.iter().any(|event| event.message.contains(what))
      })
      .then_some(())
  });
  let operating = ["app", "quiet", "cache", "agent"]
    .iter()
    .filter(|app| running_pod(&cluster, app).is_some())
    .count();
  let there = first_objects
    .iter()
    .filter(|object| exists(&cluster, object))
    .count();
  checks.check(
    "with no Periphery, the pods of the workloads wait: the events name the Secrets and the ConfigMaps that are not there, and no pod operates",
    named.is_some() && operating == 0 && there == 0,
    || {
      format!(
        "pods in operation: {operating}, objects: {there}\n{}",
        events(&cluster)
          .iter()
          .map(Event::to_string)
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );
  let first_apps = ["app", "quiet", "cache", "agent"];
  let waiting = first_apps.map(|app| pod_of(&cluster, app));
  std::thread::sleep(FIRST_WAIT.saturating_sub(clock.elapsed()));
  let waited = clock.elapsed();

  // ==== Periphery, with no mount in its configuration ====
  let deployed = now();
  let clock = Instant::now();
  cluster
    .apply(
      &PERIPHERY
        .replace("{image}", &image)
        .replace("{core}", &core_in_cluster),
    )
    .unwrap();
  let ready = cluster.rollout_ok(NAMESPACE, "periphery", 120 * SECS);
  let periphery_ready = clock.elapsed();
  checks.check(
    "a Periphery with kubernetes_discover and no mount in its configuration is ready",
    ready,
    || tail(&logs(), 15),
  );
  let periphery_pod =
    running_pod(&cluster, "periphery").unwrap_or_default();
  let made = wait::until(60 * SECS, SECS / 10, || {
    (secret_data(&cluster, "app")? == prod("pw1")
      && secret_data(&cluster, "cache")? == prod("pw1")
      && secret_data(&cluster, "quiet")? == prod("pw1")
      && configmap_data(&cluster, "app-config")? == config("pw1")
      && configmap_data(&cluster, "agent-config")? == config("pw1"))
    .then(|| clock.elapsed())
  });
  checks.check(
    "Periphery makes the Secrets and the ConfigMaps that the workloads declare in their annotations, with their keys",
    made.is_some(),
    || {
      format!(
        "{:?}\n{:?}\n{}",
        secret_data(&cluster, "app"),
        configmap_data(&cluster, "app-config"),
        tail(&logs(), 15)
      )
    },
  );
  let started = workloads
    .iter()
    .all(|workload| rolled_out(&cluster, workload, KUBELET_DEADLINE));
  let started_after = clock.elapsed();
  let app_pod = running_pod(&cluster, "app").unwrap_or_default();
  let quiet_pod = running_pod(&cluster, "quiet");
  let view = in_pod(&cluster, "app", VIEW);
  let quiet_env = env("quiet", "DB_PASSWORD");
  let versions =
    workloads.map(|workload| rollouts(&cluster, workload));
  let stamps =
    workloads.map(|workload| restarted_at(&cluster, workload));
  let sets = replica_sets(&cluster, "app");
  checks.check(
    "the pods start when their objects are there, with the secret and the file on their first start: no workload restarts",
    started
      && view == "pw1\ndb: postgres://app:pw1@db/app"
      && quiet_env == "pw1"
      && app_pod.1 == 0
      && sets == 1
      && versions.iter().all(|version| *version == 1)
      && stamps.iter().all(String::is_empty),
    || {
      format!(
        "started: {started}\n{view}\n{quiet_env}\npod {app_pod:?}, ReplicaSets {sets}, template versions {versions:?}, restartedAt {stamps:?}"
      )
    },
  );
  // The pod of each workload before Periphery, and after.
  let [app, quiet, cache, agent] = [0, 1, 2, 3].map(|index| {
    (
      waiting[index].clone().unwrap_or_default(),
      pod_of(&cluster, first_apps[index]).unwrap_or_default(),
    )
  });
  let log = logs();
  let same_pod_started = |(before, after): &(Pod, Pod),
                          object: &str| {
    !before.uid.is_empty()
      && before.uid == after.uid
      && after.operates
      && after.changed.is_some()
      && log.contains(&changed_line(before, object))
  };
  checks.check(
    "Periphery changes each pod that waited for a new Secret in its environment, and the kubelet starts that pod",
    same_pod_started(&quiet, "Secret cicada-e2e/quiet")
      && same_pod_started(&cache, "Secret cicada-e2e/cache"),
    || format!("{quiet:?}\n{cache:?}\n{}", tail(&log, 25)),
  );
  let new_pod_started = |(before, after): &(Pod, Pod),
                         object: &str| {
    !before.uid.is_empty()
      && !after.uid.is_empty()
      && before.uid != after.uid
      && after.operates
      && log.contains(&deleted_line(before, object))
  };
  checks.check(
    "Periphery deletes each pod that waited for a new ConfigMap in a volume, and the controller of the pod makes a pod that starts",
    new_pod_started(&app, "ConfigMap cicada-e2e/app-config")
      && new_pod_started(&agent, "ConfigMap cicada-e2e/agent-config"),
    || format!("{app:?}\n{agent:?}\n{}", tail(&log, 25)),
  );
  let (secret, _) = cluster
    .secret(NAMESPACE, "app")
    .ok()
    .flatten()
    .unwrap_or_default();
  let (configmap, _) = cluster
    .configmap(NAMESPACE, "app-config")
    .ok()
    .flatten()
    .unwrap_or_default();
  let (smeta, cmeta) = (&secret["metadata"], &configmap["metadata"]);
  checks.check(
    "an object has the label of Periphery and the annotations of its source, and a Secret has the type Opaque",
    smeta["labels"]["app.kubernetes.io/managed-by"] == "cicada-periphery"
      && smeta["annotations"]["cicada.moghtech.com/environments"]
        == "app/prod"
      && secret["type"] == "Opaque"
      && cmeta["labels"]["app.kubernetes.io/managed-by"]
        == "cicada-periphery"
      && cmeta["annotations"]["cicada.moghtech.com/filesystem"]
        == "app-config"
      && cmeta["annotations"]["cicada.moghtech.com/path"] == "conf"
      && cmeta["annotations"]["cicada.moghtech.com/environments"]
        == "app/prod",
    || format!("{smeta}\n{}\n{cmeta}", secret["type"]),
  );
  checks.check(
    "each object has the workload that declares it as its owner, with no other field in the entry",
    owned_by("secret/app", &["deployment/app"])
      && owned_by("configmap/app-config", &["deployment/app"])
      && owned_by("secret/cache", &["statefulset/cache"])
      && owned_by("configmap/agent-config", &["daemonset/agent"])
      && owned_by("secret/quiet", &["deployment/quiet"]),
    || {
      format!(
        "{}\n{}\n{:?}\n{:?}",
        smeta["ownerReferences"],
        cmeta["ownerReferences"],
        owners(&cluster, "secret/cache"),
        owners(&cluster, "configmap/agent-config")
      )
    },
  );
  let device = wait::until(20 * SECS, SECS / 2, || {
    declared_to_cicada(
      &core,
      &periphery_pod.0,
      &[
        "cicada-e2e/app",
        "cicada-e2e/cache",
        "cicada-e2e/quiet",
        "cicada-e2e/app-config",
        "cicada-e2e/agent-config",
      ],
    )
    .then(|| core.device_named(&periphery_pod.0))
    .flatten()
  });
  checks.check(
    "Cicada shows the device of the pod as connected, with the mounts of the objects",
    device
      .as_ref()
      .is_some_and(|device| device["connected"] == true),
    || format!("{:?}", core.device_named(&periphery_pod.0)),
  );
  let device_id = device.map(|device| device["id"].clone());
  let log = logs();
  checks.check(
    "Periphery logged where it reads annotations, and that its mounts come from them",
    log.contains(
      "[K8S] Reading the annotations cicada.moghtech.com/environments and cicada.moghtech.com/filesystems of the workloads in cicada-e2e",
    ) && log.contains(
      "No mounts are configured | the mounts come from what declares them (Kubernetes objects)",
    ),
    || tail(&log, 15),
  );
  let at = |needle: &str| secs(logged_after(&log, deployed, needle));
  let pod_ready =
    |app: &str| secs(became_ready(&cluster, app, deployed));
  checks.note(format!(
    "the pods waited {:.1}s with no Periphery. Periphery deployed: its pod is ready after {:.1}s. In its log: started {}, list of the workloads started {}, Secret of app written {}, ConfigMap of app written {}, pod of quiet changed {}, pod of cache changed {}, pod of app deleted {}, pod of agent deleted {}. All the objects are there after {}. The pods are ready after: app {} (Secret in envFrom, ConfigMap in a volume), quiet {} (Secret in envFrom), cache {} (key of a Secret in an init container), agent {} (ConfigMap in a projected volume). All the rollouts are complete after {:.1}s",
    waited.as_secs_f32(),
    periphery_ready.as_secs_f32(),
    at("Cicada Periphery version"),
    at("[K8S] Reading the annotations"),
    at("Wrote the Kubernetes Secret cicada-e2e/app ("),
    at("Wrote the ConfigMap cicada-e2e/app-config ("),
    at(&format!("Changed the pod cicada-e2e/{}", quiet.0.name)),
    at(&format!("Changed the pod cicada-e2e/{}", cache.0.name)),
    at(&format!("Deleted the pod cicada-e2e/{}", app.0.name)),
    at(&format!("Deleted the pod cicada-e2e/{}", agent.0.name)),
    secs(made.map(|after| after.as_secs_f64())),
    pod_ready("app"),
    pod_ready("quiet"),
    pod_ready("cache"),
    pod_ready("agent"),
    started_after.as_secs_f32(),
  ));

  // ==== a new Deployment, while Periphery operates ====
  let applied = now();
  let clock = Instant::now();
  cluster
    .apply(&WEB.replace("{environments}", "app/prod|secret=web"))
    .unwrap();
  let secret = wait::until(30 * SECS, SECS / 20, || {
    (secret_value(&cluster, "web", "DB_PASSWORD") == "pw1")
      .then(|| clock.elapsed())
  });
  let configmap = wait::until(30 * SECS, SECS / 20, || {
    (configmap_data(&cluster, "web-config")? == config("pw1"))
      .then(|| clock.elapsed())
  });
  let rolled =
    rolled_out(&cluster, "deployment/web", KUBELET_DEADLINE);
  let ready_after = clock.elapsed();
  let web_pod = running_pod(&cluster, "web").unwrap_or_default();
  let view = in_pod(&cluster, "web", VIEW);
  let trouble = kubelet_trouble(&cluster, &web_pod.0);
  checks.check(
    "Periphery makes the Secret and the ConfigMap of a new Deployment from its annotations",
    secret.is_some()
      && configmap.is_some()
      && secret_data(&cluster, "web") == Some(prod("pw1"))
      && owned_by("secret/web", &["deployment/web"])
      && owned_by("configmap/web-config", &["deployment/web"]),
    || {
      format!(
        "{:?}\n{:?}\n{:?}",
        secret_data(&cluster, "web"),
        configmap_data(&cluster, "web-config"),
        owners(&cluster, "secret/web")
      )
    },
  );
  let sets = replica_sets(&cluster, "web");
  checks.check(
    "the pod of the new Deployment has the secret and the file on its first start, and the Deployment does not restart",
    rolled
      && view == "pw1\ndb: postgres://app:pw1@db/app"
      && web_pod.1 == 0
      && sets == 1
      && rollouts(&cluster, "deployment/web") == 1
      && restarted_at(&cluster, "deployment/web").is_empty(),
    || {
      format!(
        "rolled out: {rolled}\n{view}\npod {web_pod:?}, ReplicaSets {sets}, template version {}, restartedAt {:?}",
        rollouts(&cluster, "deployment/web"),
        restarted_at(&cluster, "deployment/web")
      )
    },
  );
  let log = logs();
  checks.note(format!(
    "new Deployment applied: its Secret is there after {} (written {} in the log of Periphery), its ConfigMap after {} (written {}), its pod is ready after {:.2}s. The kubelet told of an object that was not there: {}",
    secs(secret.map(|after| after.as_secs_f64())),
    secs(logged_after(
      &log,
      applied,
      "Wrote the Kubernetes Secret cicada-e2e/web ("
    )),
    secs(configmap.map(|after| after.as_secs_f64())),
    secs(logged_after(
      &log,
      applied,
      "Wrote the ConfigMap cicada-e2e/web-config ("
    )),
    ready_after.as_secs_f32(),
    trouble,
  ));

  // ==== a change in Cicada ====
  let restartable = [
    "deployment/app",
    "statefulset/cache",
    "daemonset/agent",
    "deployment/web",
  ];
  let before =
    restartable.map(|workload| rollouts(&cluster, workload));
  let changed = now();
  let clock = Instant::now();
  update_secret(&core, &fx.db_password, "pw2");
  let secret = wait::until(30 * SECS, SECS / 10, || {
    (secret_value(&cluster, "app", "DB_PASSWORD") == "pw2")
      .then(|| clock.elapsed())
  });
  let configmap = wait::until(30 * SECS, SECS / 10, || {
    (configmap_data(&cluster, "app-config")? == config("pw2"))
      .then(|| clock.elapsed())
  });
  let restart = wait::until(30 * SECS, SECS / 10, || {
    restartable
      .iter()
      .zip(&before)
      .all(|(workload, before)| {
        rollouts(&cluster, workload) > *before
      })
      .then(|| clock.elapsed())
  });
  let rolled = restartable
    .iter()
    .all(|workload| rolled_out(&cluster, workload, 120 * SECS));
  let rolled_after = clock.elapsed();
  let view = in_pod(&cluster, "app", VIEW);
  let after =
    restartable.map(|workload| rollouts(&cluster, workload));
  checks.check(
    "a change in Cicada changes the Secret and the ConfigMap of a workload",
    secret.is_some()
      && configmap.is_some()
      && secret_data(&cluster, "app") == Some(prod("pw2")),
    || {
      format!(
        "{:?}\n{:?}",
        secret_data(&cluster, "app"),
        configmap_data(&cluster, "app-config")
      )
    },
  );
  checks.check(
    "each workload with the restart annotation restarts one time for the change, also a workload with two objects that changed",
    restart.is_some()
      && rolled
      && before.iter().zip(&after).all(|(before, after)| before + 1 == *after),
    || format!("rolled out: {rolled}, template versions {before:?} -> {after:?}"),
  );
  checks.check(
    "the new pod has the new secret in its environment and in its file",
    view == "pw2\ndb: postgres://app:pw2@db/app",
    || view.clone(),
  );
  let followed = wait::until(10 * SECS, SECS / 4, || {
    (secret_value(&cluster, "quiet", "DB_PASSWORD") == "pw2")
      .then_some(())
  });
  let quiet_env = env("quiet", "DB_PASSWORD");
  checks.check(
    "the workload without the restart annotation does not restart: its Secret has the change, and its pod keeps the first secret",
    followed.is_some()
      && rollouts(&cluster, "deployment/quiet") == 1
      && quiet_pod.is_some()
      && running_pod(&cluster, "quiet") == quiet_pod
      && quiet_env == "pw1",
    || {
      format!(
        "{:?}\ntemplate version {}, pod {quiet_pod:?} -> {:?}\n{quiet_env}",
        secret_data(&cluster, "quiet"),
        rollouts(&cluster, "deployment/quiet"),
        running_pod(&cluster, "quiet")
      )
    },
  );
  let run = wait::until(20 * SECS, SECS / 2, || {
    core
      .read_raw("ListHookRuns", json!({ "device": device_id }))
      .ok()?
      .as_array()?
      .iter()
      .find(|run| {
        run["action"]
          == "rollout restart deployment/app in cicada-e2e"
      })
      .cloned()
  });
  // The annotation of the Deployment gives 5 new runs after an
  // error: the run is the first of 6.
  checks.check(
    "Cicada has the restart in the hook runs of the device, with the objects that changed and with the number of runs that the annotation gives",
    run.as_ref().is_some_and(|run| {
      run["error"].is_null()
        && run["max_attempts"] == 6
        && run["hook"].as_str().is_some_and(|hook| {
          hook.contains("Secret cicada-e2e/app")
            && hook.contains("ConfigMap cicada-e2e/app-config")
        })
    }),
    || format!("{run:?}"),
  );
  let log = logs();
  let at = |needle: &str| secs(logged_after(&log, changed, needle));
  checks.note(format!(
    "secret changed in Cicada: the Secret has it after {} (written {} in the log of Periphery), the ConfigMap after {} (written {}), the restart of deployment/app is done {} (all the workloads have their restart after {}), the rollouts are complete after {:.2}s",
    secs(secret.map(|after| after.as_secs_f64())),
    at("Wrote the Kubernetes Secret cicada-e2e/app ("),
    secs(configmap.map(|after| after.as_secs_f64())),
    at("Wrote the ConfigMap cicada-e2e/app-config ("),
    at("'rollout restart deployment/app in cicada-e2e' done in"),
    secs(restart.map(|after| after.as_secs_f64())),
    rolled_after.as_secs_f32(),
  ));

  // ==== a different source for the same object ====
  let before = rollouts(&cluster, "deployment/web");
  let switched = now();
  let clock = Instant::now();
  cluster
    .apply(&WEB.replace("{environments}", "app/staging|secret=web"))
    .unwrap();
  let replaced = wait::until(30 * SECS, SECS / 10, || {
    (secret_data(&cluster, "web")? == staging("s1"))
      .then(|| clock.elapsed())
  });
  let restarted = wait::until(30 * SECS, SECS / 10, || {
    (rollouts(&cluster, "deployment/web") > before).then_some(())
  });
  let rolled = rolled_out(&cluster, "deployment/web", 120 * SECS);
  let web_env = in_pod(
    &cluster,
    "web",
    "echo \"${DB_PASSWORD-unset} ${API_KEY-unset} ${STAGING_ONLY-unset}\"",
  );
  let log = logs();
  checks.check(
    "a new spec for the same object gives it the keys of the new source, and removes the others",
    replaced.is_some()
      && log.contains(
        "[DECLARED] Stopping kubernetes secret app/prod | kubernetes:secret:cicada-e2e/web",
      )
      && log.contains(
        "[DECLARED] Starting kubernetes secret app/staging | kubernetes:secret:cicada-e2e/web",
      ),
    || format!("{:?}", secret_data(&cluster, "web")),
  );
  checks.check(
    "the object had other keys: the Deployment restarts one time, and its pod has the new keys",
    restarted.is_some()
      && rolled
      && web_env == "stg1 unset s1"
      && rollouts(&cluster, "deployment/web") == before + 1,
    || {
      format!(
        "restarted: {restarted:?}, rolled out: {rolled}, template version {before} -> {}\n{web_env}",
        rollouts(&cluster, "deployment/web")
      )
    },
  );
  checks.note(format!(
    "spec changed to a different source: the Secret has the keys of the new source after {} (written {} in the log of Periphery)",
    secs(replaced.map(|after| after.as_secs_f64())),
    secs(logged_after(
      &log,
      switched,
      "Wrote the Kubernetes Secret cicada-e2e/web ("
    )),
  ));
  // A change of the new source a short time after its mount
  // started. Cicada sends the changes of a mount when it has the
  // mount in the declaration of the device, and Periphery sends a
  // new declaration some seconds after a mount starts. The mount
  // does one more sync at that time, and finds the change.
  let known =
    core.device_named(&periphery_pod.0).is_some_and(|device| {
      device["mounts"].as_array().is_some_and(|mounts| {
        mounts.iter().any(|mount| {
          mount["mountpoint"] == "cicada-e2e/web"
            && mount["environments"] == json!(["app/staging"])
        })
      })
    });
  let since_mount = clock.elapsed();
  let before = rollouts(&cluster, "deployment/web");
  let clock = Instant::now();
  update_secret(&core, &fx.staging_only, "s2");
  let landed = wait::until(30 * SECS, SECS / 10, || {
    (secret_value(&cluster, "web", "STAGING_ONLY") == "s2")
      .then(|| clock.elapsed())
  });
  let restarted = wait::until(30 * SECS, SECS / 10, || {
    (rollouts(&cluster, "deployment/web") > before).then_some(())
  });
  let rolled = rolled_out(&cluster, "deployment/web", 120 * SECS);
  checks.check(
    "a change of the new source a short time after its mount started is in the object, and restarts the Deployment",
    landed.is_some() && restarted.is_some() && rolled,
    || {
      format!(
        "{:?}\nrestarted: {restarted:?}, rolled out: {rolled}",
        secret_data(&cluster, "web")
      )
    },
  );
  checks.note(format!(
    "new source changed {:.1}s after its mount started ({}): the Secret has the change after {}",
    since_mount.as_secs_f32(),
    if known {
      "Cicada had the mount in the declaration of the device"
    } else {
      "Cicada did not have the mount in the declaration of the device at that time"
    },
    secs(landed.map(|after| after.as_secs_f64())),
  ));

  // ==== two workloads and one object, and specs that are not correct ====
  let forms = |name: &str| {
    let environments = format!(
      "app/staging,app/prod\napp/staging | name = {name} | secret_type = example.com/credentials"
    );
    plain(
      NAMESPACE,
      "forms",
      &[
        ("environments", environments.as_str()),
        (
          "filesystems",
          "app-config|secret=forms-file|file=conf/plain.txt",
        ),
      ],
    )
  };
  let rival = plain(
    NAMESPACE,
    "rival",
    &[("environments", "app/staging|secret=app")],
  );
  // A second rival with a name before `app`. The name and the type
  // of a workload do not decide which spec an object gets: the spec
  // of `app` stays while a workload declares it.
  let first_rival = plain(
    NAMESPACE,
    "a-rival",
    &[("environments", "app/staging|secret=app")],
  );
  let bad = plain(
    NAMESPACE,
    "bad",
    &[
      (
        "environments",
        "app/prod|secret=bad-ns|namespace=kube-system; app/prod|secret=bad-ok; app/prod|secret=dup-a|secret=dup-b; app/prod|secret=theirs",
      ),
      (
        "filesystems",
        "app-config; app-config|configmap=foreign|path=conf",
      ),
      ("restart", "yes"),
    ],
  );
  cluster
    .apply(&format!(
      "{TWIN}---\n{}---\n{rival}---\n{first_rival}---\n{bad}",
      forms("forms-staging")
    ))
    .unwrap();
  let shared = wait::until(30 * SECS, SECS / 4, || {
    owned_by("secret/app", &["deployment/app", "deployment/twin"])
      .then_some(())
  });
  let twin_started =
    rolled_out(&cluster, "deployment/twin", KUBELET_DEADLINE);
  let twin_env = env("twin", "DB_PASSWORD");
  checks.check(
    "two workloads that declare one object with the same spec are the two owners of it",
    shared.is_some()
      && twin_started
      && twin_env == "pw2"
      && secret_data(&cluster, "app") == Some(prod("pw2")),
    || {
      format!(
        "{:?}\nstarted: {twin_started}, {twin_env}",
        owners(&cluster, "secret/app")
      )
    },
  );
  // The warning comes again when the second rival comes: the last
  // line names the two rivals.
  let conflict = wait::until(30 * SECS, SECS / 4, || {
    logs()
      .lines()
      .find(|line| {
        line.contains(
          "The Secret cicada-e2e/app has different specs in the annotations of its workloads",
        ) && line.contains("cicada-e2e/a-rival")
      })
      .map(String::from)
  });
  checks.check(
    "workloads that declare the object later with a different spec get a warning, also a workload with a name before the name of the first: the object keeps the spec and the owners of the workloads that declared it first",
    conflict.as_ref().is_some_and(|line| {
      line.contains(" WARN ")
        && line.contains(
          "Periphery uses the spec of the deployment cicada-e2e/app, and not the spec of the deployment cicada-e2e/a-rival, deployment cicada-e2e/rival",
        )
    }) && owned_by("secret/app", &["deployment/app", "deployment/twin"])
      && secret_data(&cluster, "app") == Some(prod("pw2")),
    || {
      format!(
        "{conflict:?}\n{:?}\n{:?}",
        owners(&cluster, "secret/app"),
        secret_data(&cluster, "app")
      )
    },
  );
  let forms_made = wait::until(30 * SECS, SECS / 10, || {
    (secret_data(&cluster, "app-staging-app-prod")?
      == merged("pw2", "s2")
      && secret_data(&cluster, "forms-staging")? == staging("s2")
      && secret_data(&cluster, "forms-file")?
        == map(&[("plain.txt", "plain\n")]))
    .then_some(())
  });
  let forms_type = cluster
    .get_json(NAMESPACE, "secret", "forms-staging")
    .ok()
    .flatten()
    .unwrap_or_default()["type"]
    .clone();
  checks.check(
    "the other specs work: a Secret with the name of its environments, specs on two lines, name= and secret_type=, and one file of a filesystem in a Secret",
    forms_made.is_some() && forms_type == "example.com/credentials",
    || {
      format!(
        "{:?}\n{:?} (type {forms_type})\n{:?}",
        secret_data(&cluster, "app-staging-app-prod"),
        secret_data(&cluster, "forms-staging"),
        secret_data(&cluster, "forms-file")
      )
    },
  );
  let unused = logged(
    "The deployment cicada-e2e/bad has an annotation that Periphery does not use",
  );
  let bad_ok = wait::until(30 * SECS, SECS / 10, || {
    (secret_data(&cluster, "bad-ok")? == prod("pw2")).then_some(())
  });
  let strays = ["secret/bad-ns", "secret/dup-a", "secret/dup-b"]
    .iter()
    .filter(|object| exists(&cluster, object))
    .count()
    + usize::from(
      cluster
        .kubectl_in(
          "kube-system",
          &["get", "secret", "bad-ns", "-o", "name"],
        )
        .is_ok(),
    );
  checks.check(
    "a spec with an option that a workload cannot give, a spec with one option two times, a filesystem spec with no object, and a restart annotation that is not true or false give a warning and no object, and the other spec of the workload works",
    unused.as_ref().is_some_and(|line| {
      line.contains(" WARN ")
        && line.contains(
          "cicada.moghtech.com/environments: the spec of app/prod has an option that a workload cannot give ('namespace')",
        )
        && line.contains(
          "the spec of app/prod has the option 'secret' two times",
        )
        && line.contains(
          "cicada.moghtech.com/filesystems: the spec of app-config gives no object",
        )
        && line.contains(
          "cicada.moghtech.com/restart has the value \"yes\", and Periphery does not restart the workload",
        )
    }) && bad_ok.is_some()
      && strays == 0,
    || {
      format!(
        "{unused:?}\n{:?}\nobjects that must not be there: {strays}",
        secret_data(&cluster, "bad-ok")
      )
    },
  );
  let gave_up = |object: &str| {
    wait::until(30 * SECS, SECS / 4, || {
      logs()
        .lines()
        .find(|line| {
          line.contains(" ERROR ")
            && line.contains("Giving up on")
            && line.contains(object)
            && line.contains("app.kubernetes.io/managed-by")
        })
        .map(String::from)
    })
  };
  let gave_up = [
    gave_up("ConfigMap cicada-e2e/foreign"),
    gave_up("Secret cicada-e2e/theirs"),
  ];
  checks.check(
    "Periphery does not write a ConfigMap or a Secret that it did not make: the mount of the spec stops, and the object is as it was",
    gave_up.iter().all(Option::is_some)
      && configmap_data(&cluster, "foreign")
        == Some(map(&[("THEIRS", "x")]))
      && resource_version(&cluster, "configmap/foreign")
        == foreign_version
      && owners(&cluster, "configmap/foreign") == Some(BTreeSet::new())
      && secret_data(&cluster, "theirs")
        == Some(map(&[("THEIRS", "x")]))
      && resource_version(&cluster, "secret/theirs") == theirs_version
      && owners(&cluster, "secret/theirs") == Some(BTreeSet::new()),
    || {
      format!(
        "{gave_up:?}\n{:?}\n{foreign_version} -> {}\n{:?}\n{:?}\n{theirs_version} -> {}\n{:?}",
        configmap_data(&cluster, "foreign"),
        resource_version(&cluster, "configmap/foreign"),
        owners(&cluster, "configmap/foreign"),
        secret_data(&cluster, "theirs"),
        resource_version(&cluster, "secret/theirs"),
        owners(&cluster, "secret/theirs")
      )
    },
  );

  // ==== the same manifests again ====
  let made = [
    "secret/app",
    "configmap/app-config",
    "secret/cache",
    "secret/quiet",
    "configmap/agent-config",
    "secret/web",
    "configmap/web-config",
    "secret/app-staging-app-prod",
    "secret/forms-staging",
    "secret/forms-file",
    "secret/bad-ok",
  ];
  let versions =
    || made.map(|object| resource_version(&cluster, object));
  let before = versions();
  let output = cluster
    .apply(&format!(
      "{APPS}---\n{}---\n{TWIN}---\n{}---\n{rival}---\n{bad}",
      WEB.replace("{environments}", "app/staging|secret=web"),
      forms("forms-staging")
    ))
    .unwrap_or_else(|e| format!("{e:#}"));
  let after = versions();
  checks.check(
    "kubectl apply of the same manifests changes nothing: the workloads and the objects of Periphery are as they were",
    output.lines().count() == 9
      && output.lines().all(|line| line.ends_with(" unchanged"))
      && before.iter().all(|version| !version.is_empty())
      && before == after,
    || format!("{output}\n{before:?} -> {after:?}"),
  );

  // ==== a new name, and no annotation ====
  cluster.apply(&forms("forms-renamed")).unwrap();
  let renamed = wait::until(30 * SECS, SECS / 10, || {
    (secret_data(&cluster, "forms-renamed")? == staging("s2"))
      .then_some(())
  });
  let stopped = logged(
    "[DECLARED] Stopping kubernetes secret app/staging | kubernetes:secret:cicada-e2e/forms-staging",
  );
  // The workload is in the cluster and stays the owner of the
  // previous object: Kubernetes does not delete it, and Periphery
  // does.
  let previous_gone = wait::until(30 * SECS, SECS / 4, || {
    (!exists(&cluster, "secret/forms-staging")).then_some(())
  });
  let told_delete = logged(
    "[K8S] Deleted the Secret cicada-e2e/forms-staging: no workload declares it any more",
  );
  checks.check(
    "a new name in a spec makes a new object, and Periphery deletes the previous object: its mount stops, and no workload declares it any more",
    renamed.is_some()
      && stopped.is_some()
      && previous_gone.is_some()
      && told_delete.is_some()
      && owned_by("secret/forms-renamed", &["deployment/forms"]),
    || {
      format!(
        "{:?}\n{:?}\n{:?}\n{stopped:?}\n{told_delete:?}",
        secret_data(&cluster, "forms-renamed"),
        secret_data(&cluster, "forms-staging"),
        owners(&cluster, "secret/forms-staging")
      )
    },
  );
  let before = rollouts(&cluster, "deployment/web");
  update_secret(&core, &fx.staging_only, "s3");
  let landed = wait::until(30 * SECS, SECS / 10, || {
    (secret_data(&cluster, "forms-renamed")? == staging("s3")
      && secret_data(&cluster, "web")? == staging("s3")
      && secret_data(&cluster, "app-staging-app-prod")?
        == merged("pw2", "s3"))
    .then_some(())
  });
  let restarted = wait::until(30 * SECS, SECS / 10, || {
    (rollouts(&cluster, "deployment/web") > before).then_some(())
  });
  let rolled = rolled_out(&cluster, "deployment/web", 120 * SECS);
  // The restart came after the writes of the change, and after the
  // time `hook_debounce_ms`: a write of the previous object would be
  // there by this time.
  checks.check(
    "a change comes into the new object, and Periphery does not make the previous object again",
    landed.is_some()
      && restarted.is_some()
      && rolled
      && !exists(&cluster, "secret/forms-staging"),
    || {
      format!(
        "{:?}\n{:?}\nrestarted: {restarted:?}, rolled out: {rolled}",
        secret_data(&cluster, "forms-renamed"),
        secret_data(&cluster, "forms-staging")
      )
    },
  );
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "annotate",
        "deployment",
        "forms",
        "cicada.moghtech.com/environments-",
        "cicada.moghtech.com/filesystems-",
      ],
    )
    .unwrap();
  let left = [
    "kubernetes:secret:cicada-e2e/app-staging-app-prod",
    "kubernetes:secret:cicada-e2e/forms-renamed",
    "kubernetes:secret:cicada-e2e/forms-file",
  ];
  let stopped = wait::until(30 * SECS, SECS / 4, || {
    let log = logs();
    left
      .iter()
      .all(|key| {
        log.lines().any(|line| {
          line.contains("[DECLARED] Stopping")
            && line.ends_with(&format!("| {key}"))
        })
      })
      .then_some(())
  });
  let undeclared = [
    "secret/app-staging-app-prod",
    "secret/forms-renamed",
    "secret/forms-file",
  ];
  let all_gone = wait::until(30 * SECS, SECS / 4, || {
    undeclared
      .iter()
      .all(|object| !exists(&cluster, object))
      .then_some(())
  });
  let told_deletes = [
    "Secret cicada-e2e/app-staging-app-prod",
    "Secret cicada-e2e/forms-renamed",
    "Secret cicada-e2e/forms-file",
  ]
  .iter()
  .all(|object| {
    logs().contains(&format!(
      "[K8S] Deleted the {object}: no workload declares it any more"
    ))
  });
  checks.check(
    "a workload with no annotation any more has no mount, and Periphery deletes its objects: the workload stays, and no workload declares them any more",
    stopped.is_some()
      && all_gone.is_some()
      && told_deletes
      && exists(&cluster, "deployment/forms"),
    || {
      logs()
        .lines()
        .filter(|line| {
          line.contains("[DECLARED] Stopping")
            || line.contains("no workload declares it any more")
        })
        .collect::<Vec<_>>()
        .join("\n")
    },
  );

  // ==== the workload is deleted ====
  let web_rollouts = rollouts(&cluster, "deployment/web");
  let deleted = now();
  let clock = Instant::now();
  cluster
    .kubectl_in(NAMESPACE, &["delete", "deployment", "web"])
    .unwrap();
  let collected = wait::until(120 * SECS, SECS / 10, || {
    (!exists(&cluster, "secret/web")
      && !exists(&cluster, "configmap/web-config"))
    .then(|| clock.elapsed())
  });
  let stopped = wait::until(30 * SECS, SECS / 4, || {
    let log = logs();
    logged_after(&log, deleted, "| kubernetes:secret:cicada-e2e/web")
      .zip(logged_after(
        &log,
        deleted,
        "| kubernetes:configmap:cicada-e2e/web-config",
      ))
  });
  checks.check(
    "Kubernetes deletes the objects with the workload that is their owner, and Periphery stops their mounts",
    collected.is_some() && stopped.is_some(),
    || {
      format!(
        "{:?}\n{:?}\n{}",
        owners(&cluster, "secret/web"),
        owners(&cluster, "configmap/web-config"),
        tail(&logs(), 12)
      )
    },
  );
  checks.note(format!(
    "Deployment deleted: Kubernetes deleted its Secret and its ConfigMap after {}",
    secs(collected.map(|after| after.as_secs_f64())),
  ));

  // ==== a subsequent change ====
  // The Deployment `quiet` gets the restart annotation while the
  // mount of its Secret operates.
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "annotate",
        "deployment",
        "quiet",
        "cicada.moghtech.com/restart=true",
      ],
    )
    .unwrap();
  let restartable = [
    "deployment/app",
    "statefulset/cache",
    "daemonset/agent",
    "deployment/quiet",
  ];
  let before =
    restartable.map(|workload| rollouts(&cluster, workload));
  let changed = now();
  let clock = Instant::now();
  update_secret(&core, &fx.db_password, "pw3");
  let secret = wait::until(30 * SECS, SECS / 10, || {
    (secret_value(&cluster, "app", "DB_PASSWORD") == "pw3")
      .then(|| clock.elapsed())
  });
  let restart = wait::until(30 * SECS, SECS / 10, || {
    restartable
      .iter()
      .zip(&before)
      .all(|(workload, before)| {
        rollouts(&cluster, workload) > *before
      })
      .then(|| clock.elapsed())
  });
  let rolled = restartable
    .iter()
    .all(|workload| rolled_out(&cluster, workload, 120 * SECS));
  let rolled_after = clock.elapsed();
  let after =
    restartable.map(|workload| rollouts(&cluster, workload));
  checks.check(
    "a subsequent change changes the objects, and restarts each workload with the annotation one time",
    secret.is_some()
      && restart.is_some()
      && rolled
      && before.iter().zip(&after).all(|(before, after)| before + 1 == *after)
      && secret_data(&cluster, "app") == Some(prod("pw3"))
      && secret_data(&cluster, "cache") == Some(prod("pw3"))
      && secret_data(&cluster, "quiet") == Some(prod("pw3"))
      && secret_data(&cluster, "bad-ok") == Some(prod("pw3"))
      && configmap_data(&cluster, "app-config") == Some(config("pw3"))
      && configmap_data(&cluster, "agent-config")
        == Some(config("pw3")),
    || {
      format!(
        "template versions {before:?} -> {after:?}\n{:?}\n{:?}",
        secret_data(&cluster, "app"),
        configmap_data(&cluster, "agent-config")
      )
    },
  );
  let quiet_mounts = logs()
    .lines()
    .filter(|line| {
      line.contains("[DECLARED] Starting")
        && line.ends_with("| kubernetes:secret:cicada-e2e/quiet")
    })
    .count();
  let quiet_env = env("quiet", "DB_PASSWORD");
  checks.check(
    "the restart annotation that a workload gets while its mount operates is applicable to the next change, with no new mount: the pod has the secret of this time",
    rollouts(&cluster, "deployment/quiet") == 2
      && quiet_env == "pw3"
      && quiet_mounts == 1,
    || {
      format!(
        "template version {}, mounts {quiet_mounts}\n{quiet_env}",
        rollouts(&cluster, "deployment/quiet")
      )
    },
  );
  // The restarts come after the writes of the change, and after
  // the time `hook_debounce_ms`: a different write or restart would
  // be there by this time.
  checks.check(
    "of the two owners of one object, only the workload with the restart annotation restarts",
    rollouts(&cluster, "deployment/twin") == 1
      && env("twin", "DB_PASSWORD") == "pw2",
    || {
      format!(
        "template version of twin {}\n{}",
        rollouts(&cluster, "deployment/twin"),
        env("twin", "DB_PASSWORD")
      )
    },
  );
  checks.check(
    "Periphery does not make the objects of a workload that has no annotation any more again",
    !exists(&cluster, "secret/app-staging-app-prod"),
    || format!("{:?}", secret_data(&cluster, "app-staging-app-prod")),
  );
  checks.check(
    "Periphery does not make the objects of the deleted workload again",
    !exists(&cluster, "secret/web")
      && !exists(&cluster, "configmap/web-config"),
    || {
      format!(
        "{:?}\n{:?}",
        secret_data(&cluster, "web"),
        configmap_data(&cluster, "web-config")
      )
    },
  );
  let log = logs();
  let at = |needle: &str| secs(logged_after(&log, changed, needle));
  checks.note(format!(
    "secret changed in Cicada again: the Secret has it after {} (written {} in the log of Periphery), the restart of deployment/app is done {} (all the workloads have their restart after {}), the rollouts are complete after {:.2}s",
    secs(secret.map(|after| after.as_secs_f64())),
    at("Wrote the Kubernetes Secret cicada-e2e/app ("),
    at("'rollout restart deployment/app in cicada-e2e' done in"),
    secs(restart.map(|after| after.as_secs_f64())),
    rolled_after.as_secs_f32(),
  ));

  // ==== one of the two owners is deleted ====
  let deleted = now();
  cluster
    .kubectl_in(NAMESPACE, &["delete", "deployment", "twin"])
    .unwrap();
  // Periphery starts a mount for the owner that stays, and
  // Kubernetes removes the deleted workload from the owners.
  let remounted = wait::until(30 * SECS, SECS / 4, || {
    logged_after(
      &logs(),
      deleted,
      "Starting kubernetes secret app/prod | kubernetes:secret:cicada-e2e/app",
    )
  });
  let alone = wait::until(60 * SECS, SECS / 4, || {
    owned_by("secret/app", &["deployment/app"]).then_some(())
  });
  checks.check(
    "the object of two workloads stays when one of them is deleted, with the other workload as its owner",
    remounted.is_some()
      && alone.is_some()
      && secret_data(&cluster, "app") == Some(prod("pw3")),
    || {
      format!(
        "mount: {remounted:?}\n{:?}\n{:?}",
        owners(&cluster, "secret/app"),
        secret_data(&cluster, "app")
      )
    },
  );

  // ==== the deleted workload comes again ====
  let web = WEB.replace("{environments}", "app/prod|secret=web");
  let web_objects = || {
    secret_data(&cluster, "web") == Some(prod("pw3"))
      && configmap_data(&cluster, "web-config") == Some(config("pw3"))
      && owned_by("secret/web", &["deployment/web"])
      && owned_by("configmap/web-config", &["deployment/web"])
  };
  let applied = now();
  let clock = Instant::now();
  cluster.apply(&web).unwrap();
  let again = wait::until(30 * SECS, SECS / 20, || {
    web_objects().then(|| clock.elapsed())
  });
  let rolled =
    rolled_out(&cluster, "deployment/web", KUBELET_DEADLINE);
  let ready_after = clock.elapsed();
  let web_pod = running_pod(&cluster, "web").unwrap_or_default();
  let view = in_pod(&cluster, "web", VIEW);
  checks.check(
    "a workload that comes again with the name of the deleted workload gets its objects again, with the new workload as their owner",
    again.is_some()
      && rolled
      && view == "pw3\ndb: postgres://app:pw3@db/app"
      && web_pod.1 == 0
      && rollouts(&cluster, "deployment/web") == 1,
    || {
      format!(
        "{again:?}, rolled out: {rolled}\n{view}\npod {web_pod:?}\n{:?}\n{:?}",
        owners(&cluster, "secret/web"),
        owner(&cluster, "deployment/web")
      )
    },
  );
  let log = logs();
  checks.note(format!(
    "Deployment applied again after its deletion: its objects are there after {} (in the log of Periphery: Secret written {}, ConfigMap written {}), its pod is ready after {:.2}s. The kubelet told of an object that was not there: {}",
    secs(again.map(|after| after.as_secs_f64())),
    secs(logged_after(
      &log,
      applied,
      "Wrote the Kubernetes Secret cicada-e2e/web ("
    )),
    secs(logged_after(
      &log,
      applied,
      "Wrote the ConfigMap cicada-e2e/web-config ("
    )),
    ready_after.as_secs_f32(),
    kubelet_trouble(&cluster, &web_pod.0),
  ));
  // Deleted and made again immediately. Kubernetes deletes the
  // objects of the first workload, or the objects get the new
  // workload as an owner before that and stay. In the two
  // conditions the pod of the new workload gets its objects.
  let previous = owner(&cluster, "deployment/web");
  let deleted = now();
  let clock = Instant::now();
  cluster
    .kubectl_in(
      NAMESPACE,
      &["delete", "deployment", "web", "--wait=false"],
    )
    .unwrap();
  cluster.apply(&web).unwrap();
  let replaced = wait::until(30 * SECS, SECS / 10, || {
    Some(owner(&cluster, "deployment/web"))
      .filter(|owner| !owner.2.is_empty() && *owner != previous)
  });
  let settled = wait::until(60 * SECS, SECS / 10, || {
    web_objects().then(|| clock.elapsed())
  });
  let rolled =
    rolled_out(&cluster, "deployment/web", KUBELET_DEADLINE);
  let ready_after = clock.elapsed();
  let web_pod = running_pod(&cluster, "web").unwrap_or_default();
  let view = in_pod(&cluster, "web", VIEW);
  checks.check(
    "a workload that is deleted and made again immediately has its objects, with only the new workload as their owner, and its pod starts with them",
    replaced.is_some()
      && settled.is_some()
      && rolled
      && view == "pw3\ndb: postgres://app:pw3@db/app",
    || {
      format!(
        "{previous:?} -> {replaced:?}\n{settled:?}, rolled out: {rolled}\n{view}\n{:?}\n{:?}",
        owners(&cluster, "secret/web"),
        owners(&cluster, "configmap/web-config")
      )
    },
  );
  let log = logs();
  checks.note(format!(
    "Deployment deleted and applied again immediately: its objects have their keys and only the new owner after {} (in the log of Periphery: Secret written {}, ConfigMap written {}), and its pod is ready after {:.2}s. The kubelet told of an object that was not there: {}",
    secs(settled.map(|after| after.as_secs_f64())),
    secs(logged_after(
      &log,
      deleted,
      "Wrote the Kubernetes Secret cicada-e2e/web ("
    )),
    secs(logged_after(
      &log,
      deleted,
      "Wrote the ConfigMap cicada-e2e/web-config ("
    )),
    ready_after.as_secs_f32(),
    kubelet_trouble(&cluster, &web_pod.0),
  ));
  // The subsequent changes are not for this workload.
  cluster
    .kubectl_in(NAMESPACE, &["delete", "deployment", "web"])
    .unwrap();
  let _ = wait::until(120 * SECS, SECS / 10, || {
    (!exists(&cluster, "secret/web")
      && !exists(&cluster, "configmap/web-config"))
    .then_some(())
  });

  // ==== sources that the device cannot read ====
  // The error line of a mount that stopped tells to delete the
  // object that Periphery did not make. No event tells Periphery of
  // the deletion: the mount starts again after a change of the
  // annotations of its workload, or at the first list of the
  // workloads after some minutes. The test changes the annotation
  // (one space more: the specs are the same).
  let theirs_deleted = now();
  cluster
    .kubectl_in(NAMESPACE, &["delete", "secret", "theirs"])
    .unwrap();
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "annotate",
        "--overwrite",
        "deployment",
        "bad",
        "cicada.moghtech.com/environments=app/prod|secret=bad-ns|namespace=kube-system; app/prod|secret=bad-ok; app/prod|secret=dup-a|secret=dup-b;  app/prod|secret=theirs",
      ],
    )
    .unwrap();
  cluster.apply(LATE).unwrap();
  let rejected = logged(
    "Kubernetes Secret cicada-e2e/late: Core no longer serves what the mount delivers (not granted, or gone)",
  );
  let unlisted = logged(
    "No mount for the ConfigMap cicada-e2e/late-config | Core lists no filesystem \"late-config\" for this device",
  );
  let waits = wait::until(60 * SECS, SECS / 2, || {
    events(&cluster)
      .iter()
      .any(|event| {
        event.name.starts_with("late-")
          && event.message.contains("\"late-config\" not found")
      })
      .then_some(())
  });
  let markers = in_pod(
    &cluster,
    "periphery",
    "test -f /tmp/ready && echo ready; test -e /tmp/refused && cat /tmp/refused; true",
  );
  checks.check(
    "Periphery makes no Secret for an environment that the device cannot read, and no ConfigMap for a filesystem that Cicada does not list for the device: a warning tells each of them",
    rejected
      .as_ref()
      .is_some_and(|line| line.contains(" WARN "))
      && unlisted
        .as_ref()
        .is_some_and(|line| line.contains(" WARN "))
      && !exists(&cluster, "secret/late")
      && !exists(&cluster, "configmap/late-config"),
    || format!("{rejected:?}\n{unlisted:?}"),
  );
  checks.check(
    "the pod of that workload waits, and Periphery is ready as before",
    waits.is_some()
      && running_pod(&cluster, "late").is_none()
      && markers == "ready",
    || {
      format!(
        "{:?}\n{markers}\n{}",
        running_pod(&cluster, "late"),
        events(&cluster)
          .iter()
          .filter(|event| event.name.starts_with("late-"))
          .map(Event::to_string)
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );
  let same_pod = |cluster: &Cluster| {
    let pod = running_pod(cluster, "periphery").unwrap_or_default();
    pod == periphery_pod && pod.1 == 0 && !pod.0.is_empty()
  };
  // Periphery puts the mount that did not start into the
  // declaration of the device. Cicada then sends an event when the
  // device gets access to the filesystem. The mount of the Secret
  // is in the declaration too, and it does one more sync when
  // Cicada has the declaration: that sync gets the rejection again.
  let wanted = wait::until(20 * SECS, SECS / 4, || {
    (declared_to_cicada(
      &core,
      &periphery_pod.0,
      &["cicada-e2e/late", "cicada-e2e/late-config"],
    ) && logs()
      .contains("Kubernetes Secret cicada-e2e/late: still refused"))
    .then_some(())
  });
  checks.check(
    "Cicada has the mount that did not start in the declaration of the device",
    wanted.is_some(),
    || {
      format!(
        "{:?}",
        core
          .device_named(&periphery_pod.0)
          .map(|device| device["mounts"].clone())
      )
    },
  );
  // Periphery also tries the mounts that did not start again each
  // 15 seconds, with no list (a debug line for each try). The access
  // comes immediately after one of these tries: the ConfigMap then
  // comes from the event of Cicada, and not from the next try.
  let tries = || {
    logs()
      .lines()
      .filter(|line| {
        line.contains("[K8S] Periphery tries the mounts of ")
      })
      .count()
  };
  let before = tries();
  let listed =
    wait::until(RETRY_PERIOD + 10 * SECS, SECS / 4, || {
      (tries() > before).then_some(())
    });
  let late_waiting = pod_of(&cluster, "late").unwrap_or_default();
  let granted = now();
  let clock = Instant::now();
  let late_policy = core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "k8s-late-config", "enabled": true, "groups": ["k8s"], "filesystems": [fx.late_config],
              "roles": ["reader"], "environments": [] }),
    )
    .unwrap()["id"]
    .clone();
  let configmap = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (configmap_data(&cluster, "late-config")?
      == map(&[("late.txt", "late\n")]))
    .then(|| clock.elapsed())
  });
  checks.check(
    "after Cicada gives access to the filesystem, Periphery makes the ConfigMap, with no restart of Periphery",
    configmap.is_some() && same_pod(&cluster),
    || {
      format!(
        "{:?}\n{:?}",
        configmap_data(&cluster, "late-config"),
        running_pod(&cluster, "periphery")
      )
    },
  );
  checks.check(
    "the ConfigMap comes from the event of Cicada, before the next time that Periphery tries the mounts that did not start",
    listed.is_some()
      && configmap
        .is_some_and(|after| after + 5 * SECS < RETRY_PERIOD),
    || format!("a try before the access: {listed:?}, the ConfigMap after {configmap:?}"),
  );
  // The pod waited for the ConfigMap in its volume for a long time.
  // The new pod has the volume, and waits only for the Secret.
  let late_new = wait::until(30 * SECS, SECS / 10, || {
    pod_of(&cluster, "late").filter(|pod| pod.uid != late_waiting.uid)
  })
  .unwrap_or_default();
  let waits_for_secret = wait::until(60 * SECS, SECS / 4, || {
    events(&cluster)
      .iter()
      .find(|event| {
        event.name == late_new.name
          && event.message.contains("secret \"late\" not found")
      })
      .map(Event::to_string)
  });
  let log = logs();
  checks.check(
    "Periphery deletes the pod that waited for the ConfigMap in its volume. The new pod has the volume, and waits only for the Secret",
    !late_waiting.uid.is_empty()
      && !late_new.uid.is_empty()
      && log.contains(&deleted_line(
        &late_waiting,
        "ConfigMap cicada-e2e/late-config",
      ))
      && waits_for_secret.is_some()
      && !late_new.operates,
    || {
      format!(
        "{late_waiting:?}\n{late_new:?}\n{waits_for_secret:?}\n{}",
        tail(&log, 20)
      )
    },
  );
  checks.note(format!(
    "access to the filesystem given: the ConfigMap is there after {}, and Periphery deleted the pod that waited {} after the access",
    secs(configmap.map(|after| after.as_secs_f64())),
    secs(logged_after(
      &log,
      granted,
      &format!("Deleted the pod cicada-e2e/{}", late_waiting.name)
    )),
  ));
  let healed = wait::until(30 * SECS, SECS / 4, || {
    (secret_data(&cluster, "theirs")? == prod("pw3")).then_some(())
  });
  let theirs = cluster
    .get_json(NAMESPACE, "secret", "theirs")
    .ok()
    .flatten()
    .unwrap_or_default();
  checks.check(
    "after the Secret that Periphery did not make is deleted, Periphery makes the Secret of the spec when the annotation of its workload changes, with the workload as its owner",
    healed.is_some()
      && theirs["metadata"]["labels"]["app.kubernetes.io/managed-by"]
        == "cicada-periphery"
      && owned_by("secret/theirs", &["deployment/bad"]),
    || {
      format!(
        "{:?}\n{}\n{:?}",
        secret_data(&cluster, "theirs"),
        theirs["metadata"],
        owners(&cluster, "secret/theirs")
      )
    },
  );
  checks.note(format!(
    "Secret that Periphery did not make deleted, and the annotation of its workload changed: Periphery made the Secret of the spec {} after the deletion",
    secs(logged_after(
      &logs(),
      theirs_deleted,
      "Wrote the Kubernetes Secret cicada-e2e/theirs ("
    )),
  ));
  // The event of the first access started a sync of each mount.
  // The sync of the Secret gets the rejection again. After it, only
  // the next change of the access can bring the Secret.
  let _ = wait::until(15 * SECS, SECS / 4, || {
    logged_after(
      &logs(),
      granted,
      "Kubernetes Secret cicada-e2e/late: still refused",
    )
  });
  let granted = now();
  let clock = Instant::now();
  let private_policy = core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "k8s-private", "enabled": true, "groups": ["k8s"], "filesystems": [], "roles": ["reader"],
              "environments": [fx.private] }),
    )
    .unwrap()["id"]
    .clone();
  let secret = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "late")? == map(&[("TOKEN", "t1")]))
      .then(|| clock.elapsed())
  });
  checks.check(
    "after Cicada gives access to the environment, Periphery makes the Secret, with no restart of Periphery",
    secret.is_some() && same_pod(&cluster),
    || {
      format!(
        "{:?}\n{:?}",
        secret_data(&cluster, "late"),
        running_pod(&cluster, "periphery")
      )
    },
  );
  let started =
    rolled_out(&cluster, "deployment/late", KUBELET_DEADLINE);
  let started_after = clock.elapsed();
  let late_pod = running_pod(&cluster, "late").unwrap_or_default();
  let view = in_pod(&cluster, "late", LATE_VIEW);
  let sets = replica_sets(&cluster, "late");
  checks.check(
    "the pod starts when its two objects are there, with the secret and the file on its first start, and the workload does not restart",
    started
      && view == "t1\nlate"
      && late_pod.1 == 0
      && sets == 1
      && rollouts(&cluster, "deployment/late") == 1,
    || {
      format!(
        "started: {started}\n{view}\npod {late_pod:?}, ReplicaSets {sets}, template version {}",
        rollouts(&cluster, "deployment/late")
      )
    },
  );
  let late_started = pod_of(&cluster, "late").unwrap_or_default();
  let log = logs();
  checks.check(
    "Periphery changes the pod that waited for the Secret in its environment, and the kubelet starts that pod",
    late_started.uid == late_new.uid
      && late_started.operates
      && late_started.changed.is_some()
      && log.contains(&changed_line(
        &late_new,
        "Secret cicada-e2e/late",
      )),
    || format!("{late_new:?}\n{late_started:?}\n{}", tail(&log, 20)),
  );
  checks.note(format!(
    "access to the environment given: the Secret is there after {}, Periphery changed the pod that waited {} after the access, and the pod is ready after {:.1}s ({} by the time of the cluster)",
    secs(secret.map(|after| after.as_secs_f64())),
    secs(logged_after(
      &log,
      granted,
      &format!("Changed the pod cicada-e2e/{}", late_new.name)
    )),
    started_after.as_secs_f32(),
    secs(became_ready(&cluster, "late", granted)),
  ));

  // ==== the access goes, and comes back ====
  let policy = |id: &Value, enabled: bool| {
    core
      .write_raw(
        "UpdatePolicy",
        json!({ "id": id, "enabled": enabled }),
      )
      .unwrap();
  };
  let clock = Instant::now();
  policy(&private_policy, false);
  policy(&late_policy, false);
  let deleted = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (!exists(&cluster, "secret/late")
      && !exists(&cluster, "configmap/late-config"))
    .then(|| clock.elapsed())
  });
  // A restart would come after the time `hook_debounce_ms`.
  let restarted = wait::until(3 * SECS, SECS / 4, || {
    (rollouts(&cluster, "deployment/late") != 1).then_some(())
  });
  let kept = env("late", "TOKEN");
  let log = logs();
  checks.check(
    "when Cicada stops the access, Periphery deletes the Secret and the ConfigMap that it made",
    deleted.is_some()
      && log.contains(
        "Deleted the Secret cicada-e2e/late: Core rejects its source",
      )
      && log.contains(
        "Deleted the ConfigMap cicada-e2e/late-config: Core rejects its source",
      )
      && same_pod(&cluster),
    || {
      format!(
        "{:?}\n{:?}\n{}",
        secret_data(&cluster, "late"),
        configmap_data(&cluster, "late-config"),
        tail(&log, 12)
      )
    },
  );
  checks.check(
    "the workload does not restart at that time, and its pod in operation keeps the secret",
    restarted.is_none()
      && kept == "t1"
      && running_pod(&cluster, "late").as_ref() == Some(&late_pod),
    || {
      format!(
        "template version {}, {kept}\npod {late_pod:?} -> {:?}",
        rollouts(&cluster, "deployment/late"),
        running_pod(&cluster, "late")
      )
    },
  );
  cluster
    .kubectl_in(
      NAMESPACE,
      &["delete", "pod", &late_pod.0, "--wait=false"],
    )
    .unwrap();
  let new_pod_waits = wait::until(60 * SECS, SECS / 2, || {
    events(&cluster)
      .iter()
      .find(|event| {
        event.name.starts_with("late-")
          && event.name != late_pod.0
          && event.message.contains("not found")
      })
      .map(Event::to_string)
  });
  checks.check(
    "a pod that starts in that time waits for the objects: it does not start with no keys",
    new_pod_waits.is_some() && running_pod(&cluster, "late").is_none(),
    || {
      format!(
        "{new_pod_waits:?}\n{:?}",
        running_pod(&cluster, "late")
      )
    },
  );
  // The Role without its rules for the pods and the events:
  // Periphery makes the objects, and cannot start the pod that waits.
  cluster
    .apply(&role(&[RULES[0], RULES[1], RULES[4]]))
    .unwrap();
  let rule_gone = wait::until(30 * SECS, SECS / 10, || {
    (!can_list_pods(&cluster)).then_some(())
  });
  let clock = Instant::now();
  policy(&late_policy, true);
  policy(&private_policy, true);
  let back = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "late")? == map(&[("TOKEN", "t1")])
      && configmap_data(&cluster, "late-config")?
        == map(&[("late.txt", "late\n")]))
    .then(|| clock.elapsed())
  });
  let restart = wait::until(30 * SECS, SECS / 10, || {
    (rollouts(&cluster, "deployment/late") > 1)
      .then(|| clock.elapsed())
  });
  let rolled =
    rolled_out(&cluster, "deployment/late", KUBELET_DEADLINE);
  let rolled_after = clock.elapsed();
  let view = in_pod(&cluster, "late", LATE_VIEW);
  checks.check(
    "when Cicada gives the access again, Periphery makes the objects again, with their owner",
    back.is_some()
      && owned_by("secret/late", &["deployment/late"])
      && owned_by("configmap/late-config", &["deployment/late"])
      && same_pod(&cluster),
    || {
      format!(
        "{:?}\n{:?}\n{:?}",
        secret_data(&cluster, "late"),
        configmap_data(&cluster, "late-config"),
        owners(&cluster, "secret/late")
      )
    },
  );
  checks.check(
    "the workload with the restart annotation restarts one time when its objects are there again, and its pod has the secret and the file",
    restart.is_some()
      && rolled
      && view == "t1\nlate"
      && rollouts(&cluster, "deployment/late") == 2,
    || {
      format!(
        "restart: {restart:?}, rolled out: {rolled}, template version {}\n{view}",
        rollouts(&cluster, "deployment/late")
      )
    },
  );
  let cannot = "Periphery cannot start the pods of the namespace cicada-e2e that waited for a new object: they start at the next try of the kubelet";
  let told = wait::until(10 * SECS, SECS / 4, || {
    Some(
      logs()
        .lines()
        .filter(|line| line.contains(cannot))
        .map(String::from)
        .collect::<Vec<_>>(),
    )
    .filter(|lines| !lines.is_empty())
  })
  .unwrap_or_default();
  checks.check(
    "with no rule for the pods in its Role, Periphery makes the objects and restarts the workload as before. It tells one time that the pods start at the next try of the kubelet",
    rule_gone.is_some()
      && back.is_some()
      && rolled
      && told.len() == 1
      && told[0].contains(" INFO ")
      && told[0].contains("403 Forbidden")
      && same_pod(&cluster),
    || format!("the rule is gone: {rule_gone:?}\n{told:?}"),
  );
  cluster.apply(&role(&RULES)).unwrap();
  let rule_back = wait::until(30 * SECS, SECS / 10, || {
    can_list_pods(&cluster).then_some(())
  });
  checks.check(
    "the Role has its rule for the pods again",
    rule_back.is_some(),
    || {
      String::from(
        "the API server does not let Periphery list the pods",
      )
    },
  );
  checks.note(format!(
    "access stopped: the Secret and the ConfigMap are deleted after {}. Access given again: the two objects are there after {}, the Deployment has its restart after {}, and the rollout is complete after {:.2}s",
    secs(deleted.map(|after| after.as_secs_f64())),
    secs(back.map(|after| after.as_secs_f64())),
    secs(restart.map(|after| after.as_secs_f64())),
    rolled_after.as_secs_f32(),
  ));

  // ==== a new pod of Periphery ====
  // A change of the configuration of Periphery makes a new pod. Its
  // restarts wait for a longer time.
  let pod_log = |pod: &str| {
    cluster
      .kubectl_in(NAMESPACE, &["logs", pod, "--tail=-1"])
      .unwrap_or_default()
  };
  checks.check(
    "through all of this, Periphery operated in one pod, with no restart",
    same_pod(&cluster),
    || {
      format!(
        "{periphery_pod:?} -> {:?}",
        running_pod(&cluster, "periphery")
      )
    },
  );
  let first_log = core.scratch.join("periphery.1.log");
  let copy = follow_log(&cluster, &periphery_pod.0, &first_log);
  let objects = [
    "secret/app",
    "configmap/app-config",
    "secret/cache",
    "secret/quiet",
    "configmap/agent-config",
    "secret/bad-ok",
    "secret/late",
    "configmap/late-config",
    "configmap/foreign",
    "secret/theirs",
  ];
  let all_workloads = [
    "deployment/app",
    "statefulset/cache",
    "daemonset/agent",
    "deployment/quiet",
    "deployment/late",
    "deployment/forms",
    "deployment/rival",
    "deployment/a-rival",
    "deployment/bad",
  ];
  let state = || {
    (
      objects.map(|object| resource_version(&cluster, object)),
      all_workloads.map(|workload| rollouts(&cluster, workload)),
    )
  };
  let before = state();
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "set",
        "env",
        "deployment/periphery",
        &format!(
          "CICADA_HOOK_DEBOUNCE_MS={}",
          LONG_DEBOUNCE.as_millis()
        ),
      ],
    )
    .unwrap();
  let ready = cluster.rollout_ok(NAMESPACE, "periphery", 120 * SECS);
  let second = running_pod(&cluster, "periphery").unwrap_or_default();
  // One mount for each object that a workload declares.
  let mounts = [
    "kubernetes:secret:cicada-e2e/app",
    "kubernetes:configmap:cicada-e2e/app-config",
    "kubernetes:secret:cicada-e2e/cache",
    "kubernetes:secret:cicada-e2e/quiet",
    "kubernetes:configmap:cicada-e2e/agent-config",
    "kubernetes:secret:cicada-e2e/bad-ok",
    "kubernetes:secret:cicada-e2e/theirs",
    "kubernetes:secret:cicada-e2e/late",
    "kubernetes:configmap:cicada-e2e/late-config",
  ];
  let mounted = wait::until(30 * SECS, SECS / 4, || {
    let log = pod_log(&second.0);
    mounts
      .iter()
      .all(|key| {
        log.lines().any(|line| {
          line.contains("[DECLARED] Starting")
            && line.ends_with(&format!("| {key}"))
        })
      })
      .then_some(())
  });
  // A write comes with the first sync, and a restart comes after
  // the time `hook_debounce_ms`.
  let moved = wait::until(LONG_DEBOUNCE + 2 * SECS, SECS / 4, || {
    Some(state()).filter(|state| *state != before)
  });
  checks.check(
    "a new pod of Periphery finds the objects with their keys and their owners: it writes no object, and restarts no workload",
    ready
      && second.0 != periphery_pod.0
      && mounted.is_some()
      && moved.is_none()
      && before.0.iter().all(|version| !version.is_empty()),
    || {
      format!(
        "ready: {ready}, pod {second:?}, mounts: {mounted:?}\n{before:?}\n{moved:?}\n{}",
        tail(&pod_log(&second.0), 15)
      )
    },
  );
  // The first pod is gone: its log has the lines of its shutdown.
  let _ = wait::until(60 * SECS, SECS / 4, || {
    cluster
      .kubectl_in(NAMESPACE, &["get", "pod", &periphery_pod.0])
      .is_err()
      .then_some(())
  });
  let mut pod_logs = vec![copied_log(copy, &first_log)];

  // ==== a change a short time before Periphery stops ====
  // A restart waits for the time `hook_debounce_ms` after the write
  // of the change, and this Periphery gets the signal to stop in
  // that time. A new Periphery finds no change and restarts
  // nothing: the restarts that wait must come before Periphery
  // stops.
  let second_log = core.scratch.join("periphery.2.log");
  let copy = follow_log(&cluster, &second.0, &second_log);
  let others = ["deployment/late", "deployment/forms"];
  let before =
    restartable.map(|workload| rollouts(&cluster, workload));
  let others_before =
    others.map(|workload| rollouts(&cluster, workload));
  let all_have = |password: &str| {
    configmap_data(&cluster, "app-config") == Some(config(password))
      && configmap_data(&cluster, "agent-config")
        == Some(config(password))
      && ["app", "cache", "quiet", "bad-ok", "theirs"].iter().all(
        |name| {
          secret_value(&cluster, name, "DB_PASSWORD") == password
        },
      )
  };
  update_secret(&core, &fx.db_password, "pw4");
  let written = wait::until(30 * SECS, SECS / 20, || {
    all_have("pw4").then(Instant::now)
  });
  cluster
    .kubectl_in(
      NAMESPACE,
      &["scale", "deployment/periphery", "--replicas=0"],
    )
    .unwrap();
  let away = wait::until(60 * SECS, SECS / 10, || {
    cluster
      .kubectl_in(
        NAMESPACE,
        &["get", "pods", "-l", "app=periphery", "-o", "name"],
      )
      .ok()?
      .is_empty()
      .then(Instant::now)
  });
  let stopped_in =
    written.zip(away).map(|(written, away)| away - written);
  pod_logs.push(copied_log(copy, &second_log));
  // No Periphery operates at this time.
  let restarted = wait::until(30 * SECS, SECS / 10, || {
    restartable
      .iter()
      .zip(&before)
      .all(|(workload, before)| {
        rollouts(&cluster, workload) > *before
      })
      .then_some(())
  });
  let rolled = restartable
    .iter()
    .all(|workload| rolled_out(&cluster, workload, 120 * SECS));
  let view = in_pod(&cluster, "app", VIEW);
  let after =
    restartable.map(|workload| rollouts(&cluster, workload));
  let others_after =
    others.map(|workload| rollouts(&cluster, workload));
  checks.check(
    "a change a short time before Periphery stops restarts each workload with the annotation one time: Periphery does the restarts that wait, and then it stops",
    stopped_in.is_some_and(|time| time + SECS < LONG_DEBOUNCE)
      && restarted.is_some()
      && rolled
      && view == "pw4\ndb: postgres://app:pw4@db/app"
      && before.iter().zip(&after).all(|(before, after)| before + 1 == *after)
      && others_before == others_after,
    || {
      format!(
        "from the writes to no pod: {stopped_in:?} (a restart waits {LONG_DEBOUNCE:?})\n{before:?} -> {after:?}, {others_before:?} -> {others_after:?}\n{view}\n{}",
        tail(&pod_logs[1], 25)
      )
    },
  );
  let left = pod_logs.iter().all(|log| {
    log.contains(
      "[ENV] Leaving the Kubernetes Secret cicada-e2e/app in place",
    ) && log.contains(
      "[K8S] Leaving the ConfigMap cicada-e2e/app-config in place",
    )
  });
  // A pod that does not stop is killed after 30 seconds.
  checks.check(
    "Periphery stops in a short time when its pod goes, and the objects stay with their keys",
    stopped_in.is_some_and(|time| time < 20 * SECS)
      && left
      && all_have("pw4"),
    || {
      format!(
        "from the writes to no pod: {stopped_in:?}\n{:?}\n{:?}\n{}",
        secret_data(&cluster, "app"),
        configmap_data(&cluster, "app-config"),
        pod_logs
          .iter()
          .map(|log| tail(log, 12))
          .collect::<Vec<_>>()
          .join("\n----\n")
      )
    },
  );
  let signal = logged_after(&pod_logs[1], 0.0, "Received SIGTERM");
  checks.note(format!(
    "secret changed, and Periphery scaled to no pod: the pod is gone {} after the writes. In its log: the restart of deployment/app started {} after the signal to stop",
    secs(stopped_in.map(|time| time.as_secs_f64())),
    secs(signal.and_then(|signal| {
      logged_after(
        &pod_logs[1],
        signal,
        "Running 'rollout restart deployment/app in cicada-e2e'",
      )
    })),
  ));

  // ==== a change while no Periphery operates ====
  update_secret(&core, &fx.db_password, "pw5");
  let before =
    restartable.map(|workload| rollouts(&cluster, workload));
  let clock = Instant::now();
  cluster
    .kubectl_in(
      NAMESPACE,
      &["scale", "deployment/periphery", "--replicas=1"],
    )
    .unwrap();
  let secret = wait::until(60 * SECS, SECS / 10, || {
    (secret_value(&cluster, "app", "DB_PASSWORD") == "pw5")
      .then(|| clock.elapsed())
  });
  let restart = wait::until(60 * SECS, SECS / 10, || {
    restartable
      .iter()
      .zip(&before)
      .all(|(workload, before)| {
        rollouts(&cluster, workload) > *before
      })
      .then(|| clock.elapsed())
  });
  let rolled = restartable
    .iter()
    .all(|workload| rolled_out(&cluster, workload, 120 * SECS));
  let rolled_after = clock.elapsed();
  let view = in_pod(&cluster, "app", VIEW);
  let after =
    restartable.map(|workload| rollouts(&cluster, workload));
  checks.check(
    "a change in Cicada while no Periphery operated is in the objects when Periphery starts, and each workload with the annotation restarts one time: its objects had other keys",
    secret.is_some()
      && restart.is_some()
      && rolled
      && view == "pw5\ndb: postgres://app:pw5@db/app"
      && all_have("pw5")
      && before.iter().zip(&after).all(|(before, after)| before + 1 == *after),
    || {
      format!(
        "Secret: {secret:?}, restart: {restart:?}, rolled out: {rolled}\n{view}\n{before:?} -> {after:?}"
      )
    },
  );
  let third = running_pod(&cluster, "periphery").unwrap_or_default();
  pod_logs.push(pod_log(&third.0));
  // The restart of `app` is for its Secret and its ConfigMap: it
  // comes the time `hook_debounce_ms` after the last of the two
  // writes.
  let wrote = [
    "Wrote the Kubernetes Secret cicada-e2e/app (",
    "Wrote the ConfigMap cicada-e2e/app-config (",
  ]
  .iter()
  .filter_map(|needle| logged_after(&pod_logs[2], 0.0, needle))
  .reduce(f64::min);
  let waited = wrote.and_then(|wrote| {
    logged_after(
      &pod_logs[2],
      wrote,
      "Running 'rollout restart deployment/app in cicada-e2e'",
    )
  });
  let debounce = LONG_DEBOUNCE.as_secs_f64();
  checks.check(
    "a restart waits for the time hook_debounce_ms of the configuration of Periphery",
    waited.is_some_and(|waited| {
      (debounce - 0.1..debounce + 3.0).contains(&waited)
    }),
    || format!("{waited:?}\n{}", tail(&pod_logs[2], 25)),
  );
  checks.note(format!(
    "Periphery scaled to one pod after a change in Cicada: the Secret has the change after {}, the workloads have their restart after {} (the restarts of this pod wait {}s: the restart of deployment/app started {} after the first write), the rollouts are complete after {:.2}s",
    secs(secret.map(|after| after.as_secs_f64())),
    secs(restart.map(|after| after.as_secs_f64())),
    LONG_DEBOUNCE.as_secs(),
    secs(waited),
    rolled_after.as_secs_f32(),
  ));

  // ==== the end: the other namespace, and the counts ====
  let allowed = cluster
    .kubectl(&[
      "auth",
      "can-i",
      "create",
      "secrets",
      "-n",
      OTHER_NAMESPACE,
      "--as",
      PERIPHERY_USER,
    ])
    .unwrap_or_else(|e| format!("{e:#}"));
  let elsewhere = cluster
    .kubectl_in(OTHER_NAMESPACE, &["get", "secrets", "-o", "name"])
    .unwrap_or_else(|e| format!("{e:#}"));
  checks.check(
    "Periphery makes no object for a workload in a namespace that is not in kubernetes_discover, although the Role permits it",
    allowed == "yes" && elsewhere.is_empty(),
    || format!("can-i: {allowed}\n{elsewhere}"),
  );
  // The first pods did not restart. Each of the four changes of the
  // secret restarted the three workloads with the annotation. The
  // Deployment `quiet` had the annotation for the last three
  // changes. The objects of `late` came again one time.
  let template_versions = [
    ("deployment/app", 5u64),
    ("statefulset/cache", 5),
    ("daemonset/agent", 5),
    ("deployment/quiet", 4),
    ("deployment/late", 2),
    ("deployment/forms", 1),
    ("deployment/rival", 1),
    ("deployment/a-rival", 1),
    ("deployment/bad", 1),
  ]
  .map(|(workload, want)| {
    (workload, want, rollouts(&cluster, workload))
  });
  checks.check(
    "each workload restarted one time for each change of its objects, and not for a different cause",
    template_versions.iter().all(|(_, want, got)| want == got)
      && web_rollouts == 5,
    || format!("{template_versions:?}, web before its deletion: {web_rollouts}"),
  );
  // The mount of an object that Periphery did not make stops with
  // an error line each time Periphery tries it. The Secret was
  // deleted while the first pod operated: the subsequent pods have
  // no line for it.
  let unexpected = pod_logs
    .iter()
    .flat_map(|log| log.lines())
    .filter(|line| {
      line.contains(" ERROR ")
        && !line.contains("cicada-e2e/foreign")
        && !line.contains("cicada-e2e/theirs")
    })
    .take(5)
    .collect::<Vec<_>>();
  let errors_for = |object: &str| {
    pod_logs
      .iter()
      .map(|log| {
        log
          .lines()
          .filter(|line| {
            line.contains(" ERROR ") && line.contains(object)
          })
          .count()
      })
      .collect::<Vec<_>>()
  };
  let foreign_errors = errors_for("cicada-e2e/foreign");
  let theirs_errors = errors_for("cicada-e2e/theirs");
  checks.check(
    "no error lines in the logs of the three pods of Periphery, but the lines for the objects that Periphery did not make, while they are there",
    pod_logs.len() == 3
      && pod_logs.iter().all(|log| !log.is_empty())
      && unexpected.is_empty()
      && foreign_errors.iter().all(|lines| *lines > 0)
      && theirs_errors[0] > 0
      && theirs_errors[1..].iter().all(|lines| *lines == 0),
    || {
      format!(
        "{unexpected:?}\nfor the ConfigMap {foreign_errors:?}, for the Secret {theirs_errors:?}"
      )
    },
  );
  checks.note(format!(
    "error lines in the three pods of Periphery for the ConfigMap that Periphery did not make: {foreign_errors:?} (a mount that stopped starts again only after some minutes, or after a change of its workload); for the Secret, until its deletion: {theirs_errors:?}"
  ));

  // ==== the Role is sufficient, and has no verb too many ====
  let (requests, audit_error) = match audited_requests(&cluster) {
    Ok(requests) => (requests, String::new()),
    Err(e) => (Vec::new(), format!("{e:#}")),
  };
  // While the Role had no rule for the pods, Periphery made two
  // objects, and tried to list the pods after each of them.
  let refused = requests
    .iter()
    .filter(|request| matches!(request.code, 401 | 403))
    .map(Request::to_string)
    .collect::<Vec<_>>();
  checks.check(
    "the API server permitted each request of the service account of Periphery. The only exceptions are the two lists of the pods while the Role had no rule for them",
    !requests.is_empty()
      && refused == ["list /pods cicada-e2e/ -> 403"; 2],
    || format!("{audit_error}\n{refused:?}"),
  );
  let role = RULES
    .iter()
    .flat_map(|(group, resources, verbs)| {
      resources.iter().flat_map(move |resource| {
        verbs.iter().map(move |verb| {
          (group.to_string(), resource.to_string(), verb.to_string())
        })
      })
    })
    .collect::<BTreeSet<_>>();
  let used = requests
    .iter()
    .map(|request| {
      (
        request.group.clone(),
        request.resource.clone(),
        request.verb.clone(),
      )
    })
    .collect::<BTreeSet<_>>();
  let verbs = |set: &BTreeSet<(String, String, String)>| {
    let mut by_resource = BTreeMap::<String, Vec<&str>>::new();
    for (group, resource, verb) in set {
      by_resource
        .entry(if group.is_empty() {
          resource.clone()
        } else {
          format!("{group}/{resource}")
        })
        .or_default()
        .push(verb.as_str());
    }
    by_resource
      .iter()
      .map(|(resource, verbs)| {
        format!("{resource}: {}", verbs.join(" "))
      })
      .collect::<Vec<_>>()
      .join("; ")
  };
  checks.check(
    "Periphery used no verb that is not in the Role",
    !used.is_empty() && used.is_subset(&role),
    || format!("{:?}", used.difference(&role).collect::<Vec<_>>()),
  );
  checks.check(
    "Periphery used each verb of the Role on each of its resources",
    role.is_subset(&used),
    || verbs(&role.difference(&used).cloned().collect()),
  );
  checks.note(format!(
    "verbs that Periphery used, from the audit log of the API server ({} requests): {}",
    requests.len(),
    verbs(&used)
  ));
  // A read of an object that is not there has the status 404:
  // Periphery makes the object after it.
  let other = requests
    .iter()
    .filter(|request| {
      !(200..300).contains(&request.code)
        && !(request.verb == "get" && request.code == 404)
    })
    .map(Request::to_string)
    .collect::<BTreeSet<_>>();
  checks.note(format!(
    "requests of Periphery with a status that is not 2xx, without the reads of objects that are not there: {other:?}"
  ));
  let outside = requests
    .iter()
    .filter(|request| request.namespace != NAMESPACE)
    .map(Request::to_string)
    .collect::<BTreeSet<_>>();
  checks.check(
    "Periphery sent no request for a different namespace than the one in kubernetes_discover",
    !requests.is_empty() && outside.is_empty(),
    || format!("{outside:?}"),
  );
  let count = |verb: &str, resource: &str, name: &str| {
    requests
      .iter()
      .filter(|request| {
        request.verb == verb
          && request.resource == resource
          && request.name == name
          && (200..300).contains(&request.code)
      })
      .count()
  };
  // Periphery made the Secret and the ConfigMap of `late` again
  // after their deletion. The objects of `web` are of three
  // workloads with that name: Periphery made them one time for each
  // of these workloads.
  let made = [
    ("secrets", "app", 1usize, 1usize),
    ("configmaps", "app-config", 1, 1),
    ("secrets", "cache", 1, 1),
    ("secrets", "quiet", 1, 1),
    ("configmaps", "agent-config", 1, 1),
    ("secrets", "web", 3, 3),
    ("configmaps", "web-config", 3, 3),
    ("secrets", "app-staging-app-prod", 1, 1),
    ("secrets", "forms-staging", 1, 1),
    ("secrets", "forms-renamed", 1, 1),
    ("secrets", "forms-file", 1, 1),
    ("secrets", "bad-ok", 1, 1),
    ("secrets", "theirs", 1, 1),
    ("secrets", "late", 2, 2),
    ("configmaps", "late-config", 2, 2),
  ]
  .map(|(resource, name, least, most)| {
    (resource, name, least, most, count("create", resource, name))
  });
  let creates = requests
    .iter()
    .filter(|request| request.verb == "create")
    .count();
  let deletes = requests
    .iter()
    .filter(|request| {
      request.verb == "delete" && request.resource != "pods"
    })
    .map(Request::to_string)
    .collect::<BTreeSet<_>>();
  // Periphery deletes an object in three conditions. Cicada rejects
  // the source of the object: the two objects of `late`. No workload
  // declares the object any more, and its workload stays: the
  // previous object of the renamed spec of `forms`, and the three
  // objects of `forms` after its annotations went. The object has
  // only owners that do not declare it: the objects of the previous
  // Deployment `web`, if Kubernetes did not delete them before
  // Periphery read them.
  let deletes_of = |name: &str| {
    requests
      .iter()
      .filter(|request| {
        request.verb == "delete"
          && request.resource != "pods"
          && request.name == name
      })
      .count()
  };
  let made_again = (deletes_of("web"), deletes_of("web-config"));
  checks.check(
    "Periphery made each object one time, and one time again after each deletion of it. It deleted only the two objects with a source that Cicada rejected, the four objects that no workload declared any more, and the objects of the workload that was deleted and applied again immediately",
    made
      .iter()
      .all(|(_, _, least, most, got)| (least..=most).contains(&got))
      && creates == made.iter().map(|made| made.4).sum::<usize>()
      && count("delete", "secrets", "late") == 1
      && count("delete", "configmaps", "late-config") == 1
      && [
        "forms-staging",
        "app-staging-app-prod",
        "forms-renamed",
        "forms-file",
      ]
      .iter()
      .all(|name| count("delete", "secrets", name) == 1)
      && made_again.0 <= 1
      && made_again.1 <= 1
      && deletes.len() == 6 + made_again.0 + made_again.1,
    || format!("made {made:?}, all: {creates}\ndeleted {deletes:?}"),
  );
  // Periphery deleted the pods that waited for a volume for a long
  // time: the first pods of `app` and `agent`, and the first pod of
  // `late`. It changed the pods that used a new Secret in their
  // environment. A pod that is new when Periphery makes its Secret
  // can be one of them: the number of changes is not constant.
  let of_pods = |verb: &str| {
    requests
      .iter()
      .filter(|request| {
        request.resource == "pods"
          && request.verb == verb
          && (200..300).contains(&request.code)
      })
      .map(|request| request.name.clone())
      .collect::<BTreeSet<_>>()
  };
  let (deleted_pods, changed_pods) =
    (of_pods("delete"), of_pods("patch"));
  let with_secret_in_environment =
    ["app-", "quiet-", "cache-", "web-", "late-"];
  checks.check(
    "Periphery deleted only the three pods that waited for a volume, and changed only pods of workloads with a Secret in their environment",
    deleted_pods
      == [&app.0, &agent.0, &late_waiting]
        .map(|pod| pod.name.clone())
        .into()
      && [&quiet.0, &cache.0, &late_new]
        .iter()
        .all(|pod| changed_pods.contains(&pod.name))
      && changed_pods.iter().all(|pod| {
        with_secret_in_environment
          .iter()
          .any(|app| pod.starts_with(app))
      }),
    || format!("deleted {deleted_pods:?}\nchanged {changed_pods:?}"),
  );
  checks
    .note(format!("pods that Periphery changed: {changed_pods:?}"));
  // After the write that makes an object, each change of its
  // contents is one more write. The Secret `app` got one more write
  // for its second owner. An object of `web` got no write for a new
  // owner: Periphery does not add an owner to an object of a
  // workload that is gone.
  let writes = [
    ("secrets", "app", 5usize, 5usize),
    ("configmaps", "app-config", 4, 4),
    ("secrets", "cache", 4, 4),
    ("secrets", "quiet", 4, 4),
    ("configmaps", "agent-config", 4, 4),
    ("secrets", "web", 4, 4),
    ("configmaps", "web-config", 1, 1),
    ("secrets", "app-staging-app-prod", 1, 1),
    ("secrets", "forms-staging", 0, 0),
    ("secrets", "forms-renamed", 1, 1),
    ("secrets", "forms-file", 0, 0),
    ("secrets", "bad-ok", 3, 3),
    ("secrets", "theirs", 2, 2),
    ("configmaps", "foreign", 0, 0),
    ("secrets", "late", 0, 0),
    ("configmaps", "late-config", 0, 0),
  ]
  .map(|(resource, name, least, most)| {
    (resource, name, least, most, count("patch", resource, name))
  });
  // Each of the three workloads with the name `web` got new objects.
  let web_requests =
    [("secrets", "web", 7), ("configmaps", "web-config", 4)].map(
      |(resource, name, want)| {
        (
          want,
          count("create", resource, name),
          count("patch", resource, name),
        )
      },
    );
  checks.check(
    "Periphery wrote each object one time for each change of its contents: no write after kubectl apply, none for an object with no mount, and none from a new pod",
    writes
      .iter()
      .all(|(_, _, least, most, got)| (least..=most).contains(&got))
      && web_requests
        .iter()
        .all(|(want, made, written)| made + written == *want),
    || format!("{writes:?}\nweb: {web_requests:?}"),
  );
  let kept = |deleted: usize| match deleted {
    0 => "Kubernetes deleted it, and Periphery made it again",
    _ => {
      "Periphery read it before Kubernetes deleted it, deleted it, and made it again"
    }
  };
  checks.note(format!(
    "Deployment deleted and applied again immediately: the Secret: {}; the ConfigMap: {}",
    kept(made_again.0),
    kept(made_again.1),
  ));
  let restarts = [
    ("deployments", "app", 4usize),
    ("statefulsets", "cache", 4),
    ("daemonsets", "agent", 4),
    ("deployments", "quiet", 3),
    ("deployments", "web", 4),
    ("deployments", "late", 1),
  ]
  .map(|(resource, name, want)| {
    (resource, name, want, count("patch", resource, name))
  });
  let workload_patches = requests
    .iter()
    .filter(|request| {
      request.verb == "patch" && request.group == "apps"
    })
    .count();
  checks.check(
    "Periphery restarted only the workloads with the restart annotation, one time for each change",
    restarts.iter().all(|(_, _, want, got)| want == got)
      && workload_patches == 20,
    || format!("{restarts:?}, all: {workload_patches}"),
  );

  // For a look after the test: the cluster goes with its pods.
  let _ = std::fs::write(
    core.scratch.join("periphery.pods.log"),
    pod_logs.join("\n==== the next pod ====\n"),
  );
  let _ = std::fs::write(
    core.scratch.join("periphery.requests.log"),
    requests
      .iter()
      .map(|request| format!("{request}\n"))
      .collect::<String>(),
  );
  checks.note(format!(
    "the test took {:.0}s",
    began.elapsed().as_secs_f32()
  ));

  drop(cluster);
  drop(core);
  checks.finish();
}

/// The names of the Jobs in the namespace of the test.
fn jobs(cluster: &Cluster) -> BTreeSet<String> {
  cluster
    .kubectl_in(
      NAMESPACE,
      &["get", "jobs", "-o", "jsonpath={.items[*].metadata.name}"],
    )
    .unwrap_or_default()
    .split_whitespace()
    .map(String::from)
    .collect()
}

/// Waits until the Job `name` is complete. The result is the output
/// of its pod. If the Job is not complete after `timeout`, the
/// result is the error, with the pods of the Job.
fn job_output(
  cluster: &Cluster,
  name: &str,
  timeout: Duration,
) -> Result<String, String> {
  let job = format!("job/{name}");
  cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "wait",
        "--for=condition=complete",
        &job,
        &format!("--timeout={}s", timeout.as_secs()),
      ],
    )
    .and_then(|_| cluster.kubectl_in(NAMESPACE, &["logs", &job]))
    .map_err(|e| {
      format!(
        "{e:#}\n{}",
        cluster
          .kubectl_in(
            NAMESPACE,
            &[
              "get",
              "pods",
              "-l",
              &format!("job-name={name}"),
              "-o",
              "wide",
            ],
          )
          .unwrap_or_else(|e| format!("{e:#}"))
      )
    })
}

/// The pod of a Job.
#[derive(Debug, Clone, Default, PartialEq)]
struct JobPod {
  name: String,
  /// The id that the cluster gave to the pod.
  uid: String,
  /// The phase of the pod: `Pending` while it waits.
  phase: String,
  /// The time at which Periphery changed the pod: the annotation
  /// `cicada.moghtech.com/objects-ready`. Empty if Periphery did not
  /// change the pod.
  changed: String,
  /// The time at which the container of the pod started. Empty if
  /// the container did not complete.
  started: String,
}

/// The first pod of the Job `name`, and the number of its pods.
fn job_pod(cluster: &Cluster, name: &str) -> (JobPod, usize) {
  let text =
    |value: &Value| value.as_str().unwrap_or_default().to_string();
  let pods = cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        "pods",
        "-l",
        &format!("job-name={name}"),
        "-o",
        "json",
      ],
    )
    .ok()
    .and_then(|list| serde_json::from_str::<Value>(&list).ok())
    .unwrap_or_default();
  let pods = pods["items"].as_array().cloned().unwrap_or_default();
  let pod = pods
    .first()
    .map(|pod| JobPod {
      name: text(&pod["metadata"]["name"]),
      uid: text(&pod["metadata"]["uid"]),
      phase: text(&pod["status"]["phase"]),
      changed: text(
        &pod["metadata"]["annotations"]
          ["cicada.moghtech.com/objects-ready"],
      ),
      started: text(
        &pod["status"]["containerStatuses"][0]["state"]["terminated"]
          ["startedAt"],
      ),
    })
    .unwrap_or_default();
  (pod, pods.len())
}

/// The events of the kubelet for the pod `pod` that tell of an
/// object of `objects` that was not there. The kubelet also gives
/// events for other volumes of a pod: they are not in the result.
fn waited_for(
  cluster: &Cluster,
  pod: &str,
  objects: &[&str],
) -> Vec<String> {
  events(cluster)
    .iter()
    .filter(|event| {
      event.name == pod
        && (event.reason == "FailedMount" || event.reason == "Failed")
        && objects.iter().any(|object| {
          event.message.contains(&format!("{object:?}"))
        })
    })
    .map(Event::to_string)
    .collect()
}

/// The id that the cluster gave to an object (`secret/app`). A new
/// object with the same name has a different id. The result is empty
/// if the object is not there.
fn uid(cluster: &Cluster, object: &str) -> String {
  cluster
    .kubectl_in(
      NAMESPACE,
      &["get", object, "-o", "jsonpath={.metadata.uid}"],
    )
    .unwrap_or_default()
}

/// Sends the delete that the garbage collector of Kubernetes sends
/// for an object (`secrets/app`): the id of the object is the only
/// condition of the delete. The result is an error if Kubernetes
/// rejects the delete.
fn collector_delete(
  cluster: &Cluster,
  scratch: &Path,
  object: &str,
  id: &str,
) -> mogh_error::anyhow::Result<String> {
  let options = scratch.join("delete-options.json");
  std::fs::write(
    &options,
    json!({ "kind": "DeleteOptions", "apiVersion": "v1", "preconditions": { "uid": id } })
      .to_string(),
  )?;
  cluster.kubectl(&[
    "delete",
    "--raw",
    &format!("/api/v1/namespaces/{NAMESPACE}/{object}"),
    "-f",
    &options.display().to_string(),
  ])
}

/// Sends the command for a forced sync to the device `name`. With
/// it, Periphery reads its lists of workloads again immediately.
/// The result tells if Cicada delivered the command.
fn force_sync(core: &Core, name: &str) -> bool {
  let Some(device) = core.device_named(name) else {
    return false;
  };
  core
    .write_raw(
      "SendDeviceCommand",
      json!({ "device": device["id"], "command": { "type": "ForceSync", "params": {} } }),
    )
    .is_ok_and(|sent| sent["delivered"] == true)
}

/// A Periphery in the cluster with `kubernetes_discover`, and a
/// CronJob and a Job that declare their objects. The rule for the
/// CronJobs and the Jobs is optional in the Role: it comes and goes
/// while Periphery operates. The test makes sure of these things:
///
/// * With no rule for the two types in its Role, Periphery is ready
///   and makes the objects of the other workloads. It tells one time
///   for each of the two types that it does not read their
///   annotations. A Job of the CronJob waits.
/// * The rule comes. After a forced sync of the device, Periphery
///   makes the objects of the CronJob, with the CronJob as their
///   owner. Periphery does not restart for this. The Job that waited
///   completes: Periphery changes its pod, and does not delete it.
///   A subsequent Job of the CronJob starts with the secret and the
///   file, with no error of the kubelet.
/// * A new Job gets its objects while Periphery operates, with the
///   Job as their owner, and its pod completes.
/// * A change in Cicada changes the objects. Periphery restarts
///   nothing: the annotation for a restart has no effect on a
///   CronJob.
/// * A Job that is deleted and applied again immediately has new
///   objects, and its pod completes.
/// * Kubernetes deletes the objects of the Job with the Job, and
///   Periphery does not make them again.
/// * The rule goes away. After a forced sync, Periphery tells this,
///   stops the mounts of the objects of the CronJob, and deletes the
///   objects: it cannot read the CronJob, which is still there. A
///   change in Cicada does not make them again.
/// * The rule comes back. A new pod of Periphery makes the objects of
///   the CronJob again, with the change.
/// * A workload declares an object, and the only owner of the object
///   is in its deletion. Periphery deletes the object and makes it
///   again. A quota of the namespace rejects the new object until
///   the test removes the quota: Periphery tries again. The delete
///   of the garbage collector for the first object does not apply to
///   the new object.
/// * A second workload declares an object, and an owner of the
///   object is in the cluster. Periphery adds the second owner, and
///   does not make the object again.
/// * A workload gives `keys=` in its spec. Periphery makes no Secret
///   while the environment does not have one of the secrets, and it
///   reads the secrets one time only in that condition. After that,
///   the Secret has only the secrets that `keys=` names. Periphery
///   deletes the Secret when one of them is deleted.
/// * That workload has the annotation for a restart. A change of a
///   secret that `keys=` does not name gives no write to its Secret,
///   and no restart. A change of a secret that `keys=` names gives
///   one restart.
/// * Periphery uses only the verbs `list` and `watch` on the two
///   types, and it deletes no pod. The restart of the workload with
///   `keys=` is the only restart that it sends.
#[test]
#[ignore]
fn cronjobs_and_jobs_declare_their_objects() {
  skip_unless_enabled!();
  let began = Instant::now();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("k8s_batch", 9402);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let core_in_cluster = core.container_address.clone().unwrap();
  let cluster =
    Cluster::up_audited(&core.scratch, &[PERIPHERY_USER]).unwrap();
  // The Role has no rule for the CronJobs and the Jobs at the start.
  let without_rule = &RULES[..4];
  cluster
    .apply(&SETUP.replace("{rules}", &rules_yaml(without_rule)))
    .unwrap();
  let fx = fixtures(&core);
  let rule_id = trust_cluster(
    &core,
    &cluster,
    &core_in_cluster,
    NAMESPACE,
    "cicada-periphery",
    "periphery",
    &[],
  )
  .unwrap();
  core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "pods", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "device_delete_after_disconnect_secs": 600, "rule_id": rule_id, "groups": ["k8s"], "cidr_whitelist": null }),
    )
    .unwrap();
  let image = cluster.import_periphery_image().unwrap();
  let logs = || cluster.pod_logs(NAMESPACE, "app=periphery");
  let prod = |password: &str| {
    map(&[
      ("API_KEY", "k1"),
      ("DB_PASSWORD", password),
      ("SHARED", "parent"),
    ])
  };
  let config = |password: &str| {
    let file = format!("db: postgres://app:{password}@db/app\n");
    map(&[("config.yaml", file.as_str()), ("plain.txt", "plain\n")])
  };
  let shown = |password: &str| {
    format!("{password}\ndb: postgres://app:{password}@db/app")
  };
  let owned_by = |object: &str, workload: &str| {
    owners(&cluster, object)
      == Some(BTreeSet::from([owner(&cluster, workload)]))
  };
  // The objects of the CronJob have the keys of `password`.
  let of_cronjob = |password: &str| {
    secret_data(&cluster, "report") == Some(prod(password))
      && configmap_data(&cluster, "report-config")
        == Some(config(password))
  };
  let can_list_batch = |cluster: &Cluster| {
    can_list(cluster, "cronjobs") && can_list(cluster, "jobs")
  };
  let lines = |log: &str, needle: &str| {
    log
      .lines()
      .filter(|line| line.contains(needle))
      .map(String::from)
      .collect::<Vec<_>>()
  };
  // The lines of the log of Periphery that tell that it does not
  // read the annotations of a type of workload, and that it reads
  // them.
  let not_read = |log: &str, kind: &str| {
    lines(
      log,
      &format!(
        "Periphery does not read the annotations of the {kind} in cicada-e2e"
      ),
    )
  };
  let read_again = |log: &str, kind: &str| {
    lines(
      log,
      &format!(
        "Periphery reads the annotations of the {kind} in cicada-e2e: its Role has the rule for them"
      ),
    )
  };
  // The lines of a log with a warning or an error.
  let troubles = |log: &str| {
    log
      .lines()
      .filter(|line| {
        line.contains(" WARN ") || line.contains(" ERROR ")
      })
      .map(String::from)
      .collect::<Vec<_>>()
  };

  // ==== no rule for the CronJobs and the Jobs ====
  cluster
    .apply(&format!(
      "{CRONJOB}---\n{}",
      plain(
        NAMESPACE,
        "plain",
        &[("environments", "app/prod|secret=plain")]
      ),
    ))
    .unwrap();
  // A Job of the CronJob, before its objects are there.
  let waiting_since = Instant::now();
  let early = cluster.kubectl_in(
    NAMESPACE,
    &["create", "job", "--from=cronjob/report", "run0"],
  );
  let clock = Instant::now();
  cluster
    .apply(
      &PERIPHERY
        .replace("{image}", &image)
        .replace("{core}", &core_in_cluster),
    )
    .unwrap();
  let ready = cluster.rollout_ok(NAMESPACE, "periphery", 120 * SECS);
  let made = wait::until(60 * SECS, SECS / 10, || {
    (secret_data(&cluster, "plain")? == prod("pw1"))
      .then(|| clock.elapsed())
  });
  let first_pod =
    running_pod(&cluster, "periphery").unwrap_or_default();
  checks.check(
    "with no rule for the CronJobs and the Jobs in its Role, Periphery is ready, and makes the Secret that a Deployment declares",
    ready && made.is_some() && !first_pod.0.is_empty(),
    || tail(&logs(), 15),
  );
  // Periphery tries a rejected list two times again, after 1 second
  // and after 2 seconds, before it tells.
  let told = wait::until(30 * SECS, SECS / 4, || {
    let log = logs();
    (!not_read(&log, "cronjobs").is_empty()
      && !not_read(&log, "jobs").is_empty())
    .then_some(())
  });
  // A second line for a type has the time to come.
  std::thread::sleep(5 * SECS);
  let log = logs();
  let (cronjobs, of_jobs) =
    (not_read(&log, "cronjobs"), not_read(&log, "jobs"));
  let (waiting_pod, _) = job_pod(&cluster, "run0");
  checks.check(
    "Periphery tells one time for each of the two types that it does not read their annotations, and that the rule is optional. It makes no object for the CronJob, and the pod of a Job of the CronJob waits",
    told.is_some()
      && cronjobs.len() == 1
      && of_jobs.len() == 1
      && cronjobs.iter().chain(&of_jobs).all(|line| {
        line.contains(" INFO ")
          && line.contains("the rule is optional")
          && line.contains("403 Forbidden")
      })
      && !exists(&cluster, "secret/report")
      && !exists(&cluster, "configmap/report-config")
      && early.is_ok()
      && waiting_pod.phase == "Pending"
      && !waiting_pod.uid.is_empty(),
    || format!("{cronjobs:?}\n{of_jobs:?}\n{early:?}\n{waiting_pod:?}"),
  );

  // ==== the rule comes while Periphery operates ====
  // Periphery tries the lists again after 5 minutes. A forced sync
  // of the device makes it read them immediately.
  cluster.apply(&role(&RULES)).unwrap();
  let permitted = wait::until(30 * SECS, SECS / 10, || {
    can_list_batch(&cluster).then_some(())
  });
  let clock = Instant::now();
  let forced = force_sync(&core, &first_pod.0);
  let came = wait::until(60 * SECS, SECS / 10, || {
    of_cronjob("pw1").then(|| clock.elapsed())
  });
  let waited = waiting_since.elapsed();
  // The task of each type writes its line in its own time.
  let reads = wait::until(30 * SECS, SECS / 4, || {
    let log = logs();
    (!read_again(&log, "cronjobs").is_empty()
      && !read_again(&log, "jobs").is_empty())
    .then_some(())
  });
  let log = logs();
  let (cronjobs, of_jobs) =
    (read_again(&log, "cronjobs"), read_again(&log, "jobs"));
  let same_pod = running_pod(&cluster, "periphery");
  checks.check(
    "the rule comes while Periphery operates: after a forced sync of the device, Periphery makes the Secret and the ConfigMap of the CronJob, with the CronJob as their owner, and with no restart of Periphery",
    permitted.is_some()
      && forced
      && came.is_some()
      && owned_by("secret/report", "cronjob/report")
      && owned_by("configmap/report-config", "cronjob/report")
      && same_pod.as_ref() == Some(&first_pod)
      && first_pod.1 == 0,
    || {
      format!(
        "permitted: {permitted:?}, forced sync delivered: {forced}, objects: {came:?}\npod {first_pod:?} -> {same_pod:?}\n{:?}\n{}",
        owners(&cluster, "secret/report"),
        tail(&logs(), 20)
      )
    },
  );
  checks.check(
    "Periphery tells one time for each of the two types that it reads their annotations",
    reads.is_some()
      && cronjobs.len() == 1
      && of_jobs.len() == 1
      && cronjobs
        .iter()
        .chain(&of_jobs)
        .all(|line| line.contains(" INFO ")),
    || format!("{cronjobs:?}\n{of_jobs:?}"),
  );
  // The pod of the Job waited for the Secret in its environment and
  // for the ConfigMap in its volume. Periphery changes a pod that
  // waited for its environment. It does not delete the pod of a Job:
  // the pod gets its volume when the kubelet tries again.
  let clock = Instant::now();
  let run0 = job_output(&cluster, "run0", KUBELET_DEADLINE);
  let run0_after = clock.elapsed();
  let (run0_pod, run0_pods) = job_pod(&cluster, "run0");
  checks.check(
    "the Job that waited completes with the secret and the file. Periphery changed its pod, and did not delete it: the Job has the same pod, and no other pod",
    run0.as_deref() == Ok(shown("pw1").as_str())
      && run0_pod.uid == waiting_pod.uid
      && run0_pods == 1
      && !run0_pod.changed.is_empty(),
    || format!("{run0:?}\nbefore: {waiting_pod:?}\nafter: {run0_pod:?}, pods: {run0_pods}"),
  );

  // ==== a Job of the CronJob ====
  let clock = Instant::now();
  let created = cluster.kubectl_in(
    NAMESPACE,
    &["create", "job", "--from=cronjob/report", "run1"],
  );
  let run1 = job_output(&cluster, "run1", 180 * SECS);
  let run1_after = clock.elapsed();
  let (run1_pod, _) = job_pod(&cluster, "run1");
  let run1_trouble = waited_for(
    &cluster,
    &run1_pod.name,
    &["report", "report-config"],
  );
  checks.check(
    "a new Job of the CronJob starts with the secret and the file, and completes. The kubelet had no error for its pod: the objects were there before the Job",
    created.is_ok()
      && run1.as_deref() == Ok(shown("pw1").as_str())
      && run1_trouble.is_empty()
      && run1_pod.changed.is_empty()
      && owned_by("secret/report", "cronjob/report"),
    || format!("{created:?}\n{run1:?}\nkubelet trouble: {run1_trouble:?}\n{run1_pod:?}"),
  );

  // ==== a new Job, while Periphery operates ====
  let applied = now();
  let clock = Instant::now();
  cluster.apply(JOB).unwrap();
  let of_job = wait::until(60 * SECS, SECS / 20, || {
    (secret_data(&cluster, "migrate")? == prod("pw1")
      && configmap_data(&cluster, "migrate-config")? == config("pw1"))
    .then(|| clock.elapsed())
  });
  let migrate = job_output(&cluster, "migrate", 180 * SECS);
  let migrate_after = clock.elapsed();
  let (migrate_pod, migrate_pods) = job_pod(&cluster, "migrate");
  let migrate_trouble = kubelet_trouble(&cluster, &migrate_pod.name);
  checks.check(
    "a new Job gets its Secret and its ConfigMap while Periphery operates, with the Job as their owner. Its pod starts with the secret and the file, and completes",
    of_job.is_some()
      && migrate.as_deref() == Ok(shown("pw1").as_str())
      && migrate_pods == 1
      && owned_by("secret/migrate", "job/migrate")
      && owned_by("configmap/migrate-config", "job/migrate"),
    || {
      format!(
        "objects: {of_job:?}\n{migrate:?}\npods: {migrate_pods}\n{:?}\nkubelet trouble: {migrate_trouble}\n{}",
        owners(&cluster, "secret/migrate"),
        tail(&logs(), 20)
      )
    },
  );
  checks.note(format!(
    "the objects of the CronJob are there {} after the forced sync. The Job that waited for {:.0}s is complete {:.2}s after them. A new Job of the CronJob is complete after {:.2}s",
    secs(came.map(|after| after.as_secs_f64())),
    waited.as_secs_f64(),
    run0_after.as_secs_f64(),
    run1_after.as_secs_f64(),
  ));
  checks.note(format!(
    "the Job with objects of its own: the objects are there {} after the apply, its container starts {} after the apply at the latest (the cluster gives the second of the start, with no fraction), and the Job is complete after {:.2}s. Kubelet trouble for its pod: {migrate_trouble}. Periphery changed the pod: {}",
    secs(of_job.map(|after| after.as_secs_f64())),
    secs(
      unix_seconds(&migrate_pod.started)
        .map(|at| at + 1.0 - applied),
    ),
    migrate_after.as_secs_f64(),
    if migrate_pod.changed.is_empty() { "no" } else { "yes" },
  ));

  // ==== a change in Cicada ====
  let clock = Instant::now();
  update_secret(&core, &fx.db_password, "pw2");
  let changed = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (of_cronjob("pw2")
      && secret_data(&cluster, "migrate")? == prod("pw2")
      && configmap_data(&cluster, "migrate-config")? == config("pw2"))
    .then(|| clock.elapsed())
  });
  let created = cluster.kubectl_in(
    NAMESPACE,
    &["create", "job", "--from=cronjob/report", "run2"],
  );
  let run2 = job_output(&cluster, "run2", 180 * SECS);
  // A restart comes after the time `hook_debounce_ms`.
  std::thread::sleep(5 * SECS);
  let all_jobs = jobs(&cluster);
  let job_pods = cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        "pods",
        "-l",
        "app in (report, migrate)",
        "-o",
        "name",
      ],
    )
    .map(|names| {
      names.lines().filter(|name| !name.trim().is_empty()).count()
    })
    .unwrap_or_default();
  let restarts = lines(&logs(), "[DECLARED] Running '");
  checks.check(
    "a change in Cicada changes the objects of the CronJob and of the Job, and a new Job of the CronJob reads the new secret",
    changed.is_some()
      && created.is_ok()
      && run2.as_deref() == Ok(shown("pw2").as_str()),
    || format!("changed: {changed:?}\n{created:?}\n{run2:?}"),
  );
  checks.check(
    "Periphery restarts nothing for the change: the annotation for a restart has no effect on a CronJob. No Job and no pod is new but the Job that the test made",
    all_jobs
      == ["migrate", "run0", "run1", "run2"].map(String::from).into()
      && job_pods == 4
      && restarts.is_empty(),
    || format!("{all_jobs:?}, pods: {job_pods}\n{restarts:?}"),
  );

  // ==== the Job is deleted, and applied again immediately ====
  // This is the usual procedure to start a Job again. Kubernetes
  // deletes the objects of the first Job. If Periphery reads an
  // object before that, it deletes the object and makes it again:
  // it does not add the new Job to an object that Kubernetes
  // possibly deletes. In the two conditions, each object is a new
  // object with only the new Job as its owner.
  let previous = owner(&cluster, "job/migrate");
  let previous_objects = (
    uid(&cluster, "secret/migrate"),
    uid(&cluster, "configmap/migrate-config"),
  );
  let clock = Instant::now();
  let removed = cluster.kubectl_in(
    NAMESPACE,
    &["delete", "job", "migrate", "--wait=false"],
  );
  cluster.apply(JOB).unwrap();
  let replaced = wait::until(30 * SECS, SECS / 10, || {
    Some(owner(&cluster, "job/migrate"))
      .filter(|owner| !owner.2.is_empty() && *owner != previous)
  });
  let again = job_output(&cluster, "migrate", KUBELET_DEADLINE);
  let again_after = clock.elapsed();
  let settled = wait::until(60 * SECS, SECS / 10, || {
    (secret_data(&cluster, "migrate")? == prod("pw2")
      && configmap_data(&cluster, "migrate-config")? == config("pw2")
      && owned_by("secret/migrate", "job/migrate")
      && owned_by("configmap/migrate-config", "job/migrate"))
    .then(|| clock.elapsed())
  });
  let new_objects = (
    uid(&cluster, "secret/migrate"),
    uid(&cluster, "configmap/migrate-config"),
  );
  checks.check(
    "a Job that is deleted and applied again immediately has new objects, with only the new Job as their owner, and its pod completes with the secret and the file",
    removed.is_ok()
      && replaced.is_some()
      && again.as_deref() == Ok(shown("pw2").as_str())
      && settled.is_some()
      && !new_objects.0.is_empty()
      && !new_objects.1.is_empty()
      && new_objects.0 != previous_objects.0
      && new_objects.1 != previous_objects.1,
    || {
      format!(
        "{removed:?}\n{previous:?} -> {replaced:?}\n{again:?}\n{settled:?}\nobjects {previous_objects:?} -> {new_objects:?}\n{:?}\n{:?}",
        owners(&cluster, "secret/migrate"),
        owners(&cluster, "configmap/migrate-config")
      )
    },
  );
  // The same with one command, some times. `kubectl replace --force`
  // deletes the Job and makes it again in some milliseconds.
  // Kubernetes and Periphery then read the objects of the first Job
  // at the same time, and the sequence is different in each round.
  let job_file = core.scratch.join("migrate.job.yaml");
  std::fs::write(&job_file, JOB).unwrap();
  let job_file = job_file.display().to_string();
  let ids = |cluster: &Cluster| {
    [
      uid(cluster, "job/migrate"),
      uid(cluster, "secret/migrate"),
      uid(cluster, "configmap/migrate-config"),
    ]
  };
  let mut rounds = Vec::new();
  for round in 0..REPLACE_ROUNDS {
    let before = ids(&cluster);
    let forced = cluster.kubectl_in(
      NAMESPACE,
      &["replace", "--force", "-f", &job_file],
    );
    let output = job_output(&cluster, "migrate", KUBELET_DEADLINE);
    let settled = wait::until(60 * SECS, SECS / 10, || {
      (secret_data(&cluster, "migrate")? == prod("pw2")
        && configmap_data(&cluster, "migrate-config")?
          == config("pw2")
        && owned_by("secret/migrate", "job/migrate")
        && owned_by("configmap/migrate-config", "job/migrate"))
      .then_some(())
    });
    let after = ids(&cluster);
    let new = before
      .iter()
      .zip(&after)
      .all(|(before, after)| !after.is_empty() && before != after);
    let ok = forced.is_ok()
      && output.as_deref() == Ok(shown("pw2").as_str())
      && settled.is_some()
      && new;
    rounds.push(if ok {
      String::new()
    } else {
      format!(
        "round {round}: {forced:?}\n{output:?}\nsettled: {settled:?}\n{before:?} -> {after:?}\n{:?}\n{:?}",
        owners(&cluster, "secret/migrate"),
        owners(&cluster, "configmap/migrate-config")
      )
    });
  }
  checks.check(
    "a Job that one command deletes and makes again, some times in sequence: each time the Job has new objects with only the new Job as their owner, and its pod completes with the secret and the file",
    rounds.len() == REPLACE_ROUNDS
      && rounds.iter().all(String::is_empty),
    || rounds.join("\n"),
  );

  // ==== the Job is deleted ====
  let deleted =
    cluster.kubectl_in(NAMESPACE, &["delete", "job", "migrate"]);
  let of_job_gone = wait::until(60 * SECS, SECS / 4, || {
    (!exists(&cluster, "secret/migrate")
      && !exists(&cluster, "configmap/migrate-config"))
    .then_some(())
  });
  // A mount that operates makes its object again at a change.
  update_secret(&core, &fx.db_password, "pw3");
  let third = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "plain")? == prod("pw3")
      && of_cronjob("pw3"))
    .then_some(())
  });
  std::thread::sleep(3 * SECS);
  let left = ["secret/migrate", "configmap/migrate-config"]
    .iter()
    .filter(|object| exists(&cluster, object))
    .collect::<Vec<_>>();
  checks.check(
    "Kubernetes deletes the objects of the Job with the Job. After a subsequent change in Cicada, Periphery writes the other objects, and does not make the objects of the Job again",
    deleted.is_ok()
      && of_job_gone.is_some()
      && third.is_some()
      && left.is_empty(),
    || {
      format!(
        "{deleted:?}, gone: {of_job_gone:?}, the change: {third:?}\n{left:?}"
      )
    },
  );

  // ==== the rule goes away while Periphery operates ====
  // An open watch has no new examination of its permission. The
  // forced sync ends the watches: the API then rejects the lists.
  cluster.apply(&role(without_rule)).unwrap();
  let rule_gone = wait::until(30 * SECS, SECS / 10, || {
    (!can_list(&cluster, "cronjobs") && !can_list(&cluster, "jobs"))
      .then_some(())
  });
  let forced = force_sync(&core, &first_pod.0);
  let told = wait::until(30 * SECS, SECS / 4, || {
    let log = logs();
    (not_read(&log, "cronjobs").len() == 2
      && not_read(&log, "jobs").len() == 2)
      .then_some(())
  });
  let stopped = wait::until(10 * SECS, SECS / 4, || {
    let stopping = lines(&logs(), "[DECLARED] Stopping ");
    [
      "secret:cicada-e2e/report",
      "configmap:cicada-e2e/report-config",
    ]
    .iter()
    .all(|key| {
      stopping
        .iter()
        .any(|line| line.ends_with(&format!("kubernetes:{key}")))
    })
    .then_some(())
  });
  // Periphery cannot read the CronJob, which is still there: no
  // workload declares its objects for Periphery, and Periphery
  // deletes them.
  let of_cronjob_deleted = wait::until(30 * SECS, SECS / 4, || {
    (!exists(&cluster, "secret/report")
      && !exists(&cluster, "configmap/report-config"))
    .then_some(())
  });
  update_secret(&core, &fx.db_password, "pw4");
  let fourth = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "plain")? == prod("pw4")).then_some(())
  });
  std::thread::sleep(3 * SECS);
  let not_again = !exists(&cluster, "secret/report")
    && !exists(&cluster, "configmap/report-config");
  checks.check(
    "the rule goes away while Periphery operates: after a forced sync, Periphery tells for each of the two types that it does not read their annotations, stops the mounts of the objects of the CronJob, and deletes these objects",
    rule_gone.is_some()
      && forced
      && told.is_some()
      && stopped.is_some()
      && of_cronjob_deleted.is_some()
      && exists(&cluster, "cronjob/report")
      && running_pod(&cluster, "periphery").as_ref()
        == Some(&first_pod),
    || {
      format!(
        "the rule is gone: {rule_gone:?}, forced sync delivered: {forced}, told: {told:?}, stopped: {stopped:?}, deleted: {of_cronjob_deleted:?}\n{}",
        tail(&logs(), 20)
      )
    },
  );
  checks.check(
    "a change in Cicada changes the Secret of the Deployment, and Periphery does not make the objects of the CronJob again",
    fourth.is_some() && not_again,
    || {
      format!(
        "the change: {fourth:?}\n{:?}\n{:?}",
        secret_data(&cluster, "report"),
        configmap_data(&cluster, "report-config")
      )
    },
  );
  let first_log = logs();

  // ==== the rule comes back, and a new pod of Periphery ====
  cluster.apply(&role(&RULES)).unwrap();
  let permitted = wait::until(30 * SECS, SECS / 10, || {
    can_list_batch(&cluster).then_some(())
  });
  let clock = Instant::now();
  let restarted = cluster.kubectl_in(
    NAMESPACE,
    &["rollout", "restart", "deployment/periphery"],
  );
  let again = cluster.rollout_ok(NAMESPACE, "periphery", 120 * SECS);
  let caught_up = wait::until(60 * SECS, SECS / 10, || {
    of_cronjob("pw4").then(|| clock.elapsed())
  });
  let second_pod =
    running_pod(&cluster, "periphery").unwrap_or_default();
  checks.check(
    "the rule comes back: a new pod of Periphery reads the CronJob, and makes its Secret and its ConfigMap again with the change, with the CronJob as their owner",
    permitted.is_some()
      && restarted.is_ok()
      && again
      && caught_up.is_some()
      && second_pod.0 != first_pod.0
      && owned_by("secret/report", "cronjob/report")
      && owned_by("configmap/report-config", "cronjob/report"),
    || {
      format!(
        "permitted: {permitted:?}, restart: {restarted:?}, ready: {again}, objects: {caught_up:?}\n{}",
        tail(&logs(), 20)
      )
    },
  );

  // ==== the CronJob is deleted ====
  let deleted_cronjob =
    cluster.kubectl_in(NAMESPACE, &["delete", "cronjob", "report"]);
  let of_cronjob_gone = wait::until(60 * SECS, SECS / 4, || {
    (!exists(&cluster, "secret/report")
      && !exists(&cluster, "configmap/report-config"))
    .then_some(())
  });
  update_secret(&core, &fx.db_password, "pw5");
  let fifth = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "plain")? == prod("pw5")).then_some(())
  });
  std::thread::sleep(3 * SECS);
  let left = [
    "secret/report",
    "configmap/report-config",
    "secret/migrate",
    "configmap/migrate-config",
  ]
  .iter()
  .filter(|object| exists(&cluster, object))
  .collect::<Vec<_>>();
  checks.check(
    "Kubernetes deletes the objects of the CronJob with the CronJob. After a subsequent change in Cicada, Periphery does not make them again",
    deleted_cronjob.is_ok()
      && of_cronjob_gone.is_some()
      && fifth.is_some()
      && left.is_empty(),
    || {
      format!(
        "{deleted_cronjob:?}, gone: {of_cronjob_gone:?}, the change: {fifth:?}\n{left:?}"
      )
    },
  );
  // ==== the owner of an object is in its deletion ====
  // The Deployment `plain` goes into its deletion, and a finalizer of
  // the test holds it there: Kubernetes does not delete its Secret
  // yet. A workload that is deleted and made again gives this
  // condition for a short time. From this time, the Deployment does
  // not declare its Secret: the mount stops. Periphery does not
  // delete the object of a workload in its deletion (Kubernetes
  // decides for it), and the Secret stays with the Deployment as its
  // owner. A second Deployment declares the Secret. Periphery does
  // not add an owner to an object that has no owner in the cluster:
  // it deletes the object, and makes it again.
  //
  // The namespace has a quota for its Secrets, with a limit that is
  // one below their number. The quota rejects each create of a
  // Secret: Periphery tries the create of the new Secret again,
  // until the test removes the quota.
  let before = uid(&cluster, "secret/plain");
  let finalizers = |value: &str| {
    cluster.kubectl_in(
      NAMESPACE,
      &[
        "patch",
        "deployment",
        "plain",
        "--type=merge",
        "-p",
        &format!(r#"{{"metadata":{{"finalizers":{value}}}}}"#),
      ],
    )
  };
  let held = finalizers(r#"["cicada.e2e/hold"]"#).and_then(|_| {
    cluster.kubectl_in(
      NAMESPACE,
      &["delete", "deployment", "plain", "--wait=false"],
    )
  });
  let in_deletion = wait::until(30 * SECS, SECS / 4, || {
    (!cluster
      .kubectl_in(
        NAMESPACE,
        &[
          "get",
          "deployment",
          "plain",
          "-o",
          "jsonpath={.metadata.deletionTimestamp}",
        ],
      )
      .ok()?
      .is_empty())
    .then_some(())
  });
  let undeclared = cluster.kubectl_in(
    NAMESPACE,
    &[
      "annotate",
      "deployment",
      "plain",
      "cicada.moghtech.com/environments-",
    ],
  );
  let stopped = wait::until(30 * SECS, SECS / 4, || {
    lines(&logs(), "[DECLARED] Stopping ")
      .iter()
      .any(|line| {
        line.ends_with("kubernetes:secret:cicada-e2e/plain")
      })
      .then_some(())
  });
  let stays = uid(&cluster, "secret/plain") == before
    && owned_by("secret/plain", "deployment/plain");
  // Kubernetes does not delete the Secret while the Deployment is
  // there, and Periphery does not delete it either.
  std::thread::sleep(5 * SECS);
  let kept = uid(&cluster, "secret/plain") == before
    && owned_by("secret/plain", "deployment/plain");
  let secrets = cluster
    .kubectl_in(NAMESPACE, &["get", "secrets", "-o", "name"])
    .map(|names| names.lines().count())
    .unwrap_or_default();
  let quota = cluster.kubectl_in(
    NAMESPACE,
    &[
      "create",
      "quota",
      "secrets",
      &format!("--hard=secrets={}", secrets.saturating_sub(1)),
    ],
  );
  let counted = wait::until(30 * SECS, SECS / 4, || {
    (cluster
      .kubectl_in(
        NAMESPACE,
        &[
          "get",
          "quota",
          "secrets",
          "-o",
          "jsonpath={.status.used.secrets}",
        ],
      )
      .ok()?
      == secrets.to_string())
    .then_some(())
  });
  cluster
    .apply(&plain(
      NAMESPACE,
      "heir",
      &[("environments", "app/prod|secret=plain")],
    ))
    .unwrap();
  // The quota rejects the first create. Periphery tries again for
  // some seconds: the test removes the quota in that time.
  let create_failed = "The create of the Secret cicada-e2e/plain failed after its delete";
  let rejected_first = wait::until(30 * SECS, SECS / 10, || {
    (!lines(&logs(), create_failed).is_empty()).then_some(())
  });
  let unlimited =
    cluster.kubectl_in(NAMESPACE, &["delete", "quota", "secrets"]);
  let taken = wait::until(60 * SECS, SECS / 10, || {
    (owned_by("secret/plain", "deployment/heir")
      && secret_data(&cluster, "plain")? == prod("pw5"))
    .then_some(())
  });
  let after = uid(&cluster, "secret/plain");
  let made_again =
    "Deleted the Secret cicada-e2e/plain to make it again";
  let told = lines(&logs(), made_again);
  let tried_again = lines(&logs(), create_failed);
  // The garbage collector of Kubernetes deletes an object with the
  // id of the object as the only condition. If Periphery added an
  // owner to the object of a workload that is gone, that delete
  // removed the object after it. The test sends the delete for the
  // id of the first Secret: it does not apply to the Secret that
  // Periphery made again. A ConfigMap of the test shows that the
  // same delete with the id of an object deletes that object.
  let stale = collector_delete(
    &cluster,
    &core.scratch,
    "secrets/plain",
    &before,
  );
  // Kubernetes answers a delete for a different id with the status
  // 409. `kubectl` shows the reason `Conflict` and a message that
  // names the id in the condition.
  let rejected = stale.as_ref().is_err_and(|e| {
    let text = format!("{e:#}");
    text.contains("(Conflict)")
      && text.contains("precondition")
      && text.contains(&before)
  });
  let survives = uid(&cluster, "secret/plain") == after;
  let control = cluster
    .kubectl_in(NAMESPACE, &["create", "configmap", "collected"])
    .and_then(|_| {
      collector_delete(
        &cluster,
        &core.scratch,
        "configmaps/collected",
        &uid(&cluster, "configmap/collected"),
      )
    });
  checks.check(
    "the delete of the garbage collector for the first object does not apply to the object that Periphery made again: Kubernetes rejects it, and the Secret stays. The same delete with the id of an object deletes that object",
    rejected
      && survives
      && control.is_ok()
      && !exists(&cluster, "configmap/collected"),
    || format!("{stale:?}\nthe Secret stays: {survives}\n{control:?}"),
  );
  // The first owner goes: Kubernetes then deletes the objects that
  // have only that owner. The new Secret is not such an object.
  let released = finalizers("null");
  let gone = wait::until(60 * SECS, SECS / 4, || {
    (!exists(&cluster, "deployment/plain")).then_some(())
  });
  std::thread::sleep(5 * SECS);
  let outlives = uid(&cluster, "secret/plain") == after
    && owned_by("secret/plain", "deployment/heir");
  checks.check(
    "a workload declares an object, and the only owner of the object is in its deletion: Kubernetes did not delete the object yet. Periphery tells this, deletes the object, and makes it again with the new workload as its only owner. A quota of the namespace rejects the new object until the test removes the quota: Periphery tries again. The new object stays after the first owner is gone",
    undeclared.is_ok()
      && stopped.is_some()
      && stays
      && held.is_ok()
      && in_deletion.is_some()
      && kept
      && secrets > 0
      && quota.is_ok()
      && counted.is_some()
      && rejected_first.is_some()
      && taken.is_some()
      && !before.is_empty()
      && !after.is_empty()
      && after != before
      && told.len() == 1
      && told[0]
        .ends_with("its owner deployment plain is in its deletion")
      && unlimited.is_ok()
      && released.is_ok()
      && gone.is_some()
      && outlives,
    || {
      format!(
        "{undeclared:?}, stopped: {stopped:?}, the object stays: {stays}\n{held:?}, in its deletion: {in_deletion:?}, kept: {kept}\n{secrets} secrets, {quota:?}, counted: {counted:?}, the first create rejected: {rejected_first:?}, {unlimited:?}\ntaken: {taken:?}, object {before} -> {after}\n{told:?}\n{tried_again:?}\n{released:?}, gone: {gone:?}, the new object stays: {outlives}\n{:?}",
        owners(&cluster, "secret/plain")
      )
    },
  );

  // ==== a second workload declares the object of a workload ====
  // The Deployment `heir` is in the cluster, and it is an owner of
  // the Secret. Periphery adds the second Deployment to the owners
  // in a write: it does not make the Secret again.
  cluster
    .apply(&plain(
      NAMESPACE,
      "twin",
      &[("environments", "app/prod|secret=plain")],
    ))
    .unwrap();
  let both = || {
    owners(&cluster, "secret/plain")
      == Some(BTreeSet::from([
        owner(&cluster, "deployment/heir"),
        owner(&cluster, "deployment/twin"),
      ]))
  };
  let shared =
    wait::until(60 * SECS, SECS / 10, || both().then_some(()));
  update_secret(&core, &fx.db_password, "pw6");
  let sixth = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "plain")? == prod("pw6")).then_some(())
  });
  let same = uid(&cluster, "secret/plain") == after && both();
  let told_after = lines(&logs(), made_again);
  checks.check(
    "a second workload declares an object, and the first owner of the object is in the cluster: Periphery adds the second owner in a write, does not make the object again, and keeps it in sync",
    shared.is_some()
      && sixth.is_some()
      && same
      && told_after.len() == 1,
    || {
      format!(
        "shared: {shared:?}, the change: {sixth:?}, the same object with the two owners: {same} ({after} -> {})\n{told_after:?}\n{:?}",
        uid(&cluster, "secret/plain"),
        owners(&cluster, "secret/plain")
      )
    },
  );
  let second_log = logs();
  let (first_troubles, second_troubles) =
    (troubles(&first_log), troubles(&second_log));
  checks.check(
    "the logs of the two pods of Periphery have no warning and no error. The namespace has no StatefulSet and no DaemonSet: a list with no items is not an error",
    first_troubles.is_empty()
      && second_troubles.is_empty()
      && !first_log.is_empty()
      && !second_log.is_empty()
      && not_read(&second_log, "cronjobs").is_empty()
      && not_read(&second_log, "jobs").is_empty(),
    || format!("{first_troubles:?}\n{second_troubles:?}"),
  );

  // ==== a Secret with only the secrets that keys= names ====
  // The spec of the Deployment `picky` names two secrets, and the
  // environment does not have the secret `LATE` at this time.
  // Periphery makes no Secret with one of the two keys: it tells the
  // cause, and waits. The warning for this comes after the check of
  // the logs above. The Deployment also has the annotation for a
  // restart.
  cluster
    .apply(&plain(
      NAMESPACE,
      "picky",
      &[
        (
          "environments",
          "app/prod|secret=picked|keys=DB_PASSWORD,LATE",
        ),
        ("restart", "true"),
      ],
    ))
    .unwrap();
  let missing = "the environments app/prod have no secret \"LATE\"";
  let told_missing = wait::until(30 * SECS, SECS / 4, || {
    lines(&logs(), missing).first().cloned()
  });
  std::thread::sleep(2 * SECS);
  let no_secret = !exists(&cluster, "secret/picked");
  // Periphery read the secrets one time to find that `LATE` is not
  // there. Core records each read. While the environment does not
  // change, more syncs of the mount read no secrets: two forced
  // syncs give two syncs of the mount, and no read.
  let reads = || {
    lines(
      &logs(),
      "Reading the secrets of environments app/prod for \"cicada-e2e/picked\"",
    )
    .len()
  };
  let waits = || {
    lines(
      &logs(),
      "Kubernetes Secret cicada-e2e/picked: still refused, the target stays cleared",
    )
    .len()
  };
  let (reads_before, waits_before) = (reads(), waits());
  let pod = running_pod(&cluster, "periphery").unwrap_or_default();
  let mut forced = Vec::new();
  for round in 1..=2 {
    forced.push(force_sync(&core, &pod.0));
    let synced = wait::until(30 * SECS, SECS / 4, || {
      (waits() >= waits_before + round).then_some(())
    });
    forced.push(synced.is_some());
  }
  let (reads_after, waits_after) = (reads(), waits());
  checks.check(
    "while the secret is missing and the environment does not change, more syncs of the mount read no secrets from Cicada",
    reads_before == 1
      && reads_after == 1
      && waits_after >= waits_before + 2
      && forced.iter().all(|ok| *ok),
    || {
      format!(
        "reads {reads_before} -> {reads_after}, syncs that found the mount refused {waits_before} -> {waits_after}, forced syncs and their syncs: {forced:?}"
      )
    },
  );
  let late = core
    .write_raw(
      "CreateSecret",
      json!({ "name": "LATE", "environment": fx.prod, "data": "l1" }),
    )
    .unwrap()["id"]
    .as_str()
    .unwrap_or_default()
    .to_string();
  let two_keys = || map(&[("DB_PASSWORD", "pw6"), ("LATE", "l1")]);
  let selected = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "picked")? == two_keys()).then_some(())
  });
  let names = cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        "secret",
        "picked",
        "-o",
        "jsonpath={.metadata.annotations.cicada\\.moghtech\\.com/keys}",
      ],
    )
    .unwrap_or_default();
  // The Secret of the two other Deployments has each secret of the
  // environment.
  let mut each = prod("pw6");
  each.insert("LATE".to_string(), "l1".to_string());
  let all = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "plain")? == each).then_some(())
  });
  checks.check(
    "a workload names two secrets with keys=, and the environment does not have one of them: Periphery makes no Secret, and tells the missing secret. When the secret is there, the Secret has only the two secrets, the names in an annotation, and the workload as its owner",
    told_missing.is_some()
      && no_secret
      && !late.is_empty()
      && selected.is_some()
      && names == "DB_PASSWORD,LATE"
      && owned_by("secret/picked", "deployment/picky")
      && all.is_some(),
    || {
      format!(
        "{told_missing:?}\nno Secret at first: {no_secret}\n{:?} (annotation {names:?})\n{:?}\n{:?}",
        secret_data(&cluster, "picked"),
        owners(&cluster, "secret/picked"),
        secret_data(&cluster, "plain")
      )
    },
  );
  // The Deployment `picky` has the annotation for a restart. The
  // first keys of its Secret are no cause for a restart. `API_KEY`
  // is a secret that keys= does not name: its change is in the
  // Secret of the other Deployments. The Secret of `picky` gets no
  // write, and `picky` does not restart.
  let of_picky = || {
    (
      rollouts(&cluster, "deployment/picky"),
      resource_version(&cluster, "secret/picked"),
    )
  };
  let picky_before = of_picky();
  let picked_reads = reads();
  update_secret(&core, &fx.api_key, "k2");
  each.insert("API_KEY".to_string(), "k2".to_string());
  let unnamed = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "plain")? == each).then_some(())
  });
  // A read of the secrets from the mount of the Secret with keys=,
  // and a restart of `picky`, have the time to come.
  std::thread::sleep(5 * SECS);
  let picky_after = of_picky();
  checks.check(
    "a change of a secret that keys= does not name: the Secret of the other workloads has the change. The mount of the Secret with keys= reads no secrets from Cicada, the Secret gets no write, and its workload with the restart annotation does not restart",
    unnamed.is_some()
      && picked_reads > 0
      && reads() == picked_reads
      && picky_before.0 == 1
      && !picky_before.1.is_empty()
      && picky_before == picky_after
      && secret_data(&cluster, "picked") == Some(two_keys()),
    || {
      format!(
        "reads of the secrets {picked_reads} -> {}\ntemplate version and resource version of the Secret: {picky_before:?} -> {picky_after:?}\n{:?}\n{:?}",
        reads(),
        secret_data(&cluster, "plain"),
        secret_data(&cluster, "picked")
      )
    },
  );
  // `DB_PASSWORD` is a secret that keys= names: the Secret has its
  // new value, and `picky` restarts one time.
  update_secret(&core, &fx.db_password, "pw7");
  let named = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "picked")?
      == map(&[("DB_PASSWORD", "pw7"), ("LATE", "l1")]))
    .then_some(())
  });
  let restarted = wait::until(30 * SECS, SECS / 10, || {
    (rollouts(&cluster, "deployment/picky") == 2).then_some(())
  });
  // A second restart has the time to come.
  std::thread::sleep(3 * SECS);
  checks.check(
    "a change of a secret that keys= names: the Secret has the new value, and the workload restarts one time",
    named.is_some()
      && restarted.is_some()
      && rollouts(&cluster, "deployment/picky") == 2,
    || {
      format!(
        "{:?}\ntemplate version: {}",
        secret_data(&cluster, "picked"),
        rollouts(&cluster, "deployment/picky")
      )
    },
  );
  // The secret is deleted in Cicada. The Secret with keys= cannot
  // have its two keys: Periphery deletes it. The Secret of the
  // other Deployments only loses the key.
  let deleted_late = core
    .write_raw("DeleteSecret", json!({ "id": late }))
    .map(|_| ());
  let picked_gone = wait::until(60 * SECS, SECS / 4, || {
    (!exists(&cluster, "secret/picked")).then_some(())
  });
  let mut without_late = prod("pw7");
  without_late.insert("API_KEY".to_string(), "k2".to_string());
  let others = wait::until(GRANT_DEADLINE, SECS / 10, || {
    (secret_data(&cluster, "plain")? == without_late).then_some(())
  });
  // The log of Periphery tells the cause of the delete: Core
  // rejects nothing here.
  let told_cause = lines(
    &logs(),
    "Deleted the Secret cicada-e2e/picked: a secret that keys= names is missing",
  );
  checks.check(
    "the secret that keys= names is deleted in Cicada: Periphery deletes the Secret of that workload and tells the cause, and the Secret of the other workloads only loses the key",
    deleted_late.is_ok()
      && picked_gone.is_some()
      && others.is_some()
      && told_cause.len() == 1,
    || {
      format!(
        "{deleted_late:?}, gone: {picked_gone:?}\n{told_cause:?}\n{:?}\n{:?}",
        secret_data(&cluster, "picked"),
        secret_data(&cluster, "plain")
      )
    },
  );

  // ==== the requests of Periphery ====
  let (requests, audit_error) = match audited_requests(&cluster) {
    Ok(requests) => (requests, String::new()),
    Err(e) => (Vec::new(), format!("{e:#}")),
  };
  let refused = requests
    .iter()
    .filter(|request| matches!(request.code, 401 | 403))
    .map(Request::to_string)
    .collect::<Vec<_>>();
  let refused_lists = |resource: &str| {
    refused
      .iter()
      .filter(|request| {
        **request
          == format!("list batch/{resource} cicada-e2e/ -> 403")
      })
      .count()
  };
  // Periphery tries a rejected list two times again before it
  // tells. The Role had no rule for the two types in two periods:
  // three lists of each type in each period. A resync in such a
  // period (the link to Cicada connects again) gives one more list.
  let (of_cronjobs, of_jobs) =
    (refused_lists("cronjobs"), refused_lists("jobs"));
  // The quota of the test rejects each create of the Secret `plain`
  // until the test removes the quota.
  let by_quota = refused
    .iter()
    .filter(|request| {
      **request == "create /secrets cicada-e2e/plain -> 403"
    })
    .count();
  checks.check(
    "the API server rejected only lists of the CronJobs and of the Jobs, while the Role had no rule for them (three lists of each type or more in each of the two periods), and one create or more of the Secret that Periphery made again, until the test removed the quota. Periphery tried each of these creates again",
    of_cronjobs >= 6
      && of_jobs >= 6
      && refused.len() == of_cronjobs + of_jobs + by_quota
      && by_quota >= 1
      && by_quota == tried_again.len(),
    || format!("{audit_error}\n{refused:?}\n{tried_again:?}"),
  );
  checks.note(format!(
    "lists that the API server rejected: {of_cronjobs} of the CronJobs, {of_jobs} of the Jobs"
  ));
  checks.note(format!(
    "the create of the Secret after its delete, with a quota that rejects it until the test removes the quota: the quota rejected {by_quota} creates, and Periphery tried again {} times",
    tried_again.len()
  ));
  // Periphery reads the owners that an object has before it adds an
  // owner, and after the write. Each read is a list of one type with
  // the name of the owner.
  let owner_reads = |name: &str| {
    requests
      .iter()
      .filter(|request| {
        request.verb == "list"
          && request.resource == "deployments"
          && request.name == name
          && request.code == 200
      })
      .count()
  };
  let (of_plain, of_heir) =
    (owner_reads("plain"), owner_reads("heir"));
  checks.check(
    "Periphery read the owner that was in its deletion one time, before it made the object again. It read the owner that was in the cluster two times: before the write of the second owner, and after it",
    of_plain == 1 && of_heir == 2,
    || format!("reads of plain: {of_plain}, of heir: {of_heir}"),
  );
  let on_batch = requests
    .iter()
    .filter(|request| request.group == "batch")
    .map(|request| format!("{} {}", request.verb, request.resource))
    .collect::<BTreeSet<_>>();
  let workload_patches = requests
    .iter()
    .filter(|request| {
      request.verb == "patch"
        && (request.group == "apps" || request.group == "batch")
    })
    .map(Request::to_string)
    .collect::<Vec<_>>();
  checks.check(
    "Periphery used only the verbs list and watch on the CronJobs and the Jobs. It sent one restart for a workload: for the Deployment with keys=, after the change of the secret that keys= names",
    on_batch
      == [
        "list cronjobs",
        "list jobs",
        "watch cronjobs",
        "watch jobs",
      ]
      .map(String::from)
      .into()
      && workload_patches
        == ["patch apps/deployments cicada-e2e/picky -> 200"],
    || format!("{on_batch:?}\n{workload_patches:?}"),
  );
  // The lists of the five types have a watch after them: a list
  // with no items is not an error.
  let watched = requests
    .iter()
    .filter(|request| {
      request.verb == "watch" && (200..300).contains(&request.code)
    })
    .map(|request| request.resource.clone())
    .collect::<BTreeSet<_>>();
  checks.check(
    "Periphery watches each of the five types of workload, also the types with no workload in the namespace",
    watched
      == [
        "cronjobs",
        "daemonsets",
        "deployments",
        "jobs",
        "statefulsets",
      ]
      .map(String::from)
      .into(),
    || format!("{watched:?}"),
  );
  let of_pods = |verb: &str| {
    requests
      .iter()
      .filter(|request| {
        request.resource == "pods" && request.verb == verb
      })
      .map(Request::to_string)
      .collect::<Vec<_>>()
  };
  let (deleted_pods, changed_pods) =
    (of_pods("delete"), of_pods("patch"));
  checks.check(
    "Periphery deleted no pod, and it changed the pod of the Job that waited",
    !requests.is_empty()
      && deleted_pods.is_empty()
      && changed_pods
        .iter()
        .any(|request| request.contains(&waiting_pod.name)),
    || format!("deleted {deleted_pods:?}\nchanged {changed_pods:?}"),
  );
  let role = RULES
    .iter()
    .flat_map(|(group, resources, verbs)| {
      resources.iter().flat_map(move |resource| {
        verbs.iter().map(move |verb| {
          (group.to_string(), resource.to_string(), verb.to_string())
        })
      })
    })
    .collect::<BTreeSet<_>>();
  let used = requests
    .iter()
    .map(|request| {
      (
        request.group.clone(),
        request.resource.clone(),
        request.verb.clone(),
      )
    })
    .collect::<BTreeSet<_>>();
  let outside = requests
    .iter()
    .filter(|request| request.namespace != NAMESPACE)
    .map(Request::to_string)
    .collect::<BTreeSet<_>>();
  checks.check(
    "Periphery used no verb that is not in the Role, and sent no request for a different namespace",
    !used.is_empty() && used.is_subset(&role) && outside.is_empty(),
    || {
      format!(
        "{:?}\n{outside:?}",
        used.difference(&role).collect::<Vec<_>>()
      )
    },
  );
  let made = |resource: &str, name: &str| {
    requests
      .iter()
      .filter(|request| {
        request.verb == "create"
          && request.resource == resource
          && request.name == name
          && (200..300).contains(&request.code)
      })
      .count()
  };
  // The Secret `plain` got a new workload while its owner was in
  // its deletion, and Periphery made it one more time. The Job
  // `migrate` came again one time with two commands and then with
  // one command: Periphery made its objects one more time for each
  // of these times. The objects of the CronJob went with the rule
  // for its type, and came again with the rule.
  let came_again = 1 + REPLACE_ROUNDS;
  let creates = [
    ("secrets", "plain", 2usize),
    // The Secret of the workload with `keys=`, after its second
    // secret came.
    ("secrets", "picked", 1),
    ("secrets", "report", 2),
    ("configmaps", "report-config", 2),
    ("secrets", "migrate", 1 + came_again),
    ("configmaps", "migrate-config", 1 + came_again),
  ]
  .map(|(resource, name, want)| {
    (resource, name, want, made(resource, name))
  });
  checks.check(
    "Periphery made each object one time, one more time for a new workload with no first owner in the cluster, and one more time for each object of the CronJob after the rule came back: a second owner of the Secret gave no new object",
    creates.iter().all(|(_, _, want, made)| want == made)
      && requests
        .iter()
        .filter(|request| {
          request.verb == "create"
            && (200..300).contains(&request.code)
        })
        .count()
        == creates.iter().map(|made| made.3).sum::<usize>(),
    || format!("{creates:?}"),
  );
  // Periphery deletes an object to make it again: the Secret with an
  // owner in its deletion, and an object of the Job that was deleted
  // and applied again, if Kubernetes did not delete it before
  // Periphery read it. It also deletes the objects of the CronJob
  // when the rule for its type goes: no workload that it can read
  // declares them.
  let object_deletes = requests
    .iter()
    .filter(|request| {
      request.verb == "delete" && request.resource != "pods"
    })
    .collect::<Vec<_>>();
  let deletes_of = |name: &str| {
    object_deletes
      .iter()
      .filter(|request| request.name == name)
      .count()
  };
  let of_job = (deletes_of("migrate"), deletes_of("migrate-config"));
  checks.check(
    "Periphery deleted an object to make it again (the Secret with an owner in its deletion, and no other object but the objects of the Job that came again), the objects of the CronJob when the rule went, and the Secret of the workload with keys= after its secret was deleted in Cicada",
    deletes_of("plain") == 1
      && deletes_of("picked") == 1
      && deletes_of("report") == 1
      && deletes_of("report-config") == 1
      && of_job.0 <= came_again
      && of_job.1 <= came_again
      && object_deletes.len() == 4 + of_job.0 + of_job.1
      && object_deletes
        .iter()
        .all(|request| matches!(request.code, 200 | 404)),
    || {
      format!(
        "{:?}",
        object_deletes
          .iter()
          .map(|request| request.to_string())
          .collect::<Vec<_>>()
      )
    },
  );
  checks.note(format!(
    "the Job that was deleted and applied again immediately is complete after {:.2}s, and its objects are new with only the new owner after {}. Of the {came_again} times that the Job came again, Periphery read the object before Kubernetes deleted it, and deleted it to make it again: the Secret {} times, the ConfigMap {} times. The other times, Kubernetes deleted the object first",
    again_after.as_secs_f64(),
    secs(settled.map(|after| after.as_secs_f64())),
    of_job.0,
    of_job.1,
  ));
  checks.note(format!(
    "after the rule came back, the objects of the CronJob have the change {} after the restart of Periphery",
    secs(caught_up.map(|after| after.as_secs_f64())),
  ));

  // For a look after the test: the cluster goes with its pods.
  let _ = std::fs::write(
    core.scratch.join("periphery.pods.log"),
    format!("{first_log}\n==== the next pod ====\n{second_log}"),
  );
  let _ = std::fs::write(
    core.scratch.join("periphery.requests.log"),
    requests
      .iter()
      .map(|request| format!("{request}\n"))
      .collect::<String>(),
  );
  checks.note(format!(
    "the test took {:.0}s",
    began.elapsed().as_secs_f32()
  ));

  drop(cluster);
  drop(core);
  checks.finish();
}
