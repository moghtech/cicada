//! The cluster's secret tooling against Cicada's Vault API, logging
//! in with a service account token through the Kubernetes auth path
//! (`auth/kubernetes/login`): nothing of Cicada's runs in the
//! cluster. External Secrets Operator and the Secrets Store CSI
//! driver with the Vault provider, installed from their charts by
//! url (internet needed).

use std::{collections::BTreeMap, time::Duration};

use cicada_e2e::{
  core::{Core, CoreOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::json;

use crate::cluster::{Cluster, NAMESPACE, trust_cluster};

const SECS: Duration = Duration::from_secs(1);

/// The namespace and a service account per consumer: the one External
/// Secrets Operator logs in as (named by its SecretStore), and the
/// pod's reading the CSI volume.
const SETUP: &str = r#"
apiVersion: v1
kind: Namespace
metadata: { name: cicada-e2e }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: eso, namespace: cicada-e2e }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: csi-reader, namespace: cicada-e2e }
"#;

/// `app/prod` with `DB_PASSWORD` and `API_KEY`, `app` with `SHARED`,
/// `app/prod` granted to the group `vault` the rule puts its user
/// in. The id of `DB_PASSWORD`.
fn fixtures(core: &Core) -> String {
  let app = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "app", "encryption_key": null }),
    )
    .unwrap();
  let prod = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "prod", "parent": app["id"], "encryption_key": null }),
    )
    .unwrap();
  let secret = |name: &str,
                environment: &serde_json::Value,
                data: &str|
   -> String {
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
  secret("SHARED", &app["id"], "parent");
  let db_password = secret("DB_PASSWORD", &prod["id"], "pw1");
  secret("API_KEY", &prod["id"], "k1");
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "vault", "enabled": true, "groups": ["vault"], "filesystems": [], "all_filesystems": false,
              "environments": [prod["id"]], "all_environments": false, "filesystem_write": false, "secret_write": false }),
    )
    .unwrap();
  db_password
}

fn update_secret(core: &Core, id: &str, data: &str) {
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": id, "data": data, "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
}

/// A Core reachable from the cluster, the cluster trusting Core's
/// address as audience with a rule for `service_account`, and the
/// fixtures: Core, its in-cluster address, the cluster, the rule's id
/// and the `DB_PASSWORD` id.
fn stage(
  module: &str,
  port: u16,
  service_account: &str,
  rule_name: &str,
) -> (Core, String, Cluster, String, String) {
  let mut options = CoreOptions::new(module, port);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let core_in_cluster = core.container_address.clone().unwrap();
  let cluster = Cluster::up(&core.scratch).unwrap();
  cluster.apply(SETUP).unwrap();
  let rule_id = trust_cluster(
    &core,
    &cluster,
    &core_in_cluster,
    NAMESPACE,
    service_account,
    rule_name,
    &["vault"],
  )
  .unwrap();
  let db_password = fixtures(&core);
  (core, core_in_cluster, cluster, rule_id, db_password)
}

/// `kubectl describe` of an object, for a failed check's detail.
fn describe(cluster: &Cluster, kind: &str, name: &str) -> String {
  cluster
    .kubectl_in(NAMESPACE, &["describe", kind, name])
    .unwrap_or_else(|e| format!("{e:#}"))
    .lines()
    .rev()
    .take(25)
    .collect::<Vec<_>>()
    .into_iter()
    .rev()
    .collect::<Vec<_>>()
    .join("\n")
}

fn as_map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
  entries
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// External Secrets Operator (its chart, in `external-secrets`) with
/// a SecretStore of the Vault provider, `version: v2`, Kubernetes
/// auth with the `eso` service account's token for Core's audience:
/// an ExternalSecret's Secret holds the values read by path
/// (`property: value`), `dataFrom.extract` of the environment's path
/// gets the resolved map, `dataFrom.find` lists the names, and a
/// change arrives on the refresh interval.
#[test]
#[ignore]
fn external_secrets_operator() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let (core, core_in_cluster, cluster, rule_id, db_password) =
    stage("k8s_eso", 9324, "eso", "External Secrets");
  cluster
    .helm(&[
      "upgrade",
      "--install",
      "external-secrets",
      "external-secrets",
      "--repo",
      "https://charts.external-secrets.io",
      "-n",
      "external-secrets",
      "--create-namespace",
      "--wait",
      "--timeout",
      "10m",
    ])
    .unwrap();
  checks.note("External Secrets Operator installed");
  let manifests = format!(
    r#"
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {{ name: cicada, namespace: cicada-e2e }}
spec:
  provider:
    vault:
      server: {core_in_cluster}/vault
      path: secret
      version: v2
      auth:
        kubernetes:
          mountPath: kubernetes
          role: {rule_id}
          serviceAccountRef:
            name: eso
            audiences: ["{core_in_cluster}"]
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {{ name: app, namespace: cicada-e2e }}
spec:
  refreshInterval: 10s
  secretStoreRef: {{ name: cicada, kind: SecretStore }}
  target: {{ name: app-eso }}
  data:
    - secretKey: DB_PASSWORD
      remoteRef: {{ key: app/prod/DB_PASSWORD, property: value }}
    - secretKey: API_KEY
      remoteRef: {{ key: app/prod/API_KEY, property: value }}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {{ name: app-all, namespace: cicada-e2e }}
spec:
  refreshInterval: 10s
  secretStoreRef: {{ name: cicada, kind: SecretStore }}
  target: {{ name: app-eso-all }}
  dataFrom:
    - extract: {{ key: app/prod }}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {{ name: app-find, namespace: cicada-e2e }}
spec:
  refreshInterval: 10s
  secretStoreRef: {{ name: cicada, kind: SecretStore }}
  target: {{ name: app-eso-find }}
  dataFrom:
    - find:
        path: app/prod
        name: {{ regexp: ".*" }}
"#
  );
  // The operator's validating webhook answers once its certificate
  // is in place, a little after the chart's rollout.
  let applied = wait::until(180 * SECS, 3 * SECS, || {
    cluster.apply(&manifests).ok()
  });
  checks.check(
    "the SecretStore and the ExternalSecrets are accepted",
    applied.is_some(),
    String::new,
  );
  let ready = wait::until(120 * SECS, 2 * SECS, || {
    let status = cluster
      .kubectl_in(NAMESPACE, &["get", "secretstore", "cicada", "-o", "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}"])
      .ok()?;
    (status == "True").then_some(())
  });
  checks.check(
    "the SecretStore is Ready: the operator logged in with the service account token",
    ready.is_some(),
    || describe(&cluster, "secretstore", "cicada"),
  );
  let found = wait::until(120 * SECS, 2 * SECS, || {
    cluster
      .secret(NAMESPACE, "app-eso")
      .ok()
      .flatten()
      .filter(|(_, data)| data.contains_key("DB_PASSWORD"))
  });
  checks.check(
    "the ExternalSecret's Secret holds the values read by path",
    found.as_ref().is_some_and(|(_, data)| {
      *data == as_map(&[("DB_PASSWORD", "pw1"), ("API_KEY", "k1")])
    }),
    || describe(&cluster, "externalsecret", "app"),
  );
  let all = wait::until(60 * SECS, 2 * SECS, || {
    cluster
      .secret(NAMESPACE, "app-eso-all")
      .ok()
      .flatten()
      .filter(|(_, data)| !data.is_empty())
  });
  checks.check(
    "dataFrom.extract of the environment's path gets the whole resolved map",
    all.as_ref().is_some_and(|(_, data)| *data == as_map(&[("DB_PASSWORD", "pw1"), ("API_KEY", "k1"), ("SHARED", "parent")])),
    || format!("{:?}\n{}", all.as_ref().map(|(_, data)| data), describe(&cluster, "externalsecret", "app-all")),
  );
  let find = wait::until(60 * SECS, 2 * SECS, || {
    cluster
      .secret(NAMESPACE, "app-eso-find")
      .ok()
      .flatten()
      .filter(|(_, data)| !data.is_empty())
  });
  checks.check(
    "dataFrom.find lists the environment's names",
    find.as_ref().is_some_and(|(_, data)| {
      data.iter().any(|(key, value)| {
        key.ends_with("DB_PASSWORD") && value.contains("pw1")
      }) && data.keys().any(|key| key.ends_with("API_KEY"))
    }),
    || {
      format!(
        "{:?}\n{}",
        find.as_ref().map(|(_, data)| data),
        describe(&cluster, "externalsecret", "app-find")
      )
    },
  );
  update_secret(&core, &db_password, "pw2");
  let refreshed = wait::until(90 * SECS, 2 * SECS, || {
    (cluster
      .secret(NAMESPACE, "app-eso")
      .ok()
      .flatten()?
      .1
      .get("DB_PASSWORD")?
      == "pw2")
      .then_some(())
  });
  checks.check(
    "a change reaches the Secret on the refresh interval",
    refreshed.is_some(),
    || describe(&cluster, "externalsecret", "app"),
  );
  let logins = core
    .read_raw("ListLogs", json!({ "methods": ["VaultJwtLogin"] }))
    .ok()
    .and_then(|logs| logs.as_array().map(Vec::len))
    .unwrap_or(0);
  checks.check(
    "the operator's logins through the Vault API are in the audit log",
    logins >= 1,
    || format!("{logins} VaultJwtLogin rows"),
  );

  drop(cluster);
  drop(core);
  checks.finish();
}

/// The Secrets Store CSI driver (its chart, with rotation polling)
/// and the Vault CSI provider (the `hashicorp/vault` chart with only
/// `csi` enabled, no agent): a SecretProviderClass naming Core's
/// Vault API, the rule as `roleName` and Core's audience, mounted
/// into a pod as files, following a change on the rotation poll.
#[test]
#[ignore]
fn secrets_store_csi_driver() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let (core, core_in_cluster, cluster, rule_id, db_password) =
    stage("k8s_csi", 9325, "csi-reader", "CSI reader");
  cluster
    .helm(&[
      "upgrade",
      "--install",
      "csi-secrets-store",
      "secrets-store-csi-driver",
      "--repo",
      "https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts",
      "-n",
      "kube-system",
      "--set",
      "enableSecretRotation=true",
      "--set",
      "rotationPollInterval=10s",
      "--wait",
      "--timeout",
      "10m",
    ])
    .unwrap();
  cluster
    .helm(&[
      "upgrade",
      "--install",
      "vault",
      "vault",
      "--repo",
      "https://helm.releases.hashicorp.com",
      "-n",
      "kube-system",
      "--set",
      "server.enabled=false",
      "--set",
      "injector.enabled=false",
      "--set",
      "csi.enabled=true",
      "--set",
      "csi.agent.enabled=false",
      "--wait",
      "--timeout",
      "10m",
    ])
    .unwrap();
  checks.note(
    "the Secrets Store CSI driver and the Vault provider installed",
  );
  // helm's --wait takes a one-node DaemonSet for rolled out while
  // its pod is still creating (maxUnavailable 1): wait for the pods,
  // then for the kubelet to have registered the driver.
  for daemonset in [
    "csi-secrets-store-secrets-store-csi-driver",
    "vault-csi-provider",
  ] {
    cluster
      .kubectl_in(
        "kube-system",
        &[
          "rollout",
          "status",
          &format!("ds/{daemonset}"),
          "--timeout=10m",
        ],
      )
      .unwrap();
  }
  let registered = wait::until(120 * SECS, 2 * SECS, || {
    cluster
      .kubectl(&[
        "get",
        "csinode",
        "-o",
        "jsonpath={.items[*].spec.drivers[*].name}",
      ])
      .ok()
      .filter(|drivers| drivers.contains("secrets-store.csi.k8s.io"))
  });
  checks.check(
    "the driver registered with the kubelet",
    registered.is_some(),
    || {
      cluster.pod_logs("kube-system", "app=secrets-store-csi-driver")
    },
  );
  let manifests = format!(
    r#"
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {{ name: cicada, namespace: cicada-e2e }}
spec:
  provider: vault
  parameters:
    vaultAddress: "{core_in_cluster}/vault"
    roleName: "{rule_id}"
    audience: "{core_in_cluster}"
    objects: |
      - objectName: "db-password"
        secretPath: "secret/data/app/prod/DB_PASSWORD"
        secretKey: "value"
      - objectName: "shared"
        secretPath: "secret/data/app/prod/SHARED"
        secretKey: "value"
---
apiVersion: v1
kind: Pod
metadata: {{ name: csi-reader, namespace: cicada-e2e }}
spec:
  serviceAccountName: csi-reader
  containers:
    - name: app
      image: busybox:1.36
      command: ["sleep", "3600"]
      volumeMounts:
        - {{ name: secrets, mountPath: /mnt/secrets, readOnly: true }}
  volumes:
    - name: secrets
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes: {{ secretProviderClass: cicada }}
"#
  );
  cluster.apply(&manifests).unwrap();
  let ready = cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "wait",
        "--for=condition=Ready",
        "pod/csi-reader",
        "--timeout=240s",
      ],
    )
    .is_ok();
  checks.check(
    "the pod mounting the CSI volume starts: the provider logged in with the pod's token",
    ready,
    || describe(&cluster, "pod", "csi-reader"),
  );
  let cat = |name: &str| {
    cluster
      .kubectl_in(
        NAMESPACE,
        &[
          "exec",
          "csi-reader",
          "--",
          "cat",
          &format!("/mnt/secrets/{name}"),
        ],
      )
      .unwrap_or_else(|e| format!("{e:#}"))
  };
  checks.check(
    "the secret is a file in the pod",
    cat("db-password") == "pw1",
    || cat("db-password"),
  );
  checks.check(
    "an inherited secret reads through the environment's path",
    cat("shared") == "parent",
    || cat("shared"),
  );
  update_secret(&core, &db_password, "pw2");
  let rotated = wait::until(120 * SECS, 3 * SECS, || {
    (cat("db-password") == "pw2").then_some(())
  });
  checks.check(
    "a change reaches the file on the driver's rotation poll",
    rotated.is_some(),
    || describe(&cluster, "pod", "csi-reader"),
  );

  drop(cluster);
  drop(core);
  checks.finish();
}
