//! Periphery and Core with the cluster: what the docs promise under
//! Mounts (Kubernetes Secret mounts, Kubernetes mounts, `rollout=`)
//! and Connect Devices (platform token onboarding, ephemeral
//! devices).

use std::time::{Duration, Instant};

use cicada_e2e::{
  core::{Core, CoreOptions, refused_status},
  periphery::{Periphery, PeripheryOptions},
  report::Checks,
  skip_unless_enabled,
  wait::{self, Clock},
};
use serde_json::{Value, json};

use crate::cluster::{Cluster, NAMESPACE, trust_cluster};

const SECS: Duration = Duration::from_secs(1);

/// The namespace, the Periphery service account with a Role lacking
/// `patch` on secrets (fixed mid-test, see [ROLE_FULL]), a Deployment
/// to roll, a Secret that is not Periphery's, and a Deployment
/// reading the ConfigMap.
const SETUP: &str = r#"
apiVersion: v1
kind: Namespace
metadata: { name: cicada-e2e }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: cicada-periphery, namespace: cicada-e2e }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: other, namespace: cicada-e2e }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: cicada-periphery, namespace: cicada-e2e }
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["get", "create"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets"]
    verbs: ["patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: cicada-periphery, namespace: cicada-e2e }
subjects:
  - { kind: ServiceAccount, name: cicada-periphery, namespace: cicada-e2e }
roleRef: { kind: Role, name: cicada-periphery, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: app, namespace: cicada-e2e }
spec:
  replicas: 1
  selector: { matchLabels: { app: app } }
  template:
    metadata: { labels: { app: app } }
    spec:
      containers:
        - { name: app, image: rancher/mirrored-pause:3.6 }
---
apiVersion: v1
kind: Secret
metadata: { name: foreign, namespace: cicada-e2e }
type: Opaque
stringData: { THEIRS: "x" }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: config-reader, namespace: cicada-e2e }
spec:
  replicas: 1
  selector: { matchLabels: { app: config-reader } }
  template:
    metadata: { labels: { app: config-reader } }
    spec:
      containers:
        - { name: app, image: rancher/mirrored-pause:3.6 }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: picker, namespace: cicada-e2e }
spec:
  replicas: 1
  selector: { matchLabels: { app: picker } }
  template:
    metadata: { labels: { app: picker } }
    spec:
      containers:
        - { name: app, image: rancher/mirrored-pause:3.6 }
"#;

/// The Role with `patch` on secrets and configmaps, as the docs ship
/// it: applied mid-test to show the retry.
const ROLE_FULL: &str = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: cicada-periphery, namespace: cicada-e2e }
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["get", "create", "patch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets"]
    verbs: ["patch"]
"#;

/// An environment `app/prod` with secrets and a filesystem
/// `app-config` with files, a policy granting both to the group
/// `k8s`. Returns the ids the tests change later: the `DB_PASSWORD`
/// and `API_KEY` secrets, the `SHARED` secret of the parent
/// environment, the `config.yaml` node, the `certs` folder.
struct Fixtures {
  prod: String,
  shared: String,
  db_password: String,
  api_key: String,
  config_yaml: String,
  certs: String,
}

fn fixtures(core: &Core, with_filesystem: bool) -> Fixtures {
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
  let shared = secret("SHARED", &app["id"], "parent");
  let db_password = secret("DB_PASSWORD", &prod["id"], "pw1");
  let api_key = secret("API_KEY", &prod["id"], "k1");
  secret("nested/name", &prod["id"], "folded");
  let mut filesystems = Vec::new();
  let mut config_yaml = String::new();
  let mut certs_folder = String::new();
  if with_filesystem {
    let fs = core
      .write_raw(
        "CreateFilesystem",
        json!({ "name": "app-config", "checkpointing": null, "interpolation": null, "encryption_key": null,
                "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
      )
      .unwrap();
    let node = |parent: u64,
                name: &str,
                kind: &str,
                data: Option<&str>| {
      core
        .write_raw(
          "CreateNode",
          json!({ "filesystem": fs["id"], "parent": parent, "name": name, "perm": null, "kind": kind,
                  "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                  "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
        )
        .unwrap()
    };
    config_yaml = node(
      1,
      "config.yaml",
      "File",
      Some("db: postgres://app:[[DB_PASSWORD]]@db/app\n"),
    )["id"]
      .as_str()
      .unwrap()
      .to_string();
    node(1, "plain.txt", "File", Some("plain\n"));
    node(1, "bad name.txt", "File", Some("skipped\n"));
    let certs = node(1, "certs", "Folder", None);
    node(
      certs["inode"].as_u64().unwrap(),
      "tls.crt",
      "File",
      Some("CERT\n"),
    );
    certs_folder = certs["id"].as_str().unwrap().to_string();
    filesystems.push(fs["id"].clone());
  }
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "k8s", "enabled": true, "groups": ["k8s"], "filesystems": filesystems, "roles": ["reader"],
              "environments": [prod["id"]] }),
    )
    .unwrap();
  Fixtures {
    prod: prod["id"].as_str().unwrap().to_string(),
    shared,
    db_password,
    api_key,
    config_yaml,
    certs: certs_folder,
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

/// A Periphery on the host, the cluster reached over its API: the
/// environment's Secret, the filesystem's ConfigMap and Secret, the
/// Role fixed live, the rollout hooks, the removals, the shutdown,
/// and a Secret that is not Periphery's refused for good.
#[test]
#[ignore]
fn secrets_configmaps_and_rollouts() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("k8s_mounts", 9321)).unwrap();
  let cluster = Cluster::up(&core.scratch).unwrap();
  cluster.apply(SETUP).unwrap();
  let token = core.scratch.join("token");
  cluster
    .token(NAMESPACE, "cicada-periphery", None, "4h", &token)
    .unwrap();
  let ca = cluster.ca_file().unwrap();
  let fx = fixtures(&core, true);
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "k8s", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["k8s"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  let api = cluster.api.clone();
  let config = |secret: &str| {
    format!(
      "default_sync_interval = \"60s\"\nhook_debounce_ms = 500\nonboarding_key = {onboarding_key:?}\n\
       environments = [\n  \"app/prod|kind=kubernetes|secret={secret}|namespace={NAMESPACE}\",\n  \"app/prod|kind=kubernetes|secret=picked|keys=DB_PASSWORD,API_KEY|namespace={NAMESPACE}\",\n]\n\
       filesystems = [\n  \"app-config|kind=kubernetes|configmap=app-config|env=app/prod|namespace={NAMESPACE}\",\n  \"app-config|kind=kubernetes|secret=app-certs|path=certs|namespace={NAMESPACE}\",\n]\n\
       hooks = [\"app/prod|rollout=deployment/app|namespace={NAMESPACE}\", \"app-config|rollout=deployment/config-reader|namespace={NAMESPACE}\", \"{NAMESPACE}/picked|rollout=deployment/picker|namespace={NAMESPACE}\"]\n\
       kubernetes_api = {api:?}\nkubernetes_token_path = {:?}\nkubernetes_ca_path = {:?}\nkubernetes_namespace = {NAMESPACE:?}\n",
      token.display().to_string(),
      ca.display().to_string()
    )
  };
  let periphery = Periphery::start(PeripheryOptions {
    name: String::from("k8s-e2e-periphery"),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: config("app"),
    env: Vec::new(),
  })
  .unwrap();
  checks.check(
    "periphery reports ready after the first sync",
    periphery.wait_ready(60 * SECS),
    || {
      periphery
        .log()
        .lines()
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .join("\n")
    },
  );

  // ==== the environment's Secret ====
  let found = wait::until(10 * SECS, SECS / 2, || {
    cluster.secret(NAMESPACE, "app").ok().flatten()
  });
  let (object, data) = found.unwrap_or_default();
  checks.check(
    "the Secret holds the merged environment, one key per secret, nested name folded",
    data == [
      ("DB_PASSWORD", "pw1"),
      ("API_KEY", "k1"),
      ("SHARED", "parent"),
      // `nested/name` folds to a valid key, as in a secret
      // directory (`secret_key_name`).
      ("nested_name", "folded"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect(),
    || format!("{data:?}"),
  );
  let metadata = &object["metadata"];
  checks.check(
    "the Secret is labeled managed-by and annotated with its environments",
    metadata["labels"]["app.kubernetes.io/managed-by"] == "cicada-periphery"
      && metadata["annotations"]["cicada.moghtech.com/environments"] == "app/prod",
    || metadata.to_string(),
  );
  checks.check(
    "the Secret type is Opaque",
    object["type"] == "Opaque",
    || object["type"].to_string(),
  );
  checks.check(
    "a fresh Secret on the first sync runs no rollout",
    cluster.restarted_at(NAMESPACE, "app").is_empty(),
    || cluster.restarted_at(NAMESPACE, "app"),
  );

  // ==== a Secret with only the secrets that keys= names ====
  // The data of the Secret `picked`, and whether a revocation
  // emptied it.
  let picked = || {
    let (object, data) =
      cluster.secret(NAMESPACE, "picked").ok().flatten()?;
    let revoked = object["metadata"]["annotations"]
      ["cicada.moghtech.com/revoked"]
      .is_string();
    Some((object, data, revoked))
  };
  let pairs = |pairs: &[(&str, &str)]| {
    pairs
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect::<std::collections::BTreeMap<_, _>>()
  };
  let selected = wait::until(10 * SECS, SECS / 2, || {
    picked().filter(|(_, data, _)| !data.is_empty())
  });
  let (picked_object, picked_data, _) = selected.unwrap_or_default();
  let picked_annotations = &picked_object["metadata"]["annotations"];
  checks.check(
    "a mount with keys= makes a Secret with only the secrets it names, annotated with their names",
    picked_data == pairs(&[("DB_PASSWORD", "pw1"), ("API_KEY", "k1")])
      && picked_annotations["cicada.moghtech.com/keys"]
        == "DB_PASSWORD,API_KEY"
      && picked_annotations["cicada.moghtech.com/environments"]
        == "app/prod",
    || format!("{picked_data:?}\n{picked_annotations}"),
  );
  // The number of versions of the pod template of a Deployment: 1
  // for a new Deployment, and one more for each rollout.
  let revision = |deployment: &str| {
    cluster
      .kubectl_in(
        NAMESPACE,
        &[
          "get",
          "deployment",
          deployment,
          "-o",
          "jsonpath={.metadata.annotations.deployment\\.kubernetes\\.io/revision}",
        ],
      )
      .ok()
      .and_then(|revision| revision.parse::<u64>().ok())
      .unwrap_or_default()
  };
  // The hook `cicada-e2e/picked|rollout=deployment/picker` selects
  // the Secret of the keys= mount. The Deployment has its first
  // version when the controller of the new cluster saw it. A rollout
  // for the first sync then has the time to come.
  let seen = wait::until(60 * SECS, SECS / 2, || {
    (revision("picker") == 1).then_some(())
  });
  std::thread::sleep(3 * SECS);
  checks.check(
    "the first sync of the Secret of the keys= mount rolls nothing",
    seen.is_some()
      && cluster.restarted_at(NAMESPACE, "picker").is_empty()
      && revision("picker") == 1,
    || {
      format!(
        "restartedAt {:?}, template version {}",
        cluster.restarted_at(NAMESPACE, "picker"),
        revision("picker")
      )
    },
  );

  // ==== the filesystem's ConfigMap and Secret ====
  let found = wait::until(10 * SECS, SECS / 2, || {
    cluster.configmap(NAMESPACE, "app-config").ok().flatten()
  });
  let (cobject, cdata) = found.unwrap_or_default();
  checks.check(
    "the ConfigMap holds the root files, interpolated, folder and bad name skipped",
    cdata
      == [("config.yaml", "db: postgres://app:pw1@db/app\n"), ("plain.txt", "plain\n")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    || format!("{cdata:?}"),
  );
  let cmeta = &cobject["metadata"];
  checks.check(
    "the ConfigMap is labeled and annotated with the filesystem and environments",
    cmeta["labels"]["app.kubernetes.io/managed-by"] == "cicada-periphery"
      && cmeta["annotations"]["cicada.moghtech.com/filesystem"] == "app-config"
      && cmeta["annotations"]["cicada.moghtech.com/environments"] == "app/prod",
    || cmeta.to_string(),
  );
  let found = wait::until(10 * SECS, SECS / 2, || {
    cluster.secret(NAMESPACE, "app-certs").ok().flatten()
  });
  let (sobject, sdata) = found.unwrap_or_default();
  checks.check(
    "the certs folder is a Secret of its files",
    sdata
      == [("tls.crt", "CERT\n")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    || format!("{sdata:?}"),
  );
  checks.check(
    "the certs Secret is annotated with the path",
    sobject["metadata"]["annotations"]["cicada.moghtech.com/path"]
      == "certs",
    || sobject["metadata"].to_string(),
  );

  // ==== the Role lacks patch: refused, retried, lands once fixed ====
  update_secret(&core, &fx.db_password, "pw2");
  let refused = wait::until(20 * SECS, SECS / 2, || {
    periphery
      .log()
      .contains("cannot patch resource")
      .then_some(())
  });
  checks.check(
    "a write the service account may not do is retried, not given up on",
    refused.is_some() && !periphery.log().contains("Giving up"),
    || periphery.log().lines().rev().take(5).collect::<Vec<_>>().join("\n"),
  );
  cluster.apply(ROLE_FULL).unwrap();
  let started = Instant::now();
  let updated = wait::until(60 * SECS, SECS / 2, || {
    (cluster
      .secret(NAMESPACE, "app")
      .ok()
      .flatten()?
      .1
      .get("DB_PASSWORD")?
      == "pw2")
      .then_some(())
  });
  checks.check(
    "the fixed Role takes effect without a restart, and the change lands",
    updated.is_some(),
    || format!("after {:.1?}", started.elapsed()),
  );
  checks.note(format!(
    "secret updated {:.1?} after the Role fix",
    started.elapsed()
  ));
  let stamp = wait::until(30 * SECS, SECS / 2, || {
    Some(cluster.restarted_at(NAMESPACE, "app"))
      .filter(|stamp| !stamp.is_empty())
  });
  checks.check(
    "the rollout hook restarted the Deployment",
    stamp.is_some(),
    || String::from("no restartedAt"),
  );
  let mut stamp = stamp.unwrap_or_default();
  checks.note(format!("deployment restartedAt={stamp}"));

  // ==== later changes land at once, and roll again ====
  let started = Instant::now();
  update_secret(&core, &fx.db_password, "pw3");
  let updated = wait::until(20 * SECS, SECS / 2, || {
    (cluster
      .secret(NAMESPACE, "app")
      .ok()
      .flatten()?
      .1
      .get("DB_PASSWORD")?
      == "pw3")
      .then_some(())
  });
  checks.check(
    "a later change lands at once",
    updated.is_some(),
    || format!("after {:.1?}", started.elapsed()),
  );
  checks.note(format!(
    "secret updated {:.1?} after the write",
    started.elapsed()
  ));
  let selected = wait::until(20 * SECS, SECS / 2, || {
    picked().filter(|(_, data, _)| {
      *data == pairs(&[("DB_PASSWORD", "pw3"), ("API_KEY", "k1")])
    })
  });
  checks.check(
    "the Secret of the keys= mount follows the change, still with its two keys only",
    selected.is_some(),
    || format!("{:?}", picked().map(|(_, data, _)| data)),
  );
  let again = wait::until(20 * SECS, SECS / 2, || {
    Some(cluster.restarted_at(NAMESPACE, "app"))
      .filter(|now| !now.is_empty() && *now != stamp)
  });
  checks.check(
    "and rolls the Deployment again",
    again.is_some(),
    || {
      format!("{stamp} -> {}", cluster.restarted_at(NAMESPACE, "app"))
    },
  );
  if let Some(again) = again {
    stamp = again;
  }
  let followed = wait::until(30 * SECS, SECS / 2, || {
    (cluster
      .configmap(NAMESPACE, "app-config")
      .ok()
      .flatten()?
      .1
      .get("config.yaml")?
      == "db: postgres://app:pw3@db/app\n")
      .then_some(())
  });
  checks.check(
    "the interpolated ConfigMap follows the secret change",
    followed.is_some(),
    String::new,
  );
  let reader = wait::until(20 * SECS, SECS / 2, || {
    Some(cluster.restarted_at(NAMESPACE, "config-reader"))
      .filter(|stamp| !stamp.is_empty())
  });
  checks.check(
    "and rolls the Deployment reading it",
    reader.is_some(),
    String::new,
  );
  let started = Instant::now();
  core
    .write_raw(
      "UpdateNodeData",
      json!({ "id": fx.config_yaml, "data": "db: postgres://app:[[DB_PASSWORD]]@db/app\nlog: debug\n", "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap();
  let edited = wait::until(30 * SECS, SECS / 2, || {
    cluster
      .configmap(NAMESPACE, "app-config")
      .ok()
      .flatten()?
      .1
      .get("config.yaml")?
      .ends_with("log: debug\n")
      .then_some(())
  });
  checks.check(
    "a file edit lands in the ConfigMap",
    edited.is_some(),
    || format!("after {:.1?}", started.elapsed()),
  );
  checks.note(format!(
    "configmap updated {:.1?} after the file edit",
    started.elapsed()
  ));

  // ==== the hook of the keys= mount runs only for its secrets ====
  // The changes of `DB_PASSWORD` rolled the Deployment of the hook
  // that selects the Secret of the keys= mount. Its first sync
  // rolled nothing.
  let rolled = wait::until(30 * SECS, SECS / 2, || {
    (revision("picker") > 1).then_some(())
  });
  // The rollout for the last change of `DB_PASSWORD` has the time
  // to come.
  std::thread::sleep(3 * SECS);
  let picker = cluster.restarted_at(NAMESPACE, "picker");
  checks.check(
    "a change of a secret that keys= names rolls the Deployment of the hook that selects the Secret of that mount",
    rolled.is_some() && !picker.is_empty(),
    || {
      format!(
        "restartedAt {picker:?}, template version {}",
        revision("picker")
      )
    },
  );
  // Cicada records each read of the secrets: the reads of one
  // device are one record with their number. The device has two
  // Kubernetes Secret mounts of the environment.
  let device = core
    .device_named("k8s-e2e-periphery")
    .map(|device| device["id"].clone())
    .unwrap_or_default();
  let secret_reads = || {
    core
      .read_raw(
        "ListLogs",
        json!({ "actors": [&device], "methods": ["GetEnvironmentSecrets"], "limit": 1000 }),
      )
      .ok()
      .and_then(|logs| {
        Some(
          logs
            .as_array()?
            .iter()
            .filter_map(|log| log["count"].as_u64())
            .sum::<u64>(),
        )
      })
      .unwrap_or_default()
  };
  // `SHARED` is a secret of the environment that keys= does not
  // name. Its change is in the Secret with each secret, and rolls
  // the Deployment of that hook. The Secret of the keys= mount gets
  // no write, and the Deployment of its hook does not roll.
  let written = || {
    picked().map(|(object, data, _)| {
      (object["metadata"]["resourceVersion"].to_string(), data)
    })
  };
  let before = written();
  let picker_revision = revision("picker");
  let reads_before = secret_reads();
  let started = Instant::now();
  update_secret(&core, &fx.shared, "parent2");
  let shared = wait::until(90 * SECS, SECS / 2, || {
    (cluster
      .secret(NAMESPACE, "app")
      .ok()
      .flatten()?
      .1
      .get("SHARED")?
      == "parent2")
      .then(|| started.elapsed())
  });
  let again = wait::until(20 * SECS, SECS / 2, || {
    Some(cluster.restarted_at(NAMESPACE, "app"))
      .filter(|now| !now.is_empty() && *now != stamp)
  });
  checks.check(
    "a change of a secret that keys= does not name is in the Secret with each secret, and rolls the Deployment of that hook",
    shared.is_some() && again.is_some(),
    || {
      format!(
        "{shared:?}, {stamp} -> {}",
        cluster.restarted_at(NAMESPACE, "app")
      )
    },
  );
  checks.note(format!(
    "the change of the secret of the parent environment is in the Secret after {shared:.1?}"
  ));
  if let Some(again) = again {
    stamp = again;
  }
  // The mount with each secret reads the secrets again for the
  // change. The fingerprint of the keys= mount does not move: that
  // mount reads no secrets.
  let looked = wait::until(20 * SECS, SECS / 2, || {
    (secret_reads() > reads_before).then_some(())
  });
  // A rollout of the Deployment of the keys= mount has the time to
  // come.
  std::thread::sleep(5 * SECS);
  let after = written();
  checks.check(
    "the device reads the secrets one more time for that change, for its mount with each secret: the keys= mount reads no secrets. The Secret of the keys= mount gets no write, and the Deployment of its hook does not roll",
    looked.is_some()
      && reads_before > 0
      && secret_reads() == reads_before + 1
      && before.is_some()
      && before == after
      && picker_revision > 1
      && revision("picker") == picker_revision
      && cluster.restarted_at(NAMESPACE, "picker") == picker,
    || {
      format!(
        "reads of the secrets {reads_before} -> {}\n{before:?} -> {after:?}\nrestartedAt {picker} -> {}, template version {picker_revision} -> {}",
        secret_reads(),
        cluster.restarted_at(NAMESPACE, "picker"),
        revision("picker")
      )
    },
  );

  // ==== a deleted secret's key goes, rolling again ====
  core
    .write_raw("DeleteSecret", json!({ "id": fx.api_key }))
    .unwrap();
  let removed = wait::until(20 * SECS, SECS / 2, || {
    (!cluster
      .secret(NAMESPACE, "app")
      .ok()
      .flatten()?
      .1
      .contains_key("API_KEY"))
    .then_some(())
  });
  checks.check(
    "a deleted secret's key is removed from the Secret",
    removed.is_some(),
    String::new,
  );
  let again = wait::until(30 * SECS, SECS / 2, || {
    Some(cluster.restarted_at(NAMESPACE, "app"))
      .filter(|now| !now.is_empty() && *now != stamp)
  });
  checks.check(
    "the removal rolled the Deployment again",
    again.is_some(),
    || {
      format!("{stamp} -> {}", cluster.restarted_at(NAMESPACE, "app"))
    },
  );
  // The keys= mount names the deleted secret. Periphery does not
  // leave a Secret with one of its two keys: it empties the Secret,
  // as for a remote= path that is gone, and tells which secret is
  // missing. The secret restored, the Secret has its keys again.
  let emptied = wait::until(30 * SECS, SECS / 2, || {
    picked().filter(|(_, data, revoked)| data.is_empty() && *revoked)
  });
  let told = periphery
    .log()
    .lines()
    .filter(|line| {
      line.contains("Kubernetes Secret cicada-e2e/picked")
        && line.contains("have no secret \"API_KEY\"")
    })
    .map(String::from)
    .collect::<Vec<_>>();
  checks.check(
    "a secret named by keys= is deleted: the Secret of that mount is emptied and marked as revoked, and Periphery tells which secret is missing",
    emptied.is_some() && !told.is_empty(),
    || {
      format!(
        "{:?}\n{told:?}",
        picked().map(|(_, data, revoked)| (data, revoked))
      )
    },
  );
  let rolled = wait::until(20 * SECS, SECS / 2, || {
    (revision("picker") == picker_revision + 1).then_some(())
  });
  // A second rollout has the time to come.
  std::thread::sleep(3 * SECS);
  checks.check(
    "the Secret that Periphery emptied is a change for the hook of the keys= mount: its Deployment rolls one time",
    rolled.is_some() && revision("picker") == picker_revision + 1,
    || {
      format!(
        "template version {picker_revision} -> {}",
        revision("picker")
      )
    },
  );
  let restored = core
    .write_raw("RestoreSecret", json!({ "id": fx.api_key }))
    .map(|_| ());
  let refilled = wait::until(30 * SECS, SECS / 2, || {
    picked().filter(|(_, data, revoked)| {
      *data == pairs(&[("DB_PASSWORD", "pw3"), ("API_KEY", "k1")])
        && !revoked
    })
  });
  let rolled = wait::until(20 * SECS, SECS / 2, || {
    (revision("picker") == picker_revision + 2).then_some(())
  });
  // A second rollout has the time to come.
  std::thread::sleep(3 * SECS);
  checks.check(
    "the secret restored, the Secret of the keys= mount holds its two keys again, and the Deployment of its hook rolls one more time",
    restored.is_ok()
      && refilled.is_some()
      && rolled.is_some()
      && revision("picker") == picker_revision + 2,
    || {
      format!(
        "{restored:?}\n{:?}\ntemplate version {picker_revision} -> {}",
        picked().map(|(_, data, revoked)| (data, revoked)),
        revision("picker")
      )
    },
  );

  // ==== the folder of a remote= mount goes: its Secret is emptied ====
  // Cicada no longer serves the path the `app-certs` Secret delivers.
  // The object is emptied like one whose filesystem grant went, and
  // marked. The folder back under its name, its files are back too.
  let rename = |name: &str| {
    core
      .write_raw(
        "UpdateNode",
        json!({ "id": fx.certs, "name": name }),
      )
      .unwrap();
  };
  let certs_secret = || {
    let (object, data) =
      cluster.secret(NAMESPACE, "app-certs").ok().flatten()?;
    let revoked = object["metadata"]["annotations"]
      ["cicada.moghtech.com/revoked"]
      .is_string();
    Some((data, revoked))
  };
  rename("certs-old");
  let emptied = wait::until(30 * SECS, SECS / 2, || {
    certs_secret()
      .filter(|(data, revoked)| data.is_empty() && *revoked)
  });
  checks.check(
    "a folder renamed away empties the Secret of its path, marked as revoked",
    emptied.is_some(),
    || format!("{:?}", certs_secret()),
  );
  rename("certs");
  let refilled = wait::until(30 * SECS, SECS / 2, || {
    certs_secret().filter(|(data, revoked)| {
      data.get("tls.crt").map(String::as_str) == Some("CERT\n")
        && !revoked
    })
  });
  checks.check(
    "the folder back under its name, the Secret holds its files again",
    refilled.is_some(),
    || format!("{:?}", certs_secret()),
  );

  // ==== shutdown ====
  periphery.stop();
  let log = std::fs::read_to_string(
    core.scratch.join("k8s-e2e-periphery/periphery.log"),
  )
  .unwrap_or_default();
  checks.check(
    "periphery logged the Secret writes",
    log.contains("Wrote the Kubernetes Secret cicada-e2e/app")
      && log.contains("Wrote the ConfigMap cicada-e2e/app-config"),
    String::new,
  );
  // The run's one line: the action's own answer is a debug line.
  checks.check(
    "periphery logged the rollout",
    log.lines().any(|line| {
      line.contains(
        "action=rollout restart deployment/app in cicada-e2e",
      ) && line.contains("done in")
    }),
    String::new,
  );
  checks.check(
    "periphery left the Secret in place on shutdown",
    log.contains(
      "Leaving the Kubernetes Secret cicada-e2e/app in place",
    ) && cluster.secret(NAMESPACE, "app").ok().flatten().is_some(),
    String::new,
  );
  let errors = log
    .lines()
    .filter(|line| {
      line.contains(" ERROR ")
        && !line.contains("cannot patch resource")
    })
    .take(3)
    .collect::<Vec<_>>();
  checks.check(
    "no error lines in the periphery log but the refused writes",
    errors.is_empty(),
    || errors.join("\n"),
  );

  // ==== a Secret that is not Periphery's is refused for good ====
  let foreign = Periphery::start(PeripheryOptions {
    name: String::from("foreign"),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: config("foreign"),
    env: Vec::new(),
  })
  .unwrap();
  let gave_up = wait::until(30 * SECS, SECS / 2, || {
    foreign.log().contains("Giving up on").then_some(())
  });
  let flog = foreign.log();
  checks.check(
    "a foreign Secret is refused for good",
    gave_up.is_some()
      && flog.contains("app.kubernetes.io/managed-by"),
    || flog.lines().rev().take(5).collect::<Vec<_>>().join("\n"),
  );
  let fdata = cluster
    .secret(NAMESPACE, "foreign")
    .ok()
    .flatten()
    .map(|(_, data)| data)
    .unwrap_or_default();
  checks.check(
    "the foreign Secret is untouched",
    fdata
      == [("THEIRS", "x")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    || format!("{fdata:?}"),
  );
  checks.check(
    "the refusal withholds the ready marker",
    !foreign.ready(),
    String::new,
  );
  foreign.stop();

  // ==== a mount Core refuses from its start makes no Secret ====
  // An environment the device is not granted: there is nothing to
  // empty, so no object is written (the pods naming the Secret wait
  // for it, rather than start on an empty one), and no rollout
  // runs. Once granted, the sync makes the Secret as the mount's
  // first: without the record of a revocation, and without a
  // rollout. With the default sync interval (300 s): Core tells the
  // device of the grant.
  let private = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "private", "encryption_key": null }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "TOKEN", "environment": private["id"], "data": "t1" }),
    )
    .unwrap();
  let rolled = cluster.restarted_at(NAMESPACE, "config-reader");
  let refused = Periphery::start(PeripheryOptions {
    name: String::from("k8s-refused"),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "hook_debounce_ms = 500\nonboarding_key = {onboarding_key:?}\n\
       environments = [\"private|kind=kubernetes|secret=private|namespace={NAMESPACE}\"]\n\
       hooks = [\"private|rollout=deployment/config-reader|namespace={NAMESPACE}\"]\n\
       kubernetes_api = {api:?}\nkubernetes_token_path = {:?}\nkubernetes_ca_path = {:?}\nkubernetes_namespace = {NAMESPACE:?}\n",
      token.display().to_string(),
      ca.display().to_string()
    ),
    env: Vec::new(),
  })
  .unwrap();
  let told = wait::until(30 * SECS, SECS / 10, || refused.refused());
  // Past the hooks' debounce, several times over.
  std::thread::sleep(3 * SECS);
  let none = cluster.secret(NAMESPACE, "private");
  checks.check(
    "a mount refused from its start makes no Secret, and runs no rollout",
    told.is_some()
      && matches!(none, Ok(None))
      && cluster.restarted_at(NAMESPACE, "config-reader") == rolled,
    || {
      format!(
        "{told:?}\n{none:?}\n{}",
        cluster.restarted_at(NAMESPACE, "config-reader")
      )
    },
  );
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "k8s-private", "enabled": true, "groups": ["k8s"], "filesystems": [], "roles": ["reader"],
              "environments": [private["id"]] }),
    )
    .unwrap();
  let made = wait::until(60 * SECS, SECS / 2, || {
    cluster.secret(NAMESPACE, "private").ok().flatten()
  });
  let ready = refused.wait_ready(30 * SECS);
  std::thread::sleep(3 * SECS);
  let (object, data) = made.unwrap_or_default();
  checks.check(
    "granted, its first sync makes the Secret: no record of a revocation, and no rollout",
    ready
      && data.get("TOKEN").map(String::as_str) == Some("t1")
      && object["metadata"]["annotations"]["cicada.moghtech.com/revoked"]
        .is_null()
      && cluster.restarted_at(NAMESPACE, "config-reader") == rolled,
    || {
      format!(
        "ready: {ready}\n{data:?}\n{}\n{}",
        object["metadata"],
        cluster.restarted_at(NAMESPACE, "config-reader")
      )
    },
  );
  refused.stop();

  drop(cluster);
  drop(core);
  checks.finish();
}

/// The cluster trusted with a rule for the Periphery service
/// account: the rule's id.
fn cluster_issuer(
  core: &Core,
  cluster: &Cluster,
  audience: &str,
) -> String {
  trust_cluster(
    core,
    cluster,
    audience,
    NAMESPACE,
    "cicada-periphery",
    "periphery",
    &[],
  )
  .unwrap()
}

/// A Periphery onboarding with a service account token the cluster
/// minted, through an onboarding key bound to the issuer's rule; a
/// stranger's token refused; the device deleted after its window
/// once the pod is gone; the returning pod onboarding anew.
#[test]
#[ignore]
fn token_onboarding_and_ephemeral_devices() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut core =
    Core::start(CoreOptions::new("k8s_onboarding", 9322)).unwrap();
  let core_started = Instant::now();
  let cluster = Cluster::up(&core.scratch).unwrap();
  cluster.apply(SETUP).unwrap();
  let rule_id = cluster_issuer(&core, &cluster, &core.address);
  let fx = fixtures(&core, false);
  let _ = fx.prod;

  // ==== the onboarding key bound to the rule ====
  let bound = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "pods", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "device_delete_after_disconnect_secs": 600, "rule_id": rule_id, "groups": ["k8s"], "cidr_whitelist": null }),
    )
    .unwrap();
  checks.check(
    "a key bound to the rule hands out no private key, its issuer inferred",
    bound["private_key"] == "" && bound["created"]["public_key"] == "" && bound["created"]["rule_id"] == rule_id
      && bound["created"]["issuer_id"].as_str().is_some_and(|id| !id.is_empty()),
    || bound.to_string(),
  );
  let bad = core.write_raw(
    "CreateOnboardingKey",
    json!({ "name": "pods-bad", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
            "device_delete_after_disconnect_secs": 0, "rule_id": "nope", "groups": [], "cidr_whitelist": null }),
  );
  checks.check(
    "a key bound to a rule that does not exist is refused with 400",
    bad.as_ref().err().and_then(refused_status) == Some(400),
    || format!("{bad:?}"),
  );

  // ==== tokens the cluster mints ====
  let token = cluster
    .token(
      NAMESPACE,
      "cicada-periphery",
      Some(&core.address),
      "15m",
      &core.scratch.join("token"),
    )
    .unwrap();
  let other = cluster
    .token(
      NAMESPACE,
      "other",
      Some(&core.address),
      "15m",
      &core.scratch.join("other.token"),
    )
    .unwrap();
  checks.check(
    "tokens minted",
    token.matches('.').count() == 2
      && other.matches('.').count() == 2,
    String::new,
  );
  let (scratch, address) =
    (core.scratch.clone(), core.address.clone());
  let pod = move |name: &str, token_file: &str| {
    Periphery::start(PeripheryOptions {
      name: name.to_string(),
      scratch: scratch.clone(),
      address: address.clone(),
      config: format!(
        "onboarding_token = {:?}\ndefault_sync_interval = \"60s\"\nenvironments = [\"app/prod\"]\n",
        format!("file:{}", scratch.join(token_file).display())
      ),
      env: Vec::new(),
    })
    .unwrap()
  };

  // ==== a pod onboards with its token ====
  let pod1 = pod("pod-1", "token");
  checks.check(
    "the pod reports ready after onboarding with its token",
    pod1.wait_ready(60 * SECS),
    || {
      pod1
        .log()
        .lines()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .join("\n")
    },
  );
  let d = core.device_named("pod-1");
  checks.check(
    "the device exists with the key's groups and window",
    d.as_ref().is_some_and(|d| {
      d["groups"] == json!(["k8s"])
        && d["delete_after_disconnect_secs"] == 600
    }),
    || format!("{d:?}"),
  );
  checks.check(
    "the device is connected",
    d.as_ref().is_some_and(|d| d["connected"] == true),
    || format!("{d:?}"),
  );
  checks.check(
    "periphery logged the onboarding",
    pod1.log().contains("Device onboarded successfully"),
    String::new,
  );
  checks.check(
    "core logged the accepted token with its subject",
    core.log().contains("Onboarding token accepted")
      && core.log().contains(
        "system:serviceaccount:cicada-e2e:cicada-periphery",
      ),
    String::new,
  );
  let files = pod1.mounted_files();
  checks.check(
    "the policy's secret reached the pod",
    files.iter().any(|f| f.ends_with("DB_PASSWORD")),
    || format!("{files:?}"),
  );
  let created = core
    .logs_targeting("pod-1")
    .unwrap_or_default()
    .into_iter()
    .find(|log| log["method"] == "CreateDevice");
  checks.check(
    "the audit log records CreateDevice by the onboarding key",
    created.as_ref().is_some_and(|log| {
      log["actor"]["kind"] == "OnboardingKey"
        && log["actor"]["name"] == "pods"
    }),
    || format!("{created:?}"),
  );

  // ==== a token no bound rule accepts is refused ====
  let stranger = pod("pod-other", "other.token");
  let refused = wait::until(30 * SECS, SECS / 2, || {
    stranger
      .log()
      .contains("matches none of the rules")
      .then_some(())
  });
  checks.check(
    "another service account's token is refused by the rule",
    refused.is_some(),
    || {
      stranger
        .log()
        .lines()
        .rev()
        .take(5)
        .collect::<Vec<_>>()
        .join("\n")
    },
  );
  checks.check(
    "no device for it",
    core.device_named("pod-other").is_none(),
    String::new,
  );
  stranger.stop();

  // ==== the pod goes away: its device is deleted after the window ====
  pod1.stop();
  let gone_since = Clock::start();
  let gone = wait::until(14 * 60 * SECS, 10 * SECS, || {
    core.device_named("pod-1").is_none().then_some(())
  });
  checks.check(
    "the device of the gone pod is deleted after its window",
    gone.is_some(),
    || format!("still there after {:.0?}", gone_since.elapsed()),
  );
  checks.note(format!(
    "deleted {:.0?} after the pod left, {:.0?} after Core started (window 600s from the later)",
    gone_since.elapsed(),
    core_started.elapsed()
  ));
  // The window counts from the device's last sign of life, which
  // the pod left long after Core started: its last frame, which
  // Core may have seen up to a last_seen flush interval (60 s)
  // before the pod went. A sweep counting from Core's start, or
  // from the device's creation, deletes it minutes earlier.
  const LAST_SEEN_FLUSH: Duration = Duration::from_secs(60);
  checks.check(
    "deleted no earlier than the window from the pod leaving allows",
    gone_since.elapsed() + LAST_SEEN_FLUSH >= 600 * SECS,
    || {
      format!(
        "deleted {:.0?} after the pod left",
        gone_since.elapsed()
      )
    },
  );
  let deleted = core
    .logs_targeting("pod-1")
    .unwrap_or_default()
    .into_iter()
    .find(|log| log["method"] == "DeleteEphemeralDevice");
  checks.check(
    "the audit log records the deletion by Core itself",
    deleted.as_ref().is_some_and(|log| {
      log["actor"]["kind"] == "System" && log["operation"] == "Delete"
    }),
    || format!("{deleted:?}"),
  );
  checks.check(
    "core logged the deletion",
    core.log().contains("Deleted the ephemeral device"),
    String::new,
  );

  // ==== the pod comes back: it onboards anew with the token it holds ====
  core.relogin().unwrap();
  cluster
    .token(
      NAMESPACE,
      "cicada-periphery",
      Some(&core.address),
      "15m",
      &core.scratch.join("token"),
    )
    .unwrap();
  let pod1 = pod("pod-1", "token");
  checks.check(
    "the returning pod is ready again",
    pod1.wait_ready(60 * SECS),
    || {
      pod1
        .log()
        .lines()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .join("\n")
    },
  );
  let d2 = core.device_named("pod-1");
  checks.check(
    "it is a new device under the same name",
    d2.as_ref().zip(d.as_ref()).is_some_and(|(d2, d)| {
      d2["id"] != d["id"] && d2["groups"] == json!(["k8s"])
    }),
    || format!("{d2:?}"),
  );
  checks.check(
    "periphery logged the second onboarding",
    pod1.log().matches("Device onboarded successfully").count() == 2,
    String::new,
  );
  let errors = pod1.error_lines(&[]);
  checks.check(
    "no error lines in the pod's log",
    errors.is_empty(),
    || errors.join("\n"),
  );
  pod1.stop();

  drop(cluster);
  drop(core);
  checks.finish();
}

/// Periphery inside the cluster, from the locally built image: a
/// projected token for Core's audience, in-cluster API discovery,
/// the documented Role, Core reached at the docker bridge address.
#[test]
#[ignore]
fn periphery_as_a_pod() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("k8s_pod", 9323);
  options.reachable_from_containers = true;
  let core = Core::start(options).unwrap();
  let core_in_cluster = core.container_address.clone().unwrap();
  let cluster = Cluster::up(&core.scratch).unwrap();
  cluster.apply(SETUP).unwrap();
  cluster.apply(ROLE_FULL).unwrap();
  let rule_id = cluster_issuer(&core, &cluster, &core_in_cluster);
  let fx = fixtures(&core, false);
  core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "pods", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "device_delete_after_disconnect_secs": 600, "rule_id": rule_id, "groups": ["k8s"], "cidr_whitelist": null }),
    )
    .unwrap();
  let image = cluster.import_periphery_image().unwrap();
  checks.note(format!(
    "periphery image {image} imported, Core at {core_in_cluster}"
  ));
  cluster
    .apply(&format!(
      r#"
apiVersion: apps/v1
kind: Deployment
metadata: {{ name: periphery, namespace: cicada-e2e }}
spec:
  replicas: 1
  selector: {{ matchLabels: {{ app: periphery }} }}
  template:
    metadata: {{ labels: {{ app: periphery }} }}
    spec:
      serviceAccountName: cicada-periphery
      containers:
        - name: cperiphery
          image: {image}
          imagePullPolicy: Never
          env:
            - {{ name: CICADA_ADDRESS, value: "{core_in_cluster}" }}
            - {{ name: CICADA_ONBOARDING_TOKEN, value: "file:/var/run/secrets/cicada/token" }}
            - {{ name: CICADA_DEVICE_NAME, valueFrom: {{ fieldRef: {{ fieldPath: metadata.name }} }} }}
            - {{ name: CICADA_PRIVATE_KEY, value: "file:/tmp/cperiphery.key" }}
            - {{ name: CICADA_READY_MARKER, value: "/tmp/ready" }}
            - {{ name: CICADA_ENVIRONMENTS, value: "app/prod|kind=kubernetes|secret=app" }}
            - {{ name: CICADA_HOOKS, value: "app/prod|rollout=deployment/app" }}
            - {{ name: CICADA_LOGGING_ANSI, value: "false" }}
          volumeMounts:
            - {{ name: cicada-token, mountPath: /var/run/secrets/cicada, readOnly: true }}
      volumes:
        - name: cicada-token
          projected:
            sources:
              - serviceAccountToken: {{ path: token, audience: "{core_in_cluster}", expirationSeconds: 600 }}
"#
    ))
    .unwrap();
  checks.check(
    "the Periphery pod rolls out",
    cluster.rollout_ok(NAMESPACE, "periphery", 120 * SECS),
    || {
      cluster
        .pod_logs(NAMESPACE, "app=periphery")
        .lines()
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .join("\n")
    },
  );
  let pod_name = cluster
    .kubectl_in(
      NAMESPACE,
      &[
        "get",
        "pods",
        "-l",
        "app=periphery",
        "-o",
        "jsonpath={.items[0].metadata.name}",
      ],
    )
    .unwrap_or_default();
  let onboarded = wait::until(90 * SECS, SECS, || {
    core
      .device_named(&pod_name)
      .filter(|d| d["connected"] == true)
  });
  checks.check(
    "the pod onboarded with its projected token and connected",
    onboarded
      .as_ref()
      .is_some_and(|d| d["groups"] == json!(["k8s"])),
    || {
      format!(
        "{onboarded:?}\n{}",
        cluster
          .pod_logs(NAMESPACE, "app=periphery")
          .lines()
          .rev()
          .take(10)
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );
  let found = wait::until(30 * SECS, SECS / 2, || {
    cluster.secret(NAMESPACE, "app").ok().flatten()
  });
  checks.check(
    "the Secret holds the environment through the in-cluster API",
    found.as_ref().is_some_and(|(_, data)| {
      data.get("DB_PASSWORD").map(String::as_str) == Some("pw1")
    }),
    || format!("{found:?}"),
  );
  update_secret(&core, &fx.db_password, "pw2");
  let updated = wait::until(30 * SECS, SECS / 2, || {
    (cluster
      .secret(NAMESPACE, "app")
      .ok()
      .flatten()?
      .1
      .get("DB_PASSWORD")?
      == "pw2")
      .then_some(())
  });
  checks.check(
    "a change lands through the in-cluster API",
    updated.is_some(),
    String::new,
  );
  let stamp = wait::until(30 * SECS, SECS / 2, || {
    Some(cluster.restarted_at(NAMESPACE, "app"))
      .filter(|stamp| !stamp.is_empty())
  });
  checks.check(
    "the rollout hook rolls the Deployment from inside the cluster",
    stamp.is_some(),
    String::new,
  );
  let logs = cluster.pod_logs(NAMESPACE, "app=periphery");
  checks.check(
    "the pod logged its onboarding",
    logs.contains("Device onboarded successfully"),
    || logs.lines().rev().take(10).collect::<Vec<_>>().join("\n"),
  );
  checks.check(
    "core logged the accepted token",
    core.log().contains("Onboarding token accepted"),
    String::new,
  );
  let errors = logs
    .lines()
    .filter(|line| line.contains(" ERROR "))
    .take(3)
    .collect::<Vec<_>>();
  checks.check(
    "no error lines in the pod's log",
    errors.is_empty(),
    || errors.join("\n"),
  );

  drop(cluster);
  drop(core);
  checks.finish();
}
