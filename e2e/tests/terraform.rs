//! The Terraform provider against a throwaway Core, with OpenTofu in
//! docker (`ghcr.io/opentofu/opentofu`, on the host network) and
//! `dev_overrides` on the provider built from the tree: an apply of
//! environments, a secret, a filesystem with nodes and a folder, a
//! policy, an onboarding key and a user, data sources reading them
//! back, a clean re-plan, drift made out of band detected and
//! corrected, a configuration change applied, and a destroy. Ported
//! from the scratchpad recipes (memory "Terraform provider",
//! "Filesystem folder sync"). A custom role granted by the policy and
//! an overridden built-in role ride along: the override holds through
//! the re-plans, and the destroy resets it. A policy holding a subtree
//! entry (`"<id>/*"`) rides along too: it reads back as written
//! through the re-plans, grants down to `tf-app/tf-prod`, and the
//! configuration change narrows it to the subtree alone. So does a
//! policy holding a path entry (`"<fs id>/<path>/*"`) on the synced
//! folder: it reads back as written and named, plans clean, and
//! `ExplainAccess` names the entry for a user of its group. A split
//! encryption key over two Disk parts holds a secret of its own:
//! it plans clean, and the configuration change re-splits it onto
//! another part in place, the secret still reading back. A bumped
//! version then replaces one of its parts (a re-split in place, the
//! old part archived), another replaces the split key itself (the
//! environment moves onto the new key, the old one archived), and
//! both bumped at once do both in one apply. A direct TokenReview
//! trusted issuer rides along, its CA ending in a line break as a
//! PEM file read with `file()` does: Core stores the CA trimmed, and
//! the issuer applies and re-plans clean. The secret and the
//! filesystem set a checkpoint retention (the filesystem `0`, keep
//! every checkpoint, which is not the same as none): Core stores
//! both, and the configuration change removes them, which clears
//! them (back to inheriting).
//!
//! A device of its own test: created with the public key of a key
//! pair made as the docs say, a Periphery holding the pair connects
//! as it and rotates the pair, which changes the keys in Core and
//! nothing in the configuration. The plan stays clean and the apply
//! of another change keeps the rotated key, the Periphery still
//! connected. A device prepared without keys holds none until its
//! recovery key, a resource of the same configuration, gives its
//! Periphery the first. It plans clean before and after, and the
//! state then tells that the key is used up. A device that
//! onboarded by itself is imported and managed without keys. Only a
//! change of the configured keys replaces a device's keys.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{
  collections::BTreeMap, path::PathBuf, process::Command,
  time::Duration,
};

use cicada_e2e::{
  core::{ADMIN_USERNAME, Core, CoreOptions, device_keys},
  periphery::{self, Periphery, PeripheryOptions},
  repo_root,
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

const IMAGE: &str = "ghcr.io/opentofu/opentofu:1.10-minimal";

/// The configuration under test.
const MAIN_TF: &str = r##"
terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

provider "cicada" {}

resource "cicada_environment" "app" {
  name        = "tf-app"
  description = "managed by tofu"
}

resource "cicada_environment" "prod" {
  name   = "tf-prod"
  parent = cicada_environment.app.id
}

resource "cicada_secret" "db_password" {
  name                 = "DB_PASSWORD"
  environment          = cicada_environment.prod.id
  data                 = "hunter2"
  checkpoint_retention = 3
}

resource "cicada_filesystem" "app" {
  name                 = "tf-app"
  interpolation        = "CurlyBrackets"
  checkpoint_retention = 0
}

resource "cicada_node" "config" {
  filesystem = cicada_filesystem.app.id
  name       = "config"
}

resource "cicada_node" "env" {
  filesystem = cicada_filesystem.app.id
  parent     = cicada_node.config.inode
  name       = "app.env"
  kind       = "File"
  perm       = "0600"
  data       = "DB_PASSWORD={{DB_PASSWORD}}\n"
}

resource "cicada_filesystem_folder" "bundle" {
  filesystem = cicada_filesystem.app.id
  path       = "bundle"
  files = {
    "web/nginx.conf"     = "worker_processes 1;\n"
    "web/certs/renew.sh" = "#!/bin/sh\necho renew\n"
  }
  permissions     = { "web/certs/renew.sh" = "0755" }
  delete_unlisted = true
}

resource "cicada_role" "readers" {
  name         = "tf-readers"
  description  = "managed by tofu"
  capabilities = ["secret:read", "file:read"]
}

resource "cicada_policy" "app_readers" {
  name         = "tf-app-readers"
  groups       = ["app-servers"]
  roles        = [cicada_role.readers.id]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id]
}

# The deployers write in tf-app and in every environment below it.
resource "cicada_policy" "app_tree" {
  name         = "tf-app-tree"
  groups       = ["deployers"]
  roles        = ["writer"]
  environments = [cicada_environment.app.id, "${cicada_environment.app.id}/*"]
}

# The deployers also read the synced certs folder, by path: everything
# below bundle/web/certs, nothing else of the filesystem.
resource "cicada_policy" "certs_readers" {
  name        = "tf-certs-readers"
  groups      = ["deployers"]
  roles       = ["reader"]
  filesystems = ["${cicada_filesystem.app.id}/bundle/web/certs/*"]
}

resource "cicada_builtin_role" "auditor" {
  name        = "auditor"
  description = "managed by tofu"
}

resource "cicada_onboarding_key" "app" {
  name   = "tf-app-onboarding"
  groups = ["app-servers"]
}

resource "cicada_user" "deployer" {
  username = "tf-deployer"
  password = "deployerpass123"
  groups   = ["deployers"]
}

# A direct TokenReview issuer, its CA as a PEM file reads (a heredoc
# ends in a line break, as file() keeps one): Core stores the fields
# trimmed and the state keeps the configured spelling. Nothing is
# reviewed, so the cluster needs no reach.
resource "cicada_trusted_issuer" "cluster" {
  name         = "tf-cluster"
  issuer_url   = "https://kubernetes.default.svc"
  keys_source  = "TokenReview"
  review_url   = "https://kubernetes.invalid:6443"
  review_token = "tf-reviewer-token"
  review_ca    = <<-EOT
    -----BEGIN CERTIFICATE-----
    MIIBlzCCAT2gAwIBAgIUQva4LdrwT24qGNlqGZr3gY3wvOIwCgYIKoZIzj0EAwIw
    IDEeMBwGA1UEAwwVY2ljYWRhLWUyZS1jbHVzdGVyLWNhMCAXDTI2MTExNDA1MzAy
    OVoYDzIxMjYxMDIxMDUzMDI5WjAgMR4wHAYDVQQDDBVjaWNhZGEtZTJlLWNsdXN0
    ZXItY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARKGayZOcYKe9Hb+kMMB1YP
    lh2ThbJ6vywOzWN7wUExoPE3y69B6ccLOzb2kx24K1sjHbVFU1CPio8d8/wbUYtc
    o1MwUTAdBgNVHQ4EFgQUqKPbeJq5OKrgqC4oCA1FevhrOm0wHwYDVR0jBBgwFoAU
    qKPbeJq5OKrgqC4oCA1FevhrOm0wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD
    AgNIADBFAiBf8gBP0DI+7HMfZ9ODgKE2CrIMzSfKbrdc3b/3mQP0kgIhAL9ZBhaU
    Mo0hiWg4ge7pxbZLGEs1QSjOReuQTf2W+B9n
    -----END CERTIFICATE-----
  EOT
  audiences    = ["cicada-e2e"]
}

# A split key over two Disk parts, holding an environment's secret.
# The configuration change below re-splits it onto a third part. The
# versions rotate a part and the split key by replacement.
resource "terraform_data" "part_one_version" {
  input = 1 # the part's version
}

resource "terraform_data" "split_version" {
  input = 1 # the split key's version
}

resource "cicada_encryption_key" "part_one" {
  name = "tf-part-one-v${terraform_data.part_one_version.input}"
  kind = "Disk"
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.part_one_version]
  }
}

resource "cicada_encryption_key" "part_two" {
  name = "tf-part-two"
  kind = "Disk"
}

resource "cicada_encryption_key" "part_three" {
  name = "tf-part-three"
  kind = "Disk"
}

resource "cicada_encryption_key" "split" {
  name  = "tf-split-v${terraform_data.split_version.input}"
  kind  = "Split"
  parts = [cicada_encryption_key.part_one.id, cicada_encryption_key.part_two.id]
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.split_version]
  }
}

resource "cicada_environment" "split" {
  name           = "tf-split"
  encryption_key = cicada_encryption_key.split.id
}

resource "cicada_secret" "split" {
  name        = "SPLIT_SECRET"
  environment = cicada_environment.split.id
  data        = "under-a-split-key"
}

data "cicada_environment" "by_path" {
  path = cicada_environment.prod.path
}

data "cicada_role" "writer" {
  name = "writer"
}

data "cicada_secret" "by_name" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  depends_on  = [cicada_secret.db_password]
}

data "cicada_policy" "app_tree" {
  name       = cicada_policy.app_tree.name
  depends_on = [cicada_policy.app_tree]
}

data "cicada_policy" "certs_readers" {
  name       = cicada_policy.certs_readers.name
  depends_on = [cicada_policy.certs_readers]
}

data "cicada_node" "env_interpolated" {
  filesystem   = cicada_filesystem.app.id
  path         = "/config/app.env"
  interpolated = true
  environments = [cicada_environment.prod.id]
  depends_on   = [cicada_node.env, cicada_secret.db_password]
}

output "environment_path" { value = data.cicada_environment.by_path.path }
output "environment_parent" { value = data.cicada_environment.by_path.parent }
output "secret_id" { value = data.cicada_secret.by_name.id }
output "role_id" { value = cicada_role.readers.id }
output "writer_capabilities" {
  value = join(",", sort(data.cicada_role.writer.capabilities))
}
output "interpolated_env" {
  value     = data.cicada_node.env_interpolated.data
  sensitive = true
}
output "app_tree_environments" {
  value = join(",", sort(cicada_policy.app_tree.environments))
}
output "app_tree_environment_names" {
  value = join(",", sort(data.cicada_policy.app_tree.environment_names))
}
output "certs_readers_filesystems" {
  value = join(",", cicada_policy.certs_readers.filesystems)
}
output "certs_readers_filesystem_names" {
  value = join(",", data.cicada_policy.certs_readers.filesystem_names)
}
"##;

/// The strings of a json array, sorted.
fn sorted_strings(value: &Value) -> Vec<String> {
  let mut strings = value
    .as_array()
    .into_iter()
    .flatten()
    .filter_map(|entry| entry.as_str().map(str::to_string))
    .collect::<Vec<_>>();
  strings.sort();
  strings
}

/// Builds the provider from the tree into the module's scratch: the
/// directory `dev_overrides` points at.
fn build_provider(core: &Core) -> PathBuf {
  let providers = core.scratch.join("providers");
  std::fs::create_dir_all(&providers).unwrap();
  let built = Command::new("go")
    .args([
      "build",
      "-o",
      &providers
        .join("terraform-provider-cicada")
        .display()
        .to_string(),
      ".",
    ])
    .env("CGO_ENABLED", "0")
    .current_dir(repo_root().join("terraform"))
    .output()
    .expect("go runs");
  assert!(
    built.status.success(),
    "go build: {}",
    String::from_utf8_lossy(&built.stderr)
  );
  providers
}

/// A workspace holding `.tofurc` (the override) and `main.tf`.
fn workspace(core: &Core, main_tf: &str) -> PathBuf {
  let workspace = core.scratch.join("workspace");
  std::fs::create_dir_all(&workspace).unwrap();
  std::fs::write(
    workspace.join(".tofurc"),
    "provider_installation {\n  dev_overrides {\n    \"moghtech/cicada\" = \"/providers\"\n  }\n  direct {}\n}\n",
  )
  .unwrap();
  std::fs::write(workspace.join("main.tf"), main_tf).unwrap();
  workspace
}

/// What a `tofu` run answered.
struct Outcome {
  code: i32,
  stdout: String,
  stderr: String,
}

impl Outcome {
  fn text(&self) -> String {
    format!("exit {}\n{}{}", self.code, self.stdout, self.stderr)
  }
}

/// `tofu` in docker on the workspace, the provider binary mounted at
/// `/providers` for the `dev_overrides` of `.tofurc`, Core reached
/// over the host network.
struct Tofu {
  workspace: PathBuf,
  providers: PathBuf,
  env: Vec<(String, String)>,
}

impl Tofu {
  fn run(&self, args: &[&str]) -> Outcome {
    // The workspace stays the test's: tofu runs as this user.
    let user =
      unsafe { format!("{}:{}", libc::getuid(), libc::getgid()) };
    let mut command = Command::new("docker");
    command.args([
      "run",
      "--rm",
      "--network",
      "host",
      "-u",
      &user,
      // The minimal image has no /tmp, where the provider plugin
      // puts its socket.
      "--tmpfs",
      "/tmp:rw,mode=1777",
      "-e",
      "HOME=/workspace",
      "-e",
      "TF_CLI_CONFIG_FILE=/workspace/.tofurc",
      "-e",
      "TF_IN_AUTOMATION=1",
      "-w",
      "/workspace",
    ]);
    for (key, value) in &self.env {
      command.arg("-e").arg(format!("{key}={value}"));
    }
    command
      .arg("-v")
      .arg(format!("{}:/workspace", self.workspace.display()));
    command
      .arg("-v")
      .arg(format!("{}:/providers:ro", self.providers.display()));
    command.arg(IMAGE).args(args);
    let output = command.output().expect("docker runs");
    Outcome {
      code: output.status.code().unwrap_or(-1),
      stdout: String::from_utf8_lossy(&output.stdout).to_string(),
      stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
  }

  fn apply(&self) -> Outcome {
    self.run(&["apply", "-auto-approve", "-no-color", "-input=false"])
  }

  /// `plan -detailed-exitcode`: 0 nothing to do, 2 changes.
  fn plan(&self) -> Outcome {
    self.run(&[
      "plan",
      "-detailed-exitcode",
      "-no-color",
      "-input=false",
    ])
  }

  fn output(&self, name: &str) -> String {
    self
      .run(&["output", "-raw", "-no-color", name])
      .stdout
      .trim()
      .to_string()
  }
}

#[test]
#[ignore]
fn apply_plan_drift_and_destroy() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("terraform", 9351)).unwrap();

  let providers = build_provider(&core);

  // ==== the workspace, and an api key of the admin ====
  let key = core
    .manage_raw(
      "CreateApiKey",
      json!({ "name": "tofu", "expires": 0, "cidr_whitelist": [] }),
    )
    .unwrap();
  let workspace = core.scratch.join("workspace");
  std::fs::create_dir_all(&workspace).unwrap();
  std::fs::write(
    workspace.join(".tofurc"),
    "provider_installation {\n  dev_overrides {\n    \"moghtech/cicada\" = \"/providers\"\n  }\n  direct {}\n}\n",
  )
  .unwrap();
  std::fs::write(workspace.join("main.tf"), MAIN_TF).unwrap();
  let tofu = Tofu {
    workspace,
    providers,
    env: vec![
      (String::from("CICADA_ADDRESS"), core.address.clone()),
      (
        String::from("CICADA_API_KEY"),
        key["key"].as_str().unwrap().to_string(),
      ),
      (
        String::from("CICADA_API_SECRET"),
        key["secret"].as_str().unwrap().to_string(),
      ),
    ],
  };
  let environments = || -> Vec<Value> {
    core
      .read_raw("ListEnvironments", json!({}))
      .ok()
      .and_then(|list| list.as_array().cloned())
      .unwrap_or_default()
      .into_iter()
      .filter(|environment| environment["archived"].is_null())
      .collect()
  };
  let values = |path: &str| -> BTreeMap<String, String> {
    core
      .read_raw(
        "GetEnvironmentSecrets",
        json!({ "environments": [path] }),
      )
      .ok()
      .and_then(|entries| entries.as_array().cloned())
      .unwrap_or_default()
      .into_iter()
      .filter_map(|entry| {
        Some((
          entry["name"].as_str()?.to_string(),
          entry["value"].as_str()?.to_string(),
        ))
      })
      .collect()
  };
  // The encryption key of the name, as listed (`kind` is the
  // listing request: active or archived keys), Null when none is.
  // A refused listing fails the test: read as "no key", it would
  // pass every check that a key is gone.
  let listed_key = |kind: &str, name: &str| -> Value {
    core
      .read_raw(kind, json!({ "terms": [name] }))
      .unwrap_or_else(|e| panic!("{kind} refused: {e:#}"))
      .as_array()
      .cloned()
      .unwrap_or_default()
      .into_iter()
      .find(|key| key["name"] == name)
      .unwrap_or(Value::Null)
  };
  let key_named = |name: &str| listed_key("ListEncryptionKeys", name);
  // Gone from the active keys, and in the archive (restorable), not
  // purged.
  let archived = |name: &str| {
    key_named(name).is_null()
      && !listed_key("ListArchivedEncryptionKeys", name)["archived"]
        .is_null()
  };
  let active = |kind: &str, field: &str, name: &str| -> bool {
    core
      .read_raw(kind, json!({}))
      .ok()
      .and_then(|list| list.as_array().cloned())
      .unwrap_or_default()
      .iter()
      .any(|record| {
        record[field] == name && record["archived"].is_null()
      })
  };

  // ==== apply ====
  let applied = tofu.apply();
  checks.check(
    "tofu apply creates everything",
    applied.code == 0,
    || applied.text(),
  );
  let envs = environments();
  let app = envs
    .iter()
    .find(|environment| environment["path"] == "tf-app")
    .cloned();
  let prod = envs
    .iter()
    .find(|environment| environment["path"] == "tf-app/tf-prod")
    .cloned();
  checks.check(
    "the environments exist under their paths",
    app.is_some() && prod.is_some(),
    || {
      envs
        .iter()
        .map(|environment| environment["path"].to_string())
        .collect::<Vec<_>>()
        .join(" ")
    },
  );
  checks.check(
    "the secret holds its value",
    values("tf-app/tf-prod")
      .get("DB_PASSWORD")
      .map(String::as_str)
      == Some("hunter2"),
    || format!("{:?}", values("tf-app/tf-prod")),
  );
  // `parts` is a set in Terraform: any order.
  let split = key_named("tf-split-v1");
  let parts = sorted_strings(&json!(
    [key_named("tf-part-one-v1"), key_named("tf-part-two")]
      .map(|part| part["id"].clone())
  ));
  checks.check(
    "the split key exists over its two parts",
    split["kind"] == "Split"
      && sorted_strings(&split["parts"]) == parts,
    || split.to_string(),
  );
  checks.check(
    "the secret under the split key holds its value",
    values("tf-split").get("SPLIT_SECRET").map(String::as_str)
      == Some("under-a-split-key"),
    || format!("{:?}", values("tf-split")),
  );
  checks.check(
    "the filesystem, the policy, the onboarding key and the user exist",
    active("ListFilesystems", "name", "tf-app")
      && active("ListPolicies", "name", "tf-app-readers")
      && active("ListOnboardingKeys", "name", "tf-app-onboarding")
      && active("ListUsers", "username", "tf-deployer"),
    String::new,
  );
  // The own checkpoint retention, as Core stores it (null: none,
  // inherited).
  let retention = |request: &str, id: &str| -> Value {
    core
      .read_raw(request, json!({ "id": id }))
      .unwrap_or_else(|e| panic!("{request} refused: {e:#}"))
      ["checkpoint_retention"]
      .clone()
  };
  let retentions = || {
    (
      retention("GetSecret", &tofu.output("secret_id")),
      retention("GetFilesystem", "tf-app"),
    )
  };
  checks.check(
    "the secret and the filesystem hold their checkpoint retention, 0 a value of its own",
    retentions() == (json!(3), json!(0)),
    || format!("{:?}", retentions()),
  );
  // The apply above failed as an inconsistent result while the
  // state took Core's trimmed CA over the configured one.
  let issuer = core
    .read_raw("ListTrustedIssuers", json!({}))
    .ok()
    .and_then(|list| list.as_array().cloned())
    .unwrap_or_default()
    .into_iter()
    .find(|record| record["issuer"]["name"] == "tf-cluster")
    .unwrap_or(Value::Null);
  let ca = issuer["issuer"]["keys"]["params"]["ca"]
    .as_str()
    .unwrap_or_default();
  checks.check(
    "the TokenReview issuer holds its CA trimmed, the configured one ending in a line break",
    ca.starts_with("-----BEGIN CERTIFICATE-----")
      && ca.ends_with("-----END CERTIFICATE-----"),
    || issuer.to_string(),
  );
  checks.check(
    "the data sources read back the environment by path, with its parent",
    tofu.output("environment_path") == "tf-app/tf-prod"
      && app.as_ref().is_some_and(|app| app["id"] == tofu.output("environment_parent")),
    || format!("{} / {}", tofu.output("environment_path"), tofu.output("environment_parent")),
  );
  checks.check(
    "the node data source interpolates the file with the environment",
    tofu.output("interpolated_env") == "DB_PASSWORD=hunter2",
    || tofu.output("interpolated_env"),
  );
  let role = |id: &str| core.read_raw("GetRole", json!({ "id": id }));
  let role_id = tofu.output("role_id");
  let readers = role(&role_id).unwrap_or_default();
  let policy_roles = core
    .read_raw("ListPolicies", json!({}))
    .ok()
    .and_then(|list| list.as_array().cloned())
    .unwrap_or_default()
    .into_iter()
    .find(|policy| policy["name"] == "tf-app-readers")
    .map(|policy| policy["roles"].clone());
  checks.check(
    "the policy grants the custom role by its id",
    readers["builtin"] == false
      && readers["policies"]
        .as_array()
        .is_some_and(|ids| ids.len() == 1)
      && policy_roles == Some(json!([role_id])),
    || format!("{readers} / {policy_roles:?}"),
  );
  let auditor = role("auditor").unwrap_or_default();
  checks.check(
    "the built-in role is overridden, and no longer kept current",
    auditor["description"] == "managed by tofu"
      && auditor["auto_update"] == false,
    || auditor.to_string(),
  );
  checks.check(
    "the role data source reads a built-in role by its name",
    tofu
      .output("writer_capabilities")
      .split(',')
      .any(|capability| capability == "secret:create"),
    || tofu.output("writer_capabilities"),
  );

  // ==== a subtree entry ====
  let app_id = app
    .as_ref()
    .and_then(|app| app["id"].as_str())
    .unwrap_or_default()
    .to_string();
  let subtree = format!("{app_id}/*");
  let app_tree = || {
    core
      .read_raw("GetPolicy", json!({ "id": "tf-app-tree" }))
      .unwrap_or_default()
  };
  // What tf-deployer, in the policy's group, may do on an environment.
  let explain = |capability: &str, environment: &str| {
    core
      .read_raw(
        "ExplainAccess",
        json!({
          "principal": { "type": "User", "id": "tf-deployer" },
          "capability": capability,
          "target": { "type": "Environment", "id": environment },
        }),
      )
      .unwrap_or_default()
  };
  // The grant matched through the policy's subtree of tf-app.
  let through_subtree = |explained: &Value| {
    explained["matched"].as_array().is_some_and(|matched| {
      matched.iter().any(|source| {
        source["policy_name"] == "tf-app-tree"
          && source["subtree_names"] == json!(["tf-app"])
      })
    })
  };
  let tree = app_tree();
  checks.check(
    "the subtree policy reads back its entries as written, named by path",
    sorted_strings(&tree["environments"])
      == [app_id.clone(), subtree.clone()]
      && sorted_strings(&tree["environment_names"])
        == ["tf-app", "tf-app/*"],
    || tree.to_string(),
  );
  checks.check(
    "the state and the policy data source hold the entries as written",
    tofu.output("app_tree_environments") == format!("{app_id},{subtree}")
      && tofu.output("app_tree_environment_names") == "tf-app,tf-app/*",
    || {
      format!(
        "{} / {}",
        tofu.output("app_tree_environments"),
        tofu.output("app_tree_environment_names")
      )
    },
  );
  let below = explain("secret:update", "tf-app/tf-prod");
  checks.check(
    "the subtree entry grants down: the policy's group writes in tf-app/tf-prod",
    below["allowed"] == true && through_subtree(&below),
    || below.to_string(),
  );

  // ==== a path entry on the synced folder ====
  let fs_id = core
    .read_raw("ListFilesystems", json!({}))
    .ok()
    .and_then(|list| list.as_array().cloned())
    .unwrap_or_default()
    .into_iter()
    .find(|filesystem| filesystem["name"] == "tf-app")
    .and_then(|filesystem| {
      filesystem["id"].as_str().map(String::from)
    })
    .unwrap_or_default();
  let certs_entry = format!("{fs_id}/bundle/web/certs/*");
  let certs_readers = core
    .read_raw("GetPolicy", json!({ "id": "tf-certs-readers" }))
    .unwrap_or_default();
  checks.check(
    "the path entry policy reads back its entry as written, named by the filesystem",
    certs_readers["filesystems"] == json!([certs_entry])
      && certs_readers["filesystem_names"]
        == json!(["tf-app/bundle/web/certs/*"]),
    || certs_readers.to_string(),
  );
  checks.check(
    "the state and the policy data source hold the path entry as written",
    tofu.output("certs_readers_filesystems") == certs_entry
      && tofu.output("certs_readers_filesystem_names")
        == "tf-app/bundle/web/certs/*",
    || {
      format!(
        "{} / {}",
        tofu.output("certs_readers_filesystems"),
        tofu.output("certs_readers_filesystem_names")
      )
    },
  );
  // What tf-deployer may read of the filesystem: the entry covers the
  // folder's contents, never the filesystem whole, so the explanation
  // of the filesystem names the entry among the grants held elsewhere.
  let explained = core
    .read_raw(
      "ExplainAccess",
      json!({
        "principal": { "type": "User", "id": "tf-deployer" },
        "capability": "file:read",
        "target": { "type": "Filesystem", "id": "tf-app" },
      }),
    )
    .unwrap_or_default();
  let names_entry = |sources: &Value| {
    sources.as_array().is_some_and(|sources| {
      sources.iter().any(|source| {
        source["policy_name"] == "tf-certs-readers"
          && source["paths"] == json!([certs_entry])
          && source["path_names"]
            == json!(["tf-app/bundle/web/certs/*"])
      })
    })
  };
  checks.check(
    "ExplainAccess names the path entry for a user of the policy's group",
    explained["allowed"] == false
      && names_entry(&explained["elsewhere"])
      && !names_entry(&explained["matched"]),
    || explained.to_string(),
  );

  // ==== a clean re-plan ====
  let plan = tofu.plan();
  checks.check("a re-plan has nothing to do", plan.code == 0, || {
    plan.text()
  });

  // ==== drift made out of band is detected and corrected ====
  let secret_id = tofu.output("secret_id");
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": secret_id, "data": "changed-by-hand", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let plan = tofu.plan();
  checks.check(
    "a plan detects the secret changed out of band",
    plan.code == 2
      && plan.stdout.contains("cicada_secret.db_password"),
    || plan.text(),
  );
  let applied = tofu.apply();
  checks.check(
    "the apply restores the declared value",
    applied.code == 0
      && values("tf-app/tf-prod")
        .get("DB_PASSWORD")
        .map(String::as_str)
        == Some("hunter2"),
    || applied.text(),
  );

  // ==== a configuration change ====
  let changed = MAIN_TF
    .replace("\"hunter2\"", "\"hunter3\"")
    .replace("  checkpoint_retention = 3\n", "")
    .replace("  checkpoint_retention = 0\n", "")
    .replace("worker_processes 1;", "worker_processes 2;")
    .replace(
      r#"[cicada_environment.app.id, "${cicada_environment.app.id}/*"]"#,
      r#"["${cicada_environment.app.id}/*"]"#,
    )
    .replace(
      "cicada_encryption_key.part_two.id]",
      "cicada_encryption_key.part_three.id]",
    );
  std::fs::write(tofu.workspace.join("main.tf"), &changed).unwrap();
  let split_before = key_named("tf-split-v1");
  let applied = tofu.apply();
  checks.check(
    "a changed configuration applies in place",
    applied.code == 0
      && values("tf-app/tf-prod")
        .get("DB_PASSWORD")
        .map(String::as_str)
        == Some("hunter3")
      && applied.stdout.contains("cicada_filesystem_folder.bundle"),
    || applied.text(),
  );
  checks.check(
    "removing the checkpoint retention clears it: back to inheriting",
    retentions() == (Value::Null, Value::Null),
    || format!("{:?}", retentions()),
  );
  let tree = app_tree();
  let anchor = explain("secret:update", "tf-app");
  let below = explain("secret:update", "tf-app/tf-prod");
  checks.check(
    "the policy keeps the subtree entry alone: below tf-app, not tf-app itself",
    applied.stdout.contains("cicada_policy.app_tree")
      && sorted_strings(&tree["environments"]) == [subtree.clone()]
      && sorted_strings(&tree["environment_names"]) == ["tf-app/*"]
      && anchor["allowed"] == false
      && below["allowed"] == true
      && through_subtree(&below),
    || format!("{tree} / {anchor} / {below}"),
  );
  let split = key_named("tf-split-v1");
  let parts = sorted_strings(&json!(
    [key_named("tf-part-one-v1"), key_named("tf-part-three")]
      .map(|part| part["id"].clone())
  ));
  checks.check(
    "the split key re-splits onto the new part in place",
    applied.stdout.contains("cicada_encryption_key.split")
      && split["id"] == split_before["id"]
      && sorted_strings(&split["parts"]) == parts,
    || format!("{split} / {}", applied.text()),
  );
  checks.check(
    "the secret under it still reads",
    values("tf-split").get("SPLIT_SECRET").map(String::as_str)
      == Some("under-a-split-key"),
    || format!("{:?}", values("tf-split")),
  );
  let plan = tofu.plan();
  checks.check("and re-plans clean", plan.code == 0, || plan.text());

  // ==== a part rotation ====
  // The docs' "Rotating split keys": a bumped version replaces the
  // part. The new part is created first, the split key re-splits onto
  // it in place, and the old part is deleted last (archived).
  let rotated_part = changed.replace(
    "input = 1 # the part's version",
    "input = 2 # the part's version",
  );
  std::fs::write(tofu.workspace.join("main.tf"), &rotated_part)
    .unwrap();
  let old_part = key_named("tf-part-one-v1");
  let applied = tofu.apply();
  let split = key_named("tf-split-v1");
  let new_part = key_named("tf-part-one-v2");
  let parts = sorted_strings(&json!(
    [new_part.clone(), key_named("tf-part-three")]
      .map(|part| part["id"].clone())
  ));
  checks.check(
    "a bumped part version replaces the part and re-splits the key in place",
    applied.code == 0
      && !new_part.is_null()
      && new_part["id"] != old_part["id"]
      && split["id"] == split_before["id"]
      && sorted_strings(&split["parts"]) == parts,
    || format!("{split} / {new_part} / {}", applied.text()),
  );
  checks.check(
    "the old part is archived",
    archived("tf-part-one-v1"),
    || {
      listed_key("ListArchivedEncryptionKeys", "tf-part-one-v1")
        .to_string()
    },
  );
  checks.check(
    "the secret reads under the rotated part",
    values("tf-split").get("SPLIT_SECRET").map(String::as_str)
      == Some("under-a-split-key"),
    || format!("{:?}", values("tf-split")),
  );
  let plan = tofu.plan();
  checks.check("and re-plans clean", plan.code == 0, || plan.text());

  // ==== a split key rotation ====
  // A bumped version replaces the split key itself: a new key over
  // the same parts, the environment moved onto it, the old one
  // deleted last (archived).
  let rotated_split = rotated_part.replace(
    "input = 1 # the split key's version",
    "input = 2 # the split key's version",
  );
  std::fs::write(tofu.workspace.join("main.tf"), &rotated_split)
    .unwrap();
  let applied = tofu.apply();
  let new_split = key_named("tf-split-v2");
  let environment = environments()
    .into_iter()
    .find(|environment| environment["path"] == "tf-split")
    .unwrap_or_default();
  checks.check(
    "a bumped split key version replaces the key over the same parts",
    applied.code == 0
      && new_split["kind"] == "Split"
      && new_split["id"] != split_before["id"]
      && sorted_strings(&new_split["parts"]) == parts,
    || format!("{new_split} / {}", applied.text()),
  );
  checks.check(
    "the environment and its secret rest under the new split key",
    environment["encryption_key"] == new_split["id"]
      && environment["unrotated_secrets"] == 0
      && values("tf-split").get("SPLIT_SECRET").map(String::as_str)
        == Some("under-a-split-key"),
    || format!("{environment} / {:?}", values("tf-split")),
  );
  checks.check(
    "the old split key is archived",
    archived("tf-split-v1"),
    || {
      listed_key("ListArchivedEncryptionKeys", "tf-split-v1")
        .to_string()
    },
  );
  let plan = tofu.plan();
  checks.check("and re-plans clean", plan.code == 0, || plan.text());

  // ==== both rotations in one apply ====
  // The new split key is created over the new part, and the old
  // split key and the old part are deleted after it, in that order.
  std::fs::write(
    tofu.workspace.join("main.tf"),
    rotated_split
      .replace(
        "input = 2 # the part's version",
        "input = 3 # the part's version",
      )
      .replace(
        "input = 2 # the split key's version",
        "input = 3 # the split key's version",
      ),
  )
  .unwrap();
  let applied = tofu.apply();
  let newest_split = key_named("tf-split-v3");
  let parts = sorted_strings(&json!(
    [key_named("tf-part-one-v3"), key_named("tf-part-three")]
      .map(|part| part["id"].clone())
  ));
  let environment = environments()
    .into_iter()
    .find(|environment| environment["path"] == "tf-split")
    .unwrap_or_default();
  checks.check(
    "both versions bumped at once rotate the part and the split key",
    applied.code == 0
      && newest_split["kind"] == "Split"
      && sorted_strings(&newest_split["parts"]) == parts
      && environment["encryption_key"] == newest_split["id"]
      && archived("tf-split-v2")
      && archived("tf-part-one-v2")
      && values("tf-split").get("SPLIT_SECRET").map(String::as_str)
        == Some("under-a-split-key"),
    || format!("{newest_split} / {environment} / {}", applied.text()),
  );
  let plan = tofu.plan();
  checks.check("and re-plans clean", plan.code == 0, || plan.text());

  // ==== destroy ====
  let destroyed = tofu.run(&[
    "destroy",
    "-auto-approve",
    "-no-color",
    "-input=false",
  ]);
  checks.check(
    "tofu destroy removes everything",
    destroyed.code == 0,
    || destroyed.text(),
  );
  let auditor = role("auditor").unwrap_or_default();
  checks.check(
    "the destroy deletes the custom role and resets the built-in one",
    role(&role_id).is_err()
      && auditor["auto_update"] == true
      && auditor["description"] != "managed by tofu",
    || auditor.to_string(),
  );
  checks.check(
    "nothing of it is active afterwards",
    !environments().iter().any(|environment| {
      environment["path"]
        .as_str()
        .is_some_and(|path| path.starts_with("tf-app"))
    }) && !active("ListFilesystems", "name", "tf-app")
      && !active("ListPolicies", "name", "tf-app-readers")
      && !active("ListPolicies", "name", "tf-app-tree")
      && !active("ListPolicies", "name", "tf-certs-readers")
      && !active("ListOnboardingKeys", "name", "tf-app-onboarding")
      && !active("ListUsers", "username", "tf-deployer")
      && key_named("tf-split-v3").is_null()
      && key_named("tf-part-one-v3").is_null(),
    || {
      environments()
        .iter()
        .map(|environment| environment["path"].to_string())
        .collect::<Vec<_>>()
        .join(" ")
    },
  );

  drop(core);
  checks.finish();
}

/// A folder synced by a client which holds nothing of the
/// filesystem but the folder's contents (a `<path>/*` entry, which
/// does not cover the folder itself): the apply syncs into the
/// folder, the plan is clean, and the destroy finds the folder by
/// its metadata, which the entry lists and does not let it read.
#[test]
#[ignore]
fn a_folder_under_a_path_grant() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("terraform_paths", 9354)).unwrap();
  let providers = build_provider(&core);

  // ==== the admin's part: the filesystem, the folder, a writer of what is below it ====
  let fs_id = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "tf-mirror", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap()["id"]
    .as_str()
    .unwrap()
    .to_string();
  let node = |parent: u64, name: &str, data: Option<&str>| {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs_id, "parent": parent, "name": name, "perm": null,
                "kind": if data.is_some() { "File" } else { "Folder" },
                "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap()
  };
  node(1, "mirror", None);
  // Beside the folder, and none of the writer's.
  node(1, "elsewhere.txt", Some("kept\n"));
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "tf-mirror-writers", "enabled": true, "groups": ["tf-mirror-writers"],
              "roles": ["writer"], "filesystems": [format!("{fs_id}/mirror/*")] }),
    )
    .unwrap();
  const PASSWORD: &str = "changeme-e2e-mirror";
  core
    .write_raw(
      "CreateUser",
      json!({ "username": "tf-mirror-writer", "password": PASSWORD, "avatar": null, "enabled": true,
              "groups": ["tf-mirror-writers"], "admin": false, "cidr_whitelist": null }),
    )
    .unwrap();
  let jwt = core.login_as("tf-mirror-writer", PASSWORD);
  checks
    .check("the writer logs in", jwt.is_ok(), || format!("{jwt:?}"));

  // ==== the writer's configuration ====
  let tofu = Tofu {
    workspace: workspace(
      &core,
      &format!(
        r#"
terraform {{
  required_providers {{
    cicada = {{ source = "moghtech/cicada" }}
  }}
}}

provider "cicada" {{}}

resource "cicada_filesystem_folder" "mirror" {{
  filesystem = "{fs_id}"
  path       = "mirror"
  files = {{
    "a.txt"     = "A\n"
    "sub/b.txt" = "B\n"
  }}
  delete_unlisted = true
}}
"#
      ),
    ),
    providers,
    env: vec![
      (String::from("CICADA_ADDRESS"), core.address.clone()),
      (String::from("CICADA_JWT"), jwt.unwrap_or_default()),
    ],
  };
  // The files of the filesystem, as the admin reads them.
  let files = || -> Vec<String> {
    core
      .read_raw(
        "GetFilesystemFiles",
        json!({ "filesystem": fs_id, "path": "" }),
      )
      .ok()
      .and_then(|entries| entries.as_array().cloned())
      .unwrap_or_default()
      .iter()
      .filter_map(|entry| entry["path"].as_str().map(String::from))
      .collect()
  };
  let applied = tofu.apply();
  checks.check(
    "the writer's apply syncs the files into the folder",
    applied.code == 0
      && files()
        == ["elsewhere.txt", "mirror/a.txt", "mirror/sub/b.txt"],
    || format!("{:?}\n{}", files(), applied.text()),
  );
  let plan = tofu.plan();
  checks.check("a re-plan has nothing to do", plan.code == 0, || {
    plan.text()
  });
  let destroyed = tofu.run(&[
    "destroy",
    "-auto-approve",
    "-no-color",
    "-input=false",
  ]);
  checks.check(
    "the writer's destroy removes the files it declared",
    destroyed.code == 0 && files() == ["elsewhere.txt"],
    || format!("{:?}\n{}", files(), destroyed.text()),
  );
  let root = core
    .read_raw(
      "ListNodes",
      json!({ "filesystem": fs_id, "parent": 1, "limit": 0 }),
    )
    .unwrap_or_default();
  let mut names = root
    .as_array()
    .into_iter()
    .flatten()
    .filter_map(|node| node["name"].as_str().map(String::from))
    .collect::<Vec<_>>();
  names.sort();
  checks.check(
    "and leaves the folder itself, and what is beside it",
    names == ["elsewhere.txt", "mirror"],
    || root.to_string(),
  );

  drop(core);
  checks.finish();
}

/// The provider with a signing key instead of an api key: every
/// request signed for Core's host, the key created through the
/// auth api with its private key handed out once, a disabled key
/// refused, and with the token login one api token for each start
/// of the provider, revoked when it stops.
#[test]
#[ignore]
fn signing_key_auth() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("terraform_signing", 9352)).unwrap();
  let providers = build_provider(&core);
  let created = core.manage_raw(
    "CreateSigningKey",
    json!({ "name": "tofu", "expires": 0, "cidr_whitelist": [], "public_key": "" }),
  );
  let private_key = created
    .as_ref()
    .ok()
    .and_then(|key| key["private_key"].as_str())
    .unwrap_or_default()
    .to_string();
  checks.check(
    "a signing key is created, its private key handed out once",
    !private_key.is_empty(),
    || format!("{created:?}"),
  );
  let tofu = Tofu {
    workspace: workspace(
      &core,
      r#"
terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

provider "cicada" {}

resource "cicada_environment" "signed" {
  name = "tf-signed"
}

resource "cicada_secret" "token" {
  name        = "TOKEN"
  environment = cicada_environment.signed.id
  data        = "signed-value"
}

data "cicada_environment" "signed" {
  path       = "tf-signed"
  depends_on = [cicada_environment.signed]
}

output "signed_id" { value = data.cicada_environment.signed.id }
"#,
    ),
    providers,
    env: vec![
      (String::from("CICADA_ADDRESS"), core.address.clone()),
      (String::from("CICADA_SIGNING_KEY"), private_key),
    ],
  };
  let applied = tofu.apply();
  checks.check(
    "tofu apply with a signing key creates the resources",
    applied.code == 0,
    || applied.text(),
  );
  let environments = core
    .read_raw("ListEnvironments", json!({}))
    .unwrap_or_default();
  let signed = environments
    .as_array()
    .and_then(|list| list.iter().find(|e| e["path"] == "tf-signed"))
    .cloned();
  checks.check("the environment exists", signed.is_some(), || {
    environments.to_string()
  });
  checks.check(
    "the data source read back through signed requests",
    signed
      .as_ref()
      .is_some_and(|e| e["id"] == tofu.output("signed_id")),
    || tofu.output("signed_id"),
  );
  let plan = tofu.plan();
  checks.check("a re-plan has nothing to do", plan.code == 0, || {
    plan.text()
  });

  // ==== the token login ====
  // By default, the provider signs each request and makes no token.
  let count = |method: &str| {
    core
      .read_raw("ListLogs", json!({ "methods": [method] }))
      .ok()
      .and_then(|logs| logs.as_array().map(Vec::len))
      .unwrap_or_default()
  };
  checks.check(
    "the provider makes no api token by default",
    count("CreateApiToken") == 0,
    || format!("{} made", count("CreateApiToken")),
  );
  // With the token login, each start of the provider makes one api
  // token with the signing key, and revokes it when OpenTofu stops
  // the provider.
  let with_tokens = Tofu {
    workspace: tofu.workspace.clone(),
    providers: tofu.providers.clone(),
    env: [
      tofu.env.clone(),
      vec![(
        String::from("CICADA_TOKEN_LOGIN"),
        String::from("true"),
      )],
    ]
    .concat(),
  };
  let plan = with_tokens.plan();
  checks.check(
    "a plan with the token login has nothing to do",
    plan.code == 0,
    || plan.text(),
  );
  let tokens = core
    .read_raw("ListApiTokens", json!({}))
    .unwrap_or_default();
  checks.check(
    "the provider revokes its api tokens when it stops",
    tokens.as_array().is_some_and(|tokens| tokens.is_empty()),
    || tokens.to_string(),
  );
  let made = wait::until(10 * SECS, SECS / 2, || {
    let (made, revoked) =
      (count("CreateApiToken"), count("RevokeApiToken"));
    (made >= 1 && made == revoked).then_some(made)
  });
  checks.check(
    "the audit log has a revoke for each token the provider made",
    made.is_some(),
    || {
      format!(
        "{} made, {} revoked",
        count("CreateApiToken"),
        count("RevokeApiToken")
      )
    },
  );

  let logs = core.logs_targeting("tf-signed").unwrap_or_default();
  let create =
    logs.iter().find(|log| log["method"] == "CreateEnvironment");
  checks.check(
    "the audit log records the create",
    create.is_some(),
    || format!("{logs:?}"),
  );
  checks.check(
    "the signed create is recorded as the signing key's user",
    create.is_some_and(|log| {
      log["actor"]["kind"] == "User"
        && log["actor"]["name"] == ADMIN_USERNAME
    }),
    || {
      create
        .map(|log| log["actor"].to_string())
        .unwrap_or_default()
    },
  );
  let destroyed = tofu.run(&[
    "destroy",
    "-auto-approve",
    "-no-color",
    "-input=false",
  ]);
  checks.check(
    "tofu destroy with the signing key",
    destroyed.code == 0,
    || destroyed.text(),
  );

  // ==== the key disabled: refused ====
  let keys = core
    .read_raw("ListSigningKeys", json!({}))
    .unwrap_or_default();
  let key_id = keys
    .as_array()
    .and_then(|keys| keys.iter().find(|k| k["name"] == "tofu"))
    .map(|k| k["id"].clone())
    .unwrap_or_default();
  let disabled = core.write_raw(
    "UpdateSigningKey",
    json!({ "id": key_id, "enabled": false }),
  );
  checks.check("the key can be disabled", disabled.is_ok(), || {
    format!("{disabled:?}")
  });
  let plan = tofu.plan();
  checks.check(
    "a disabled signing key is refused",
    plan.code != 0
      && (plan.stderr.contains("401")
        || plan.stderr.contains("403")
        || plan.stderr.to_lowercase().contains("disabled")),
    || plan.text(),
  );

  drop(core);
  checks.finish();
}

const SECS: Duration = Duration::from_secs(1);

/// The device configuration: `host` is created with the public key
/// of its own key pair, `prepared` without a key, ahead of its
/// machine. `onboarded` stands for a device which registered by
/// itself and is imported: it is added by the test, without keys.
const DEVICE_TF: &str = r#"
terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

provider "cicada" {}

variable "device_public_key" {
  type = string
}

variable "device_groups" {
  type    = list(string)
  default = ["tf-devices"]
}

resource "cicada_device" "host" {
  name        = "tf-host"
  public_keys = [var.device_public_key]
  groups      = var.device_groups
}

resource "cicada_device" "prepared" {
  name   = "tf-prepared"
  groups = ["tf-devices"]
}

resource "cicada_recovery_key" "prepared" {
  device = cicada_device.prepared.id
}

output "recovery_key" {
  value     = cicada_recovery_key.prepared.private_key
  sensitive = true
}
"#;

/// The onboarded device, as the configuration manages it after the
/// import: without `public_keys`.
const ONBOARDED_TF: &str = r#"
resource "cicada_device" "onboarded" {
  name   = "tf-onboarded"
  groups = ["tf-onboarded"]
}
"#;

/// A new Ed25519 key pair at `path`, made the way the docs tell an
/// operator to (`openssl genpkey`, then `openssl pkey -pubout`): the
/// public key as `public_keys` takes it, the base64 line between the
/// PEM markers.
fn openssl_key_pair(path: &std::path::Path) -> String {
  std::fs::create_dir_all(path.parent().unwrap()).unwrap();
  let run = |args: &[&str]| {
    let output = Command::new("openssl")
      .args(args)
      .output()
      .expect("openssl runs");
    assert!(
      output.status.success(),
      "openssl {args:?}: {}",
      String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
  };
  let path = path.display().to_string();
  run(&["genpkey", "-algorithm", "ed25519", "-out", &path]);
  run(&["pkey", "-in", &path, "-pubout"])
    .lines()
    .filter(|line| !line.starts_with("-----"))
    .collect()
}

/// An attribute of the resource at `address` in the state, as
/// `tofu show -json` prints it. No output carries the device's keys:
/// an output of a value the device changes by itself is a change
/// of every plan after a rotation.
fn state_attribute(tofu: &Tofu, address: &str, name: &str) -> Value {
  let shown = tofu.run(&["show", "-json", "-no-color"]);
  let state: Value =
    serde_json::from_str(&shown.stdout).unwrap_or_default();
  state["values"]["root_module"]["resources"]
    .as_array()
    .into_iter()
    .flatten()
    .find(|resource| resource["address"] == address)
    .map(|resource| resource["values"][name].clone())
    .unwrap_or_default()
}

/// Has the device rotate its key pair now, and waits for the
/// rotation to finish: the device holds one key, another than
/// `before`, and is connected under it. Only a Periphery which still
/// authenticates as the device gets there: the command reaches a
/// connected device (one whose session an update just closed is
/// back within moments, so it is sent until it is delivered), and
/// the rotation registers the new key in a request signed with the
/// current one.
fn rotate_key(
  core: &Core,
  name: &str,
  before: &[String],
) -> Option<Value> {
  let id = core.device_named(name)?["id"].clone();
  wait::until(30 * SECS, SECS / 2, || {
    let sent = core
      .write_raw(
        "SendDeviceCommand",
        json!({ "device": id, "command": { "type": "RotateKey", "params": {} } }),
      )
      .ok()?;
    (sent["delivered"] == true).then_some(())
  })?;
  wait::until(60 * SECS, SECS / 2, || {
    core.device_named(name).filter(|device| {
      let keys = device_keys(device);
      keys.len() == 1
        && !before.contains(&keys[0])
        && device["connected"] == true
    })
  })
}

#[test]
#[ignore]
fn device_keys_through_a_rotation() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("terraform_device", 9353)).unwrap();
  let providers = build_provider(&core);
  let key = core
    .manage_raw(
      "CreateApiKey",
      json!({ "name": "tofu", "expires": 0, "cidr_whitelist": [] }),
    )
    .unwrap();

  // ==== the device's own key pair, and the device ====
  // The key pair goes where the Periphery of the name reads it.
  let first_key =
    openssl_key_pair(&periphery::key_file(&core.scratch, "tf-host"));
  let mut tofu = Tofu {
    workspace: workspace(&core, DEVICE_TF),
    providers,
    env: vec![
      (String::from("CICADA_ADDRESS"), core.address.clone()),
      (
        String::from("CICADA_API_KEY"),
        key["key"].as_str().unwrap().to_string(),
      ),
      (
        String::from("CICADA_API_SECRET"),
        key["secret"].as_str().unwrap().to_string(),
      ),
      (String::from("TF_VAR_device_public_key"), first_key.clone()),
    ],
  };
  let applied = tofu.apply();
  checks.check(
    "tofu apply creates the device",
    applied.code == 0,
    || applied.text(),
  );
  let created = core.device_named("tf-host");
  checks.check(
    "the device holds the configured key",
    created
      .as_ref()
      .is_some_and(|d| device_keys(d) == [first_key.clone()]),
    || format!("{created:?}"),
  );

  // ==== a Periphery holding the key pair is the device ====
  let start = |name: &str, config: &str| {
    Periphery::start(PeripheryOptions {
      name: name.to_string(),
      scratch: core.scratch.clone(),
      address: core.address.clone(),
      config: format!("run_without_mounts = true\n{config}"),
      env: Vec::new(),
    })
    .unwrap()
  };
  let connected = |name: &str| {
    wait::until(60 * SECS, SECS / 2, || {
      core.device_named(name).filter(|d| d["connected"] == true)
    })
  };
  let tail = |log: String| {
    log.lines().rev().take(10).collect::<Vec<_>>().join("\n")
  };
  let host = start("tf-host", "");
  let online = connected("tf-host");
  checks.check(
    "a Periphery holding the key pair connects as the device, with no onboarding",
    online.as_ref().is_some_and(|d| {
      created.as_ref().is_some_and(|created| d["id"] == created["id"])
    }),
    || tail(host.log()),
  );

  // ==== the Periphery rotates its key pair ====
  let rotated =
    rotate_key(&core, "tf-host", std::slice::from_ref(&first_key));
  let rotated_keys =
    rotated.as_ref().map(device_keys).unwrap_or_default();
  checks.check(
    "the Periphery rotates its key pair",
    rotated.is_some(),
    || tail(host.log()),
  );
  let plan = tofu.plan();
  checks.check(
    "a plan after the rotation has nothing to do",
    plan.code == 0,
    || plan.text(),
  );

  // ==== another change keeps the rotated key ====
  tofu.env.push((
    String::from("TF_VAR_device_groups"),
    String::from(r#"["tf-devices","tf-extra"]"#),
  ));
  let regrouped = tofu.apply();
  checks.check(
    "the apply of another change goes through",
    regrouped.code == 0,
    || regrouped.text(),
  );
  let regrouped = core.device_named("tf-host");
  checks.check(
    "the device has the new groups and keeps the rotated key",
    regrouped.as_ref().is_some_and(|d| {
      d["groups"] == json!(["tf-devices", "tf-extra"])
        && !rotated_keys.is_empty()
        && device_keys(d) == rotated_keys
    }),
    || format!("{regrouped:?}"),
  );
  let host_keys = |name: &str| {
    sorted_strings(&state_attribute(
      &tofu,
      "cicada_device.host",
      name,
    ))
  };
  checks.check(
    "the state keeps the configured key, and current_public_keys reports the rotated one",
    !rotated_keys.is_empty()
      && host_keys("public_keys") == [first_key.clone()]
      && host_keys("current_public_keys") == rotated_keys,
    || {
      format!(
        "public_keys {:?}, current_public_keys {:?}",
        host_keys("public_keys"),
        host_keys("current_public_keys")
      )
    },
  );
  // The update closed the device's session. The Periphery comes
  // back under its rotated key, and rotates again.
  let again = rotate_key(&core, "tf-host", &rotated_keys);
  checks.check(
    "the Periphery still authenticates as the device, and rotates once more",
    again.is_some(),
    || tail(host.log()),
  );
  let plan = tofu.plan();
  checks.check("and the plan is clean again", plan.code == 0, || {
    plan.text()
  });

  // ==== a device prepared without keys gets its first from a recovery key ====
  let prepared = core.device_named("tf-prepared");
  checks.check(
    "a device without public_keys is created without a key",
    prepared.as_ref().is_some_and(|d| {
      device_keys(d).is_empty()
        && d["groups"] == json!(["tf-devices"])
    }),
    || format!("{prepared:?}"),
  );
  let prepared = prepared.unwrap_or_default();
  // Its recovery key is a resource of the configuration: the
  // private key comes out of the state.
  let recovery_key = tofu.output("recovery_key");
  let recovery_keys = || {
    core
      .read_raw(
        "ListRecoveryKeys",
        json!({ "device": prepared["id"] }),
      )
      .unwrap_or_default()
  };
  let listed = recovery_keys();
  checks.check(
    "its recovery key is created with it, unused",
    recovery_key.starts_with("R_")
      && recovery_key.ends_with("_R")
      && listed.as_array().is_some_and(|keys| {
        keys.len() == 1 && keys[0]["consumed_at"].is_null()
      }),
    || listed.to_string(),
  );
  // Its machine: a Periphery with the recovery key and nothing
  // else of the device, which generates its key pair.
  let machine = start(
    "tf-prepared",
    &format!("recovery_key = {recovery_key:?}\n"),
  );
  let enrolled = connected("tf-prepared");
  checks.check(
    "a Periphery with the recovery key connects as the device, under a key of its own",
    enrolled.as_ref().is_some_and(|d| {
      d["id"] == prepared["id"] && device_keys(d).len() == 1
    }),
    || format!("{enrolled:?}\n{}", tail(machine.log())),
  );
  let listed = recovery_keys();
  checks.check(
    "the recovery key is used up",
    listed.as_array().is_some_and(|keys| {
      keys.len() == 1 && !keys[0]["consumed_at"].is_null()
    }),
    || listed.to_string(),
  );
  let plan = tofu.plan();
  checks.check(
    "the plan stays clean once the device holds its key",
    plan.code == 0,
    || plan.text(),
  );
  // A refresh records what the device's machine did.
  let refreshed = tofu.run(&[
    "apply",
    "-refresh-only",
    "-auto-approve",
    "-no-color",
    "-input=false",
  ]);
  let consumed_at = state_attribute(
    &tofu,
    "cicada_recovery_key.prepared",
    "consumed_at",
  );
  checks.check(
    "the state tells that the recovery key is used up",
    refreshed.code == 0 && consumed_at.is_string(),
    || format!("{consumed_at}\n{}", refreshed.text()),
  );

  // ==== a device which onboarded by itself is imported ====
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "tf-onboarded", "private_key": null, "enabled": true, "expires": 0,
              "device_key_max_age_secs": 0, "groups": ["tf-onboarded"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  let onboarded = start(
    "tf-onboarded",
    &format!("onboarding_key = {onboarding_key:?}\n"),
  );
  let device = connected("tf-onboarded");
  checks.check(
    "a Periphery onboards a device of its own",
    device.is_some(),
    || tail(onboarded.log()),
  );
  let device = device.unwrap_or_default();
  std::fs::write(
    tofu.workspace.join("main.tf"),
    format!("{DEVICE_TF}{ONBOARDED_TF}"),
  )
  .unwrap();
  let imported = tofu.run(&[
    "import",
    "-no-color",
    "-input=false",
    "cicada_device.onboarded",
    device["id"].as_str().unwrap_or_default(),
  ]);
  checks.check(
    "tofu import takes the onboarded device",
    imported.code == 0,
    || imported.text(),
  );
  let plan = tofu.plan();
  checks.check(
    "the imported device plans clean without public_keys",
    plan.code == 0,
    || plan.text(),
  );
  let rotated =
    rotate_key(&core, "tf-onboarded", &device_keys(&device));
  checks.check(
    "the onboarded device rotates its key pair",
    rotated.is_some(),
    || tail(onboarded.log()),
  );
  let plan = tofu.plan();
  checks.check("and its plan stays clean", plan.code == 0, || {
    plan.text()
  });

  // ==== only the configuration replaces the keys ====
  // Another key pair for the device: its Periphery, which holds the
  // rotated one, is stopped first.
  host.stop();
  let second_key =
    openssl_key_pair(&core.scratch.join("second/device.key"));
  for (name, value) in &mut tofu.env {
    if name == "TF_VAR_device_public_key" {
      *value = second_key.clone();
    }
  }
  let plan = tofu.plan();
  checks.check(
    "a changed public key plans a change, and warns that it replaces the device's keys",
    plan.code == 2 && plan.text().contains("Device public keys replaced"),
    || plan.text(),
  );
  let rekeyed = tofu.apply();
  let keys = core
    .device_named("tf-host")
    .as_ref()
    .map(device_keys)
    .unwrap_or_default();
  checks.check(
    "the apply replaces the device's keys with the configured one",
    rekeyed.code == 0 && keys == [second_key.clone()],
    || format!("{keys:?}\n{}", rekeyed.text()),
  );

  // ==== the keys leave the configuration: the device keeps them ====
  std::fs::write(
    tofu.workspace.join("main.tf"),
    format!(
      "{}{ONBOARDED_TF}",
      DEVICE_TF
        .replace("  public_keys = [var.device_public_key]\n", "")
    ),
  )
  .unwrap();
  let before = core.device_named("tf-host").unwrap_or_default();
  let removed = tofu.apply();
  let after = core.device_named("tf-host").unwrap_or_default();
  checks.check(
    "public_keys removed from the configuration keeps the device's key",
    removed.code == 0 && device_keys(&after) == [second_key.clone()],
    || format!("{:?}\n{}", device_keys(&after), removed.text()),
  );
  // An update closes the device's session, whatever it carries.
  checks.check(
    "and sends the device no update: the change is the state's alone",
    !before["updated_at"].is_null()
      && before["updated_at"] == after["updated_at"],
    || format!("{} -> {}", before["updated_at"], after["updated_at"]),
  );
  let plan = tofu.plan();
  checks.check(
    "and the plan is clean without them",
    plan.code == 0,
    || plan.text(),
  );

  // ==== destroy ====
  onboarded.stop();
  machine.stop();
  let destroyed = tofu.run(&[
    "destroy",
    "-auto-approve",
    "-no-color",
    "-input=false",
  ]);
  checks.check(
    "tofu destroy deletes the devices",
    destroyed.code == 0
      && ["tf-host", "tf-prepared", "tf-onboarded"]
        .iter()
        .all(|name| core.device_named(name).is_none()),
    || destroyed.text(),
  );

  drop(core);
  checks.finish();
}
