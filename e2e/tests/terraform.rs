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

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{collections::BTreeMap, path::PathBuf, process::Command};

use cicada_e2e::{
  core::{ADMIN_USERNAME, Core, CoreOptions},
  repo_root,
  report::Checks,
  skip_unless_enabled,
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

/// The provider with a signing key instead of an api key: every
/// request signed for Core's host, the key created through the
/// auth api with its private key handed out once, a disabled key
/// refused.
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
