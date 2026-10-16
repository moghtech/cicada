//! The Terraform provider against a throwaway Core, with OpenTofu in
//! docker (`ghcr.io/opentofu/opentofu`, on the host network) and
//! `dev_overrides` on the provider built from the tree: an apply of
//! environments, a secret, a filesystem with nodes and a folder, a
//! policy, an onboarding key and a user, data sources reading them
//! back, a clean re-plan, drift made out of band detected and
//! corrected, a configuration change applied, and a destroy. Ported
//! from the scratchpad recipes (memory "Terraform provider",
//! "Filesystem folder sync").

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{collections::BTreeMap, path::PathBuf, process::Command};

use cicada_e2e::{
  core::{Core, CoreOptions},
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
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  data        = "hunter2"
}

resource "cicada_filesystem" "app" {
  name          = "tf-app"
  interpolation = "CurlyBrackets"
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

resource "cicada_policy" "app_readers" {
  name         = "tf-app-readers"
  groups       = ["app-servers"]
  filesystems  = [cicada_filesystem.app.id]
  environments = [cicada_environment.prod.id]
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

data "cicada_environment" "by_path" {
  path = cicada_environment.prod.path
}

data "cicada_secret" "by_name" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  depends_on  = [cicada_secret.db_password]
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
output "interpolated_env" {
  value     = data.cicada_node.env_interpolated.data
  sensitive = true
}
"##;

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
  checks.check(
    "the filesystem, the policy, the onboarding key and the user exist",
    active("ListFilesystems", "name", "tf-app")
      && active("ListPolicies", "name", "tf-app-readers")
      && active("ListOnboardingKeys", "name", "tf-app-onboarding")
      && active("ListUsers", "username", "tf-deployer"),
    String::new,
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
  std::fs::write(
    tofu.workspace.join("main.tf"),
    MAIN_TF
      .replace("\"hunter2\"", "\"hunter3\"")
      .replace("worker_processes 1;", "worker_processes 2;"),
  )
  .unwrap();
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
  checks.check(
    "nothing of it is active afterwards",
    !environments().iter().any(|environment| {
      environment["path"]
        .as_str()
        .is_some_and(|path| path.starts_with("tf-app"))
    }) && !active("ListFilesystems", "name", "tf-app")
      && !active("ListPolicies", "name", "tf-app-readers")
      && !active("ListOnboardingKeys", "name", "tf-app-onboarding")
      && !active("ListUsers", "username", "tf-deployer"),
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
  checks.note(format!(
    "the audit actor of the signed create: {}",
    create
      .map(|log| log["actor"].to_string())
      .unwrap_or_default()
  ));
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
