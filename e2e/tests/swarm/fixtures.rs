//! The configuration in Cicada that the stacks of the stack file
//! tests use, and functions that examine the tasks of a service.

use cicada_e2e::core::Core;
use serde_json::{Value, json};

use crate::cluster::{Node, Swarm};

/// The environment `app/prod` and the filesystem `app-config`
/// templated with it, granted to the group `swarm`, and an
/// onboarding key of the group: the secret's id and the key.
pub fn fixtures(core: &Core) -> (String, String) {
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
  let db_password = core
    .write_raw(
      "CreateSecret",
      json!({ "name": "DB_PASSWORD", "environment": prod["id"], "data": "pw1" }),
    )
    .unwrap()["id"]
    .as_str()
    .unwrap()
    .to_string();
  let fs = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "app-config", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateNode",
      json!({ "filesystem": fs["id"], "parent": 1, "name": "config.yaml", "perm": null, "kind": "File",
              "checkpointing": null, "interpolation": null, "data": "db: postgres://app:[[DB_PASSWORD]]@db/app\n", "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap();
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "swarm", "enabled": true, "groups": ["swarm"], "filesystems": [fs["id"]], "roles": ["reader"],
              "environments": [prod["id"]] }),
    )
    .unwrap();
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "swarm", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["swarm"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  (db_password, onboarding_key)
}

/// The id of the one running task container of a service on a node.
pub fn task_container(node: &Node, service: &str) -> Option<String> {
  let containers = node.task_containers(service);
  match containers.as_slice() {
    [container] => container["Id"].as_str().map(String::from),
    _ => None,
  }
}

/// Gets the hook runs that a device sent to Cicada.
pub fn hook_runs(core: &Core, device: &str) -> Vec<Value> {
  core
    .device_named(device)
    .and_then(|device| {
      core
        .read_raw("ListHookRuns", json!({ "device": device["id"] }))
        .ok()
    })
    .and_then(|runs| runs.as_array().cloned())
    .unwrap_or_default()
}

/// Gets the tasks of a service in the format of `docker service
/// ps`: the node, `DesiredState`, `CurrentState`, and the error.
pub fn service_ps(swarm: &Swarm, service: &str) -> String {
  swarm
    .manager
    .docker(&[
      "service",
      "ps",
      "--no-trunc",
      "--format",
      "{{.Node}} | {{.DesiredState}} | {{.CurrentState}} | {{.Error}}",
      service,
    ])
    .unwrap_or_else(|e| format!("{e:#}"))
}

/// Gets the log lines of the tasks of a service.
pub fn service_logs(swarm: &Swarm, service: &str) -> String {
  swarm
    .manager
    .container
    .exec(&[
      "sh",
      "-c",
      &format!("docker service logs --raw {service} 2>&1"),
    ])
    .unwrap_or_default()
}
