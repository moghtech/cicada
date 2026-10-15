//! Periphery against a throwaway Core without a cluster: what the
//! docs promise on a plain host. Onboarding with a key pair, an env
//! file mount, a secret directory mount and a read-only tmpfs mount
//! (interpolated), changes pushed within seconds, change hooks
//! (`exec=` with its environment, `http=` against a webhook) running
//! once per change wave and never on the first sync, key rotation on
//! an interval, the shutdown clearing the mounts, and the refill on
//! the next start running no hook. Ported from the scratchpad recipes
//! (memory "Periphery testing", "Periphery hooks", "Secret dir
//! mounts").

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{
  collections::BTreeMap,
  io::{Read, Write},
  net::TcpListener,
  os::unix::fs::PermissionsExt,
  path::{Path, PathBuf},
  sync::{Arc, Mutex},
  time::Duration,
};

use cicada_e2e::{
  core::{Core, CoreOptions},
  periphery::{Periphery, PeripheryOptions},
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

const SECS: Duration = Duration::from_secs(1);
const DEVICE: &str = "host-e2e";
/// Where the tmpfs mount goes: mounting a tmpfs takes root, a
/// mountpoint already on one does not.
const SHM: &str = "/dev/shm/cicada-e2e-periphery";

/// A webhook target on a port of its own: answers 204 and keeps the
/// request lines it saw.
struct Webhook {
  url: String,
  hits: Arc<Mutex<Vec<String>>>,
}

impl Webhook {
  fn start() -> Webhook {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url =
      format!("http://{}/reload", listener.local_addr().unwrap());
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&hits);
    std::thread::spawn(move || {
      for mut stream in listener.incoming().flatten() {
        let _ = stream.set_read_timeout(Some(5 * SECS));
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while let Ok(n) = stream.read(&mut chunk) {
          if n == 0 {
            break;
          }
          request.extend_from_slice(&chunk[..n]);
          if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
          }
        }
        let text = String::from_utf8_lossy(&request);
        seen
          .lock()
          .unwrap()
          .push(text.lines().next().unwrap_or_default().to_string());
        let _ = stream.write_all(
          b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
      }
    });
    Webhook { url, hits }
  }

  fn hits(&self) -> Vec<String> {
    self.hits.lock().unwrap().clone()
  }
}

/// The entries of a dotenv file (comments skipped, single quotes
/// stripped).
fn env_file(path: &Path) -> BTreeMap<String, String> {
  read(path)
    .lines()
    .filter(|line| !line.trim_start().starts_with('#'))
    .filter_map(|line| line.split_once('='))
    .map(|(k, v)| {
      (
        k.trim().to_string(),
        v.trim().trim_matches('\'').to_string(),
      )
    })
    .collect()
}

/// Removes the tmpfs directory of a previous run: Periphery leaves a
/// read-only mount's folders `0500`, which `remove_dir_all` cannot
/// unlink in.
fn remove_shm() {
  fn open_up(path: &Path) {
    let Ok(entries) = std::fs::read_dir(path) else {
      return;
    };
    let _ = std::fs::set_permissions(
      path,
      std::fs::Permissions::from_mode(0o700),
    );
    for entry in entries.flatten() {
      if entry.path().is_dir() {
        open_up(&entry.path());
      }
    }
  }
  open_up(Path::new(SHM));
  let _ = std::fs::remove_dir_all(SHM);
}

fn read(path: &Path) -> String {
  std::fs::read_to_string(path).unwrap_or_default()
}

fn lines(path: &Path) -> Vec<String> {
  read(path).lines().map(String::from).collect()
}

fn device(core: &Core) -> Option<Value> {
  core
    .read_raw("ListDevices", json!({}))
    .ok()?
    .as_array()?
    .iter()
    .find(|device| device["name"] == DEVICE)
    .cloned()
}

/// The device's public keys, as Core lists them.
fn device_keys(device: &Value) -> Vec<String> {
  device["public_keys"]
    .as_array()
    .map(|keys| {
      keys
        .iter()
        .filter_map(|key| {
          key["public_key"].as_str().map(String::from)
        })
        .collect()
    })
    .unwrap_or_default()
}

fn update_secret(core: &Core, id: &str, data: &str) {
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": id, "data": data, "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
}

fn tail(log: String) -> String {
  log.lines().rev().take(10).collect::<Vec<_>>().join("\n")
}

#[test]
#[ignore]
fn mounts_hooks_and_rotation() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("periphery", 9341)).unwrap();
  let webhook = Webhook::start();

  // ==== the environments, the filesystem, the grant and the key ====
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
                environment: &Value,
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
  let api_key = secret("API_KEY", &prod["id"], "k1");
  let fs = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "app-config", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  let node = |name: &str, data: &str| {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs["id"], "parent": 1, "name": name, "perm": null, "kind": "File",
                "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap();
  };
  node("config.yaml", "db: [[DB_PASSWORD]]\n");
  node("plain.txt", "plain\n");
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "host", "enabled": true, "groups": ["host"], "filesystems": [fs["id"]], "all_filesystems": false,
              "environments": [prod["id"]], "all_environments": false, "filesystem_write": false, "secret_write": false }),
    )
    .unwrap();
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "host", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["host"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();

  // ==== the hook script, recording its environment ====
  let hook_log = core.scratch.join("hooks.log");
  let hook_sh = core.scratch.join("hook.sh");
  std::fs::write(
    &hook_sh,
    format!(
      "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$CICADA_HOOK_MOUNTS\" \"$CICADA_HOOK_MOUNTPOINTS\" \"$CICADA_HOOK_ENVIRONMENTS\" \"$CICADA_HOOK_TRIGGER\" >> {}\n",
      hook_log.display()
    ),
  )
  .unwrap();
  std::fs::set_permissions(
    &hook_sh,
    std::fs::Permissions::from_mode(0o755),
  )
  .unwrap();

  let config = format!(
    "onboarding_key = {onboarding_key:?}\ndefault_sync_interval = \"60s\"\nhook_debounce_ms = 1000\nkey_rotation_interval = \"60s\"\n\
     environments = [\"app/prod\", \"app/prod|kind=dir|mount=prod-dir\"]\n\
     filesystems = [\"app-config|kind=tmpfs|rw=false|env=app/prod|mount={SHM}\"]\n\
     hooks = [\"*|exec={}\", \"app-config|http={}\"]\n",
    hook_sh.display(),
    webhook.url
  );
  let start = || {
    Periphery::start(PeripheryOptions {
      name: DEVICE.to_string(),
      scratch: core.scratch.clone(),
      core_address: core.address.clone(),
      config: config.clone(),
      env: Vec::new(),
    })
    .unwrap()
  };
  remove_shm();
  let periphery = start();
  let root = periphery.scratch.join("root");
  let dotenv = root.join("app/prod/.env");
  let dir = root.join("prod-dir");
  let tmpfs = PathBuf::from(SHM);
  checks.check(
    "periphery reports ready after the first sync",
    periphery.wait_ready(60 * SECS),
    || tail(periphery.log()),
  );

  // ==== the mounts ====
  let expected = |db: &str, with_api_key: bool| {
    let mut map = BTreeMap::from([
      (String::from("DB_PASSWORD"), db.to_string()),
      (String::from("SHARED"), String::from("parent")),
    ]);
    if with_api_key {
      map.insert(String::from("API_KEY"), String::from("k1"));
    }
    map
  };
  checks.check(
    "the env file holds the merged environment",
    env_file(&dotenv) == expected("pw1", true),
    || read(&dotenv),
  );
  checks.check(
    "the secret directory holds one file per secret, the value verbatim",
    read(&dir.join("DB_PASSWORD")) == "pw1" && read(&dir.join("API_KEY")) == "k1" && read(&dir.join("SHARED")) == "parent",
    || format!("{:?}", std::fs::read_dir(&dir).map(|entries| entries.flatten().map(|entry| entry.file_name()).collect::<Vec<_>>())),
  );
  checks.check(
    "the tmpfs mount holds the files, interpolated with the environment",
    read(&tmpfs.join("config.yaml")) == "db: pw1\n" && read(&tmpfs.join("plain.txt")) == "plain\n",
    || read(&tmpfs.join("config.yaml")),
  );
  std::thread::sleep(3 * SECS);
  checks.check(
    "the first sync runs no hook",
    !hook_log.exists() && webhook.hits().is_empty(),
    || format!("{:?} {:?}", lines(&hook_log), webhook.hits()),
  );

  // ==== the device ====
  let d = device(&core);
  checks.check(
    "the device is connected with the key's groups",
    d.as_ref().is_some_and(|d| {
      d["connected"] == true && d["groups"] == json!(["host"])
    }),
    || format!("{d:?}"),
  );
  let first_keys = d.as_ref().map(device_keys).unwrap_or_default();
  checks.check(
    "the device holds one key",
    first_keys.len() == 1,
    || format!("{first_keys:?}"),
  );
  let created = core
    .logs_targeting(DEVICE)
    .unwrap_or_default()
    .into_iter()
    .find(|log| log["method"] == "CreateDevice");
  checks.check(
    "the audit log records CreateDevice by the onboarding key",
    created.as_ref().is_some_and(|log| {
      log["actor"]["kind"] == "OnboardingKey"
        && log["actor"]["name"] == "host"
    }),
    || format!("{created:?}"),
  );

  // ==== a change lands everywhere, and the hooks run once ====
  update_secret(&core, &db_password, "pw2");
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&dotenv).get("DB_PASSWORD")? == "pw2").then_some(())
  });
  checks.check(
    "a change reaches the env file",
    landed.is_some(),
    || read(&dotenv),
  );
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (read(&dir.join("DB_PASSWORD")) == "pw2").then_some(())
  });
  checks.check("and the secret directory", landed.is_some(), || {
    read(&dir.join("DB_PASSWORD"))
  });
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (read(&tmpfs.join("config.yaml")) == "db: pw2\n").then_some(())
  });
  checks.check("and the interpolated file", landed.is_some(), || {
    read(&tmpfs.join("config.yaml"))
  });
  let ran = wait::until(15 * SECS, SECS / 4, || {
    Some(lines(&hook_log)).filter(|lines| !lines.is_empty())
  });
  std::thread::sleep(2 * SECS);
  let record = lines(&hook_log).join("\n");
  checks.check(
    "the exec hook ran once, the changed mounts in its environment",
    ran.is_some()
      && lines(&hook_log).len() == 1
      && record.contains("app-config")
      && record.contains("app/prod")
      && record.ends_with("|sync"),
    || record.clone(),
  );
  checks.check(
    "its environments name the mounts' environments",
    record
      .split('|')
      .nth(2)
      .is_some_and(|environments| environments.contains("app/prod")),
    || record.clone(),
  );
  let hits = webhook.hits();
  checks.check(
    "the webhook was posted to once",
    hits.len() == 1 && hits[0].starts_with("POST /reload "),
    || format!("{hits:?}"),
  );

  // ==== two changes in a burst: one wave ====
  update_secret(&core, &db_password, "pw3");
  update_secret(&core, &db_password, "pw4");
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&dotenv).get("DB_PASSWORD")? == "pw4").then_some(())
  });
  checks
    .check("both changes land", landed.is_some(), || read(&dotenv));
  let waved = wait::until(15 * SECS, SECS / 4, || {
    (lines(&hook_log).len() >= 2).then_some(())
  });
  std::thread::sleep(3 * SECS);
  checks.check(
    "the hooks run once for the burst",
    waved.is_some()
      && lines(&hook_log).len() == 2
      && webhook.hits().len() == 2,
    || {
      format!(
        "exec {} http {}",
        lines(&hook_log).len(),
        webhook.hits().len()
      )
    },
  );

  // ==== a deleted secret leaves the mounts ====
  core
    .write_raw("DeleteSecret", json!({ "id": api_key }))
    .unwrap();
  let gone = wait::until(15 * SECS, SECS / 4, || {
    (!env_file(&dotenv).contains_key("API_KEY")
      && !dir.join("API_KEY").exists())
    .then_some(())
  });
  checks.check(
    "a deleted secret leaves the env file and the directory",
    gone.is_some(),
    || {
      format!(
        "{:?} {}",
        env_file(&dotenv),
        dir.join("API_KEY").exists()
      )
    },
  );

  // ==== the key rotates on its interval ====
  let rotated = wait::until(180 * SECS, 5 * SECS, || {
    device(&core).filter(|d| {
      !first_keys.is_empty() && device_keys(d) != first_keys
    })
  });
  checks.check(
    "periphery rotated its key on the interval",
    rotated.is_some(),
    || tail(periphery.log()),
  );
  checks.check(
    "the device stays connected under the rotated key",
    rotated.as_ref().is_some_and(|d| d["connected"] == true),
    || format!("{rotated:?}"),
  );
  update_secret(&core, &db_password, "pw5");
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&dotenv).get("DB_PASSWORD")? == "pw5").then_some(())
  });
  checks.check(
    "changes keep landing after the rotation",
    landed.is_some(),
    || read(&dotenv),
  );
  let waves = lines(&hook_log).len();

  // ==== shutdown clears the mounts, the next start refills them silently ====
  periphery.stop();
  checks.check(
    "the shutdown truncated the env file, the directory's files and the tmpfs files",
    read(&dotenv).is_empty() && read(&dir.join("DB_PASSWORD")).is_empty() && read(&tmpfs.join("config.yaml")).is_empty(),
    || format!("{:?} {:?} {:?}", read(&dotenv), read(&dir.join("DB_PASSWORD")), read(&tmpfs.join("config.yaml"))),
  );
  let periphery = start();
  checks.check(
    "periphery is ready again",
    periphery.wait_ready(60 * SECS),
    || tail(periphery.log()),
  );
  checks.check(
    "the refill restored the contents",
    env_file(&dotenv).get("DB_PASSWORD").map(String::as_str)
      == Some("pw5")
      && read(&tmpfs.join("config.yaml")) == "db: pw5\n",
    || read(&dotenv),
  );
  std::thread::sleep(3 * SECS);
  checks.check(
    "the refill after a clearing shutdown is not a change: no hook ran",
    lines(&hook_log).len() == waves,
    || format!("{} -> {}", waves, lines(&hook_log).len()),
  );
  let d2 = device(&core);
  checks.check(
    "the same device reconnected",
    d2.as_ref().zip(d.as_ref()).is_some_and(|(d2, d)| {
      d2["id"] == d["id"] && d2["connected"] == true
    }),
    || format!("{d2:?}"),
  );
  let errors = periphery.error_lines(&[]);
  checks.check(
    "no error lines in the periphery log",
    errors.is_empty(),
    || errors.join("\n"),
  );
  periphery.stop();
  remove_shm();

  drop(core);
  checks.finish();
}
