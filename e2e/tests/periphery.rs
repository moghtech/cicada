//! Periphery against a throwaway Core without a cluster: what the
//! docs promise on a plain host. Onboarding with a key pair, an env
//! file mount, a secret directory mount and a read-only tmpfs mount
//! (interpolated), changes pushed within seconds, change hooks
//! (`exec=` with its environment, `http=` against a webhook) running
//! once per change wave and never on the first sync, key rotation on
//! an interval, the shutdown clearing the mounts, and the refill on
//! the next start running no hook. Ported from the scratchpad recipes
//! (memory "Periphery testing", "Periphery hooks", "Secret dir
//! mounts"). Plus a device granted one folder of a filesystem by a
//! path entry, mounting the whole filesystem and the folder itself.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{
  collections::BTreeMap,
  io::{Read, Write},
  net::TcpListener,
  os::unix::fs::PermissionsExt,
  path::{Path, PathBuf},
  sync::{Arc, Mutex},
  time::{Duration, Instant},
};

use cicada_client::reqwest::blocking::Client;
use cicada_e2e::{
  core::{Core, CoreOptions},
  docker::Container,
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
/// The tmpfs mounts of the path grant test, under one directory.
const SHM_PATHS: &str = "/dev/shm/cicada-e2e-periphery-paths";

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
  remove_tmpfs_dir(Path::new(SHM));
}

fn remove_tmpfs_dir(dir: &Path) {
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
  open_up(dir);
  let _ = std::fs::remove_dir_all(dir);
}

fn read(path: &Path) -> String {
  std::fs::read_to_string(path).unwrap_or_default()
}

fn lines(path: &Path) -> Vec<String> {
  read(path).lines().map(String::from).collect()
}

fn device(core: &Core) -> Option<Value> {
  device_named(core, DEVICE)
}

fn device_named(core: &Core, name: &str) -> Option<Value> {
  core
    .read_raw("ListDevices", json!({}))
    .ok()?
    .as_array()?
    .iter()
    .find(|device| device["name"] == name)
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
      json!({ "name": "host", "enabled": true, "groups": ["host"], "filesystems": [fs["id"]], "roles": ["reader"],
              "environments": [prod["id"]] }),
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
      address: core.address.clone(),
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

  // ==== the runs were reported for the device page's hook log ====
  let list_runs = || {
    device(&core)
      .and_then(|d| {
        core
          .read_raw("ListHookRuns", json!({ "device": d["id"] }))
          .ok()
      })
      .and_then(|runs| runs.as_array().cloned())
      .unwrap_or_default()
  };
  // Fire and forget off the run: give the reports a moment to land.
  wait::until(10 * SECS, SECS / 4, || {
    (list_runs().len() >= 2).then_some(())
  });
  let runs = list_runs();
  checks.check(
    "the device reported both runs, successful, with their output",
    runs.len() == 2
      && runs.iter().all(|run| {
        run["error"].is_null()
          && run["trigger"] == "Sync"
          && run["attempt"] == 1
      })
      && runs.iter().any(|run| {
        run["action"]
          .as_str()
          .is_some_and(|action| action.starts_with("exec "))
          && run["output"]
            .as_str()
            .is_some_and(|output| output.contains("exited 0"))
      })
      && runs.iter().any(|run| {
        run["action"]
          .as_str()
          .is_some_and(|action| action.starts_with("POST "))
          && run["output"]
            .as_str()
            .is_some_and(|output| output.contains("204"))
      }),
    || format!("{runs:?}"),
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

/// A device granted one folder of a filesystem, as the docs describe
/// it under Path entries: the reads (`file:read`, `file:list`,
/// `filesystem:list`) on `"<fs id>/certs/*"` through a policy. A
/// whole-filesystem mount shows the way down to the
/// folder and the folder's files, nothing of a sibling folder or a
/// root file; a `remote=certs` mount delivers the folder directly.
/// A file added below the folder later lands on both, a file added
/// to the sibling folder on neither.
#[test]
#[ignore]
fn path_grant_mounts() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("periphery_paths", 9343)).unwrap();

  // ==== the filesystem: certs/ and creds/ side by side ====
  let fs = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "tls", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  let folder = |name: &str| -> u64 {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs["id"], "parent": 1, "name": name, "perm": null, "kind": "Folder",
                "checkpointing": null, "interpolation": null, "data": null, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap()["inode"]
      .as_u64()
      .unwrap()
  };
  let file = |parent: u64, name: &str, data: &str| {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs["id"], "parent": parent, "name": name, "perm": null, "kind": "File",
                "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap();
  };
  let certs = folder("certs");
  let creds = folder("creds");
  file(certs, "ca.pem", "ca\n");
  file(certs, "server.pem", "server\n");
  file(creds, "token", "secret\n");
  file(1, "readme.txt", "readme\n");

  // ==== the grant: the reads below certs, nothing else ====
  // `filesystem:list` resolves the mount, `file:list` the way down
  // to the folder and its contents, `file:read` the contents.
  let fs_id = fs["id"].as_str().unwrap();
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "certs-readers", "enabled": true, "groups": ["certs-readers"],
              "capabilities": ["file:read", "file:list", "filesystem:list"],
              "filesystems": [format!("{fs_id}/certs/*")] }),
    )
    .unwrap();
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "certs-readers", "private_key": null, "enabled": true, "expires": 0,
              "device_key_max_age_secs": 0, "groups": ["certs-readers"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();

  // ==== the mounts: the whole filesystem, and certs/ directly ====
  let whole = PathBuf::from(SHM_PATHS).join("whole");
  let direct = PathBuf::from(SHM_PATHS).join("certs");
  remove_tmpfs_dir(Path::new(SHM_PATHS));
  std::fs::create_dir_all(SHM_PATHS).unwrap();
  let periphery = Periphery::start(PeripheryOptions {
    name: "certs-device".to_string(),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\ndefault_sync_interval = \"60s\"\n\
       filesystems = [\"tls|kind=tmpfs|mount={}\", \"tls|kind=tmpfs|remote=certs|mount={}\"]\n",
      whole.display(),
      direct.display()
    ),
    env: Vec::new(),
  })
  .unwrap();
  checks.check(
    "periphery reports ready with a folder grant alone",
    periphery.wait_ready(60 * SECS),
    || tail(periphery.log()),
  );
  checks.check(
    "the whole-filesystem mount holds the way down and the folder's files",
    read(&whole.join("certs/ca.pem")) == "ca\n"
      && read(&whole.join("certs/server.pem")) == "server\n",
    || format!("{:?}", periphery.mounted_files()),
  );
  checks.check(
    "and nothing of the sibling folder or the root file",
    !whole.join("creds").exists()
      && !whole.join("readme.txt").exists(),
    || {
      format!(
        "{:?}",
        std::fs::read_dir(&whole).map(|entries| {
          entries
            .flatten()
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>()
        })
      )
    },
  );
  checks.check(
    "the remote=certs mount delivers the folder directly",
    read(&direct.join("ca.pem")) == "ca\n"
      && read(&direct.join("server.pem")) == "server\n"
      && !direct.join("certs").exists(),
    || {
      format!(
        "{:?}",
        std::fs::read_dir(&direct).map(|entries| {
          entries
            .flatten()
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>()
        })
      )
    },
  );
  let d = device_named(&core, "certs-device");
  checks.check(
    "the device is connected with the key's group",
    d.as_ref().is_some_and(|d| {
      d["connected"] == true
        && d["groups"] == json!(["certs-readers"])
    }),
    || format!("{d:?}"),
  );

  // ==== a file added below the folder lands, one beside it does not ====
  file(certs, "new.pem", "new\n");
  file(creds, "other", "other\n");
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (read(&whole.join("certs/new.pem")) == "new\n"
      && read(&direct.join("new.pem")) == "new\n")
      .then_some(())
  });
  checks.check(
    "a file added below the folder reaches both mounts",
    landed.is_some(),
    || format!("{:?}", periphery.mounted_files()),
  );
  std::thread::sleep(3 * SECS);
  checks.check(
    "a file added to the sibling folder reaches neither",
    !whole.join("creds").exists() && !direct.join("other").exists(),
    || format!("{:?}", periphery.mounted_files()),
  );
  let errors = periphery.error_lines(&[]);
  checks.check(
    "no error lines in the periphery log",
    errors.is_empty(),
    || errors.join("\n"),
  );
  periphery.stop();
  remove_tmpfs_dir(Path::new(SHM_PATHS));

  drop(core);
  checks.finish();
}

/// What a running Periphery goes through, as the docs describe it
/// under Device connection: Core restarting (a reconnect within
/// seconds and a full sync picking up what happened meanwhile),
/// being disabled (refused, waiting, the file kept) and enabled
/// again, losing and regaining its grant, a mapping's upstream
/// changing with no push to carry it (the reconcile interval), the
/// http transport polling, and auto shutdown. Plus the env file
/// details: the description as a comment, a `$` value single quoted,
/// a mapped entry, and implied group access.
#[test]
#[ignore]
fn resilience_and_transports() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let mut core =
    Core::start(CoreOptions::new("periphery_resilience", 9342))
      .unwrap();
  let http = Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .unwrap();

  // ==== OpenBao: a mapping's upstream, which pushes nothing ====
  let bao = Container::run(
    "cicada-e2e-bao-periphery",
    "ghcr.io/openbao/openbao:2",
    &[
      "-p",
      "127.0.0.1:18201:8200",
      "-e",
      "BAO_DEV_ROOT_TOKEN_ID=root",
      "-e",
      "BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
    ],
    &[],
  )
  .unwrap();
  let bao_address = "http://127.0.0.1:18201";
  wait::until(60 * SECS, SECS, || {
    http
      .get(format!("{bao_address}/v1/sys/health"))
      .send()
      .ok()
      .filter(|response| response.status().is_success())
      .map(drop)
  })
  .expect("OpenBao did not come up");
  let seed = |api_key: &str| {
    http
      .post(format!("{bao_address}/v1/secret/data/app/prod"))
      .header("X-Vault-Token", "root")
      .json(&json!({ "data": { "API_KEY": api_key } }))
      .send()
      .unwrap()
      .error_for_status()
      .unwrap();
  };
  seed("bao-key");

  // ==== the environments, the grant, the mapping and the key ====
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
  let implied = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "implied", "encryption_key": null }),
    )
    .unwrap();
  let secret = |name: &str,
                environment: &Value,
                data: &str,
                description: &str|
   -> String {
    core
      .write_raw(
        "CreateSecret",
        json!({ "name": name, "environment": environment, "data": data, "description": description }),
      )
      .unwrap()["id"]
      .as_str()
      .unwrap()
      .to_string()
  };
  secret("SHARED", &app["id"], "parent", "");
  let db_password =
    secret("DB_PASSWORD", &prod["id"], "pa$$word", "the db password");
  secret("IMPLIED", &implied["id"], "yes", "");
  let policy = core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "host", "enabled": true, "groups": ["host"], "filesystems": [], "roles": ["reader"],
              "environments": [prod["id"]] }),
    )
    .unwrap();
  // The provider's inline credential rests under the default key
  // (the Local key every new install gets).
  let provider = core
    .write_raw(
      "CreateProvider",
      json!({
        "name": "bao", "kind": "Vault", "endpoint": bao_address, "credential": "root",
        "cache_ttl_secs": 5,
      }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecretMapping",
      json!({ "name": "bao-map", "environment": prod["id"], "provider": provider["id"],
              "mode": "Map", "path": "secret/app/prod", "field": null }),
    )
    .unwrap();
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "host", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["host", "implied"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  let (scratch, address) =
    (core.scratch.clone(), core.address.clone());
  let start = |name: &str, extra: &str| {
    Periphery::start(PeripheryOptions {
      name: name.to_string(),
      scratch: scratch.clone(),
      address: address.clone(),
      config: format!("onboarding_key = {onboarding_key:?}\nhook_debounce_ms = 500\n{extra}"),
      env: Vec::new(),
    })
    .unwrap()
  };

  // ==== the env file, as the docs describe it ====
  let periphery = start(
    "resilient",
    "default_sync_interval = \"15s\"\nenvironments = [\"app/prod\", \"implied\"]\n",
  );
  let dotenv = periphery.scratch.join("root/app/prod/.env");
  let implied_env = periphery.scratch.join("root/implied/.env");
  checks.check(
    "periphery reports ready",
    periphery.wait_ready(60 * SECS),
    || tail(periphery.log()),
  );
  let text = read(&dotenv);
  checks.check(
    "the env file holds the stored, inherited and mapped entries",
    env_file(&dotenv)
      == BTreeMap::from([
        (String::from("DB_PASSWORD"), String::from("pa$$word")),
        (String::from("SHARED"), String::from("parent")),
        (String::from("API_KEY"), String::from("bao-key")),
      ]),
    || text.clone(),
  );
  checks.check(
    "a value holding $ is single quoted",
    text.contains("DB_PASSWORD='pa$$word'"),
    || text.clone(),
  );
  checks.check(
    "the secret's description is the comment above its entry",
    text.lines().zip(text.lines().skip(1)).any(|(above, line)| {
      above.trim() == "# the db password"
        && line.starts_with("DB_PASSWORD=")
    }),
    || text.clone(),
  );
  checks.check(
    "implied group access: the group's environment reads without a policy",
    env_file(&implied_env).get("IMPLIED").map(String::as_str) == Some("yes"),
    || read(&implied_env),
  );
  let d = device_named(&core, "resilient");
  checks.check(
    "the device is connected",
    d.as_ref().is_some_and(|d| d["connected"] == true),
    || format!("{d:?}"),
  );
  let device_id = d.map(|d| d["id"].clone()).unwrap_or_default();

  // ==== Core restarts: a reconnect within seconds, then a full sync ====
  core.restart().unwrap();
  let reconnected = wait::until(60 * SECS, SECS / 2, || {
    (periphery
      .log()
      .matches("Connected to Core websocket as device")
      .count()
      >= 2)
      .then_some(())
  });
  let log = periphery.log();
  checks.check(
    "periphery noticed the loss and reconnected after the Core restart",
    reconnected.is_some()
      && (log.contains("Lost Core websocket connection") || log.contains("Core is closing the connection")),
    || tail(log.clone()),
  );
  let back = wait::until(30 * SECS, SECS / 2, || {
    device_named(&core, "resilient")
      .filter(|d| d["connected"] == true)
  });
  checks.check(
    "Core shows it connected again",
    back.is_some(),
    String::new,
  );
  update_secret(&core, &db_password, "pw2");
  let landed = wait::until(30 * SECS, SECS / 4, || {
    (env_file(&dotenv).get("DB_PASSWORD")? == "pw2").then_some(())
  });
  checks.check(
    "a change after the restart lands",
    landed.is_some(),
    || read(&dotenv),
  );

  // ==== disabled: refused and waiting, the file kept; enabled: back ====
  core
    .write_raw(
      "UpdateDevice",
      json!({ "id": device_id, "enabled": false }),
    )
    .unwrap();
  let refused = wait::until(60 * SECS, SECS / 2, || {
    device_named(&core, "resilient")
      .filter(|d| d["connected"] == false)
  });
  checks.check(
    "a disabled device is disconnected",
    refused.is_some(),
    || format!("{:?}", device_named(&core, "resilient")),
  );
  update_secret(&core, &db_password, "pw3");
  std::thread::sleep(8 * SECS);
  checks.check(
    "the env file keeps its last synced contents while refused",
    env_file(&dotenv).get("DB_PASSWORD").map(String::as_str)
      == Some("pw2"),
    || read(&dotenv),
  );
  checks.check(
    "periphery logged the refusal and waits",
    periphery.log().contains("waiting to retry"),
    || tail(periphery.log()),
  );
  core
    .write_raw(
      "UpdateDevice",
      json!({ "id": device_id, "enabled": true }),
    )
    .unwrap();
  let started = Instant::now();
  let landed = wait::until(120 * SECS, SECS, || {
    (env_file(&dotenv).get("DB_PASSWORD")? == "pw3").then_some(())
  });
  checks.check(
    "enabled again, the device reconnects and the change lands",
    landed.is_some(),
    || tail(periphery.log()),
  );
  checks.note(format!(
    "back {:.0?} after being enabled again",
    started.elapsed()
  ));

  // ==== the grant goes (the file is cleared), and comes back ====
  // Core answers the mount 403 "not granted": the env file is
  // cleared (truncated in place), as the application loader drops
  // the entry, unlike the refused device above, which keeps
  // serving.
  core
    .write_raw(
      "UpdatePolicy",
      json!({ "id": policy["id"], "environments": [] }),
    )
    .unwrap();
  let cleared = wait::until(60 * SECS, SECS / 2, || {
    (std::fs::metadata(&dotenv).is_ok() && read(&dotenv).is_empty())
      .then_some(())
  });
  checks.check(
    "a revoked grant clears the env file, kept in place",
    cleared.is_some(),
    || read(&dotenv),
  );
  checks.check(
    "periphery logged the clear",
    periphery.log().contains("cleared the target"),
    || tail(periphery.log()),
  );
  update_secret(&core, &db_password, "pw4");
  std::thread::sleep(3 * SECS);
  checks.check(
    "a revoked grant stops changes from reaching the device",
    read(&dotenv).is_empty(),
    || read(&dotenv),
  );
  checks.check(
    "the device stays connected without the grant",
    device_named(&core, "resilient")
      .is_some_and(|d| d["connected"] == true),
    String::new,
  );
  core
    .write_raw(
      "UpdatePolicy",
      json!({ "id": policy["id"], "environments": [prod["id"]] }),
    )
    .unwrap();
  let landed = wait::until(60 * SECS, SECS, || {
    (env_file(&dotenv).get("DB_PASSWORD")? == "pw4").then_some(())
  });
  checks.check(
    "the grant restored, the mount catches up",
    landed.is_some(),
    || tail(periphery.log()),
  );

  // ==== an upstream change no push carries: the reconcile interval ====
  seed("bao-key-2");
  let started = Instant::now();
  let followed = wait::until(60 * SECS, SECS, || {
    (env_file(&dotenv).get("API_KEY")? == "bao-key-2").then_some(())
  });
  checks.check(
    "a mapped value rotated upstream reaches the file on the reconcile interval",
    followed.is_some(),
    || read(&dotenv),
  );
  checks.note(format!("the upstream rotation landed after {:.0?} (cache ttl 5 s, sync 15 s)", started.elapsed()));

  // ==== http transport: polling at the sync interval, liveness without a connection ====
  let poller = start(
    "poller",
    "default_transport = \"http\"\ndefault_sync_interval = \"5s\"\nenvironments = [\"app/prod\"]\n",
  );
  let poller_env = poller.scratch.join("root/app/prod/.env");
  checks.check(
    "an http transport device gets ready",
    poller.wait_ready(60 * SECS),
    || tail(poller.log()),
  );
  checks.check(
    "and holds the same contents",
    env_file(&poller_env).get("DB_PASSWORD").map(String::as_str)
      == Some("pw4"),
    || read(&poller_env),
  );
  let p = device_named(&core, "poller");
  checks.check(
    "it is listed with a last seen time",
    p.as_ref().is_some_and(|p| {
      p["last_seen_at"].as_str().is_some_and(|t| !t.is_empty())
    }),
    || format!("{p:?}"),
  );
  checks.note(format!(
    "the http transport device shows connected={} (the websocket is still tried for liveness and push wakes)",
    p.as_ref().map(|p| p["connected"].to_string()).unwrap_or_default()
  ));
  update_secret(&core, &db_password, "pw5");
  let polled = wait::until(30 * SECS, SECS / 2, || {
    (env_file(&poller_env).get("DB_PASSWORD")? == "pw5").then_some(())
  });
  checks.check(
    "a change reaches it on the next poll",
    polled.is_some(),
    || read(&poller_env),
  );
  let pushed = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&dotenv).get("DB_PASSWORD")? == "pw5").then_some(())
  });
  checks.check(
    "and the websocket device at once",
    pushed.is_some(),
    || read(&dotenv),
  );
  poller.stop();

  // ==== auto shutdown: exits once ready, clearing on the way out ====
  let mut oneshot = start(
    "oneshot",
    "auto_shutdown = \"3s\"\nenvironments = [\"app/prod\"]\n",
  );
  let oneshot_env = oneshot.scratch.join("root/app/prod/.env");
  checks.check(
    "an auto shutdown device gets ready",
    oneshot.wait_ready(60 * SECS),
    || tail(oneshot.log()),
  );
  let status = oneshot.wait_exit(60 * SECS);
  checks.check(
    "and exits by itself after the delay",
    status.is_some_and(|status| status.success()),
    || format!("{status:?}\n{}", tail(oneshot.log())),
  );
  checks.check(
    "its env file was cleared on the way out",
    read(&oneshot_env).is_empty(),
    || read(&oneshot_env),
  );
  let gone = wait::until(30 * SECS, SECS, || {
    device_named(&core, "oneshot").filter(|d| d["connected"] == false)
  });
  checks.check(
    "Core shows it disconnected",
    gone.is_some(),
    String::new,
  );

  // ==== run_without_mounts: a dedicated reviewer stays up ====

  // Without the flag, a periphery with no mounts exits on its own.
  let mut idle = start("idle", "");
  let status = idle.wait_exit(60 * SECS);
  checks.check(
    "a periphery with no mounts exits with nothing to do",
    status.is_some_and(|status| status.success()),
    || format!("{status:?}\n{}", tail(idle.log())),
  );

  // With it, it stays connected and serves Core's requests (the
  // dedicated token reviewer a TokenReview issuer names), reporting
  // ready at once since no mount is pending.
  let mut reviewer = start("reviewer", "run_without_mounts = true\n");
  checks.check(
    "a run_without_mounts reviewer reports ready with no mounts",
    reviewer.wait_ready(60 * SECS),
    || tail(reviewer.log()),
  );
  let connected = wait::until(30 * SECS, SECS, || {
    device_named(&core, "reviewer").filter(|d| d["connected"] == true)
  });
  checks.check(
    "Core shows the reviewer connected",
    connected.is_some(),
    || tail(reviewer.log()),
  );
  checks.check(
    "and it stays up with nothing mounted",
    reviewer.wait_exit(5 * SECS).is_none(),
    || tail(reviewer.log()),
  );
  reviewer.stop();

  let errors = periphery.error_lines(&[]);
  checks.note(format!(
    "{} error lines in the resilient device's log over the refusals: {}",
    errors.len(),
    errors.iter().take(3).cloned().collect::<Vec<_>>().join(" | ")
  ));
  periphery.stop();
  drop(bao);
  drop(core);
  checks.finish();
}
