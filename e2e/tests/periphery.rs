//! Periphery against a throwaway Core without a cluster: what the
//! docs promise on a plain host. Onboarding with a key pair, an env
//! file mount, a secret directory mount and a read-only tmpfs mount
//! (interpolated), changes pushed within seconds, change hooks
//! (`exec=` with its environment, `http=` against a webhook) running
//! once per change wave and never on the first sync, their runs
//! reported to Core (none with `CICADA_DISABLE_HOOK_REPORTS`), key
//! rotation on an interval, the shutdown clearing the mounts, and
//! the refill on
//! the next start running no hook. Ported from the scratchpad recipes
//! (memory "Periphery testing", "Periphery hooks", "Secret dir
//! mounts"). Plus a device granted one folder of a filesystem by a
//! path entry, mounting the whole filesystem and the folder itself.
//! Plus `keys=` on the environment mounts: the hook of a mount runs
//! only for a change of a secret that its `keys=` names.
//! Plus the causes that a wait cannot correct. They are a spec that
//! Periphery cannot read, clocks that stay different, and a request
//! that an older Cicada cannot read. The refused marker has each
//! cause, and the ready marker is not there.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{
  collections::BTreeMap,
  io::{Read, Write},
  net::{Shutdown, TcpListener, TcpStream},
  os::unix::fs::PermissionsExt,
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};

use cicada_client::reqwest::blocking::Client;
use cicada_e2e::{
  core::{Core, CoreOptions, device_keys},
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
/// A directory on a tmpfs with the file of a different application,
/// for a tmpfs filesystem mount that must not take it.
const SHM_FOREIGN: &str = "/dev/shm/cicada-e2e-periphery-foreign";
/// The tmpfs mount of a filesystem that completes no sync in its
/// second start.
const SHM_STUCK: &str = "/dev/shm/cicada-e2e-periphery-stuck";
/// The targets that are not in the mount root of a Periphery that
/// does not connect to Cicada.
const SHM_OFFLINE: &str = "/dev/shm/cicada-e2e-periphery-offline";
/// The tmpfs mount of a filesystem whose template does not resolve
/// in its second start.
const SHM_TEMPLATE: &str = "/dev/shm/cicada-e2e-periphery-template";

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

/// A TCP link to Core that can hold the data of a client for a
/// time. A signed request then gets to Core after the tolerance of
/// its timestamp, as the request of a device with a different clock.
struct SlowLink {
  /// The address of the link: `http://127.0.0.1:<port>`.
  address: String,
  /// The time to hold each part of the data of a client, in
  /// milliseconds.
  hold_ms: Arc<AtomicU64>,
}

impl SlowLink {
  /// Opens the link on a free port. The link connects to `upstream`
  /// (`127.0.0.1:<port>`) for each client.
  fn start(upstream: String) -> SlowLink {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address =
      format!("http://{}", listener.local_addr().unwrap());
    let hold_ms = Arc::new(AtomicU64::new(0));
    let hold = Arc::clone(&hold_ms);
    std::thread::spawn(move || {
      for client in listener.incoming().flatten() {
        let Ok(server) = TcpStream::connect(&upstream) else {
          continue;
        };
        let (Ok(mut from_client), Ok(mut to_server)) =
          (client.try_clone(), server.try_clone())
        else {
          continue;
        };
        let hold = Arc::clone(&hold);
        std::thread::spawn(move || {
          let mut chunk = [0u8; 16 * 1024];
          while let Ok(n) = from_client.read(&mut chunk) {
            if n == 0 {
              break;
            }
            let ms = hold.load(Ordering::SeqCst);
            if ms > 0 {
              std::thread::sleep(Duration::from_millis(ms));
            }
            if to_server.write_all(&chunk[..n]).is_err() {
              break;
            }
          }
          let _ = to_server.shutdown(Shutdown::Write);
        });
        let (mut from_server, mut to_client) = (server, client);
        std::thread::spawn(move || {
          let mut chunk = [0u8; 16 * 1024];
          while let Ok(n) = from_server.read(&mut chunk) {
            if n == 0 {
              break;
            }
            if to_client.write_all(&chunk[..n]).is_err() {
              break;
            }
          }
          let _ = to_client.shutdown(Shutdown::Write);
        });
      }
    });
    SlowLink { address, hold_ms }
  }

  /// Sets the time to hold the data of a client. `0` holds nothing.
  fn hold(&self, ms: u64) {
    self.hold_ms.store(ms, Ordering::SeqCst);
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
  // The records that Periphery keeps beside a target that is not in
  // its mount root.
  if let (Some(parent), Some(name)) =
    (dir.parent(), dir.file_name().and_then(|name| name.to_str()))
  {
    for suffix in ["cicada-mount", "cicada-revoked"] {
      let _ = std::fs::remove_file(
        parent.join(format!(".{name}.{suffix}")),
      );
    }
  }
}

/// Tells if `path` is on a tmpfs.
fn on_tmpfs(path: &Path) -> bool {
  use std::os::unix::ffi::OsStrExt as _;
  let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes())
  else {
    return false;
  };
  let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
  // SAFETY: `path` is a C string, and `stat` has the size of the
  // result. The result is read only after the call succeeded.
  unsafe {
    libc::statfs(path.as_ptr(), stat.as_mut_ptr()) == 0
      && stat.assume_init().f_type == libc::TMPFS_MAGIC
  }
}

fn read(path: &Path) -> String {
  std::fs::read_to_string(path).unwrap_or_default()
}

fn lines(path: &Path) -> Vec<String> {
  read(path).lines().map(String::from).collect()
}

fn device(core: &Core) -> Option<Value> {
  core.device_named(DEVICE)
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

/// The length of the log at `path`. The harness adds the lines of
/// each start of a Periphery name to one log.
fn log_length(path: &Path) -> usize {
  std::fs::metadata(path).map_or(0, |log| log.len() as usize)
}

/// The text of the log at `path` after its first `from` bytes: the
/// lines of the start after [log_length].
fn log_since(path: &Path, from: usize) -> String {
  read(path).get(from..).unwrap_or_default().to_string()
}

/// Sends the command for a forced sync to the device of the test:
/// each mount of Periphery then syncs immediately. The result tells
/// if Cicada delivered the command.
fn force_sync(core: &Core) -> bool {
  let Some(device) = device(core) else {
    return false;
  };
  core
    .write_raw(
      "SendDeviceCommand",
      json!({ "device": device["id"], "command": { "type": "ForceSync", "params": {} } }),
    )
    .is_ok_and(|sent| sent["delivered"] == true)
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
     environments = [\"app/prod|kind=file\", \"app/prod|mount=prod-dir\"]\n\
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
  let root = periphery.root.clone();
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
  let stopped_log =
    read(&core.scratch.join(DEVICE).join("periphery.log"));
  checks.check(
    "each mount that synced cleared itself: the clear for a mount that ended with no cleanup did not run, and neither did the clear for a mount that did not start",
    stopped_log.contains("Clearing contents")
      && !stopped_log.contains("ended with no cleanup")
      && !stopped_log.contains("did not start in this run"),
    || tail(stopped_log.clone()),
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

  // ==== reports off: the hook runs, and Core records no run ====
  // `CICADA_DISABLE_HOOK_REPORTS=true` is what the docs give against
  // an `exec=` script that prints secrets: the hook runs as before,
  // and its output does not go to the device page. The Periphery
  // above is stopped, so the change below runs no other hook.
  let unreported_log = core.scratch.join("unreported-hooks.log");
  let unreported_sh = core.scratch.join("unreported-hook.sh");
  std::fs::write(
    &unreported_sh,
    format!("#!/bin/sh\necho ran >> {}\n", unreported_log.display()),
  )
  .unwrap();
  std::fs::set_permissions(
    &unreported_sh,
    std::fs::Permissions::from_mode(0o755),
  )
  .unwrap();
  let unreported = Periphery::start(PeripheryOptions {
    name: String::from("host-unreported"),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\nhook_debounce_ms = 200\n\
       environments = [\"app/prod|kind=file\"]\n\
       hooks = [\"*|exec={}\"]\n",
      unreported_sh.display()
    ),
    env: vec![(
      String::from("CICADA_DISABLE_HOOK_REPORTS"),
      String::from("true"),
    )],
  })
  .unwrap();
  let unreported_ready = unreported.wait_ready(60 * SECS);
  update_secret(&core, &db_password, "pw6");
  let unreported_ran = wait::until(15 * SECS, SECS / 4, || {
    unreported.log().contains("done in").then_some(())
  });
  // A report goes out fire and forget after the run: the time it
  // would take to land, as above.
  std::thread::sleep(3 * SECS);
  let unreported_runs = core
    .device_named("host-unreported")
    .and_then(|d| {
      core
        .read_raw("ListHookRuns", json!({ "device": d["id"] }))
        .ok()
    })
    .and_then(|runs| runs.as_array().cloned());
  checks.check(
    "CICADA_DISABLE_HOOK_REPORTS=true: the exec hook runs once for a change, and Core records no run of it",
    unreported_ready
      && unreported_ran.is_some()
      && lines(&unreported_log) == ["ran"]
      && unreported_runs.as_ref().is_some_and(Vec::is_empty),
    || {
      format!(
        "{unreported_ready} {unreported_ran:?} {:?} {unreported_runs:?}\n{}",
        lines(&unreported_log),
        tail(unreported.log())
      )
    },
  );
  unreported.stop();

  // ==== a tmpfs filesystem mount on the directory of something else ====
  // A directory on a tmpfs that is not in the mount root, with the
  // file of an application in it. A sync of a filesystem mount
  // removes each entry that the filesystem does not have. The mount
  // stops before it changes the directory. A second mount keeps
  // Periphery in operation: with no mount left, it stops and removes
  // its markers.
  let run_dir = PathBuf::from(SHM_FOREIGN);
  remove_tmpfs_dir(&run_dir);
  std::fs::create_dir_all(&run_dir).unwrap();
  let pid_file = run_dir.join("nginx.pid");
  std::fs::write(&pid_file, "4242\n").unwrap();
  let intact = || {
    read(&pid_file) == "4242\n"
      && std::fs::read_dir(&run_dir).is_ok_and(|dir| dir.count() == 1)
  };
  let foreign = Periphery::start(PeripheryOptions {
    name: String::from("host-foreign"),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\nenvironments = [\"app/prod|kind=file\"]\n\
       filesystems = [\"app-config|kind=tmpfs|rw=false|env=app/prod|mount={SHM_FOREIGN}\"]\n"
    ),
    env: Vec::new(),
  })
  .unwrap();
  let refused = wait::until(30 * SECS, SECS / 10, || {
    foreign
      .refused()
      .filter(|why| why.contains("that the filesystem does not have"))
  });
  checks.check(
    "a tmpfs filesystem mount on a directory with the file of something else: the first sync refuses the mount for good, and removes and writes no file",
    refused.as_ref().is_some_and(|why| {
      why.contains("holds \"nginx.pid\", a file with contents")
    }) && !foreign.ready()
      && intact(),
    || format!("{refused:?}\n{}", tail(foreign.log())),
  );
  foreign.stop();
  checks.check(
    "and the stop of Periphery leaves the file as it was",
    intact(),
    || {
      format!(
        "{:?}",
        std::fs::read_dir(&run_dir).map(|dir| dir.count())
      )
    },
  );
  remove_tmpfs_dir(&run_dir);

  // ==== a filesystem mount that completes no sync is cleared when Periphery stops ====
  // The files of a previous start have their contents (clear=false).
  // Two mounts that give up in the next start follow, before their
  // first fetch and after it: Periphery ends by itself. Then a mount
  // that completes no sync while Periphery operates, until its stop.
  let stuck_dir = PathBuf::from(SHM_STUCK);
  remove_tmpfs_dir(&stuck_dir);
  let stuck = |name: &str, options: &str| {
    Periphery::start(PeripheryOptions {
      name: name.to_string(),
      scratch: core.scratch.clone(),
      address: core.address.clone(),
      config: format!(
        "onboarding_key = {onboarding_key:?}\n\
         filesystems = [\"app-config|kind=tmpfs|rw=false|env=app/prod|mount={SHM_STUCK}{options}\"]\n"
      ),
      env: Vec::new(),
    })
    .unwrap()
  };
  let stuck_first = stuck("host-stuck-first", "|clear=false");
  let stuck_filled = stuck_first.wait_ready(60 * SECS);
  stuck_first.stop();
  let plain = stuck_dir.join("plain.txt");
  let left = read(&plain);
  // The spec of the next start has a `remote=` that is not a path in
  // the filesystem. The mount gives up before a request to Cicada,
  // so no sync sets up the target: the mount knows it from the
  // previous start. It is the only mount, and Periphery ends by
  // itself. The files are empty after that.
  let mut gave_up = stuck("host-stuck-gave-up", "|remote=../x");
  let exited = gave_up.wait_exit(30 * SECS);
  let gave_up_log = read(&gave_up.scratch.join("periphery.log"));
  checks.check(
    "a tmpfs filesystem mount that gives up before its first fetch is cleared when Periphery ends by itself: the mount knows the target of the previous start, and the files are empty",
    stuck_filled
      && left == "plain\n"
      && exited.is_some()
      && gave_up_log.contains("is not a path inside the filesystem")
      && gave_up_log.contains("ended with no cleanup")
      && plain.exists()
      && read(&plain).is_empty()
      && read(&stuck_dir.join("config.yaml")).is_empty(),
    || {
      format!(
        "{stuck_filled} {left:?} {exited:?} {:?}\n{}",
        read(&plain),
        tail(gave_up_log.clone())
      )
    },
  );
  drop(gave_up);
  // The files get their contents again. The next start has `uid=`
  // of a different user. Periphery is not root and cannot give the
  // mount to that user, and a new try does not change that: the
  // first sync gives up at once, with the cause and the way out, and
  // the mount does not get ready. It is the only mount: Periphery
  // ends by itself, and the files of the previous start are empty
  // after that.
  let stuck_again = stuck("host-stuck-again", "|clear=false");
  let stuck_filled = stuck_again.wait_ready(60 * SECS);
  stuck_again.stop();
  let left = read(&plain);
  let own_uid = unsafe { libc::getuid() };
  if own_uid == 0 {
    checks.note(
      "skipped the filesystem mount whose uid= Periphery cannot give: the test runs as root, and root can give a file to each user",
    );
  } else {
    let mut stuck_second =
      stuck("host-stuck-second", &format!("|uid={}", own_uid + 1));
    let exited = stuck_second.wait_exit(30 * SECS);
    let log = read(&stuck_second.scratch.join("periphery.log"));
    checks.check(
      "a tmpfs filesystem mount whose uid= Periphery cannot give (it is not root) gives up at once, with the cause and the way out in the log and the refused marker, and does not get ready: Periphery ends by itself, and the files of the previous start are empty after that",
      stuck_filled
        && left == "plain\n"
        && exited.is_some_and(|status| !status.success())
        && log.contains("Giving up on filesystem app-config")
        && log.contains(&format!(
          "giving the files of a mount to uid {}",
          own_uid + 1
        ))
        && log.contains("run Periphery as root, or remove uid= / gid=")
        && log.contains("Wrote refused marker")
        && !log.contains("wrote ready marker")
        && log.contains("ended with no cleanup")
        && plain.exists()
        && read(&plain).is_empty()
        && read(&stuck_dir.join("config.yaml")).is_empty(),
      || {
        format!(
          "{stuck_filled} {left:?} {exited:?} {:?}\n{}",
          read(&plain),
          tail(log.clone())
        )
      },
    );
  }
  remove_tmpfs_dir(&stuck_dir);

  // A filesystem whose template does not resolve in the second
  // start: Cicada answers the read of the file with an error that
  // is no refusal, and a new try can pass (once the secret is
  // there). The mount completes no sync, does not get ready, and
  // tries again while Periphery operates. The files of the previous
  // start keep their contents meanwhile, and the stop clears them.
  let template_dir = PathBuf::from(SHM_TEMPLATE);
  remove_tmpfs_dir(&template_dir);
  let template_fs = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "template-config", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  let template_node = |name: &str, data: &str| {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": template_fs["id"], "parent": 1, "name": name, "perm": null, "kind": "File",
                "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap();
  };
  template_node("config.yaml", "db: [[DB_PASSWORD]]\n");
  template_node("plain.txt", "plain\n");
  let template_policy = core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "template", "enabled": true, "groups": ["host"], "filesystems": [template_fs["id"]],
              "roles": ["reader"], "environments": [] }),
    )
    .unwrap();
  let template_start = |name: &str, options: &str| {
    Periphery::start(PeripheryOptions {
      name: name.to_string(),
      scratch: core.scratch.clone(),
      address: core.address.clone(),
      config: format!(
        "onboarding_key = {onboarding_key:?}\n\
         filesystems = [\"template-config|kind=tmpfs|rw=false|env=app/prod|mount={SHM_TEMPLATE}{options}\"]\n"
      ),
      env: Vec::new(),
    })
    .unwrap()
  };
  let template_first =
    template_start("host-template-first", "|clear=false");
  let template_filled = template_first.wait_ready(60 * SECS);
  template_first.stop();
  let template_plain = template_dir.join("plain.txt");
  let template_left = read(&template_plain);
  // A file that names a secret which app/prod does not have.
  template_node("missing.yaml", "token: [[NO_SUCH_SECRET]]\n");
  let mut template_second =
    template_start("host-template-second", "");
  let template_failing = wait::until(30 * SECS, SECS / 10, || {
    template_second
      .log()
      .contains("Failed to get node data for \"missing.yaml\"")
      .then_some(())
  });
  let template_while_failing = read(&template_plain);
  let template_config_while_failing =
    read(&template_dir.join("config.yaml"));
  let template_never_ready = !template_second.ready();
  // The second try fails the same way, and the mount waits for its
  // third: the stop comes in that wait, while the mount is in
  // operation with no sync completed.
  let template_tries_again =
    wait::until(30 * SECS, SECS / 10, || {
      template_second
        .log()
        .contains("Remounting filesystem template-config in 2s")
        .then_some(())
    });
  let template_operating = template_tries_again.is_some()
    && template_second.wait_exit(SECS / 10).is_none();
  let template_log = template_second.scratch.join("periphery.log");
  template_second.stop();
  let template_second_log = read(&template_log);
  checks.check(
    "a tmpfs filesystem mount that completes no sync while Periphery operates is cleared at the stop: a template names a missing secret, the mount tries again and does not get ready, the files of the previous start keep their contents meanwhile, and the stop clears them",
    template_filled
      && template_left == "plain\n"
      && template_failing.is_some()
      && template_while_failing == "plain\n"
      && template_config_while_failing.starts_with("db: ")
      && template_never_ready
      && template_operating
      && template_second_log.contains("ended with no cleanup")
      && template_plain.exists()
      && read(&template_plain).is_empty()
      && read(&template_dir.join("config.yaml")).is_empty(),
    || {
      format!(
        "{template_filled} {template_left:?} {template_failing:?} {template_while_failing:?} {template_config_while_failing:?} {template_never_ready} {template_operating} {:?}\n{}",
        read(&template_plain),
        tail(template_second_log.clone())
      )
    },
  );
  // Nothing of it for the checks that follow.
  core
    .write_raw(
      "UpdatePolicy",
      json!({ "id": template_policy["id"], "enabled": false }),
    )
    .unwrap();
  remove_tmpfs_dir(&template_dir);

  // ==== a filesystem that Cicada does not list in this start ====
  // A previous start left the files of the filesystem gone-config
  // (clear=false). The device then loses its access: Cicada does not
  // list the filesystem, and its spec gives no mount. The other mount
  // of Periphery starts. The files keep their contents while
  // Periphery operates, and the stop clears them.
  let gone = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "gone-config", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateNode",
      json!({ "filesystem": gone["id"], "parent": 1, "name": "gone.txt", "perm": null, "kind": "File",
              "checkpointing": null, "interpolation": null, "data": "gone\n", "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap();
  let gone_policy = core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "gone", "enabled": true, "groups": ["host"], "filesystems": [gone["id"]], "roles": ["reader"],
              "environments": [] }),
    )
    .unwrap();
  let gone_start = |config: &str| {
    Periphery::start(PeripheryOptions {
      name: String::from("host-gone"),
      scratch: core.scratch.clone(),
      address: core.address.clone(),
      config: format!(
        "onboarding_key = {onboarding_key:?}\n{config}"
      ),
      env: Vec::new(),
    })
    .unwrap()
  };
  let gone_first =
    gone_start("filesystems = [\"gone-config|clear=false\"]\n");
  let gone_filled = gone_first.wait_ready(60 * SECS);
  let gone_file = gone_first.root.join("gone-config/gone.txt");
  gone_first.stop();
  let gone_left = read(&gone_file);
  core
    .write_raw(
      "UpdatePolicy",
      json!({ "id": gone_policy["id"], "enabled": false }),
    )
    .unwrap();
  let gone_log = core.scratch.join("host-gone/periphery.log");
  let gone_from = log_length(&gone_log);
  let gone_second = gone_start(
    "filesystems = [\"gone-config\"]\nenvironments = [\"app/prod|kind=file\"]\n",
  );
  let gone_healthy = wait::until(60 * SECS, SECS / 10, || {
    env_file(&gone_second.root.join("app/prod/.env"))
      .contains_key("DB_PASSWORD")
      .then_some(())
  });
  let gone_while_running = read(&gone_file);
  gone_second.stop();
  let gone_second_log = log_since(&gone_log, gone_from);
  checks.check(
    "a filesystem that Cicada does not list in this start is cleared at the stop: a previous start left its files, they keep their contents while the other mount operates, and the stop clears them",
    gone_filled
      && gone_left == "gone\n"
      && gone_healthy.is_some()
      && gone_second_log
        .contains("No filesystem found matching gone-config")
      && gone_while_running == "gone\n"
      && gone_file.exists()
      && read(&gone_file).is_empty()
      && gone_second_log
        .contains("filesystem gone-config did not start in this run"),
    || {
      format!(
        "{gone_filled} {gone_left:?} {gone_healthy:?} {gone_while_running:?} {:?}\n{}",
        read(&gone_file),
        tail(gone_second_log.clone())
      )
    },
  );

  // ==== a Periphery that does not connect to Cicada ====
  // A previous start left the files of its mounts (clear=false): a
  // tmpfs filesystem mount, a secret directory, and an env file that
  // is not in the mount root, with its record. A Swarm secret driver
  // of a previous run also left its declared mounts. A start with an
  // error in its configuration stops at once and clears nothing. So
  // does a start with an error of its mount root, after it read the
  // specs. The next start cannot connect to Cicada and starts no
  // mount. Its stop clears the files of the previous start, and the
  // driver removes the declared mounts. A mount with clear=false
  // keeps its file, and so does the directory of something else that
  // is not in the mount root.
  let offline_dir = PathBuf::from(SHM_OFFLINE);
  remove_tmpfs_dir(&offline_dir);
  std::fs::create_dir_all(offline_dir.join("foreign")).unwrap();
  let pid_file = offline_dir.join("foreign/nginx.pid");
  std::fs::write(&pid_file, "4242\n").unwrap();
  let offline_env = offline_dir.join("app.env");
  // The specs of the later starts also have the directory of
  // something else, and a filesystem that Cicada does not list.
  let offline_specs = |clear: &str, later: bool| {
    let (ghost, foreign) = if later {
      (
        String::from(", \"ghost\""),
        format!(
          ", \"app/prod|local={}\"",
          offline_dir.join("foreign").display()
        ),
      )
    } else {
      (String::new(), String::new())
    };
    format!(
      "filesystems = [\"app-config|rw=false|env=app/prod{clear}\"{ghost}]\n\
       environments = [\"app/prod{clear}\", \"app/prod|kind=file|local={}{clear}\", \"app/prod|kind=file|local=kept.env|clear=false\"{foreign}]\n",
      offline_env.display()
    )
  };
  let offline_start = |address: &str, config: String| {
    Periphery::start(PeripheryOptions {
      name: String::from("host-offline"),
      scratch: core.scratch.clone(),
      address: address.to_string(),
      config: format!(
        "onboarding_key = {onboarding_key:?}\n{config}"
      ),
      env: Vec::new(),
    })
    .unwrap()
  };
  let connected = offline_start(
    &core.address,
    offline_specs("|clear=false", false),
  );
  let offline_filled = connected.wait_ready(60 * SECS);
  let offline_root = connected.root.clone();
  connected.stop();
  // What a previous mount of the filesystem ghost left in the mount
  // root. Cicada does not list such a filesystem.
  let ghost_file = offline_root.join("ghost/data");
  std::fs::create_dir_all(offline_root.join("ghost")).unwrap();
  std::fs::write(&ghost_file, "ghost\n").unwrap();
  let cleared_files = [
    offline_root.join("app-config/config.yaml"),
    offline_root.join("app/prod/DB_PASSWORD"),
    offline_env.clone(),
    ghost_file.clone(),
  ];
  let kept_env = offline_root.join("kept.env");
  // The declared mounts that a Swarm secret driver of a previous run
  // left: it stopped with no clean shutdown.
  let declared =
    offline_root.join(".cicada-declared/cicada-e2e-offline");
  std::fs::create_dir_all(declared.join("stale")).unwrap();
  std::fs::write(declared.join("stale/db_password"), "hunter2")
    .unwrap();
  // The socket of the driver goes beside the mount roots, not in
  // the scratch directory: a socket path has at most 107 bytes, and
  // the scratch directory is as long as the path of the checkout.
  let plugins = cicada_e2e::periphery::mount_roots(&core.scratch)
    .join("host-offline-plugins");
  std::fs::create_dir_all(&plugins).unwrap();
  let driver = format!(
    "swarm_secret_driver = \"cicada-e2e-offline\"\nswarm_plugin_directory = {:?}\n",
    plugins.display().to_string()
  );
  let all_held = || {
    cleared_files.iter().all(|file| !read(file).is_empty())
      && env_file(&kept_env).contains_key("DB_PASSWORD")
      && read(&declared.join("stale/db_password")) == "hunter2"
  };
  let held_before = all_held();
  let offline_log = core.scratch.join("host-offline/periphery.log");
  // An address that is not an address: the device is not set up.
  let error_from = log_length(&offline_log);
  let mut misconfigured = offline_start(
    "not an address",
    format!("{driver}{}", offline_specs("", true)),
  );
  let misconfigured_exit = misconfigured.wait_exit(30 * SECS);
  let held_after_error = all_held();
  let error_log = log_since(&offline_log, error_from);
  drop(misconfigured);
  checks.check(
    "a start that stops on an error in its configuration clears nothing: the files of the previous start keep their contents, and so do the declared mounts of the driver",
    offline_filled
      && held_before
      && misconfigured_exit.is_some()
      && error_log.contains("Invalid address")
      && held_after_error
      && !error_log.contains("did not start in this run"),
    || {
      format!(
        "{offline_filled} {held_before} {misconfigured_exit:?} {held_after_error}\n{}",
        tail(error_log.clone())
      )
    },
  );
  // A mode of the mount root that is not an octal mode, and no
  // Cicada at the address: the start stops at once, before it tries
  // to connect.
  let perm_from = log_length(&offline_log);
  let mut bad_perm = offline_start(
    "http://127.0.0.1:1",
    format!(
      "default_mount_root_perm = \"rwx\"\n{driver}{}",
      offline_specs("", true)
    ),
  );
  let bad_perm_exit = bad_perm.wait_exit(30 * SECS);
  let held_after_bad_perm = all_held();
  let bad_perm_log = log_since(&offline_log, perm_from);
  drop(bad_perm);
  checks.check(
    "a mode of the mount root that is not an octal mode stops the start at once, before a connection to Cicada, and clears nothing",
    bad_perm_exit.is_some()
      && bad_perm_log.contains("Invalid default_mount_root_perm")
      && !bad_perm_log.contains("Public Key:")
      && held_after_bad_perm
      && !bad_perm_log.contains("did not start in this run"),
    || {
      format!(
        "{bad_perm_exit:?} {held_after_bad_perm}\n{}",
        tail(bad_perm_log.clone())
      )
    },
  );
  // An owner of the mount root that Periphery cannot set: it is not
  // root. The start connects, reads the specs, and stops at the setup
  // of the mount root.
  if unsafe { libc::getuid() } == 0 {
    checks.note(
      "skipped the error of the mount root: the test runs as root, and root can set each owner",
    );
  } else {
    let root_from = log_length(&offline_log);
    let mut bad_root = offline_start(
      &core.address,
      format!(
        "default_mount_root_user = \"root\"\n{driver}{}",
        offline_specs("", true)
      ),
    );
    let bad_root_exit = bad_root.wait_exit(60 * SECS);
    let held_after_bad_root = all_held();
    let bad_root_log = log_since(&offline_log, root_from);
    drop(bad_root);
    checks.check(
      "a start that stops on an error of its mount root, after it read the specs, clears nothing: the files of the previous start keep their contents, also those of a filesystem that Cicada does not list, and so do the declared mounts of the driver",
      bad_root_exit.is_some()
        && bad_root_log.contains("No filesystem found matching ghost")
        && bad_root_log.contains("changing ownership requires root")
        && held_after_bad_root
        && !bad_root_log.contains("did not start in this run"),
      || {
        format!(
          "{bad_root_exit:?} {held_after_bad_root}\n{}",
          tail(bad_root_log.clone())
        )
      },
    );
  }
  // An address with no Cicada.
  let offline_from = log_length(&offline_log);
  let offline = offline_start(
    "http://127.0.0.1:1",
    format!("{driver}{}", offline_specs("", true)),
  );
  let waiting = wait::until(30 * SECS, SECS / 10, || {
    log_since(&offline_log, offline_from)
      .contains("Public Key:")
      .then_some(())
  });
  // The start waits for the connection to Cicada.
  std::thread::sleep(SECS);
  let held_while_offline = all_held() && !offline.ready();
  let stopping = Instant::now();
  offline.stop();
  let stopped_in = stopping.elapsed();
  let offline_run_log = log_since(&offline_log, offline_from);
  checks.check(
    "a Periphery that does not connect to Cicada clears the files of the previous start at its stop: the filesystem mounts, the secret directory, and the env file that is not in the mount root, with its record. As a Swarm secret driver, it removes the declared mounts of a previous run",
    waiting.is_some()
      && held_while_offline
      && cleared_files
        .iter()
        .all(|file| file.exists() && read(file).is_empty())
      && offline_run_log.matches("did not start in this run").count()
        == 4
      && !declared.exists()
      && offline_run_log
        .contains("Removed the declared mounts of a previous run")
      && stopped_in < 10 * SECS,
    || {
      format!(
        "{waiting:?} {held_while_offline} {:?} {stopped_in:?}\n{}",
        cleared_files
          .iter()
          .map(|file| read(file))
          .collect::<Vec<_>>(),
        tail(offline_run_log.clone())
      )
    },
  );
  checks.note(format!(
    "the Periphery that did not connect stopped {stopped_in:.1?} after SIGTERM"
  ));
  checks.check(
    "and it does not clear a mount with clear=false, or the directory of something else that is not in the mount root",
    env_file(&kept_env).contains_key("DB_PASSWORD")
      && read(&pid_file) == "4242\n",
    || format!("{:?} {:?}", read(&kept_env), read(&pid_file)),
  );
  remove_tmpfs_dir(&offline_dir);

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
/// to the sibling folder on neither. The grant moved to another
/// folder, or the folder renamed away, clears the `remote=certs`
/// mount (and tells who waits for the mounts) until either is back.
/// The grant also lets a mount of a path below the folder through,
/// and a FUSE mount of the folder, which a stop unmounts. A folder
/// which is not granted at the start is told the same way, and the
/// stop leaves its FUSE mount, which never came up, alone.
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
  let folder = |name: &str| -> Value {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs["id"], "parent": 1, "name": name, "perm": null, "kind": "Folder",
                "checkpointing": null, "interpolation": null, "data": null, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap()
  };
  let inode = |node: &Value| node["inode"].as_u64().unwrap();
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
  let certs_folder = folder("certs");
  let certs = inode(&certs_folder);
  let creds = inode(&folder("creds"));
  file(certs, "ca.pem", "ca\n");
  file(certs, "server.pem", "server\n");
  file(creds, "token", "secret\n");
  file(1, "readme.txt", "readme\n");

  // ==== the grant: the reads below certs, nothing else ====
  // `filesystem:list` resolves the mount, `file:list` the way down
  // to the folder and its contents, `file:read` the contents.
  let fs_id = fs["id"].as_str().unwrap();
  let policy = core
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
  let d = core.device_named("certs-device");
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

  // ==== the folder's grant goes: its mount is cleared, and filled again ====
  // The grant moves to the sibling folder. The device keeps reading
  // the filesystem, so nothing refuses the filesystem of the
  // remote=certs mount: Core no longer lists it the folder. The mount
  // is cleared like one whose filesystem grant went (its files
  // emptied in place), and who waits for the mounts is told. The
  // whole-filesystem mount follows the grant to the other folder.
  // The sync interval (60 s) carries none of it: Core tells the
  // device of the grant.
  let grant = |folder: &str| {
    core
      .write_raw(
        "UpdatePolicy",
        json!({ "id": policy["id"], "filesystems": [format!("{fs_id}/{folder}/*")] }),
      )
      .unwrap();
  };
  let emptied = |path: &Path| {
    std::fs::metadata(path).is_ok_and(|file| file.len() == 0)
  };
  let cleared = || {
    ["ca.pem", "server.pem", "new.pem"]
      .iter()
      .all(|name| emptied(&direct.join(name)))
  };
  let filled = || {
    read(&direct.join("ca.pem")) == "ca\n"
      && read(&direct.join("server.pem")) == "server\n"
      && read(&direct.join("new.pem")) == "new\n"
  };
  grant("creds");
  let moved = Instant::now();
  let emptied_in_place =
    wait::until(20 * SECS, SECS / 10, || cleared().then_some(()));
  checks.check(
    "a folder grant moved away clears the remote=certs mount, its files kept in place",
    emptied_in_place.is_some(),
    || {
      format!(
        "{:?}\n{}",
        periphery.mounted_files(),
        tail(periphery.log())
      )
    },
  );
  checks.note(format!(
    "cleared {:.1?} after the grant moved",
    moved.elapsed()
  ));
  checks.check(
    "periphery logged the clear",
    periphery.log().contains("cleared the target"),
    || tail(periphery.log()),
  );
  checks.check(
    "the refused marker names the path Core does not serve",
    periphery.refused().is_some_and(|why| {
      why.contains("Core refuses what the mount delivers")
        && why.contains(
          "remote=\"certs\" is not in the filesystem, or not granted to this device",
        )
    }),
    || format!("{:?}", periphery.refused()),
  );
  let followed = wait::until(20 * SECS, SECS / 10, || {
    (read(&whole.join("creds/token")) == "secret\n"
      && !whole.join("certs").exists())
    .then_some(())
  });
  checks.check(
    "the whole-filesystem mount follows the grant to the other folder",
    followed.is_some(),
    || format!("{:?}", periphery.mounted_files()),
  );
  file(certs, "late.pem", "late\n");
  std::thread::sleep(3 * SECS);
  checks.check(
    "a file added below the folder no longer reaches the cleared mount",
    cleared() && !direct.join("late.pem").exists(),
    || format!("{:?}", periphery.mounted_files()),
  );
  grant("certs");
  let back = Instant::now();
  let refilled = wait::until(20 * SECS, SECS / 10, || {
    (filled() && read(&direct.join("late.pem")) == "late\n")
      .then_some(())
  });
  checks.check(
    "the grant back, the mount is filled again",
    refilled.is_some(),
    || {
      format!(
        "{:?}\n{}",
        periphery.mounted_files(),
        tail(periphery.log())
      )
    },
  );
  checks.note(format!(
    "filled again {:.1?} after the grant came back",
    back.elapsed()
  ));
  checks.check(
    "and the refused marker is gone",
    periphery.refused().is_none(),
    || format!("{:?}", periphery.refused()),
  );

  // ==== the folder goes from the filesystem: cleared the same way ====
  let rename = |name: &str| {
    core
      .write_raw(
        "UpdateNode",
        json!({ "id": certs_folder["id"], "name": name }),
      )
      .unwrap();
  };
  rename("certs-old");
  let emptied_in_place =
    wait::until(20 * SECS, SECS / 10, || cleared().then_some(()));
  checks.check(
    "the folder renamed away clears the remote=certs mount too",
    emptied_in_place.is_some() && periphery.refused().is_some(),
    || {
      format!(
        "{:?}\n{}",
        periphery.mounted_files(),
        tail(periphery.log())
      )
    },
  );
  rename("certs");
  let refilled = wait::until(20 * SECS, SECS / 10, || {
    (filled() && periphery.refused().is_none()).then_some(())
  });
  checks.check(
    "the folder back under its name, the mount is filled again",
    refilled.is_some(),
    || {
      format!(
        "{:?}\n{}",
        periphery.mounted_files(),
        tail(periphery.log())
      )
    },
  );

  // ==== the file capabilities go, the filesystem stays listed ====
  // The policy keeps `filesystem:list` alone: Core still shows the
  // device the filesystem, and none of its files. Both mounts are
  // cleared, the one of the whole filesystem too.
  let capabilities = |capabilities: Value| {
    core
      .write_raw(
        "UpdatePolicy",
        json!({ "id": policy["id"], "capabilities": capabilities }),
      )
      .unwrap();
  };
  capabilities(json!(["filesystem:list"]));
  let both = wait::until(20 * SECS, SECS / 10, || {
    (cleared() && emptied(&whole.join("certs/ca.pem"))).then_some(())
  });
  checks.check(
    "the file capabilities revoked, the filesystem still listed: both mounts are cleared",
    both.is_some(),
    || {
      format!(
        "{:?}\n{}",
        periphery.mounted_files(),
        tail(periphery.log())
      )
    },
  );
  checks.check(
    "and both say so in the refused marker",
    periphery
      .refused()
      .is_some_and(|why| why.lines().count() == 2),
    || format!("{:?}", periphery.refused()),
  );
  capabilities(json!(["file:read", "file:list", "filesystem:list"]));
  let refilled = wait::until(20 * SECS, SECS / 10, || {
    (filled()
      && read(&whole.join("certs/ca.pem")) == "ca\n"
      && periphery.refused().is_none())
    .then_some(())
  });
  checks.check(
    "the capabilities back, both are filled again",
    refilled.is_some(),
    || {
      format!(
        "{:?}\n{}",
        periphery.mounted_files(),
        tail(periphery.log())
      )
    },
  );
  let errors = periphery.error_lines(&[]);
  checks.check(
    "no error lines in the periphery log over the clears",
    errors.is_empty(),
    || errors.join("\n"),
  );
  periphery.stop();

  // ==== the folder grant also serves a path below it, and a FUSE mount ====
  // `certs/*` covers what is below the folder, not the folder: its
  // holder lists the way down. Both kinds of mount find their root
  // that way: tmpfs mounts of a folder and of a single file below
  // the granted one, and a FUSE mount of the granted folder itself.
  let deep = inode(
    &core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs["id"], "parent": certs, "name": "deep", "perm": null, "kind": "Folder",
                "checkpointing": null, "interpolation": null, "data": null, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap(),
  );
  file(deep, "leaf.pem", "leaf\n");
  let below = PathBuf::from(SHM_PATHS).join("deep");
  let one_file = PathBuf::from(SHM_PATHS).join("leaf.pem");
  // A hook on all of them, recording what it ran for.
  let hook_log = core.scratch.join("folders-hooks.log");
  let hook_sh = core.scratch.join("folders-hook.sh");
  let _ = std::fs::remove_file(&hook_log);
  std::fs::write(
    &hook_sh,
    format!(
      "#!/bin/sh\nprintf '%s|%s\\n' \"$CICADA_HOOK_MOUNTPOINTS\" \"$CICADA_HOOK_TRIGGER\" >> {}\n",
      hook_log.display()
    ),
  )
  .unwrap();
  std::fs::set_permissions(
    &hook_sh,
    std::fs::Permissions::from_mode(0o755),
  )
  .unwrap();
  let folders = Periphery::start(PeripheryOptions {
    name: "folders-device".to_string(),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\nhook_debounce_ms = 500\n\
       filesystems = [\"tls|kind=tmpfs|remote=certs/deep|mount={}\", \"tls|kind=tmpfs|remote=certs/deep/leaf.pem|mount={}\", \"tls|kind=fuse|remote=certs|mount=certs-fuse\"]\n\
       hooks = [\"tls|exec={}\"]\n",
      below.display(),
      one_file.display(),
      hook_sh.display(),
    ),
    env: Vec::new(),
  })
  .unwrap();
  let fuse = folders.root.join("tls/certs-fuse");
  checks.check(
    "mounts of paths below the granted folder, and a FUSE mount of the folder, get ready",
    folders.wait_ready(30 * SECS),
    || format!("{:?}\n{}", folders.refused(), tail(folders.log())),
  );
  checks.check(
    "the tmpfs mounts deliver the folder below the granted one, and the one file in it",
    read(&below.join("leaf.pem")) == "leaf\n"
      && read(&one_file) == "leaf\n",
    || format!("{:?}", std::fs::read_dir(&below).map(|d| d.count())),
  );
  checks.check(
    "the FUSE mount serves the granted folder: its files, and the folder below",
    read(&fuse.join("ca.pem")) == "ca\n"
      && read(&fuse.join("deep/leaf.pem")) == "leaf\n",
    || format!("{:?}", std::fs::read(fuse.join("ca.pem"))),
  );
  // The FUSE mount's hook follows the folder it serves: Core's
  // event comes for any change in the filesystem, and the mount
  // looks at its folder's listing before the hook runs.
  file(creds, "elsewhere", "elsewhere\n");
  std::thread::sleep(3 * SECS);
  checks.check(
    "a change outside the granted folder runs no hook",
    lines(&hook_log).is_empty(),
    || lines(&hook_log).join("\n"),
  );
  file(certs, "more.pem", "more\n");
  let ran = wait::until(15 * SECS, SECS / 4, || {
    (!lines(&hook_log).is_empty()).then_some(())
  });
  std::thread::sleep(2 * SECS);
  let runs = lines(&hook_log);
  checks.check(
    "a change below it runs the hook once, for the FUSE mount",
    ran.is_some()
      && runs.len() == 1
      && runs[0].contains("certs-fuse"),
    || runs.join("\n"),
  );
  checks.check(
    "and the FUSE mount serves the new file",
    read(&fuse.join("more.pem")) == "more\n",
    || format!("{:?}", std::fs::read(fuse.join("more.pem"))),
  );
  let folders_log = folders.scratch.join("periphery.log");
  let stopping = Instant::now();
  folders.stop();
  let log = read(&folders_log);
  checks.check(
    "a stop unmounts the FUSE mount, at the first attempt",
    std::fs::read_dir(&fuse)
      .is_ok_and(|mut dir| dir.next().is_none())
      && log.matches("[FUSE] Unmounting").count() == 1
      && !log.contains("fusermount3 exited"),
    || tail(log.clone()),
  );
  checks.note(format!(
    "stopped {:.1?} after SIGTERM, the FUSE mount unmounted",
    stopping.elapsed()
  ));

  // ==== the sibling folder is not granted: told at the start ====
  // The filesystem is the device's to read, a folder of it is not.
  // Who waits for the mounts is told at once: waiting brings neither
  // the grant nor the folder. The tmpfs mount waits for either as
  // the cleared one above does, the FUSE mount keeps looking.
  let ungranted = Periphery::start(PeripheryOptions {
    name: "creds-device".to_string(),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\n\
       filesystems = [\"tls|kind=tmpfs|remote=creds|mount={}\", \"tls|kind=fuse|remote=creds|mount=creds-fuse\"]\n",
      PathBuf::from(SHM_PATHS).join("creds").display(),
    ),
    env: Vec::new(),
  })
  .unwrap();
  let started = Instant::now();
  let refused = wait::until(30 * SECS, SECS / 10, || {
    ungranted.refused().filter(|why| why.lines().count() == 2)
  });
  checks.check(
    "both mounts of a folder which is not granted say so in the refused marker",
    refused.as_ref().is_some_and(|why| {
      why.lines().all(|line| {
        line.contains("ilesystem tls")
          && line.contains(
            "remote=\"creds\" is not in the filesystem, or not granted to this device",
          )
      }) && why.contains("Core refuses what the mount delivers")
        && why.contains("Failed to mount filesystem tls")
    }),
    || format!("{refused:?}\n{}", tail(ungranted.log())),
  );
  checks.note(format!(
    "both told {:.1?} after the start",
    started.elapsed()
  ));
  let looked = wait::until(30 * SECS, SECS / 10, || {
    (ungranted
      .log()
      .matches("Failed to mount filesystem tls")
      .count()
      >= 3)
      .then_some(())
  });
  checks.check(
    "the FUSE mount keeps looking for it, the tmpfs mount waits, and neither is ready",
    looked.is_some()
      && ungranted.log().matches("cleared the target").count() == 1
      && !ungranted.ready(),
    || tail(ungranted.log()),
  );
  // Nothing is mounted for the FUSE mount which never came up: the
  // stop asks `fusermount3` for nothing (it used to fail four times
  // over, two seconds apart).
  let ungranted_log = ungranted.scratch.join("periphery.log");
  let stopping = Instant::now();
  ungranted.stop();
  let stopped = stopping.elapsed();
  let log = read(&ungranted_log);
  checks.check(
    "a stop leaves the FUSE mount which never came up alone, and is quick",
    stopped < 2 * SECS
      && !log.contains("[FUSE] Unmounting")
      && !log.contains("fusermount3"),
    || format!("stopped after {stopped:.1?}\n{}", tail(log.clone())),
  );
  checks.note(format!("stopped {stopped:.1?} after SIGTERM"));

  // ==== the grant comes: the mount syncs, and the marker goes ====
  // With the default sync interval (300 s): Core tells the device of
  // the grant. The mount's change hook stays silent through the
  // refused start, which emptied nothing, and through the sync
  // which fills the mount, its first: an app waiting for the mount
  // was never started on it, and a hook would start it. The first
  // change after that runs the hook.
  let later_hooks = core.scratch.join("later-hooks.log");
  let later_hook_sh = core.scratch.join("later-hook.sh");
  let _ = std::fs::remove_file(&later_hooks);
  std::fs::write(
    &later_hook_sh,
    format!(
      "#!/bin/sh\nprintf '%s|%s\\n' \"$CICADA_HOOK_MOUNTPOINTS\" \"$CICADA_HOOK_TRIGGER\" >> {}\n",
      later_hooks.display()
    ),
  )
  .unwrap();
  std::fs::set_permissions(
    &later_hook_sh,
    std::fs::Permissions::from_mode(0o755),
  )
  .unwrap();
  let later = Periphery::start(PeripheryOptions {
    name: "creds-device-later".to_string(),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\nhook_debounce_ms = 500\n\
       filesystems = [\"tls|kind=tmpfs|remote=creds|mount={}\"]\n\
       hooks = [\"tls|exec={}\"]\n",
      PathBuf::from(SHM_PATHS).join("creds").display(),
      later_hook_sh.display(),
    ),
    env: Vec::new(),
  })
  .unwrap();
  let refused = wait::until(30 * SECS, SECS / 10, || later.refused());
  checks.check(
    "the mount of the folder is told again on the next start",
    refused.is_some() && !later.ready(),
    || format!("{refused:?}\n{}", tail(later.log())),
  );
  // Past the hooks' debounce, several times over.
  std::thread::sleep(3 * SECS);
  checks.check(
    "a mount refused from its start runs no change hook: nothing was emptied",
    lines(&later_hooks).is_empty(),
    || format!("{:?}\n{}", lines(&later_hooks), tail(later.log())),
  );
  // A second mount of the folder, on a directory with the file of
  // a different application. Cicada rejects this mount too, and
  // the clear for the refusal leaves the file.
  let foreign_creds = PathBuf::from(SHM_PATHS).join("foreign-creds");
  std::fs::create_dir_all(&foreign_creds).unwrap();
  let pid_file = foreign_creds.join("nginx.pid");
  std::fs::write(&pid_file, "4242\n").unwrap();
  let pid_intact = || {
    read(&pid_file) == "4242\n"
      && std::fs::read_dir(&foreign_creds)
        .is_ok_and(|dir| dir.count() == 1)
  };
  let foreign_later = Periphery::start(PeripheryOptions {
    name: "creds-device-foreign".to_string(),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\ndefault_sync_interval = \"5s\"\n\
       filesystems = [\"tls|kind=tmpfs|remote=creds|mount={}\"]\n",
      foreign_creds.display(),
    ),
    env: Vec::new(),
  })
  .unwrap();
  let foreign_rejected = wait::until(30 * SECS, SECS / 10, || {
    foreign_later.refused().filter(|why| {
      why.contains("Core refuses what the mount delivers")
    })
  });
  let foreign_kept = wait::until(10 * SECS, SECS / 10, || {
    foreign_later.log().contains("Not clearing").then_some(())
  });
  let kept_intact = pid_intact();
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "creds-readers", "enabled": true, "groups": ["certs-readers"],
              "capabilities": ["file:read", "file:list", "filesystem:list"],
              "filesystems": [format!("{fs_id}/creds/*")] }),
    )
    .unwrap();
  let granted = Instant::now();
  checks.check(
    "the mount gets ready once the folder is granted",
    later.wait_ready(60 * SECS)
      && read(&PathBuf::from(SHM_PATHS).join("creds/token"))
        == "secret\n",
    || tail(later.log()),
  );
  checks
    .note(format!("ready {:.1?} after the grant", granted.elapsed()));
  checks.check(
    "and the refused marker is gone",
    later.refused().is_none(),
    || format!("{:?}", later.refused()),
  );
  std::thread::sleep(3 * SECS);
  checks.check(
    "the sync which fills the mount is its first: no change hook",
    lines(&later_hooks).is_empty(),
    || format!("{:?}\n{}", lines(&later_hooks), tail(later.log())),
  );
  file(creds, "rotated", "next\n");
  let hooked = wait::until(30 * SECS, SECS / 10, || {
    (!lines(&later_hooks).is_empty()).then_some(())
  });
  std::thread::sleep(2 * SECS);
  checks.check(
    "the first change after that runs the hook, once",
    hooked.is_some()
      && lines(&later_hooks).len() == 1
      && read(&PathBuf::from(SHM_PATHS).join("creds/rotated"))
        == "next\n",
    || format!("{:?}\n{}", lines(&later_hooks), tail(later.log())),
  );
  later.stop();
  // The grant came for the second mount too. Its first sync
  // examines the directory, as at a start. In this state the mount
  // does not give up: the refused marker gets the new cause, and
  // the mount tries again. It syncs when the file is gone, with no
  // restart.
  let foreign_examined = wait::until(60 * SECS, SECS / 4, || {
    foreign_later
      .refused()
      .filter(|why| why.contains("that the filesystem does not have"))
  });
  let examined_intact = pid_intact();
  // No unwrap: a sync that removed the file is a failed check, and
  // not the end of the test.
  let _ = std::fs::remove_file(&pid_file);
  let foreign_synced = foreign_later.wait_ready(60 * SECS);
  checks.check(
    "the access to a folder of a filesystem comes after a refusal of Cicada, on a directory with the file of something else: the clear for the refusal leaves the file, the first sync examines the directory, the refused marker gets the cause, no file is removed, and the mount syncs with no restart when the file is gone",
    foreign_rejected.is_some()
      && foreign_kept.is_some()
      && kept_intact
      && foreign_examined.as_ref().is_some_and(|why| {
        why.contains("holds \"nginx.pid\", a file with contents")
      })
      && examined_intact
      && foreign_synced
      && foreign_later.refused().is_none()
      && read(&foreign_creds.join("token")) == "secret\n",
    || {
      format!(
        "{foreign_rejected:?}\n{foreign_examined:?}\n{kept_intact} {examined_intact} {foreign_synced}\n{}",
        tail(foreign_later.log())
      )
    },
  );
  foreign_later.stop();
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
    "default_sync_interval = \"15s\"\nenvironments = [\"app/prod|kind=file\", \"implied|kind=file\"]\n",
  );
  let dotenv = periphery.root.join("app/prod/.env");
  let implied_env = periphery.root.join("implied/.env");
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
  // The keys of a read select the entries of a secret mapping as
  // they select the stored secrets.
  let entries = |keys: &[&str]| {
    core
      .read_raw(
        "GetEnvironmentSecrets",
        json!({ "environments": ["app/prod"], "keys": keys }),
      )
      .ok()
      .and_then(|entries| {
        Some(
          entries
            .as_array()?
            .iter()
            .map(|entry| {
              (
                entry["name"]
                  .as_str()
                  .unwrap_or_default()
                  .to_string(),
                entry["value"]
                  .as_str()
                  .unwrap_or_default()
                  .to_string(),
              )
            })
            .collect::<Vec<_>>(),
        )
      })
      .unwrap_or_default()
  };
  let pair = |name: &str, value: &str| {
    vec![(name.to_string(), value.to_string())]
  };
  checks.check(
    "the keys of a read of Cicada select a mapped entry as a stored secret: a read that names the mapped entry has only that entry, and a read that names a stored secret has no mapped entry",
    entries(&["API_KEY"]) == pair("API_KEY", "bao-key")
      && entries(&["DB_PASSWORD"]) == pair("DB_PASSWORD", "pa$$word")
      && entries(&[]).len() == 3,
    || {
      format!(
        "{:?}\n{:?}\n{:?}",
        entries(&["API_KEY"]),
        entries(&["DB_PASSWORD"]),
        entries(&[])
      )
    },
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
  let d = core.device_named("resilient");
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
    core
      .device_named("resilient")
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
    core
      .device_named("resilient")
      .filter(|d| d["connected"] == false)
  });
  checks.check(
    "a disabled device is disconnected",
    refused.is_some(),
    || format!("{:?}", core.device_named("resilient")),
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
  checks.check(
    "the refused marker says why, beside the ready marker",
    periphery
      .refused()
      .is_some_and(|why| why.contains("disabled"))
      && periphery.ready(),
    || format!("{:?}", periphery.refused()),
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
  checks.check(
    "the refused marker is gone once Core takes the device",
    periphery.refused().is_none(),
    || format!("{:?}", periphery.refused()),
  );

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
  checks.check(
    "the refused marker names the mount Core refuses",
    periphery.refused().is_some_and(|why| {
      why.contains("app/prod")
        && why.contains("Core refuses what the mount delivers")
    }),
    || format!("{:?}", periphery.refused()),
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
    core
      .device_named("resilient")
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
  checks.check(
    "the refused marker is gone once the mount synced",
    periphery.refused().is_none(),
    || format!("{:?}", periphery.refused()),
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
    "default_transport = \"http\"\ndefault_sync_interval = \"5s\"\nenvironments = [\"app/prod|kind=file\"]\n",
  );
  let poller_env = poller.root.join("app/prod/.env");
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
  let p = core.device_named("poller");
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

  // ==== refused at the start: the refused marker, never the ready one ====
  // An onboarding key Core does not know, and a mount of an
  // environment the device is not granted: waiting gets neither its
  // files, and who waits for the ready marker is told so at once.
  let stranger = Periphery::start(PeripheryOptions {
    name: String::from("stranger"),
    scratch: scratch.clone(),
    address: address.clone(),
    config: String::from(
      "onboarding_key = \"O_0123456789012345678901234567_O\"\nenvironments = [\"app/prod\"]\n",
    ),
    env: Vec::new(),
  })
  .unwrap();
  let started = Instant::now();
  let refused =
    wait::until(30 * SECS, SECS / 10, || stranger.refused());
  checks.check(
    "a device Core does not take writes the refused marker",
    refused
      .as_ref()
      .is_some_and(|why| why.contains("Failed to create device")),
    || format!("{refused:?}\n{}", tail(stranger.log())),
  );
  checks.note(format!(
    "refused {:.1?} after its start",
    started.elapsed()
  ));
  checks.check(
    "and never the ready marker",
    !stranger.ready(),
    || tail(stranger.log()),
  );
  let marker = stranger.scratch.join("refused");
  stranger.stop();
  checks.check(
    "a stop removes the refused marker",
    !marker.exists(),
    String::new,
  );
  // A hook on the mount which is not granted, to see that it stays
  // silent: the refusal empties nothing.
  let ungranted_hooks = scratch.join("ungranted-hooks.log");
  let ungranted_hook_sh = scratch.join("ungranted-hook.sh");
  let _ = std::fs::remove_file(&ungranted_hooks);
  std::fs::write(
    &ungranted_hook_sh,
    format!(
      "#!/bin/sh\nprintf '%s\\n' \"$CICADA_HOOK_MOUNTPOINTS\" >> {}\n",
      ungranted_hooks.display()
    ),
  )
  .unwrap();
  std::fs::set_permissions(
    &ungranted_hook_sh,
    std::fs::Permissions::from_mode(0o755),
  )
  .unwrap();
  let ungranted = start(
    "ungranted",
    &format!(
      "environments = [\"app/prod|kind=file\", \"private|kind=file\", \"private|mount=private-dir\"]\n\
       hooks = [\"private|exec={}\"]\n",
      ungranted_hook_sh.display()
    ),
  );
  let refused =
    wait::until(30 * SECS, SECS / 10, || ungranted.refused());
  checks.check(
    "a mount Core does not grant writes the refused marker",
    refused.as_ref().is_some_and(|why| {
      why.contains("private")
        && why.contains("Core refuses what the mount delivers")
        && !why.contains("app/prod")
    }),
    || format!("{refused:?}\n{}", tail(ungranted.log())),
  );
  // The granted mount syncs beside the refused ones, a moment
  // before or after the marker is written.
  let in_place = wait::until(30 * SECS, SECS / 10, || {
    ungranted
      .mounted_files()
      .contains(&String::from("app/prod/.env"))
      .then_some(())
  });
  checks.check(
    "and withholds the ready marker, the granted mount in place",
    in_place.is_some() && !ungranted.ready(),
    || format!("{:?}", ungranted.mounted_files()),
  );
  // Past the hooks' debounce (500 ms), several times over.
  std::thread::sleep(3 * SECS);
  let ungranted_log = ungranted.log();
  checks.check(
    "its change hook does not run, for the env file or the secret directory: the refusal emptied nothing",
    lines(&ungranted_hooks).is_empty()
      && !ungranted_log.contains("Failed to clear"),
    || {
      format!(
        "{:?}\n{}",
        lines(&ungranted_hooks),
        tail(ungranted_log.clone())
      )
    },
  );
  ungranted.stop();
  // A filesystem Core does not list for the device (not granted, or
  // misspelled): the spec is resolved once, at the start.
  let unlisted = start(
    "unlisted",
    "environments = [\"app/prod\"]\nfilesystems = [\"no-such-filesystem\"]\n",
  );
  let refused =
    wait::until(30 * SECS, SECS / 10, || unlisted.refused());
  checks.check(
    "a filesystem Core does not list writes the refused marker, naming the spec",
    refused.as_ref().is_some_and(|why| {
      why.contains("No filesystem found matching no-such-filesystem")
    }),
    || format!("{refused:?}\n{}", tail(unlisted.log())),
  );
  // The spec of the environment has no `kind=`: the mount is a
  // secret directory at the path of the environment, and not an env
  // file. The secret of the environment and the secret that it
  // inherits have a file each. It syncs beside the refused
  // filesystem.
  let directory = unlisted.root.join("app/prod");
  let secret_file = |name: &str| {
    std::fs::read_to_string(directory.join(name)).unwrap_or_default()
  };
  let as_directory = wait::until(30 * SECS, SECS / 10, || {
    (secret_file("DB_PASSWORD") == "pw5"
      && secret_file("SHARED") == "parent")
      .then_some(())
  });
  checks.check(
    "a mount with no kind= is a secret directory at the path of its environment: the secret of the environment and the secret of its parent have a file each with the value, and there is no env file",
    as_directory.is_some()
      && !unlisted
        .mounted_files()
        .contains(&String::from("app/prod/.env")),
    || format!("{:?}", unlisted.mounted_files()),
  );
  unlisted.stop();
  // An environment and its child, each with no `local=`: the
  // directory of the child is in the directory of its parent.
  // Periphery rejects the mount of the child before a request to
  // Core, also with the child first in the configuration. The cause
  // names the two mounts and the correction.
  let nested =
    start("nested", "environments = [\"app/prod\", \"app\"]\n");
  let refused = wait::until(30 * SECS, SECS / 10, || {
    nested.refused().filter(|why| why.contains("nested inside"))
  });
  checks.check(
    "the default directory of a child environment is in the directory of its parent: the mount of the child is refused, and the cause has the two mounts and the correction",
    refused.as_ref().is_some_and(|why| {
      why.contains("Refusing to mount secret directory app/prod at")
        && why.contains("of secret directory app |")
        && why.contains("give this mount a local= outside that mountpoint")
    }) && !nested.ready()
      && !nested
        .mounted_files()
        .iter()
        .any(|file| file.starts_with("app/prod/")),
    || format!("{refused:?}\n{}", tail(nested.log())),
  );
  nested.stop();

  // ==== a `local=` on the directory of something else ====
  // A directory that is not in the mount root, with the file of an
  // application in it. Periphery changes no file in such a directory
  // before a sync examined it with the names of the secrets.
  let outside =
    cicada_e2e::periphery::mount_roots(&scratch).join("outside");
  let conf_d = outside.join("conf.d");
  std::fs::create_dir_all(&conf_d).unwrap();
  let site = conf_d.join("default.conf");
  std::fs::write(&site, "server {}\n").unwrap();
  let untouched = || {
    std::fs::read_to_string(&site).unwrap_or_default()
      == "server {}\n"
      && std::fs::read_dir(&conf_d).is_ok_and(|dir| dir.count() == 1)
  };
  // Cicada gives the secrets. The first sync finds the file, and
  // the file is not a secret of the mount. A second mount keeps
  // Periphery in operation: with no mount left, it stops and removes
  // its markers.
  let foreign = start(
    "foreign",
    &format!(
      "environments = [\"app/prod|local={}\", \"app/prod|kind=file\"]\n",
      conf_d.display()
    ),
  );
  let refused = wait::until(30 * SECS, SECS / 10, || {
    foreign
      .refused()
      .filter(|why| why.contains("is not a secret of the mount"))
  });
  checks.check(
    "a local= on a directory with the file of something else: the first sync refuses the mount for good, removes no file, and writes no secret",
    refused.as_ref().is_some_and(|why| {
      why.contains("Giving up on secret directory app/prod")
        && why.contains(
          "holds \"default.conf\", a file with contents that is not a secret of the mount",
        )
    }) && !foreign.ready()
      && untouched(),
    || format!("{refused:?}\n{}", tail(foreign.log())),
  );
  foreign.stop();
  checks.check(
    "and the stop of Periphery leaves the file as it was",
    untouched(),
    || format!("{:?}", std::fs::read_to_string(&site)),
  );
  // Cicada rejects the mount from its start. The clear for the
  // refusal leaves the file, and so does the clear of the stop.
  let rejected = start(
    "foreign-rejected",
    &format!(
      "environments = [\"private|local={}\"]\n",
      conf_d.display()
    ),
  );
  let refused = wait::until(30 * SECS, SECS / 10, || {
    rejected.refused().filter(|why| {
      why.contains("Core refuses what the mount delivers")
    })
  });
  let left = wait::until(10 * SECS, SECS / 10, || {
    rejected.log().contains("Not clearing").then_some(())
  });
  let while_rejected = untouched();
  let rejected_log = rejected.log();
  rejected.stop();
  checks.check(
    "a mount that Cicada rejects from its start does not clear the file of something else in its directory, at the refusal or at the stop",
    refused.is_some() && left.is_some() && while_rejected && untouched(),
    || {
      format!(
        "{refused:?} {while_rejected} {:?}\n{}",
        std::fs::read_to_string(&site),
        tail(rejected_log.clone())
      )
    },
  );
  // Cicada rejects the mount from its start and gives the access
  // afterwards. The first sync then examines the directory, as at a
  // start. In this state the mount does not give up: the refused
  // marker gets the new cause, and the mount tries again. It syncs
  // when the file is gone, with no restart.
  let late_environment = core
    .write_raw(
      "CreateEnvironment",
      json!({ "name": "late", "encryption_key": null }),
    )
    .unwrap();
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "LATE_SECRET", "environment": late_environment["id"], "data": "late", "description": "" }),
    )
    .unwrap();
  let late_dir = outside.join("late");
  std::fs::create_dir_all(&late_dir).unwrap();
  let notes = late_dir.join("notes.txt");
  std::fs::write(&notes, "keep\n").unwrap();
  let late = start(
    "foreign-late",
    &format!(
      "default_sync_interval = \"5s\"\nenvironments = [\"late|local={}\"]\n",
      late_dir.display()
    ),
  );
  let late_rejected = wait::until(30 * SECS, SECS / 10, || {
    late.refused().filter(|why| {
      why.contains("Core refuses what the mount delivers")
    })
  });
  core
    .write_raw(
      "UpdatePolicy",
      json!({ "id": policy["id"], "environments": [prod["id"], late_environment["id"]] }),
    )
    .unwrap();
  let late_examined = wait::until(60 * SECS, SECS / 4, || {
    late
      .refused()
      .filter(|why| why.contains("is not a secret of the mount"))
  });
  let late_kept = std::fs::read_to_string(&notes).unwrap_or_default()
    == "keep\n"
    && std::fs::read_dir(&late_dir).is_ok_and(|dir| dir.count() == 1);
  // No unwrap: a sync that removed the file is a failed check, and
  // not the end of the test.
  let _ = std::fs::remove_file(&notes);
  let late_synced = late.wait_ready(60 * SECS);
  checks.check(
    "the access comes after a refusal of Cicada: the first sync examines the directory, the refused marker gets the cause, no file is removed, and the mount syncs with no restart when the file is gone",
    late_rejected.is_some()
      && late_examined.as_ref().is_some_and(|why| {
        why.contains("holds \"notes.txt\", a file with contents")
      })
      && late_kept
      && late_synced
      && late.refused().is_none()
      && std::fs::read_to_string(late_dir.join("LATE_SECRET"))
        .unwrap_or_default()
        == "late",
    || {
      format!(
        "{late_rejected:?}\n{late_examined:?}\n{late_kept} {late_synced}\n{}",
        tail(late.log())
      )
    },
  );
  late.stop();
  // The files that an earlier run kept with clear=false are the
  // secrets of the mount: the next start examines them and syncs.
  let kept = outside.join("kept");
  let kept_config = format!(
    "environments = [\"app/prod|local={}|clear=false\"]\n",
    kept.display()
  );
  let first = start("kept-first", &kept_config);
  let first_ready = first.wait_ready(60 * SECS);
  first.stop();
  let kept_secret = || {
    std::fs::read_to_string(kept.join("DB_PASSWORD"))
      .unwrap_or_default()
  };
  let after_first = kept_secret();
  let second = start("kept-second", &kept_config);
  let second_ready = second.wait_ready(60 * SECS);
  checks.check(
    "the files that an earlier run kept with clear=false are the mount's own: the next start finds them with their contents, examines them, and syncs",
    first_ready
      && after_first == "pw5"
      && second_ready
      && second.refused().is_none()
      && kept_secret() == "pw5",
    || {
      format!(
        "{first_ready} {after_first:?} {second_ready} {:?}\n{}",
        second.refused(),
        tail(second.log())
      )
    },
  );
  second.stop();

  // ==== the record of ownership, beside the target ====
  // The first sync of `kept-first` wrote the record. With it, the
  // next start knows that the directory is the mount's own. A file
  // with contents that is not a secret of the mount is then the file
  // of a secret that is gone: the sync removes it.
  let record = outside.join(".kept.cicada-mount");
  let recorded = record.is_file();
  let gone = kept.join("GONE");
  // Periphery keeps the directory at 0500: the test opens it for
  // its file.
  let leave_gone = || {
    std::fs::set_permissions(
      &kept,
      std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(&gone, "old").unwrap();
  };
  leave_gone();
  let third = start("kept-third", &kept_config);
  let third_ready = third.wait_ready(60 * SECS);
  checks.check(
    "the record beside the directory tells the next start that the directory is the mount's own: the sync removes the file of a secret that is gone, and the mount gets ready",
    recorded
      && third_ready
      && third.refused().is_none()
      && !gone.exists()
      && kept_secret() == "pw5",
    || {
      format!(
        "{recorded} {third_ready} {:?} {}\n{}",
        third.refused(),
        gone.exists(),
        tail(third.log())
      )
    },
  );
  third.stop();
  // With no record, Periphery cannot tell the same file from the
  // file of a different application: the first sync stops the mount.
  leave_gone();
  std::fs::remove_file(&record).unwrap();
  let unrecorded = start(
    "kept-unrecorded",
    &format!(
      "environments = [\"app/prod|local={}|clear=false\", \"app/prod|kind=file\"]\n",
      kept.display()
    ),
  );
  let refused = wait::until(30 * SECS, SECS / 10, || {
    unrecorded
      .refused()
      .filter(|why| why.contains("is not a secret of the mount"))
  });
  checks.check(
    "with no record beside the directory, the same file stops the mount, and the file stays",
    refused.as_ref().is_some_and(|why| {
      why.contains("holds \"GONE\", a file with contents")
    }) && read(&gone) == "old"
      && !record.exists(),
    || format!("{refused:?}\n{}", tail(unrecorded.log())),
  );
  unrecorded.stop();

  // ==== an env file that is not in the mount root ====
  // A file that the operator made by hand. Cicada rejects the mount
  // from its start. No sync wrote the file and no record names it,
  // so the clear for the refusal leaves it, and so does the clear of
  // the stop.
  let hand = outside.join("app.env");
  std::fs::write(&hand, "HAND=written\n").unwrap();
  let hand_rejected = start(
    "env-file-rejected",
    &format!(
      "environments = [\"private|kind=file|local={}\"]\n",
      hand.display()
    ),
  );
  let refused = wait::until(30 * SECS, SECS / 10, || {
    hand_rejected.refused().filter(|why| {
      why.contains("Core refuses what the mount delivers")
    })
  });
  let left = wait::until(10 * SECS, SECS / 10, || {
    hand_rejected.log().contains("Not clearing").then_some(())
  });
  let while_rejected = read(&hand);
  let hand_rejected_log = hand_rejected.log();
  hand_rejected.stop();
  checks.check(
    "a mount that Cicada rejects from its start does not empty an env file outside the mount root that no sync wrote, at the refusal or at the stop",
    refused.is_some()
      && left.is_some()
      && while_rejected == "HAND=written\n"
      && read(&hand) == "HAND=written\n"
      && !outside.join(".app.env.cicada-revoked").exists(),
    || {
      format!(
        "{refused:?} {while_rejected:?} {:?}\n{}",
        read(&hand),
        tail(hand_rejected_log.clone())
      )
    },
  );

  // ==== the grant goes while Periphery is down ====
  // A secret directory and an env file, the two not in the mount
  // root, with clear=false: the stop leaves the secrets. The sync
  // wrote the env file that the spec names, and the file is the
  // mount's own from there on. Cicada then takes the grant away.
  // The next start finds the records beside the two targets, and the
  // clear for the refusal empties the files of the previous start.
  let down_config = format!(
    "environments = [\"late|local={}|clear=false\", \"late|kind=file|local={}|clear=false\"]\n",
    late_dir.display(),
    hand.display()
  );
  let down = start("late-kept", &down_config);
  let down_ready = down.wait_ready(60 * SECS);
  down.stop();
  let late_secret = late_dir.join("LATE_SECRET");
  let left_dir = read(&late_secret);
  let left_file = env_file(&hand);
  let records = outside.join(".late.cicada-mount").is_file()
    && outside.join(".app.env.cicada-mount").is_file();
  core
    .write_raw(
      "UpdatePolicy",
      json!({ "id": policy["id"], "environments": [prod["id"]] }),
    )
    .unwrap();
  let revoked_down = start("late-revoked", &down_config);
  let refused = wait::until(30 * SECS, SECS / 10, || {
    revoked_down.refused().filter(|why| {
      why.contains("Core refuses what the mount delivers")
    })
  });
  let empty = |path: &Path| {
    std::fs::metadata(path).is_ok_and(|file| file.len() == 0)
  };
  let emptied = wait::until(15 * SECS, SECS / 10, || {
    (empty(&late_secret) && empty(&hand)).then_some(())
  });
  let revoked_log = revoked_down.log();
  revoked_down.stop();
  checks.check(
    "the grant goes while Periphery is down, and the stop left the secrets (clear=false): the records beside the directory and beside the env file make them the mount's own, and the next start empties them at the refusal",
    down_ready
      && left_dir == "late"
      && left_file.get("LATE_SECRET").map(String::as_str) == Some("late")
      && !left_file.contains_key("HAND")
      && records
      && refused.is_some()
      && emptied.is_some()
      && revoked_log.matches("cleared the target").count() == 2
      && !revoked_log.contains("Not clearing"),
    || {
      format!(
        "{down_ready} {left_dir:?} {left_file:?} {records} {refused:?} {:?} {:?}\n{}",
        std::fs::metadata(&late_secret).map(|file| file.len()),
        std::fs::metadata(&hand).map(|file| file.len()),
        tail(revoked_log.clone())
      )
    },
  );

  // ==== a target on a disk ====
  // The target of an environment mount is RAM backed, the same as
  // the target of a tmpfs filesystem mount. A Periphery that is not
  // root cannot mount a tmpfs on the secret directory, and the
  // directory of the env file is not on a tmpfs: the two mounts
  // stop, and no secret goes to the disk. The third mount keeps
  // Periphery in operation.
  let on_disk = scratch.join("disk-targets");
  std::fs::create_dir_all(&on_disk).unwrap();
  if on_tmpfs(&on_disk) || unsafe { libc::getuid() } == 0 {
    checks.note(
      "skipped the target on a disk: the scratch directory is on a tmpfs, or the test runs as root",
    );
  } else {
    let disk = start(
      "on-disk",
      &format!(
        "environments = [\"app/prod|kind=file\", \"app/prod|local={}\", \"app/prod|kind=file|local={}\"]\n",
        on_disk.join("secrets").display(),
        on_disk.join("app.env").display()
      ),
    );
    let refused = wait::until(30 * SECS, SECS / 10, || {
      disk.refused().filter(|why| {
        why.contains("mounting tmpfs requires root or CAP_SYS_ADMIN")
          && why.contains(
            "a single file target must be under an existing tmpfs",
          )
      })
    });
    let healthy = wait::until(30 * SECS, SECS / 10, || {
      env_file(&disk.root.join("app/prod/.env"))
        .contains_key("DB_PASSWORD")
        .then_some(())
    });
    let on_the_disk = std::fs::read_dir(&on_disk)
      .map(|entries| {
        entries
          .flatten()
          .map(|entry| entry.file_name())
          .collect::<Vec<_>>()
      })
      .unwrap_or_default();
    checks.check(
      "an environment mount with a target on a disk stops, as a tmpfs filesystem mount does: Periphery cannot mount a tmpfs on the secret directory, the directory of the env file is not on a tmpfs, and no secret goes to the disk",
      refused.is_some()
        && healthy.is_some()
        && !disk.ready()
        && on_the_disk.iter().all(|name| name == "secrets")
        && std::fs::read_dir(on_disk.join("secrets"))
          .map_or(true, |dir| dir.count() == 0),
      || {
        format!(
          "{:?} {on_the_disk:?}\n{}",
          disk.refused(),
          tail(disk.log())
        )
      },
    );
    disk.stop();
  }

  // ==== a mount that gives up after a pass wrote a secret is cleared ====
  // The env file of a previous start has its secrets (clear=false).
  // A secret gets a new value while Periphery is down. The next
  // start has `uid=` of a different user. Periphery is not root and
  // cannot give the file to that user: the first sync writes the new
  // value into the file and then stops with an error that a new try
  // does not change. The mount gives up at once, with the cause and
  // the way out, and does not get ready. It is the only mount:
  // Periphery ends by itself, and the file is cleared at that end,
  // also of the value that the sync wrote.
  let stuck = outside.join("stuck.env");
  let stuck_first = start(
    "stuck-first",
    &format!(
      "environments = [\"app/prod|kind=file|local={}|clear=false\"]\n",
      stuck.display()
    ),
  );
  let stuck_filled = stuck_first.wait_ready(60 * SECS);
  stuck_first.stop();
  let left = env_file(&stuck).get("DB_PASSWORD").cloned();
  update_secret(&core, &db_password, "pw6");
  let own_uid = unsafe { libc::getuid() };
  if own_uid == 0 {
    checks.note(
      "skipped the env file whose uid= Periphery cannot give: the test runs as root, and root can give a file to each user",
    );
  } else {
    let mut stuck_second = start(
      "stuck-second",
      &format!(
        "environments = [\"app/prod|kind=file|local={}|uid={}\"]\n",
        stuck.display(),
        own_uid + 1
      ),
    );
    let exited = stuck_second.wait_exit(30 * SECS);
    let log = read(&stuck_second.scratch.join("periphery.log"));
    checks.check(
      "an env file whose uid= Periphery cannot give (it is not root) gives up at once: the sync writes the new secret into the file and then cannot set its owner, the log and the refused marker have the cause and the way out, the mount does not get ready, Periphery ends by itself, and the file is cleared at that end",
      stuck_filled
        && left.as_deref() == Some("pw5")
        && exited.is_some_and(|status| !status.success())
        && log.contains("Giving up on environment file app/prod")
        && log.contains("Failed to set owner / mode of \"stuck.env\"")
        && log.contains(&format!(
          "giving the files of a mount to uid {}",
          own_uid + 1
        ))
        && log.contains("run Periphery as root, or remove uid= / gid=")
        && log.contains("Wrote refused marker")
        && !log.contains("wrote ready marker")
        && log.contains("ended with no cleanup")
        && std::fs::metadata(&stuck).is_ok_and(|file| file.len() == 0),
      || {
        format!(
          "{stuck_filled} {left:?} {exited:?} {:?}\n{}",
          std::fs::metadata(&stuck).map(|file| file.len()),
          tail(log.clone())
        )
      },
    );

    // The same mount, with a second mount that keeps Periphery in
    // operation. The file has its secrets again (clear=false). The
    // clear does not wait for the end of Periphery: the mount that
    // gives up is cleared immediately. The second mount then gets a
    // new value, and the file stays empty.
    let stuck_again = start(
      "stuck-first",
      &format!(
        "environments = [\"app/prod|kind=file|local={}|clear=false\"]\n",
        stuck.display()
      ),
    );
    let refilled = stuck_again.wait_ready(60 * SECS);
    stuck_again.stop();
    let left = env_file(&stuck).get("DB_PASSWORD").cloned();
    update_secret(&core, &db_password, "pw7");
    let stuck_third = start(
      "stuck-third",
      &format!(
        "environments = [\"app/prod|kind=file|local={}|uid={}\", \"app/prod|kind=file\"]\n",
        stuck.display(),
        own_uid + 1
      ),
    );
    let beside = stuck_third.root.join("app/prod/.env");
    let has = |value: &str| {
      wait::until(60 * SECS, SECS / 10, || {
        (env_file(&beside).get("DB_PASSWORD")? == value).then_some(())
      })
      .is_some()
    };
    let empty =
      || std::fs::metadata(&stuck).is_ok_and(|file| file.len() == 0);
    let filled = has("pw7");
    let cleared = wait::until(60 * SECS, SECS / 10, || {
      (stuck_third.log().contains("ended with no cleanup") && empty())
        .then_some(())
    });
    update_secret(&core, &db_password, "pw8");
    let continues = has("pw8");
    checks.check(
      "a mount that gives up beside a mount that operates is cleared immediately: the other mount gets its secrets and their changes, the file stays empty, and Periphery does not get ready",
      refilled
        && left.as_deref() == Some("pw6")
        && filled
        && cleared.is_some()
        && continues
        && empty()
        && !stuck_third.ready(),
      || {
        format!(
          "{refilled} {left:?} {filled} {cleared:?} {continues} {:?}\n{}",
          std::fs::metadata(&stuck).map(|file| file.len()),
          tail(stuck_third.log())
        )
      },
    );
    stuck_third.stop();
  }

  // ==== auto shutdown: exits once ready, clearing on the way out ====
  let mut oneshot = start(
    "oneshot",
    "auto_shutdown = \"3s\"\nenvironments = [\"app/prod|kind=file\"]\n",
  );
  let oneshot_env = oneshot.root.join("app/prod/.env");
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
    core
      .device_named("oneshot")
      .filter(|d| d["connected"] == false)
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
    core
      .device_named("reviewer")
      .filter(|d| d["connected"] == true)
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

/// `keys=` on an env file mount and on a secret directory mount (the
/// sections Environment spec parameters and When hooks run of the
/// docs). Four mounts get the same environment, and each mount has a
/// change hook of its own:
///
/// * a mount with each secret,
/// * an env file with the secrets `DB_PASSWORD` and `SHARED`,
/// * a secret directory with the secret `DB_PASSWORD`,
/// * an env file with the secret `LATE`, which the environment does
///   not have at the start.
///
/// The test makes sure of these things:
///
/// * A mount with `keys=` has only the secrets that `keys=` names.
/// * The mount with a missing secret has no contents. Periphery is
///   not ready, and tells the cause. The mount reads the secrets one
///   time only while the environment does not change. When the
///   secret is there, the mount is filled, and no hook runs for this
///   first sync.
/// * Cicada gives only the secrets that a read names in `keys`,
///   and the fingerprint with `keys` moves only for these secrets.
/// * A change of a secret that `keys=` of a mount does not name
///   gives no read of the secrets from that mount. The mount writes
///   nothing, and its hook does not run. The hook of the mount with
///   each secret runs.
/// * A change of a secret that `keys=` names runs the hook of each
///   mount that names it, one time, and no other hook.
/// * A secret that `keys=` names is deleted. The mounts that name it
///   are cleared, their hooks run, and Periphery tells the cause.
///   After the secret is restored, the mounts are filled again, and
///   their hooks run.
#[test]
#[ignore]
fn keys_limit_the_changes_that_run_hooks() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  let core =
    Core::start(CoreOptions::new("periphery_keys", 9344)).unwrap();

  // ==== the environments, the grant and the key ====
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
  let shared = secret("SHARED", &app["id"], "parent");
  let db_password = secret("DB_PASSWORD", &prod["id"], "pw1");
  let api_key = secret("API_KEY", &prod["id"], "k1");
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "host", "enabled": true, "groups": ["host"], "filesystems": [], "roles": ["reader"],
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

  // ==== the keys of the reads of Cicada ====
  // `NOPE` has no secret: no entry, and no error. `SHARED` comes
  // from the parent environment.
  let selected = core.read_raw(
    "GetEnvironmentSecrets",
    json!({ "environments": ["app/prod"], "keys": ["SHARED", "NOPE", "DB_PASSWORD"] }),
  );
  let selected_file = core.read_raw(
    "GetEnvironmentEnvFile",
    json!({ "environments": ["app/prod"], "keys": ["API_KEY"] }),
  );
  let each = core.read_raw(
    "GetEnvironmentSecrets",
    json!({ "environments": ["app/prod"] }),
  );
  let names = |entries: Option<&Value>| {
    entries
      .and_then(|entries| entries.as_array())
      .map(|entries| {
        entries
          .iter()
          .filter_map(|entry| {
            entry["name"].as_str().map(String::from)
          })
          .collect::<Vec<_>>()
      })
      .unwrap_or_default()
  };
  checks.check(
    "Cicada gives only the secrets that a read names in keys: two entries for two names with a secret and one name with none, an env file with one secret, and each secret for a read with no keys",
    names(selected.as_ref().ok()) == ["DB_PASSWORD", "SHARED"]
      && selected_file
        .as_ref()
        .is_ok_and(|file| file["env_file"] == "API_KEY=k1\n")
      && names(each.as_ref().ok())
        == ["API_KEY", "DB_PASSWORD", "SHARED"],
    || format!("{selected:?}\n{selected_file:?}\n{each:?}"),
  );
  // The fingerprint of the environment for the secrets of `keys`,
  // or for each secret.
  let fingerprint = |keys: &[&str]| {
    core
      .read_raw(
        "GetEnvironmentsFingerprint",
        json!({ "environments": ["app/prod"], "keys": keys }),
      )
      .ok()
      .and_then(|answer| {
        answer["fingerprint"].as_str().map(String::from)
      })
      .unwrap_or_default()
  };

  // ==== one hook for each mount: a line with the label of the hook ====
  let hook_log = core.scratch.join("hooks.log");
  let hook_sh = core.scratch.join("hook.sh");
  std::fs::write(
    &hook_sh,
    format!(
      "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$1\" \"$CICADA_HOOK_MOUNTPOINTS\" \"$CICADA_HOOK_TRIGGER\" >> {}\n",
      hook_log.display()
    ),
  )
  .unwrap();
  std::fs::set_permissions(
    &hook_sh,
    std::fs::Permissions::from_mode(0o755),
  )
  .unwrap();
  // Each hook selects one mount by its path in the mount root: the
  // four mounts have the same environment.
  let hook = hook_sh.display();
  let config = format!(
    "onboarding_key = {onboarding_key:?}\ndefault_sync_interval = \"60s\"\nhook_debounce_ms = 500\n\
     environments = [\n  \"app/prod|kind=file\",\n  \"app/prod|kind=file|keys=DB_PASSWORD,SHARED|mount=picked.env\",\n  \"app/prod|keys=DB_PASSWORD|mount=picked-dir\",\n  \"app/prod|kind=file|keys=LATE|mount=late.env\",\n]\n\
     hooks = [\n  \"app/prod/.env|exec={hook} all\",\n  \"picked.env|exec={hook} env\",\n  \"picked-dir|exec={hook} dir\",\n  \"late.env|exec={hook} late\",\n]\n"
  );
  // The log level `debug` gives a line for each read of the secrets
  // of a mount.
  let periphery = Periphery::start(PeripheryOptions {
    name: DEVICE.to_string(),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config,
    env: vec![(
      String::from("CICADA_LOGGING_LEVEL"),
      String::from("debug"),
    )],
  })
  .unwrap();
  let root = periphery.root.clone();
  let full = root.join("app/prod/.env");
  let picked = root.join("picked.env");
  let picked_dir = root.join("picked-dir");
  let picked_file = picked_dir.join("DB_PASSWORD");
  let late = root.join("late.env");
  let pairs = |pairs: &[(&str, &str)]| {
    pairs
      .iter()
      .map(|(name, value)| (name.to_string(), value.to_string()))
      .collect::<BTreeMap<_, _>>()
  };
  // The files of the secret directory, without the files that
  // Periphery keeps for its own use.
  let dir_files = || {
    let mut names = std::fs::read_dir(&picked_dir)
      .map(|entries| {
        entries
          .flatten()
          .map(|entry| {
            entry.file_name().to_string_lossy().to_string()
          })
          .filter(|name| !name.starts_with('.'))
          .collect::<Vec<_>>()
      })
      .unwrap_or_default();
    names.sort();
    names
  };
  // The number of runs of each hook: of the mount with each secret,
  // of the env file with keys=, of the secret directory with keys=,
  // and of the env file with the secret that comes after the start.
  let runs = || {
    let records = lines(&hook_log);
    ["all", "env", "dir", "late"].map(|label| {
      records
        .iter()
        .filter(|record| record.starts_with(&format!("{label}|")))
        .count()
    })
  };
  let ran = |want: [usize; 4]| {
    wait::until(20 * SECS, SECS / 4, || {
      (runs() == want).then_some(())
    })
    .is_some()
  };
  // A hook that must not run has the time to run: the debounce of
  // the hooks is 500 ms.
  let settle = || std::thread::sleep(3 * SECS);
  // The number of times that the mount at `mountpoint` read the
  // secrets from Cicada.
  let reads = |mountpoint: &Path| {
    let needle = format!(
      "Reading the secrets of environments app/prod for {mountpoint:?}"
    );
    periphery
      .log()
      .lines()
      .filter(|line| line.contains(&needle))
      .count()
  };
  let written_at = |path: &Path| {
    std::fs::metadata(path)
      .and_then(|metadata| metadata.modified())
      .ok()
  };
  let state = || {
    format!(
      "hook runs (all, env, dir, late): {:?}\n{:?}\n{:?}\n{:?} {:?}\n{:?}\n{}",
      runs(),
      env_file(&full),
      env_file(&picked),
      dir_files(),
      read(&picked_file),
      env_file(&late),
      tail(periphery.log())
    )
  };

  // ==== the mounts, and the mount with a missing secret ====
  let filled = wait::until(60 * SECS, SECS / 4, || {
    (env_file(&full)
      == pairs(&[
        ("API_KEY", "k1"),
        ("DB_PASSWORD", "pw1"),
        ("SHARED", "parent"),
      ])
      && env_file(&picked)
        == pairs(&[("DB_PASSWORD", "pw1"), ("SHARED", "parent")])
      && dir_files() == ["DB_PASSWORD"]
      && read(&picked_file) == "pw1")
      .then_some(())
  });
  checks.check(
    "a mount with keys= has only the secrets that keys= names: the env file has two of the three secrets, and the secret directory has one file",
    filled.is_some(),
    state,
  );
  let told = wait::until(30 * SECS, SECS / 4, || {
    periphery
      .refused()
      .filter(|why| why.contains("have no secret \"LATE\""))
  });
  checks.check(
    "the environment does not have the secret that keys= of a mount names: the mount has no contents, Periphery is not ready, and the refused marker tells the missing secret and the keys= of the mount",
    told.as_ref().is_some_and(|why| {
      why.contains(
        "Environment file app/prod (keys=LATE): a secret that keys= names is missing",
      ) && why.lines().count() == 1
    }) && !periphery.ready()
      && read(&late).is_empty(),
    || format!("{told:?}\nready: {}\n{:?}", periphery.ready(), read(&late)),
  );
  settle();
  checks.check(
    "the first sync of the mounts runs no hook",
    !hook_log.exists(),
    || format!("{:?}", lines(&hook_log)),
  );
  // Periphery read the secrets one time to find that `LATE` is not
  // there. Cicada records each read. While the environment does not
  // change, more syncs of the mount read no secrets: two forced
  // syncs give two syncs of the mount, and no read. Only that mount
  // is in the refused state at this time.
  let waits = || {
    periphery
      .log()
      .lines()
      .filter(|line| {
        line.contains(
          "Environment file app/prod (keys=LATE): still refused, the target stays cleared",
        )
      })
      .count()
  };
  let (reads_before, waits_before) = (reads(&late), waits());
  let mut forced = Vec::new();
  for round in 1..=2 {
    forced.push(force_sync(&core));
    let synced = wait::until(30 * SECS, SECS / 4, || {
      (waits() >= waits_before + round).then_some(())
    });
    forced.push(synced.is_some());
  }
  let (reads_after, waits_after) = (reads(&late), waits());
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

  // ==== the missing secret comes ====
  let late_id = secret("LATE", &prod["id"], "l1");
  let came = wait::until(30 * SECS, SECS / 4, || {
    (env_file(&late) == pairs(&[("LATE", "l1")])).then_some(())
  });
  let ready = periphery.wait_ready(30 * SECS);
  checks.check(
    "the secret comes: the mount has it, Periphery is ready, and the refused marker is gone",
    came.is_some() && ready && periphery.refused().is_none(),
    || {
      format!(
        "{:?}\nready: {ready}, refused: {:?}",
        env_file(&late),
        periphery.refused()
      )
    },
  );
  let in_full = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&full).get("LATE")? == "l1").then_some(())
  });
  let all_ran = ran([1, 0, 0, 0]);
  settle();
  checks.check(
    "the first sync of that mount runs no hook. The new secret is a change only for the mount with each secret: its hook runs one time, and the two other mounts with keys= have the same contents",
    in_full.is_some()
      && all_ran
      && runs() == [1, 0, 0, 0]
      && env_file(&picked)
        == pairs(&[("DB_PASSWORD", "pw1"), ("SHARED", "parent")])
      && dir_files() == ["DB_PASSWORD"],
    state,
  );

  // ==== a change of a secret that keys= does not name ====
  let (env_reads, dir_reads) = (reads(&picked), reads(&picked_dir));
  let (env_written, dir_written) =
    (written_at(&picked), written_at(&picked_file));
  let of_picked = fingerprint(&["DB_PASSWORD", "SHARED"]);
  let of_each = fingerprint(&[]);
  update_secret(&core, &api_key, "k2");
  let in_full = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&full).get("API_KEY")? == "k2").then_some(())
  });
  let all_ran = ran([2, 0, 0, 0]);
  // A read of the secrets from a mount with keys= has the time to
  // come.
  settle();
  checks.check(
    "a change of a secret that keys= does not name: the fingerprint of Cicada for the keys of a mount does not move, and the fingerprint for each secret moves",
    !of_picked.is_empty()
      && of_picked != of_each
      && fingerprint(&["DB_PASSWORD", "SHARED"]) == of_picked
      && fingerprint(&[]) != of_each,
    || {
      format!(
        "{of_picked} -> {}\n{of_each} -> {}",
        fingerprint(&["DB_PASSWORD", "SHARED"]),
        fingerprint(&[])
      )
    },
  );
  checks.check(
    "the mounts with keys= read no secrets from Cicada for that change, and write nothing",
    in_full.is_some()
      && env_reads > 0
      && dir_reads > 0
      && reads(&picked) == env_reads
      && reads(&picked_dir) == dir_reads
      && env_written.is_some()
      && dir_written.is_some()
      && written_at(&picked) == env_written
      && written_at(&picked_file) == dir_written
      && env_file(&picked)
        == pairs(&[("DB_PASSWORD", "pw1"), ("SHARED", "parent")])
      && read(&picked_file) == "pw1",
    || {
      format!(
        "reads of the env file {env_reads} -> {}, of the directory {dir_reads} -> {}\nwritten {env_written:?} -> {:?}, {dir_written:?} -> {:?}\n{}",
        reads(&picked),
        reads(&picked_dir),
        written_at(&picked),
        written_at(&picked_file),
        state()
      )
    },
  );
  checks.check(
    "their hooks do not run, and the hook of the mount with each secret runs one time",
    all_ran && runs() == [2, 0, 0, 0],
    state,
  );

  // ==== a change of a secret that keys= names ====
  update_secret(&core, &db_password, "pw2");
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&picked).get("DB_PASSWORD")? == "pw2"
      && read(&picked_file) == "pw2"
      && env_file(&full).get("DB_PASSWORD")? == "pw2")
      .then_some(())
  });
  let each_ran = ran([3, 1, 1, 0]);
  settle();
  checks.check(
    "a change of a secret that keys= names: each mount that names it has the new value, and its hook runs one time. The hook of the mount that names a different secret does not run",
    landed.is_some() && each_ran && runs() == [3, 1, 1, 0],
    state,
  );
  checks.check(
    "the fingerprint of Cicada for the keys of the mount moves for that change, and each of the two mounts reads the secrets one time",
    fingerprint(&["DB_PASSWORD", "SHARED"]) != of_picked
      && reads(&picked) == env_reads + 1
      && reads(&picked_dir) == dir_reads + 1,
    || {
      format!(
        "{of_picked} -> {}\nreads of the env file {env_reads} -> {}, of the directory {dir_reads} -> {}",
        fingerprint(&["DB_PASSWORD", "SHARED"]),
        reads(&picked),
        reads(&picked_dir)
      )
    },
  );
  let records = lines(&hook_log);
  let of = |label: &str| {
    records
      .iter()
      .filter(|record| record.starts_with(&format!("{label}|")))
      .cloned()
      .collect::<Vec<_>>()
  };
  checks.check(
    "the hook of a mount with keys= gets only that mount in its environment",
    of("env") == [format!("env|{}|sync", picked.display())]
      && of("dir") == [format!("dir|{}|sync", picked_dir.display())],
    || format!("{records:?}"),
  );

  // ==== a change of a secret of the parent environment ====
  // The env file with keys= names `SHARED`, and the secret directory
  // does not.
  let clock = Instant::now();
  update_secret(&core, &shared, "parent2");
  let landed = wait::until(90 * SECS, SECS / 4, || {
    (env_file(&picked).get("SHARED")? == "parent2"
      && env_file(&full).get("SHARED")? == "parent2")
      .then(|| clock.elapsed())
  });
  let each_ran = ran([4, 2, 1, 0]);
  settle();
  checks.check(
    "a change of a secret of the parent environment that one of the mounts names: the hook of that mount and the hook of the mount with each secret run one time, and the hook of the secret directory does not run",
    landed.is_some()
      && each_ran
      && runs() == [4, 2, 1, 0]
      && read(&picked_file) == "pw2",
    state,
  );
  checks.note(format!(
    "the change of the parent environment is in the mounts after {landed:.1?}"
  ));
  update_secret(&core, &late_id, "l2");
  let landed = wait::until(15 * SECS, SECS / 4, || {
    (env_file(&late) == pairs(&[("LATE", "l2")])).then_some(())
  });
  let each_ran = ran([5, 2, 1, 1]);
  settle();
  checks.check(
    "a change of the secret that came after the start: the hook of its mount runs one time, with the hook of the mount with each secret",
    landed.is_some() && each_ran && runs() == [5, 2, 1, 1],
    state,
  );

  // ==== a secret that keys= names is deleted, and restored ====
  let deleted = core
    .write_raw("DeleteSecret", json!({ "id": db_password }))
    .map(|_| ());
  let cleared = wait::until(30 * SECS, SECS / 4, || {
    (read(&picked).is_empty() && read(&picked_file).is_empty())
      .then_some(())
  });
  let missing = "have no secret \"DB_PASSWORD\"";
  // The two mounts that name the secret. Each line of the log and
  // of the refused marker starts with the description of its mount.
  let named = [
    "Environment file app/prod (keys=DB_PASSWORD,SHARED): a secret that keys= names is missing",
    "Secret directory app/prod (keys=DB_PASSWORD): a secret that keys= names is missing",
  ];
  let told = wait::until(30 * SECS, SECS / 4, || {
    periphery.refused().filter(|why| {
      why.lines().count() == 2
        && named.iter().all(|mount| {
          why
            .lines()
            .filter(|line| {
              line.contains(mount) && line.contains(missing)
            })
            .count()
            == 1
        })
    })
  });
  let each_ran = ran([6, 3, 2, 1]);
  settle();
  let warned = named.map(|mount| {
    periphery
      .log()
      .lines()
      .filter(|line| {
        line.contains(" WARN ")
          && line.contains(mount)
          && line.contains(", cleared the target")
          && line.contains(missing)
      })
      .count()
  });
  checks.check(
    "a secret that keys= names is deleted: Periphery clears the two mounts that name it, and tells the missing secret one time for each of them, in its log and in the refused marker",
    deleted.is_ok()
      && cleared.is_some()
      && told.is_some()
      && warned == [1, 1],
    || format!("{deleted:?}\n{:?}\n{warned:?}\n{}", periphery.refused(), state()),
  );
  checks.check(
    "the clear is a change: the hook of each of the two mounts runs one time. The mount with each secret only loses the secret, and the mount that names a different secret does not change",
    each_ran
      && runs() == [6, 3, 2, 1]
      && env_file(&full)
        == pairs(&[
          ("API_KEY", "k2"),
          ("LATE", "l2"),
          ("SHARED", "parent2"),
        ])
      && env_file(&late) == pairs(&[("LATE", "l2")]),
    state,
  );
  let restored = core
    .write_raw("RestoreSecret", json!({ "id": db_password }))
    .map(|_| ());
  let refilled = wait::until(30 * SECS, SECS / 4, || {
    (env_file(&picked)
      == pairs(&[("DB_PASSWORD", "pw2"), ("SHARED", "parent2")])
      && dir_files() == ["DB_PASSWORD"]
      && read(&picked_file) == "pw2")
      .then_some(())
  });
  let lifted = wait::until(15 * SECS, SECS / 4, || {
    periphery.refused().is_none().then_some(())
  });
  let each_ran = ran([7, 4, 3, 1]);
  settle();
  checks.check(
    "the secret is restored: the two mounts have their secrets again, the refused marker is gone, and each hook runs one time",
    restored.is_ok()
      && refilled.is_some()
      && lifted.is_some()
      && each_ran
      && runs() == [7, 4, 3, 1],
    || format!("{restored:?}\n{:?}\n{}", periphery.refused(), state()),
  );
  let errors = periphery.error_lines(&[]);
  checks.check(
    "no error lines in the log of Periphery",
    errors.is_empty(),
    || errors.join("\n"),
  );
  periphery.stop();
  drop(core);
  checks.finish();
}

/// The causes that a wait cannot correct are told immediately, and
/// the ready marker is not written:
///
/// * A mount spec that Periphery cannot read. Such a spec has a
///   parameter with an incorrect name (`kyes=`), an incorrect value,
///   a parameter two times, or a parameter with no `=`. The mount
///   does not start, and a different mount of the same Periphery
///   syncs. A credential in such a spec is not in the refused marker
///   and not in the log.
/// * A hook spec that Periphery cannot read. The mounts sync, and
///   the ready marker is not written: without the hook, a change
///   does not get to the application. The same configuration with
///   the hook corrected is ready.
/// * A `default_transport` that Periphery cannot read stops the
///   start.
/// * Clocks that stay different. Periphery waits for the first
///   answer of Cicada: at boot, a host sets its clock a short time
///   after the start. The refused marker has the cause after the
///   next answer. When the clocks agree, the marker goes away and
///   the mount syncs.
#[test]
#[ignore]
fn specs_and_clocks_that_cannot_work_fail_fast() {
  skip_unless_enabled!();
  let mut checks = Checks::default();
  const PORT: u16 = 9345;
  // Cicada gets the requests of one Periphery through this link.
  let link = SlowLink::start(format!("127.0.0.1:{PORT}"));
  let mut options = CoreOptions::new("periphery_strict", PORT);
  // A tolerance of 1 s (the default is 10 s): the link holds a
  // request past it in 1.6 s, not 11.
  options.config_tail = format!(
    "\nextra_hosts = [{:?}]\nsigned_request_timestamp_tolerance_ms = 1000\n",
    link.address
  );
  let core = Core::start(options).unwrap();

  // ==== the environment, the access and the key ====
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
  core
    .write_raw(
      "CreateSecret",
      json!({ "name": "DB_PASSWORD", "environment": prod["id"], "data": "pw1" }),
    )
    .unwrap();
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "host", "enabled": true, "groups": ["host"], "filesystems": [], "roles": ["reader"],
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
  let start = |name: &str, address: &str, settings: &str| {
    Periphery::start(PeripheryOptions {
      name: name.to_string(),
      scratch: core.scratch.clone(),
      address: address.to_string(),
      config: format!(
        "onboarding_key = {onboarding_key:?}\ndefault_sync_interval = \"60s\"\n{settings}"
      ),
      env: Vec::new(),
    })
    .unwrap()
  };
  let synced = |periphery: &Periphery| {
    wait::until(30 * SECS, SECS / 4, || {
      (env_file(&periphery.root.join("good.env"))
        .get("DB_PASSWORD")?
        == "pw1")
        .then_some(())
    })
    .is_some()
  };
  let state = |periphery: &Periphery| {
    format!(
      "ready: {} | refused: {:?}\n{:?}\n{}",
      periphery.ready(),
      periphery.refused(),
      periphery.mounted_files(),
      tail(periphery.log())
    )
  };

  // ==== mount specs and hook specs that Periphery cannot read ====
  let typos = start(
    "typos",
    &core.address,
    "environments = [\"app/prod|kind=file|local=good.env\", \"app/prod|kyes=DB_PASSWORD|local=typo.env\", \"app/prod|uid=abc|local=value.env\", \"app/prod|sync=5m|interval=1m|local=twice.env\", \"app/prod|clear|local=bare.env\", \"app/prod|Authorization: Bearer tok3n|local=cred.env\"]\n\
     hooks = [\"good.env|exec=true\", \"good.env|container=web|signl=HUP\", \"good.env|exec=true|debounce=soon\", \"good.env|http=http://127.0.0.1:9/x|timeout=5s bearer=tok3n\"]\n",
  );
  let good = synced(&typos);
  let causes = [
    "does not take the spec parameter(s) 'kyes='",
    "Invalid uid=abc",
    "sync= and interval= are two names of one parameter",
    "Invalid spec parameter 'clear'",
    "Invalid spec parameter (not shown",
    "The hook does not take the spec parameter(s) 'signl='",
    "Invalid hook spec parameter debounce=soon",
    "Invalid spec parameter timeout= | its value has 'bearer=' in it",
  ];
  let told = wait::until(15 * SECS, SECS / 4, || {
    let refused = typos.refused()?;
    causes
      .iter()
      .all(|cause| refused.contains(cause))
      .then_some(refused)
  });
  checks.check(
    "the refused marker has one line for each of the five mount specs and the three hook specs that Periphery cannot read, each with its cause",
    told.as_ref().is_some_and(|refused| refused.lines().count() == 8),
    || state(&typos),
  );
  // One mount spec and one hook spec have a credential in an
  // incorrect position: a segment with no parameter name, and a value
  // with no `|` before the next parameter.
  let log = typos.log();
  let redacted = cicada_client::entities::config::REDACTED;
  checks.check(
    "a credential in a spec that Periphery cannot read is not in the refused marker, and not in the log of Periphery",
    told.as_ref().is_some_and(|refused| !refused.contains("tok3n"))
      && !log.contains("tok3n")
      && log.contains(&format!(
        "Failed to parse options from environment spec: 'app/prod|{redacted}|local=cred.env'"
      ))
      && log.contains(&format!(
        "timeout={redacted}' (4 of 4 in hooks)"
      )),
    || {
      format!(
        "{:?}\n{}",
        typos.refused(),
        log
          .lines()
          .filter(|line| line.contains("tok3n")
            || line.contains("Failed to parse"))
          .collect::<Vec<_>>()
          .join("\n")
      )
    },
  );
  // The ready marker has the time to come.
  std::thread::sleep(4 * SECS);
  let root = typos.root.clone();
  checks.check(
    "the mount of the correct spec syncs. The five other mounts did not start: Periphery wrote no file for them, and it does not write the ready marker",
    good
      && !typos.ready()
      && ["typo.env", "value.env", "twice.env", "bare.env", "cred.env"]
        .iter()
        .all(|name| !root.join(name).exists()),
    || state(&typos),
  );
  typos.stop();

  // A hook spec alone: each mount syncs, and the ready marker waits.
  let hook_typo = start(
    "hook-typo",
    &core.address,
    "environments = [\"app/prod|kind=file|local=good.env\"]\nhooks = [\"good.env|exec=true|retries=many\"]\n",
  );
  let good = synced(&hook_typo);
  let told = wait::until(15 * SECS, SECS / 4, || {
    hook_typo.refused().filter(|refused| {
      refused.contains("Failed to parse hook spec")
        && refused
          .contains("Invalid hook spec parameter retries=many")
    })
  });
  std::thread::sleep(4 * SECS);
  checks.check(
    "a hook spec that Periphery cannot read: the mount syncs, the refused marker has the cause, and Periphery does not write the ready marker",
    good && told.is_some() && !hook_typo.ready(),
    || state(&hook_typo),
  );
  hook_typo.stop();
  let corrected = start(
    "hook-corrected",
    &core.address,
    "environments = [\"app/prod|kind=file|local=good.env\"]\nhooks = [\"good.env|exec=true|retries=2\"]\n",
  );
  checks.check(
    "the same configuration with the hook spec corrected is ready, with no refused marker",
    corrected.wait_ready(30 * SECS) && corrected.refused().is_none(),
    || state(&corrected),
  );
  corrected.stop();

  // A default of the specs that Periphery cannot read stops the
  // start.
  let mut bad_default = start(
    "bad-default",
    &core.address,
    "default_transport = \"htp\"\nenvironments = [\"app/prod|kind=file|local=good.env\"]\n",
  );
  let exit = bad_default.wait_exit(20 * SECS);
  checks.check(
    "a default_transport that Periphery cannot read stops the start: the process ends with an error that names the setting, and it writes no file",
    exit.is_some_and(|status| !status.success())
      && bad_default.log().contains("Invalid default_transport \"htp\"")
      && !bad_default.ready()
      && !bad_default.root.join("good.env").exists(),
    || format!("{exit:?}\n{}", state(&bad_default)),
  );
  bad_default.stop();

  // ==== clocks that stay different ====
  // Cicada gets each request of this Periphery 1.6 s after its
  // signature: the tolerance of this Cicada is 1 s.
  link.hold(1600);
  let started = wait::Clock::start();
  let skewed = start(
    "skewed",
    &link.address,
    "environments = [\"app/prod|kind=file|local=good.env\"]\n",
  );
  // Cicada gave its first answer in this time.
  let first = wait::until(12 * SECS, SECS / 4, || {
    skewed
      .log()
      .contains("The clocks of this device and of Cicada Core differ")
      .then_some(())
  });
  checks.check(
    "the first answer of Cicada that the clocks are different: Periphery writes it to its log and waits, with no refused marker",
    first.is_some() && skewed.refused().is_none() && !skewed.ready(),
    || state(&skewed),
  );
  let told = wait::until(60 * SECS, SECS / 4, || {
    skewed.refused().filter(|refused| {
      refused.contains(
        "The clocks of this device and of Cicada Core differ",
      )
    })
  });
  checks.note(format!(
    "the refused marker had the clocks {:.1} s after the start of Periphery",
    started.elapsed().as_secs_f32()
  ));
  checks.check(
    "the clocks stay different: the refused marker has the cause after the next answer of Cicada. Periphery is not ready, and Cicada has no device for it",
    told.is_some()
      && !skewed.ready()
      && core.device_named("skewed").is_none(),
    || state(&skewed),
  );
  // The clocks agree.
  link.hold(0);
  let agreed = wait::Clock::start();
  let ready = skewed.wait_ready(330 * SECS);
  checks.note(format!(
    "Periphery was ready {:.1} s after the clocks agreed",
    agreed.elapsed().as_secs_f32()
  ));
  checks.check(
    "the clocks agree: the device onboards, the refused marker goes away, the mount syncs, and Periphery is ready",
    ready
      && skewed.refused().is_none()
      && synced(&skewed)
      && core.device_named("skewed").is_some(),
    || state(&skewed),
  );
  skewed.stop();
  drop(core);
  checks.finish();
}

/// A Periphery against an older Cicada that does not have a request
/// of a mount: Cicada answers 422 for it, and a new try gets the same
/// answer. The refused marker has the cause, and Periphery is not
/// ready. Then the Cicada of the tree replaces the older one, on the
/// same database. The mount of the same Periphery comes up at the
/// next connection, and the refused marker goes away.
///
/// The test operates only with the path of an older `ccore` in
/// `CICADA_E2E_OLDER_CCORE`: the binary of a commit before the
/// request `FindNodeMetadataWithPath` (0.28.2).
#[test]
#[ignore]
fn an_older_cicada_cannot_read_a_request() {
  skip_unless_enabled!();
  let Some(older) = std::env::var_os("CICADA_E2E_OLDER_CCORE") else {
    eprintln!(
      "SKIP an_older_cicada_cannot_read_a_request: no path of an older ccore in CICADA_E2E_OLDER_CCORE"
    );
    return;
  };
  let mut checks = Checks::default();
  let mut options = CoreOptions::new("periphery_older", 9346);
  options.binary = Some(PathBuf::from(older));
  let mut core = Core::start(options).unwrap();

  // ==== a filesystem with a folder, the access and the key ====
  let fs = core
    .write_raw(
      "CreateFilesystem",
      json!({ "name": "config", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  let node = |parent: u64, name: &str, kind: &str, data: Value| {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs["id"], "parent": parent, "name": name, "perm": null, "kind": kind,
                "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap()
  };
  let conf = node(1, "conf", "Folder", Value::Null)["inode"]
    .as_u64()
    .unwrap();
  node(conf, "app.yaml", "File", json!("a: 1\n"));
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "host", "enabled": true, "groups": ["host"], "roles": ["reader"],
              "filesystems": [fs["id"]], "environments": [] }),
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

  // ==== a mount of the folder ====
  const SHM_OLDER: &str = "/dev/shm/cicada-e2e-periphery-older";
  remove_tmpfs_dir(Path::new(SHM_OLDER));
  std::fs::create_dir_all(SHM_OLDER).unwrap();
  let mountpoint = PathBuf::from(SHM_OLDER).join("conf");
  let started = wait::Clock::start();
  let periphery = Periphery::start(PeripheryOptions {
    name: "newer-device".to_string(),
    scratch: core.scratch.clone(),
    address: core.address.clone(),
    config: format!(
      "onboarding_key = {onboarding_key:?}\nfilesystems = [\"config|kind=tmpfs|remote=conf|mount={}\"]\n",
      mountpoint.display()
    ),
    env: Vec::new(),
  })
  .unwrap();
  let told = wait::until(60 * SECS, SECS / 4, || {
    periphery.refused().filter(|refused| {
      refused
        .contains("Cicada cannot read a request of this Periphery")
    })
  });
  checks.note(format!(
    "the refused marker had the cause {:.1} s after the start of Periphery",
    started.elapsed().as_secs_f32()
  ));
  checks.check(
    "the older Cicada answers 422 for the request of the mount: the refused marker has the cause and the name of the request, and Periphery is not ready",
    told.as_ref().is_some_and(|refused| {
      refused.contains("FindNodeMetadataWithPath")
        && refused.contains("upgrade Cicada")
    }) && !periphery.ready()
      && !mountpoint.join("app.yaml").exists(),
    || {
      format!(
        "{:?}\n{}",
        periphery.refused(),
        tail(periphery.log())
      )
    },
  );
  // The mount tries again after a time that increases. The test
  // waits for a long time between two tries: the mount then comes up
  // only with the connection to the newer Cicada.
  let waits_long = wait::until(90 * SECS, SECS / 4, || {
    periphery
      .log()
      .contains("at the next connection to Core (or in 32s)")
      .then_some(())
  });
  // The time since that wait started. A try at its end comes 32 s
  // after it.
  let waiting = wait::Clock::start();
  // The waits before it are 1, 2, 4, 8 and 16 s. The link stays
  // connected in that time: a mount that does not wait gets to this
  // line in less than a second.
  let waited = started.elapsed();
  checks.note(format!(
    "the wait of 32 s started {:.1} s after the start of Periphery",
    waited.as_secs_f32()
  ));
  checks.check(
    "Periphery tries the mount again after a time that increases (1, 2, 4, 8 and 16 s before the wait of 32 s), and the cause stays in the refused marker",
    waits_long.is_some()
      && waited >= 30 * SECS
      && periphery.refused().is_some_and(|refused| {
        refused
          .contains("Cicada cannot read a request of this Periphery")
      }),
    || tail(periphery.log()),
  );
  // ==== the Cicada of the tree replaces the older one ====
  let stopped = wait::Clock::start();
  let upgraded = core.restart_with(None);
  // The newer Cicada cannot use the database of the older one if the
  // schema of the tree changed after the commit of the older binary.
  // That is no result for this test: the step is left out.
  let other_schema = upgraded.is_err()
    && core
      .log()
      .contains("was previously applied but has been modified");
  if other_schema {
    eprintln!(
      "SKIP the newer Cicada cannot use the database of the older one: the schema changed after the commit of the older binary"
    );
  } else {
    let up = wait::Clock::start();
    // The mount must be up before the end of its wait of 32 s: only
    // the connection to the newer Cicada starts a try in that time.
    let ready = periphery
      .wait_ready((28 * SECS).saturating_sub(waiting.elapsed()))
      && waiting.elapsed() < 28 * SECS;
    checks.note(format!(
      "Periphery was ready {:.1} s after the newer Cicada was up, {:.1} s after the older Cicada stopped",
      up.elapsed().as_secs_f32(),
      stopped.elapsed().as_secs_f32()
    ));
    checks.check(
      "the Cicada of the tree replaces the older one: the mount of the same Periphery comes up at the next connection, before the end of its wait of 32 s. The refused marker goes away, and Periphery is ready",
      upgraded.is_ok()
        && ready
        && periphery.refused().is_none()
        && read(&mountpoint.join("app.yaml")) == "a: 1\n",
      || {
        format!(
          "{upgraded:?}\n{:?}\n{}",
          periphery.refused(),
          tail(periphery.log())
        )
      },
    );
  }
  periphery.stop();
  remove_tmpfs_dir(Path::new(SHM_OLDER));
  drop(core);
  checks.finish();
}
