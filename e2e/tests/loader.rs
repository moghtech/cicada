//! The application loader (`cicada_loader`) through its `watch`
//! example (`lib/loader/examples/watch.rs`): onboarding as a device
//! with the key the application holds, loading a file and an
//! environment stack (split, and as one `cicada://` path), the
//! device page's view of it (agent, mounts), change notifications
//! when a secret or a file changes, and `CICADA_EXIT_ON_CHANGE`.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{
  collections::BTreeMap,
  path::PathBuf,
  process::{Child, Command, Stdio},
  time::Duration,
};

use cicada_e2e::{
  core::{Core, CoreOptions},
  process,
  report::Checks,
  skip_unless_enabled, wait,
};
use serde_json::{Value, json};

const SECS: Duration = Duration::from_secs(1);

/// The file as one `cicada://` path, the form a `mogh_config` path
/// list takes: the same file and environment as the split arguments.
const CICADA_PATH: &str = "cicada://app/config.yaml?env=app/prod";

/// How a run is configured, beyond the shared environment.
#[derive(Default, Clone, Copy)]
struct WatchOptions {
  /// `CICADA_EXIT_ON_CHANGE`.
  exit_on_change: Option<&'static str>,
  /// The example handles `SIGTERM`, exiting with this code.
  term_exit_code: Option<i32>,
  /// The `SIGTERM` handler exits the process itself, rather than
  /// the example's loop a moment later.
  term_exit_at_once: bool,
  /// The example installs no logger.
  no_logger: bool,
  /// The example handles `SIGHUP` by loading every path again.
  reload_on_hup: bool,
  /// The arguments of the example in place of the default ones
  /// (the file, the environment stack and the `cicada://` path).
  args: Option<&'static [&'static str]>,
}

/// A run of the `watch` example, its output captured.
struct Watch {
  child: Child,
  log: PathBuf,
}

impl Watch {
  fn start(
    core: &Core,
    name: &str,
    onboarding_key: &str,
    options: WatchOptions,
  ) -> Watch {
    let log = core.scratch.join(format!("{name}.log"));
    let file = std::fs::File::create(&log).unwrap();
    let mut command =
      Command::new(cicada_e2e::binary("examples/watch"));
    command.env_clear();
    command.envs(
      std::env::vars().filter(|(k, _)| !k.starts_with("CICADA_")),
    );
    command
      .env("CICADA_ADDRESS", &core.address)
      .env(
        "CICADA_PRIVATE_KEY",
        format!(
          "file:{}",
          core.scratch.join(format!("{name}.key")).display()
        ),
      )
      .env("CICADA_ONBOARDING_KEY", onboarding_key)
      .env("CICADA_DEVICE_NAME", name)
      .env("CICADA_LOGGING_ANSI", "false")
      .args(options.args.unwrap_or(&[
        "app/config.yaml",
        ".env",
        CICADA_PATH,
        "--env",
        "app/prod",
      ]))
      .stdout(Stdio::from(file.try_clone().unwrap()))
      .stderr(Stdio::from(file))
      .stdin(Stdio::null());
    if let Some(value) = options.exit_on_change {
      command.env("CICADA_EXIT_ON_CHANGE", value);
    }
    if let Some(code) = options.term_exit_code {
      command.env("WATCH_TERM_EXIT_CODE", code.to_string());
    }
    if options.term_exit_at_once {
      command.env("WATCH_TERM_EXIT_AT_ONCE", "true");
    }
    if options.no_logger {
      command.env("WATCH_NO_LOGGER", "true");
    }
    if options.reload_on_hup {
      command.env("WATCH_RELOAD_ON_HUP", "true");
    }
    process::die_with_parent(&mut command);
    Watch {
      child: command.spawn().expect("the watch example starts"),
      log,
    }
  }

  fn log(&self) -> String {
    std::fs::read_to_string(&self.log).unwrap_or_default()
  }

  /// The hashes reported per path, in order.
  fn hashes(&self) -> BTreeMap<String, Vec<String>> {
    let mut hashes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in self.log().lines() {
      if let Some((path, rest)) = line.split_once(": ")
        && let Some((_, hash)) = rest.split_once("hash ")
      {
        hashes
          .entry(path.to_string())
          .or_default()
          .push(hash.trim().to_string());
      }
    }
    hashes
  }

  fn changes(&self) -> usize {
    self.log().matches("[change]").count()
  }

  fn running(&mut self) -> bool {
    matches!(self.child.try_wait(), Ok(None))
  }

  fn wait_exit(&mut self, timeout: Duration) -> Option<i32> {
    let started = std::time::Instant::now();
    loop {
      if let Ok(Some(status)) = self.child.try_wait() {
        return status.code();
      }
      if started.elapsed() > timeout {
        return None;
      }
      std::thread::sleep(Duration::from_millis(200));
    }
  }
}

impl Drop for Watch {
  fn drop(&mut self) {
    process::stop(&mut self.child, Duration::from_secs(15));
  }
}

fn tail(log: String) -> String {
  log.lines().rev().take(12).collect::<Vec<_>>().join("\n")
}

/// The first lines of `log` the logger wrote at one of `levels`
/// (`WARN`, `ERROR`): the level as a word of its own, with the
/// logger's colors around it or without.
fn lines_at<'a>(log: &'a str, levels: &[&str]) -> Vec<&'a str> {
  log
    .lines()
    .filter(|line| {
      line
        .split(|c: char| !c.is_ascii_uppercase())
        .any(|word| levels.contains(&word))
    })
    .take(3)
    .collect()
}

#[test]
#[ignore]
fn loads_and_follows_changes() {
  skip_unless_enabled!();
  cicada_e2e::ensure_loader_example_built();
  let mut checks = Checks::default();
  let core = Core::start(CoreOptions::new("loader", 9361)).unwrap();

  // ==== a filesystem with an interpolated file, an environment, the grant and the key ====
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
      json!({ "name": "app", "checkpointing": null, "interpolation": null, "encryption_key": null,
              "provider": null, "repo": null, "git_ref": null, "subpath": null, "source_environments": null }),
    )
    .unwrap();
  let config_yaml = core
    .write_raw(
      "CreateNode",
      json!({ "filesystem": fs["id"], "parent": 1, "name": "config.yaml", "perm": null, "kind": "File",
              "checkpointing": null, "interpolation": null, "data": "db: [[DB_PASSWORD]]\n", "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap()["id"]
    .as_str()
    .unwrap()
    .to_string();
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "loader", "enabled": true, "groups": ["loader"], "filesystems": [fs["id"]], "roles": ["reader"],
              "environments": [prod["id"]] }),
    )
    .unwrap();
  let onboarding_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "loader", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["loader"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  let device = |name: &str| -> Option<Value> {
    core
      .read_raw("ListDevices", json!({}))
      .ok()?
      .as_array()?
      .iter()
      .find(|device| device["name"] == name)
      .cloned()
  };

  // ==== the first load ====
  let watch = Watch::start(
    &core,
    "loader-e2e",
    &onboarding_key,
    WatchOptions::default(),
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    let hashes = watch.hashes();
    (hashes.contains_key("app/config.yaml")
      && hashes.contains_key(".env")
      && hashes.contains_key(CICADA_PATH)
      && watch.log().contains("watching for changes"))
    .then_some(hashes)
  });
  checks.check(
    "the example onboards, loads the file and the environment stack, and watches",
    loaded.is_some(),
    || tail(watch.log()),
  );
  let first = loaded.unwrap_or_default();
  checks.check(
    "a cicada:// path loads the same file as the split path and environments",
    first.get(CICADA_PATH).and_then(|h| h.first()).is_some()
      && first.get(CICADA_PATH).and_then(|h| h.first())
        == first.get("app/config.yaml").and_then(|h| h.first()),
    || format!("{first:?}"),
  );
  let d = device("loader-e2e");
  checks.check(
    "the device page shows it connected as a loader with its mounts",
    d.as_ref().is_some_and(|d| {
      d["connected"] == true
        && d["agent"]
          .as_str()
          .is_some_and(|agent| agent.contains("loader"))
        && d["mounts"]
          .as_array()
          .is_some_and(|mounts| !mounts.is_empty())
    }),
    || format!("{d:?}"),
  );

  // ==== a secret change: the stack and the interpolated file reload ====
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw2", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let reloaded = wait::until(60 * SECS, SECS / 2, || {
    let hashes = watch.hashes();
    (hashes.get(".env").is_some_and(|h| h.len() >= 2)
      && hashes.get("app/config.yaml").is_some_and(|h| h.len() >= 2))
    .then_some(hashes)
  });
  checks.check(
    "a secret change is notified, the environment stack and the interpolated file reload",
    reloaded.as_ref().is_some_and(|hashes| {
      hashes[".env"].last() != first[".env"].last() && hashes["app/config.yaml"].last() != first["app/config.yaml"].last()
    }) && watch.changes() >= 1,
    || tail(watch.log()),
  );

  // ==== a file change ====
  let changes = watch.changes();
  let before = watch.hashes();
  core
    .write_raw(
      "UpdateNodeData",
      json!({ "id": config_yaml, "data": "db: [[DB_PASSWORD]]\nlog: debug\n", "checkpoint": null,
              "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
    )
    .unwrap();
  let reloaded = wait::until(60 * SECS, SECS / 2, || {
    let hashes = watch.hashes();
    (watch.changes() > changes
      && hashes["app/config.yaml"].last()
        != before["app/config.yaml"].last())
    .then_some(())
  });
  checks.check(
    "a file change is notified and the file reloads",
    reloaded.is_some(),
    || tail(watch.log()),
  );
  let log = watch.log();
  let errors = lines_at(&log, &["ERROR"]);
  checks.check(
    "no error lines in the loader's output",
    errors.is_empty(),
    || errors.join("\n"),
  );
  drop(watch);

  // ==== exit on change: no signal handler, so an exit at once ====
  let mut exiting = Watch::start(
    &core,
    "loader-exit",
    &onboarding_key,
    WatchOptions {
      exit_on_change: Some("true"),
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    exiting.log().contains("watching for changes").then_some(())
  });
  checks.check(
    "the exit-on-change run loads and watches",
    loaded.is_some(),
    || tail(exiting.log()),
  );
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw3", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let code = exiting.wait_exit(60 * SECS);
  checks.check(
    "CICADA_EXIT_ON_CHANGE exits an application that handles no signal with 75 at once",
    code == Some(75) && exiting.log().contains("handles no signal"),
    || format!("{code:?}\n{}", tail(exiting.log())),
  );
  drop(exiting);

  // ==== exit on change, gracefully: the app handles SIGTERM ====
  let mut graceful = Watch::start(
    &core,
    "loader-graceful",
    &onboarding_key,
    WatchOptions {
      exit_on_change: Some("true"),
      term_exit_code: Some(3),
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    graceful
      .log()
      .contains("watching for changes")
      .then_some(())
  });
  checks.check(
    "the graceful run loads and watches",
    loaded.is_some(),
    || tail(graceful.log()),
  );
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw4", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let code = graceful.wait_exit(60 * SECS);
  let log = graceful.log();
  checks.check(
    "CICADA_EXIT_ON_CHANGE=true sends SIGTERM to an application that handles it, which exits on its own terms",
    code == Some(3)
      && log.contains("[signal] SIGTERM")
      && log.contains("sending SIGTERM for a graceful shutdown"),
    || format!("{code:?}\n{}", tail(log.clone())),
  );
  drop(graceful);

  // ==== exit on change, the app gone the moment SIGTERM arrives ====
  let mut gone_at_once = Watch::start(
    &core,
    "loader-at-once",
    &onboarding_key,
    WatchOptions {
      exit_on_change: Some("true"),
      term_exit_code: Some(4),
      term_exit_at_once: true,
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    gone_at_once
      .log()
      .contains("watching for changes")
      .then_some(())
  });
  checks.check(
    "the exit-at-once run loads and watches",
    loaded.is_some(),
    || tail(gone_at_once.log()),
  );
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw4b", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let code = gone_at_once.wait_exit(60 * SECS);
  let log = gone_at_once.log();
  checks.check(
    "the loader says why before it sends SIGTERM: an application which exits the moment the signal arrives leaves the line behind",
    code == Some(4)
      && log.contains("sending SIGTERM for a graceful shutdown"),
    || format!("{code:?}\n{}", tail(log.clone())),
  );
  drop(gone_at_once);

  // ==== exit on change without a logger: the reason is on stderr ====
  let mut unlogged = Watch::start(
    &core,
    "loader-unlogged",
    &onboarding_key,
    WatchOptions {
      exit_on_change: Some("true"),
      no_logger: true,
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    unlogged
      .log()
      .contains("watching for changes")
      .then_some(())
  });
  checks.check(
    "the run without a logger loads and watches",
    loaded.is_some(),
    || tail(unlogged.log()),
  );
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw4c", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let code = unlogged.wait_exit(60 * SECS);
  let log = unlogged.log();
  checks.check(
    "an application without a logger is told on stderr why the loader exits it",
    code == Some(75)
      && log.contains("WARN: cicada_loader: Loaded Cicada configuration changed")
      && log.contains("handles no signal"),
    || format!("{code:?}\n{}", tail(log.clone())),
  );
  drop(unlogged);

  // ==== a reload signal: the app reloads in place and keeps running ====
  let mut reloading = Watch::start(
    &core,
    "loader-reload",
    &onboarding_key,
    WatchOptions {
      exit_on_change: Some("SIGHUP"),
      reload_on_hup: true,
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    reloading
      .log()
      .contains("watching for changes")
      .then_some(())
  });
  checks.check(
    "the reload run loads and watches",
    loaded.is_some(),
    || tail(reloading.log()),
  );
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw5", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let reloaded = wait::until(60 * SECS, SECS / 2, || {
    let hashes = reloading.hashes();
    (reloading.log().contains("[signal] SIGHUP")
      && hashes.contains_key("reload:.env"))
    .then_some(hashes)
  });
  checks.check(
    "CICADA_EXIT_ON_CHANGE=SIGHUP sends SIGHUP to an application that handles it, which loads again from the cache and keeps running",
    reloaded.as_ref().is_some_and(|hashes| {
      hashes["reload:.env"].last() == hashes[".env"].last()
        && hashes[".env"].last() != first[".env"].last()
    }) && reloading.running()
      && reloading.log().contains("sending SIGHUP"),
    || tail(reloading.log()),
  );
  drop(reloading);

  // ==== path entries alone: files in folders are followed, not dropped ====
  // The device holds nothing of the filesystem but what is below
  // `conf` and the one file `single/only.yaml`: the folders on the
  // way are listed to it, never read.
  let node = |parent: u64, name: &str, data: Option<&str>| {
    core
      .write_raw(
        "CreateNode",
        json!({ "filesystem": fs["id"], "parent": parent, "name": name, "perm": null,
                "kind": if data.is_some() { "File" } else { "Folder" },
                "checkpointing": null, "interpolation": null, "data": data, "checkpoint": null,
                "checkpoint_name": null, "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap()
  };
  let update = |id: &Value, data: &str| {
    core
      .write_raw(
        "UpdateNodeData",
        json!({ "id": id, "data": data, "checkpoint": null, "checkpoint_name": null,
                "checkpoint_description": null, "interpolated": false, "environments": [] }),
      )
      .unwrap();
  };
  let conf = node(1, "conf", None);
  let nested = node(
    conf["inode"].as_u64().unwrap(),
    "nested.yaml",
    Some("level: info\n"),
  );
  let single = node(1, "single", None);
  let only = node(
    single["inode"].as_u64().unwrap(),
    "only.yaml",
    Some("only: 1\n"),
  );
  let fs_id = fs["id"].as_str().unwrap();
  core
    .write_raw(
      "CreatePolicy",
      json!({ "name": "loader-paths", "enabled": true, "groups": ["loader-paths"],
              "capabilities": ["file:read", "file:list", "filesystem:list"],
              "filesystems": [format!("{fs_id}/conf/*"), format!("{fs_id}/single/only.yaml")] }),
    )
    .unwrap();
  let paths_key = core
    .write_raw(
      "CreateOnboardingKey",
      json!({ "name": "loader-paths", "private_key": null, "enabled": true, "expires": 0, "device_key_max_age_secs": 0,
              "groups": ["loader-paths"], "cidr_whitelist": null }),
    )
    .unwrap()["private_key"]
    .as_str()
    .unwrap()
    .to_string();
  const NESTED: &str = "app/conf/nested.yaml";
  const ONLY: &str = "app/single/only.yaml";
  let mut scoped = Watch::start(
    &core,
    "loader-paths",
    &paths_key,
    WatchOptions {
      args: Some(&[NESTED, ONLY]),
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    let hashes = scoped.hashes();
    (hashes.contains_key(NESTED)
      && hashes.contains_key(ONLY)
      && scoped.log().contains("watching for changes"))
    .then_some(hashes)
  });
  checks.check(
    "path entries: a file below a granted folder and a file granted alone load",
    loaded.is_some(),
    || tail(scoped.log()),
  );
  let first = loaded.unwrap_or_default();
  // A change elsewhere in the filesystem refreshes its entries: the
  // two files did not move, so nothing is to change. Then each file
  // changes, and is to be the one change reported.
  update(&json!(config_yaml), "db: [[DB_PASSWORD]]\nlog: info\n");
  std::thread::sleep(3 * SECS);
  let quiet = scoped.changes();
  update(&nested["id"], "level: debug\n");
  let followed = wait::until(60 * SECS, SECS / 2, || {
    scoped
      .hashes()
      .get(NESTED)
      .is_some_and(|h| {
        h.last() != first.get(NESTED).and_then(|h| h.last())
      })
      .then_some(())
  });
  let after_nested = scoped.changes();
  update(&only["id"], "only: 2\n");
  let followed_only = wait::until(60 * SECS, SECS / 2, || {
    scoped
      .hashes()
      .get(ONLY)
      .is_some_and(|h| {
        h.last() != first.get(ONLY).and_then(|h| h.last())
      })
      .then_some(())
  });
  // Any late notification has arrived by now.
  std::thread::sleep(2 * SECS);
  let log = scoped.log();
  checks.check(
    "path entries: a change elsewhere in the filesystem changes neither file",
    quiet == 0,
    || format!("{quiet} changes\n{}", tail(log.clone())),
  );
  checks.check(
    "path entries: each file's own change is followed, as the one change reported",
    followed.is_some()
      && followed_only.is_some()
      && after_nested == 1
      && scoped.changes() == 2,
    || {
      format!(
        "{after_nested} changes after the first, {} in all\n{}",
        scoped.changes(),
        tail(log.clone())
      )
    },
  );
  let troubles = lines_at(&log, &["WARN", "ERROR"]);
  checks.check(
    "path entries: no entry is dropped from the cache, and nothing is refused",
    troubles.is_empty() && scoped.running(),
    || troubles.join("\n"),
  );
  drop(scoped);

  drop(core);
  checks.finish();
}
