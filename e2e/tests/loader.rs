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
  hash::{Hash as _, Hasher as _},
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

/// The environment stack with one secret selected, as the canonical
/// spelling writes it (the example names a reloaded entry so).
const KEYED_PATH: &str = "cicada://.env?env=app/prod&keys=API_TOKEN";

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
  /// The example handles `SIGTERM`, and keeps running.
  term_ignored: bool,
  /// `CICADA_EXIT_GRACE_SECS`.
  exit_grace_secs: Option<u64>,
  /// `CICADA_DISABLE_HOOK_REPORTS=true`.
  disable_hook_reports: bool,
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
    if options.term_ignored {
      command.env("WATCH_TERM_IGNORE", "true");
    }
    if let Some(secs) = options.exit_grace_secs {
      command.env("CICADA_EXIT_GRACE_SECS", secs.to_string());
    }
    if options.disable_hook_reports {
      command.env("CICADA_DISABLE_HOOK_REPORTS", "true");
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
  // The hook runs the device reported, the newest first. The loader
  // reports before it signals or exits: they are there when its
  // effect is.
  let hook_runs = |name: &str| -> Vec<Value> {
    device(name)
      .and_then(|d| {
        core
          .read_raw("ListHookRuns", json!({ "device": d["id"] }))
          .ok()
      })
      .and_then(|runs| runs.as_array().cloned())
      .unwrap_or_default()
  };
  let names = |run: &Value, field: &str| -> Vec<String> {
    run[field]
      .as_array()
      .into_iter()
      .flatten()
      .filter_map(|name| name.as_str().map(String::from))
      .collect()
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
  let runs = hook_runs("loader-exit");
  checks.check(
    "the loader reported the exit for the device page's hook runs, with the changed entries",
    runs.len() == 1 && {
      let run = &runs[0];
      run["hook"] == "CICADA_EXIT_ON_CHANGE=75"
        && run["action"] == "exit 75"
        && run["trigger"] == "Sync"
        && run["error"].is_null()
        && run["output"]
          .as_str()
          .is_some_and(|output| output.contains("handles no signal"))
        && names(run, "mounts").contains(&".env?env=app/prod".into())
        && names(run, "mountpoints").contains(&".env".into())
        && names(run, "environments") == ["app/prod"]
    },
    || format!("{runs:#?}"),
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
  let runs = hook_runs("loader-graceful");
  checks.check(
    "the loader reported the SIGTERM, and nothing more for a graceful shutdown",
    runs.len() == 1
      && runs[0]["action"]
        == "send SIGTERM, exit 75 if still running in 30s"
      && runs[0]["error"].is_null(),
    || format!("{runs:#?}"),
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
      disable_hook_reports: true,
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
  let runs = hook_runs("loader-unlogged");
  checks.check(
    "CICADA_DISABLE_HOOK_REPORTS=true: the loader reports nothing",
    device("loader-unlogged").is_some() && runs.is_empty(),
    || format!("{runs:#?}"),
  );
  drop(unlogged);

  // ==== exit on change, the app stays up after SIGTERM: the backstop ====
  let mut stuck = Watch::start(
    &core,
    "loader-stuck",
    &onboarding_key,
    WatchOptions {
      exit_on_change: Some("true"),
      term_ignored: true,
      exit_grace_secs: Some(2),
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    stuck.log().contains("watching for changes").then_some(())
  });
  checks.check(
    "the stuck run loads and watches",
    loaded.is_some(),
    || tail(stuck.log()),
  );
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw4d", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let code = stuck.wait_exit(60 * SECS);
  let log = stuck.log();
  checks.check(
    "an application still running at the end of CICADA_EXIT_GRACE_SECS is exited with 75",
    code == Some(75)
      && log.contains("[signal] SIGTERM, ignored")
      && log.contains("Still running 2s after SIGTERM"),
    || format!("{code:?}\n{}", tail(log.clone())),
  );
  let runs = hook_runs("loader-stuck");
  checks.check(
    "the loader reported the SIGTERM, then the exit after the grace as an error",
    runs.len() == 2 && {
      // The newest first.
      let (exit, signal) = (&runs[0], &runs[1]);
      signal["action"] == "send SIGTERM, exit 75 if still running in 2s"
        && signal["error"].is_null()
        && exit["action"] == "exit 75"
        && exit["error"] == "still running 2s after SIGTERM"
        && exit["duration_ms"] == 2000
    },
    || format!("{runs:#?}"),
  );
  drop(stuck);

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
  let runs = hook_runs("loader-reload");
  checks.check(
    "the loader reported the SIGHUP, and the application kept running",
    !runs.is_empty()
      && runs.iter().all(|run| {
        run["hook"] == "CICADA_EXIT_ON_CHANGE=SIGHUP"
          && run["action"] == "send SIGHUP"
          && run["error"].is_null()
      }),
    || format!("{runs:#?}"),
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

  // ==== keys=: the stack has only the named secrets, and follows only them ====
  let api_token = core
    .write_raw(
      "CreateSecret",
      json!({ "name": "API_TOKEN", "environment": prod["id"], "data": "t1" }),
    )
    .unwrap()["id"]
    .as_str()
    .unwrap()
    .to_string();
  // The env file Cicada writes for the keys, as the example hashes
  // what it loads.
  let keyed_file = || {
    core
      .read_raw(
        "GetEnvironmentEnvFile",
        json!({ "environments": ["app/prod"], "keys": ["API_TOKEN"] }),
      )
      .ok()
      .and_then(|res| res["env_file"].as_str().map(hash))
  };
  let mut keyed = Watch::start(
    &core,
    "loader-keys",
    &onboarding_key,
    WatchOptions {
      args: Some(&[".env", KEYED_PATH, "--env", "app/prod"]),
      ..Default::default()
    },
  );
  let loaded = wait::until(90 * SECS, SECS / 2, || {
    let hashes = keyed.hashes();
    (hashes.contains_key(".env")
      && hashes.contains_key(KEYED_PATH)
      && keyed.log().contains("watching for changes"))
    .then_some(hashes)
  });
  checks.check(
    "keys=: the run loads the full stack and the stack of one secret",
    loaded.is_some(),
    || tail(keyed.log()),
  );
  let first = loaded.unwrap_or_default();
  let last = |hashes: &BTreeMap<String, Vec<String>>, path: &str| {
    hashes.get(path).and_then(|h| h.last()).cloned()
  };
  let expected = keyed_file();
  checks.check(
    "keys=: the loader gets only the named secret, the same env file Cicada writes for these keys",
    expected.is_some()
      && last(&first, KEYED_PATH) == expected
      && last(&first, ".env") != expected,
    || format!("{expected:?}\n{first:?}"),
  );
  let d = device("loader-keys");
  checks.check(
    "keys=: the device page shows the stack of one secret as a mount of its own",
    d.as_ref().is_some_and(|d| {
      d["mounts"].as_array().is_some_and(|mounts| {
        mounts.iter().any(|m| m["mountpoint"] == ".env")
          && mounts
            .iter()
            .any(|m| m["mountpoint"] == ".env (keys=API_TOKEN)")
      })
    }),
    || format!("{d:?}"),
  );
  // A different secret changes: the full stack reloads, the keyed
  // one does not change.
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": db_password, "data": "pw-keys", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let reloaded = wait::until(60 * SECS, SECS / 2, || {
    let hashes = keyed.hashes();
    hashes
      .get(".env")
      .is_some_and(|h| h.len() >= 2)
      .then_some(hashes)
  });
  let log = keyed.log();
  checks.check(
    "keys=: a change of a different secret gives no change of the keyed stack",
    reloaded.as_ref().is_some_and(|hashes| {
      hashes.get(KEYED_PATH).is_some_and(|h| h.len() == 1)
    }) && log.contains("[change]")
      && !log
        .lines()
        .any(|line| line.contains("[change]") && line.contains("keys=")),
    || tail(log.clone()),
  );
  // The named secret changes: the keyed stack reloads with it.
  core
    .write_raw(
      "UpdateSecretData",
      json!({ "id": api_token, "data": "t2", "checkpoint_name": null, "checkpoint_description": null }),
    )
    .unwrap();
  let reloaded = wait::until(60 * SECS, SECS / 2, || {
    let hashes = keyed.hashes();
    hashes
      .get(KEYED_PATH)
      .is_some_and(|h| h.len() >= 2)
      .then_some(hashes)
  });
  let expected = keyed_file();
  checks.check(
    "keys=: a change of the named secret changes the keyed stack, to what Cicada writes now",
    reloaded.as_ref().is_some_and(|hashes| {
      last(hashes, KEYED_PATH) == expected
        && last(hashes, KEYED_PATH) != last(&first, KEYED_PATH)
    }) && keyed.running(),
    || format!("{expected:?}\n{}", tail(keyed.log())),
  );
  drop(keyed);
  // A name that the environments do not have: the load gives an
  // error that names it.
  let mut missing = Watch::start(
    &core,
    "loader-keys-missing",
    &onboarding_key,
    WatchOptions {
      args: Some(&["cicada://.env?env=app/prod&keys=API_TOKEN,NOPE"]),
      ..Default::default()
    },
  );
  let code = missing.wait_exit(90 * SECS);
  let log = missing.log();
  checks.check(
    "keys=: a name with no secret is an error of the load, which names it",
    code.is_some_and(|code| code != 0)
      && log.contains("The environments app/prod have no secret \"NOPE\""),
    || format!("{code:?}\n{}", tail(log.clone())),
  );
  drop(missing);

  drop(core);
  checks.finish();
}

/// The hash the `watch` example prints for what it loaded.
fn hash(contents: &str) -> String {
  let mut hasher = std::hash::DefaultHasher::new();
  contents.hash(&mut hasher);
  format!("{:016x}", hasher.finish())
}
