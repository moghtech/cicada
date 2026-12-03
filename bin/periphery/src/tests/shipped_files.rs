//! The compose file and the images the repository ships for
//! Periphery (`compose/`, `bin/periphery/`): deployments copy them
//! as they are, so what they must (or must no longer) carry is
//! checked here, like Core checks its example config files.

use std::path::PathBuf;

/// `path` relative to the repository root.
fn repo(path: &str) -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../..")
    .join(path)
}

// No init requirement on the shipped compose: `exec=` hooks are
// largely incompatible with containers and documented as such
// (docs/delivery/change-hooks.md steers container installs at the
// other hook types; the custom-image exception documents
// `init: true` itself, and hooks::init warns at runtime when
// Periphery is PID 1 with exec hooks configured).

/// FUSE mounts are served by the binary on the host only: the
/// images carry no FUSE userspace or `user_allow_other`, and no
/// compose file or AppArmor profile runs them in a container.
#[test]
fn images_carry_no_fuse() {
  for file in [
    "compose/fuse.periphery.compose.yaml",
    "compose/apparmor-docker-cicada",
  ] {
    assert!(
      !repo(file).exists(),
      "{file}: FUSE mounts run from the host binary, not a container"
    );
  }
  for file in [
    "bin/periphery/debian-deps.sh",
    "bin/periphery/aio.Dockerfile",
    "bin/periphery/single-arch.Dockerfile",
    "bin/periphery/multi-arch.Dockerfile",
  ] {
    let contents = std::fs::read_to_string(repo(file))
      .unwrap_or_else(|e| panic!("{file}: {e}"));
    for fuse in ["fuse3", "fuse.conf", "user_allow_other"] {
      assert!(
        !contents.contains(fuse),
        "{file} still sets up {fuse}"
      );
    }
  }
}

/// The images trust the root certificates mounted to
/// `/usr/local/share/ca-certificates` as mounted: Periphery's TLS
/// clients read the system bundle (`SSL_CERT_FILE`) and every
/// certificate file directly inside `SSL_CERT_DIR` (the logger's
/// `custom_ca` feature says what they find there), which every
/// image sets. The trust then does not hang on the entrypoint's
/// `update-ca-certificates`,
/// which can't write the system store as another user than root or
/// on a read-only root filesystem: there it is skipped, and it
/// still runs where it can, for the commands of hooks. The compose
/// file and the setup docs have the certificates mounted there.
#[test]
fn images_read_the_mounted_root_cas() {
  const CUSTOM_CAS: &str = "/usr/local/share/ca-certificates";
  const SYSTEM_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
  let read = |file: &str| {
    std::fs::read_to_string(repo(file))
      .unwrap_or_else(|e| panic!("{file}: {e}"))
  };
  for image in ["aio", "single-arch", "multi-arch"] {
    let file = format!("bin/periphery/{image}.Dockerfile");
    let dockerfile = read(&file);
    // The last stage is the image that runs.
    let (_, runtime) = dockerfile
      .rsplit_once("\nFROM ")
      .unwrap_or_else(|| panic!("{file} has no stage"));
    for env in [
      format!(r#"ENV SSL_CERT_FILE="{SYSTEM_BUNDLE}""#),
      format!(r#"ENV SSL_CERT_DIR="{CUSTOM_CAS}""#),
    ] {
      assert!(
        runtime.lines().any(|line| line.trim() == env),
        "{file} must set {env}"
      );
    }
    // The bundle and the directory come with the package. The
    // script runs with bash, under `set -euo pipefail`: a failed
    // install fails the build, never ships an image without the
    // bundle `SSL_CERT_FILE` names.
    assert!(
      runtime.contains("RUN bash ./debian-deps.sh"),
      "{file} must install the dependencies with bash"
    );
    assert!(
      runtime.contains(r#"ENTRYPOINT [ "entrypoint.sh" ]"#),
      "{file} lost its entrypoint"
    );
  }
  let deps = read("bin/periphery/debian-deps.sh");
  assert!(
    deps.contains("apt-get install -y ca-certificates"),
    "debian-deps.sh must install ca-certificates"
  );
  assert!(
    deps.starts_with("#!/bin/bash\n")
      && deps.lines().any(|line| line == "set -euo pipefail"),
    "debian-deps.sh must stop at the first failing step"
  );
  assert!(
    deps.contains(&format!("test -s {SYSTEM_BUNDLE}")),
    "debian-deps.sh must fail without the bundle"
  );
  assert!(
    read("bin/entrypoint.sh").contains(
      "if [ -w /etc/ssl/certs ]; then\n  update-ca-certificates\nfi\n"
    ),
    "entrypoint.sh must update the system store only where it can"
  );
  for file in [
    "compose/periphery.compose.yaml",
    "docsite/docs/setup/connect-devices.mdx",
  ] {
    assert!(
      read(file).contains(CUSTOM_CAS),
      "{file} must mount the certificates to {CUSTOM_CAS}"
    );
  }
}

/// The instruction of `dockerfile`'s last stage which starts with
/// `name`, its continuation lines joined.
fn instruction(dockerfile: &str, name: &str) -> String {
  let (_, runtime) =
    dockerfile.rsplit_once("\nFROM ").expect("a last stage");
  let mut lines =
    runtime.lines().skip_while(|line| !line.starts_with(name));
  let mut instruction = String::new();
  for line in &mut lines {
    match line.strip_suffix('\\') {
      Some(continued) => instruction.push_str(continued),
      None => {
        instruction.push_str(line);
        break;
      }
    }
  }
  instruction
}

/// The images' healthcheck waits for the ready marker and stops at
/// the refused marker, both on container-local paths the images
/// set: a deploy waiting on `service_healthy` fails at once on a
/// refusal, and waits out a Cicada which is not up yet (up to the
/// check's timeout). The three images carry the same check, and it
/// is run here as the images run it, with `sh`.
#[test]
fn images_wait_for_ready_and_stop_at_refused() {
  use std::process::{Command, Stdio};

  let mut checks = Vec::new();
  for image in ["aio", "single-arch", "multi-arch"] {
    let file = format!("bin/periphery/{image}.Dockerfile");
    let dockerfile = std::fs::read_to_string(repo(&file))
      .unwrap_or_else(|e| panic!("{file}: {e}"));
    for env in [
      r#"ENV CICADA_READY_MARKER="/run/cperiphery/ready""#,
      r#"ENV CICADA_REFUSED_MARKER="/run/cperiphery/refused""#,
    ] {
      assert!(
        dockerfile.lines().any(|line| line.trim() == env),
        "{file} must set {env}"
      );
    }
    checks.push(instruction(&dockerfile, "HEALTHCHECK"));
  }
  assert!(
    checks.windows(2).all(|pair| pair[0] == pair[1]),
    "the images' healthchecks differ: {checks:#?}"
  );
  let (_, check) =
    checks[0].split_once(" CMD ").expect("a shell form check");

  let dir = super::util::temp_root("shipped-healthcheck");
  let ready = dir.join("state/ready");
  let refused = dir.join("state/refused");
  std::fs::create_dir_all(dir.join("state")).unwrap();
  // The check as a container runs it, on these markers.
  let run = |vars: &[(&str, &std::path::Path)]| {
    let mut command = Command::new("sh");
    command.arg("-c").arg(check).stdin(Stdio::null());
    for (name, _) in std::env::vars() {
      if name.starts_with("CICADA_") {
        command.env_remove(name);
      }
    }
    for (name, path) in vars {
      command.env(name, path);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.spawn().unwrap()
  };
  // How the check ended, given ten seconds: one which hangs fails
  // the test rather than stall it.
  let ended = |mut check: std::process::Child| {
    let deadline =
      std::time::Instant::now() + std::time::Duration::from_secs(10);
    while check.try_wait().unwrap().is_none() {
      if std::time::Instant::now() > deadline {
        let _ = check.kill();
        panic!("the check did not end");
      }
      std::thread::sleep(std::time::Duration::from_millis(20));
    }
    check.wait_with_output().unwrap()
  };
  let markers: [(&str, &std::path::Path); 2] = [
    ("CICADA_READY_MARKER", &ready),
    ("CICADA_REFUSED_MARKER", &refused),
  ];

  // Neither marker: it waits (Docker ends it at the timeout), and
  // passes as soon as the mounts are ready.
  let mut waiting = run(&markers);
  std::thread::sleep(std::time::Duration::from_millis(700));
  assert!(waiting.try_wait().unwrap().is_none(), "it did not wait");
  std::fs::write(&ready, "").unwrap();
  assert!(ended(waiting).status.success());
  // Ready, whatever was refused since: the files are in place.
  std::fs::write(&refused, "disabled\n").unwrap();
  assert!(ended(run(&markers)).status.success());

  // Refused, and not ready: it fails at once, saying why.
  std::fs::remove_file(&ready).unwrap();
  std::fs::write(&refused, "no onboarding key\n").unwrap();
  let failed = ended(run(&markers));
  assert_eq!(failed.status.code(), Some(1));
  assert_eq!(
    String::from_utf8_lossy(&failed.stdout),
    "no onboarding key\n"
  );

  // Without the image's paths, the defaults under the mount root.
  let root: [(&str, &std::path::Path); 1] =
    [("CICADA_DEFAULT_MOUNT_ROOT", &dir)];
  std::fs::write(dir.join(".cicada-refused"), "refused\n").unwrap();
  assert_eq!(ended(run(&root)).status.code(), Some(1));
  std::fs::write(dir.join(".cicada-ready"), "").unwrap();
  assert!(ended(run(&root)).status.success());

  // The entrypoint removes both markers before anything slow (the
  // certificate store): a container which starts again after it
  // was killed must not be judged by what the run before left,
  // which Periphery itself removes only once it is up.
  let entrypoint = std::fs::read_to_string(repo("bin/entrypoint.sh"))
    .expect("bin/entrypoint.sh");
  let removes = entrypoint
    .find("rm -f \"${CICADA_READY_MARKER:-")
    .expect("entrypoint.sh must remove the ready marker");
  let slow = entrypoint
    .find("update-ca-certificates\n")
    .expect("entrypoint.sh updates the certificate store");
  assert!(
    removes < slow
      && entrypoint[removes..slow]
        .contains("${CICADA_REFUSED_MARKER:-"),
    "entrypoint.sh must remove both markers before the certificates"
  );

  std::fs::remove_dir_all(&dir).unwrap();
}

/// The lines of a stack file that are not comments: the settings
/// that are in effect.
fn active(stack: &str) -> String {
  stack
    .lines()
    .filter(|line| !line.trim_start().starts_with('#'))
    .collect::<Vec<_>>()
    .join("\n")
}

/// Makes sure that a stack file has the settings that are the same
/// in the two stack files of the repository. Each setting is
/// necessary on a swarm. The `swarm` module of the end to end suite
/// deploys the two files, with the values of a deployment in one
/// more file.
///
/// - One Periphery task for each node of the service. Each node is
///   a different device, with the name of the node in its name
///   after `device_prefix`. The onboarding key comes from a swarm
///   secret.
/// - An interval between the restarts of an unhealthy task. Swarm
///   replaces such a task. If Cicada rejects the device, each start
///   counts for the rate limiter of Cicada.
/// - A rollback of an update that makes a task unhealthy, with an
///   interval between two nodes. Without this interval, Swarm can
///   give the update to the next node before it examines the task
///   that stopped. On an engine, this occurred 1 time in 16 without
///   the interval, and 0 times in 16 with it.
/// - No `depends_on`: `docker stack deploy` rejects it when it has
///   a `condition`.
/// - No `restart:`: a swarm ignores it.
/// - No bind of `/run/cicada`: Swarm does not make a bind source,
///   and a restart of the node removes `/run/cicada`.
fn fits_a_swarm(file: &str, active: &str, device_prefix: &str) {
  let device_name = format!(
    "      CICADA_DEVICE_NAME: \"{device_prefix}-{{{{.Node.Hostname}}}}\"\n"
  );
  for (needs, why) in [
    ("      mode: global\n", "a task on each node of the service"),
    (device_name.as_str(), "a device name with the node in it"),
    (
      "      CICADA_ONBOARDING_KEY_FILE: /run/secrets/cicada_onboarding_key\n",
      "the onboarding key from the swarm secret",
    ),
    (
      "  cicada_onboarding_key:\n    external: true\n",
      "the swarm secret with the onboarding key",
    ),
    (
      "      - keys:/config/keys\n",
      "the volume with the device key",
    ),
    (
      "      restart_policy:\n        delay: 15s\n",
      "15s between the restarts of an unhealthy task",
    ),
    (
      "      update_config:\n        failure_action: rollback\n        delay: 5s\n",
      "the rollback of an update that makes a task unhealthy",
    ),
  ] {
    assert!(active.contains(needs), "{file} lost {why}");
  }
  for (rejected, why) in [
    ("depends_on", "docker stack deploy rejects its long form"),
    ("\n    restart:", "a swarm ignores it for restart_policy"),
    ("container_name", "a swarm gives the names of its tasks"),
    (
      "/run/cicada:/run/cicada",
      "a swarm does not make a bind source",
    ),
  ] {
    assert!(!active.contains(rejected), "{file}: {rejected}: {why}");
  }
}

/// The names of the mounts in a stack file: the first part of each
/// entry of `CICADA_ENVIRONMENTS` and `CICADA_FILESYSTEMS`, with
/// the line of each variable.
fn mounts_of(active: &str) -> Vec<(String, String)> {
  active
    .lines()
    .filter_map(|line| {
      let line = line.trim();
      let value = line
        .strip_prefix("CICADA_ENVIRONMENTS:")
        .or_else(|| line.strip_prefix("CICADA_FILESYSTEMS:"))?;
      let name = value.trim().trim_matches('"').split('|').next()?;
      Some((name.to_string(), line.to_string()))
    })
    .collect()
}

/// The stack file with a volume (`compose/periphery.volume.stack.yaml`)
/// has the settings for an application that reads the files of
/// Periphery on each node of its stack:
///
/// - The mounts are on a volume, and not on a bind of `/run/cicada`.
///   The volume is a tmpfs with `mode=0755`: without a mode, all
///   users can write to a tmpfs. The volume has no `name`. As a
///   result, its name contains the name of the stack, and a
///   different stack does not get it with the name `cicada`.
/// - Each mount has `clear=false`. During usual operation Swarm
///   replaces Periphery tasks, and a Periphery that stops removes
///   the contents of its files without this option. A task of the
///   application then starts with empty files, and a change during
///   this time starts no hook.
/// - The application mounts the folder of one mount with `subpath`.
/// - The onboarding key is in a swarm secret with the name of the
///   stack. The stack of the secret driver has a different secret,
///   because its key gives the access of the manager nodes.
/// - The proxy for `service=` hooks is an option in the file. The
///   proxy is only on the managers, gives only the service API,
///   and is on a network that only Periphery is on. A client of
///   the proxy can make services, and this gives the client
///   control of the swarm. The network is encrypted: the requests
///   to the proxy are HTTP without TLS between the nodes.
#[test]
fn the_volume_stack_file_fits_a_swarm() {
  let file = "compose/periphery.volume.stack.yaml";
  let stack = std::fs::read_to_string(repo(file))
    .unwrap_or_else(|e| panic!("{file}: {e}"));
  let active = active(&stack);
  fits_a_swarm(file, &active, "my-stack");
  assert!(
    active.contains("      - cicada:/run/cicada\n"),
    "{file} lost the mounts on the volume"
  );

  let mounts = mounts_of(&active);
  assert_eq!(mounts.len(), 2, "{mounts:?}");
  for (_, line) in &mounts {
    assert!(
      line.ends_with("|clear=false\""),
      "a mount of {file} must keep its files while Swarm replaces the task: {line}"
    );
  }

  // The volume: a tmpfs of each node, with the stack's name.
  let volume = active
    .split_once("\nvolumes:\n")
    .map(|(_, volumes)| volumes.trim_end())
    .expect("the stack file has its volumes");
  assert_eq!(
    volume,
    "  keys:\n  cicada:\n    driver: local\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: \"nosuid,nodev,mode=0755\""
  );

  // The application reads the folder of a mount of the file.
  let subpath = active
    .lines()
    .find_map(|line| line.trim().strip_prefix("subpath: "))
    .expect("the application mounts a folder of the volume");
  assert!(
    active.contains("        source: cicada\n")
      && mounts.iter().any(|(name, _)| name == subpath),
    "the application must mount the folder of a mount: {subpath}"
  );

  // The key of the stack: a swarm secret of its own, and not the
  // one of the secret driver's stack.
  let driver_stack =
    std::fs::read_to_string(repo("compose/periphery.stack.yaml"))
      .unwrap();
  assert!(
    active.contains(
      "  cicada_onboarding_key:\n    external: true\n    name: my-stack_onboarding_key\n"
    ) && !driver_stack.contains("my-stack_onboarding_key"),
    "{file}: the stack has a swarm secret of its own for its onboarding key"
  );

  // The proxy a `service=` hook restarts a service through is
  // there to switch on: on the managers, serving the service API.
  let proxy = stack
    .split_once("\n  # swarm-proxy:\n")
    .map(|(_, proxy)| {
      proxy
        .lines()
        .take_while(|line| line.starts_with("  # "))
        .collect::<Vec<_>>()
        .join("\n")
    })
    .expect("the stack file carries the proxy to switch on");
  for needs in [
    "image: tecnativa/docker-socket-proxy",
    "networks:\n  #     - swarm-proxy",
    "SERVICES: 1",
    "POST: 1",
    "/var/run/docker.sock:/var/run/docker.sock:ro",
    "mode: global",
    "constraints: [node.role == manager]",
  ] {
    assert!(
      proxy.contains(needs),
      "the proxy lost {needs}:\n{proxy}"
    );
  }
  assert!(
    stack.contains(
      "      # CICADA_CONTAINER_HOST: tcp://swarm-proxy:2375\n"
    ) && stack.contains("|service=my-stack_app\"\n"),
    "{file} must show the hook and the proxy it asks"
  );
  // Periphery is on the network of the proxy, the application is
  // not: it has no `networks` of its own.
  assert!(
    active.contains(
      "  cperiphery:\n    image: ghcr.io/moghtech/cicada-periphery:0\n    networks:\n      - default\n      - swarm-proxy\n"
    ) && active.contains("\nnetworks:\n  swarm-proxy:\n")
      && active.matches("    networks:\n").count() == 1,
    "{file}: only Periphery is on the network of the proxy"
  );
  // The requests to the proxy are HTTP without TLS, and the proxy
  // gives control of the swarm: the overlay encrypts them.
  assert!(
    active.contains(
      "\nnetworks:\n  swarm-proxy:\n    driver: overlay\n    driver_opts:\n      encrypted: \"true\"\n"
    ),
    "{file}: the network of the proxy is encrypted"
  );
}

/// The stack file with the secret driver
/// (`compose/periphery.stack.yaml`) has the settings that make
/// Periphery the secret driver of a swarm:
///
/// - Periphery operates on the manager nodes only, because the
///   manager that is the leader gets the values of the secrets.
/// - The plugin directory of the node is in the container: the
///   engine finds the driver through a socket in this directory.
/// - The mounts are on a tmpfs of the task, and not on a volume.
/// - Periphery has a driver name, and the socket of the manager to
///   restart a service. A task gets the value of a secret only when
///   it starts.
/// - The file has no mount and no hook, also not as an option in a
///   comment. Each secret gives its source in its labels, and a
///   mount of the configuration gives no secrets.
/// - The file contains no secret with a driver. Swarm makes such a
///   secret only if its driver operates (seen on an engine: `plugin
///   "cicada" not found`), and `docker stack deploy` makes the
///   secrets of a file before its services.
///
/// The docs page shows the stack of an application that uses the
/// driver: its secrets have the driver name of this file.
#[test]
fn the_secret_stack_file_fits_a_swarm() {
  let file = "compose/periphery.stack.yaml";
  let stack = std::fs::read_to_string(repo(file))
    .unwrap_or_else(|e| panic!("{file}: {e}"));
  let active = active(&stack);
  fits_a_swarm(file, &active, "swarm");
  for (needs, why) in [
    (
      "      placement:\n        constraints: [node.role == manager]\n",
      "Periphery on the manager nodes only",
    ),
    (
      "      - /run/docker/plugins:/run/docker/plugins\n",
      "the plugin directory of the node",
    ),
    (
      "      - type: tmpfs\n        target: /run/cicada\n",
      "the mounts on a tmpfs of the task",
    ),
    (
      "      - /var/run/docker.sock:/var/run/docker.sock:ro\n",
      "the engine of the manager for the restarts",
    ),
  ] {
    assert!(active.contains(needs), "{file} lost {why}");
  }
  assert!(
    !active.contains("cicada:/run/cicada"),
    "{file}: the mounts of a secret driver are on no volume"
  );
  assert!(
    !active.contains("driver:"),
    "{file}: a secret with a driver cannot be in the stack of its driver"
  );
  let driver = active
    .lines()
    .find_map(|line| {
      line.trim().strip_prefix("CICADA_SWARM_SECRET_DRIVER: ")
    })
    .expect("Periphery has a driver name");

  // The secrets give their sources: the file has no mount and no
  // hook, also not in a comment. A mount of the configuration gives
  // no secrets.
  let mounts = mounts_of(&active);
  assert!(mounts.is_empty(), "{mounts:?}");
  for setting in
    ["CICADA_ENVIRONMENTS", "CICADA_FILESYSTEMS", "CICADA_HOOKS"]
  {
    assert!(
      !stack.contains(setting),
      "{file}: {setting} has no function for the secrets of a driver"
    );
  }

  // The docs page shows the two files, and the stack of an
  // application whose secrets name this driver and their sources.
  let docs =
    std::fs::read_to_string(repo("docsite/docs/delivery/swarm.mdx"))
      .unwrap();
  for shown in [
    "/compose/periphery.stack.yaml",
    "/compose/periphery.volume.stack.yaml",
  ] {
    assert!(docs.contains(shown), "the docs page must show {shown}");
  }
  // The drivers of the secrets: a top-level `secrets:` of a stack
  // gives them. The `driver:` of a network (the encrypted overlay of
  // the proxy) is not one.
  let mut section = "";
  let mut drivers = Vec::new();
  for line in docs.lines() {
    if !line.starts_with(' ') && line.ends_with(':') {
      section = line;
    }
    if section == "secrets:"
      && let Some(name) = line.strip_prefix("    driver: ")
    {
      drivers.push(name);
    }
  }
  let sources = docs
    .lines()
    .filter(|line| {
      [
        crate::declared::swarm::ENVIRONMENT_LABEL,
        crate::declared::swarm::FILESYSTEM_LABEL,
      ]
      .iter()
      .any(|label| line.starts_with(&format!("      {label}: ")))
    })
    .count();
  assert!(
    !drivers.is_empty()
      && drivers.iter().all(|name| *name == driver)
      && sources == drivers.len(),
    "the secrets of the docs page must name the driver {driver} and a source each: {drivers:?}"
  );
}
