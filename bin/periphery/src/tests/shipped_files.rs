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
