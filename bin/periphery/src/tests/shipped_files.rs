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
