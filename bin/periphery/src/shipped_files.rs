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
// (docs/delivery/mounts.md steers container installs at the other
// hook types; the custom-image exception documents `init: true`
// itself, and hooks::init warns at runtime when Periphery is PID 1
// with exec hooks configured).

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
