//! The compose file and the images the repository ships for
//! Periphery (`compose/`, `bin/periphery/`): deployments copy them
//! as they are, so what they must (or must no longer) carry is
//! checked here, like Core checks its example config files.

use std::path::{Path, PathBuf};

use serde_json::Value;

/// The image the shipped compose file runs Periphery from (any
/// tag), which names its service whatever it likes.
const PERIPHERY_IMAGE: &str = "ghcr.io/moghtech/cicada-periphery";

/// `path` relative to the repository root.
fn repo(path: &str) -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../..")
    .join(path)
}

/// A yaml file as json, loaded the way the binaries load config.
fn load_yaml(path: &Path) -> Value {
  let paths = [path];
  mogh_config::ConfigLoader {
    paths: &paths,
    match_wildcards: &[],
    include_file_name: ".cicadainclude",
    merge_nested: true,
    extend_array: true,
    debug_print: false,
  }
  .load()
  .unwrap_or_else(|e| panic!("{path:?} doesn't load: {e}"))
}

/// Periphery is the container's PID 1 otherwise, which reaps none
/// of the processes an `exec=` hook leaves behind: they stay
/// zombies once they exit. The service is found by its image, not
/// by a name: the compose file renames it as it sees fit.
#[test]
fn compose_runs_periphery_under_an_init() {
  let compose = load_yaml(&repo("compose/periphery.compose.yaml"));
  let services = compose["services"]
    .as_object()
    .expect("compose/periphery.compose.yaml has no services");
  let periphery = services
    .iter()
    .filter(|(_, service)| {
      service["image"]
        .as_str()
        .is_some_and(|image| image.starts_with(PERIPHERY_IMAGE))
    })
    .collect::<Vec<_>>();
  let [(name, service)] = periphery.as_slice() else {
    panic!(
      "compose/periphery.compose.yaml must run one service from the image {PERIPHERY_IMAGE}, found {:?}",
      periphery.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );
  };
  assert_eq!(
    service["init"],
    Value::Bool(true),
    "compose/periphery.compose.yaml must set `init: true` on the service {name}"
  );
}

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
