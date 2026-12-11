//! The example config files in the repository's `config/` are the
//! reference of every config key, and Core's images load
//! `core.config.toml` as their default config. Unknown keys are
//! ignored at runtime (a key another release knows must not stop a
//! deployment), so a field renamed or removed in the structs would
//! leave a dead key in the file which every deployment copying it
//! inherits, silently doing nothing. These tests load each file the
//! way the binaries do and fail on any key its config struct
//! ignores, as mogh_config reports them (the list Core and
//! Periphery log as warnings at startup). Periphery's file is
//! checked here too: Core is the crate with both config structs and
//! the loader at hand.

use std::path::{Path, PathBuf};

use cicada_client::entities::config::{
  core::CoreConfig, periphery::PeripheryConfig,
};
use mogh_config::ConfigLoader;
use serde::de::DeserializeOwned;
use serde_json::Value;

#[test]
fn core_config_file_has_no_unknown_keys() {
  check::<CoreConfig>(
    "core.config.toml",
    ".ccoreinclude",
    Some(super::env::core_env_source),
  );
}

#[test]
fn periphery_config_file_has_no_unknown_keys() {
  check::<PeripheryConfig>(
    "periphery.config.toml",
    ".cicadainclude",
    None,
  );
}

/// A Core image's Dockerfile: its name and contents.
fn dockerfile(image: &str) -> (String, String) {
  let file = format!("{image}.Dockerfile");
  let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(&file);
  let dockerfile = std::fs::read_to_string(&path)
    .unwrap_or_else(|e| panic!("{file}: {e}"));
  (file, dockerfile)
}

/// The build stages of a Dockerfile and its last one, the image
/// that runs.
fn runtime_stage<'a>(
  file: &str,
  dockerfile: &'a str,
) -> (&'a str, &'a str) {
  dockerfile
    .rsplit_once("\nFROM ")
    .unwrap_or_else(|| panic!("{file} has no stage"))
}

/// Whether a line of `text` is exactly `wanted`, once trimmed.
fn has_line(text: &str, wanted: &str) -> bool {
  text.lines().any(|line| line.trim() == wanted)
}

/// Whether a line of `text` starts with `instruction`.
fn has_instruction(text: &str, instruction: &str) -> bool {
  text
    .lines()
    .any(|line| line.trim_start().starts_with(instruction))
}

/// Core's images run Core as a non-root user (65532, distroless's
/// `nonroot`), which owns the directories Core writes to: the first
/// encryption key goes to `/config/keys` (Core holds no key pair of
/// its own: requests are verified with the signers' public keys),
/// the git repository caches to `/repo-cache`. The healthcheck still
/// probes with `ccore --health`.
#[test]
fn core_images_run_as_non_root() {
  for image in ["aio", "single-arch", "multi-arch"] {
    let (file, dockerfile) = dockerfile(image);
    let (_, runtime) = runtime_stage(&file, &dockerfile);
    let user = runtime
      .lines()
      .filter_map(|line| line.trim().strip_prefix("USER "))
      .next_back();
    assert_eq!(user, Some("65532:65532"), "{file} must run as 65532");
    assert!(
      dockerfile.lines().any(|line| {
        line.contains("install -d -o 65532 -g 65532")
          && line.contains("/config/keys")
          && line.contains("/repo-cache")
      }),
      "{file} must create /config/keys and /repo-cache owned by 65532"
    );
    assert!(
      runtime.contains(r#"CMD [ "ccore", "--health" ]"#),
      "{file} lost its healthcheck"
    );
  }
}

/// Core's distroless images pin the Debian release of their base
/// (`cc-debian13`): the untagged image follows distroless's default
/// release, which may be older than the one the binary was built on
/// (aio builds on `rust:*-trixie`), and so its glibc.
#[test]
fn core_images_pin_their_runtime_debian() {
  for image in ["aio", "single-arch"] {
    let (file, dockerfile) = dockerfile(image);
    let bases = dockerfile
      .lines()
      .filter_map(|line| line.trim().strip_prefix("FROM "))
      .filter(|base| base.starts_with("gcr.io/distroless/"))
      .collect::<Vec<_>>();
    assert!(!bases.is_empty(), "{file} has no distroless stage");
    for base in bases {
      assert!(
        base.starts_with("gcr.io/distroless/cc-debian13"),
        "{file}: {base} is not pinned to the Debian release Core is built on"
      );
    }
  }
}

/// Core's images trust the root certificates mounted to
/// `/usr/local/share/ca-certificates` with no entrypoint running
/// `update-ca-certificates` (Core is not root, and the distroless
/// images have no shell): Core's TLS clients read the system bundle
/// (`SSL_CERT_FILE`) and every certificate file directly inside
/// `SSL_CERT_DIR` (the logger's `custom_ca` feature says what they
/// find there), which every image sets alike, to a directory it
/// has. (A missing one leaves the mounted certificates untrusted,
/// with a warning under the verifier's own log target, which the
/// logger drops.) The setup docs have the certificates mounted
/// there.
#[test]
fn core_images_read_the_mounted_root_cas() {
  const CUSTOM_CAS: &str = "/usr/local/share/ca-certificates";
  const SYSTEM_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
  for image in ["aio", "single-arch", "multi-arch"] {
    let (file, dockerfile) = dockerfile(image);
    let (stages, runtime) = runtime_stage(&file, &dockerfile);
    for env in [
      format!(r#"ENV SSL_CERT_FILE="{SYSTEM_BUNDLE}""#),
      format!(r#"ENV SSL_CERT_DIR="{CUSTOM_CAS}""#),
    ] {
      assert!(has_line(runtime, &env), "{file} must set {env}");
    }
    if runtime.starts_with("gcr.io/distroless/") {
      // The base has no such directory.
      assert!(
        has_line(
          stages,
          &format!("RUN install -d -m 0755 /dirs{CUSTOM_CAS}")
        ) && has_line(runtime, "COPY --from=dirs /dirs/ /"),
        "{file} must create {CUSTOM_CAS}"
      );
    } else {
      // The package creates it, with the bundle.
      assert!(
        runtime.contains("apt-get install -y ca-certificates"),
        "{file} must install ca-certificates"
      );
    }
    // Nothing to run before Core: it needs neither root nor a
    // shell to trust them.
    assert!(
      !has_instruction(runtime, "ENTRYPOINT"),
      "{file} runs an entrypoint"
    );
  }
  let docs = "docsite/docs/setup/advanced.mdx";
  let setup = std::fs::read_to_string(
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
      .join("../..")
      .join(docs),
  )
  .unwrap_or_else(|e| panic!("{docs}: {e}"));
  assert!(
    setup.contains(&format!(":{CUSTOM_CAS}\n")),
    "{docs} must mount the certificates to {CUSTOM_CAS}"
  );
}

/// Each manifest gives the license id of its part of the
/// repository. The workspace manifest gives `GPL-3.0-or-later`
/// (D-X1), and each Dockerfile below `bin/` has a label with the
/// same id. The SPDX id `GPL-3.0` is deprecated, and license
/// scanners read it as "only". (The image and the lock of the UI
/// are in ui/.)
///
/// Applications use three libraries: the Rust client, the
/// TypeScript client, and the loader. Their manifests give
/// `MPL-2.0`, and the lock of the TypeScript client gives it too.
/// If a library manifest inherits the license of the workspace,
/// cargo publishes the library as GPL. Each library directory has
/// a `LICENSE` file with the MPL text. A published package does
/// not contain the `LICENSE` file of the repository root.
#[test]
fn every_manifest_declares_its_license() {
  const LICENSE: &str = "GPL-3.0-or-later";
  const LIBRARY_LICENSE: &str = "MPL-2.0";
  let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
  let read = |file: &str| {
    std::fs::read_to_string(root.join(file))
      .unwrap_or_else(|e| panic!("{file}: {e}"))
  };
  assert!(
    has_line(
      &read("Cargo.toml"),
      &format!("license = \"{LICENSE}\"")
    ),
    "the workspace's license"
  );
  let mut labelled = 0;
  for dir in ["bin", "bin/core", "bin/periphery"] {
    for entry in std::fs::read_dir(root.join(dir)).unwrap() {
      let name = entry.unwrap().file_name().into_string().unwrap();
      if !name.ends_with(".Dockerfile") {
        continue;
      }
      let file = format!("{dir}/{name}");
      let labels = read(&file)
        .lines()
        .filter_map(|line| {
          line
            .trim()
            .strip_prefix("LABEL org.opencontainers.image.licenses=")
        })
        .map(String::from)
        .collect::<Vec<_>>();
      assert_eq!(labels, [format!("\"{LICENSE}\"")], "{file}");
      labelled += 1;
    }
  }
  assert_eq!(labelled, 8, "the Dockerfiles under bin/");
  for file in ["client/rs/Cargo.toml", "lib/loader/Cargo.toml"] {
    assert!(
      has_line(
        &read(file),
        &format!("license = \"{LIBRARY_LICENSE}\"")
      ),
      "{file}"
    );
  }
  for file in
    ["client/ts/package.json", "client/ts/package-lock.json"]
  {
    let manifest: Value = serde_json::from_str(&read(file)).unwrap();
    let declared = if file.ends_with("lock.json") {
      &manifest["packages"][""]["license"]
    } else {
      &manifest["license"]
    };
    assert_eq!(declared, LIBRARY_LICENSE, "{file}");
  }
  let text = read("client/rs/LICENSE");
  assert!(
    text.starts_with("Mozilla Public License Version 2.0\n"),
    "client/rs/LICENSE is not the MPL text"
  );
  for library in ["lib/loader", "client/ts"] {
    // Not `assert_eq`: an error would print the two texts.
    assert!(
      read(&format!("{library}/LICENSE")) == text,
      "{library}/LICENSE is not the text of client/rs/LICENSE"
    );
  }
}

/// The members of the workspace manifest `manifest` (its
/// `members = [...]` list, one quoted path each).
fn workspace_members(manifest: &str) -> Vec<String> {
  let (_, list) = manifest
    .split_once("members = [")
    .expect("the workspace manifest has no members list");
  let (list, _) = list
    .split_once(']')
    .expect("the members list is not closed");
  list
    .split(',')
    .map(|member| member.trim().trim_matches('"'))
    .filter(|member| !member.is_empty())
    .map(String::from)
    .collect()
}

/// The Dockerfiles under `bin/` running `cargo build`, with their
/// contents, sorted by path. Pinned, so a new one is seen by the
/// tests of what they share.
fn compiling_dockerfiles() -> Vec<(String, String)> {
  let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
  let mut compiling = Vec::new();
  for dir in ["bin", "bin/core", "bin/periphery"] {
    for entry in std::fs::read_dir(root.join(dir)).unwrap() {
      let name = entry.unwrap().file_name().into_string().unwrap();
      if !name.ends_with(".Dockerfile") {
        continue;
      }
      let file = format!("{dir}/{name}");
      let dockerfile = std::fs::read_to_string(root.join(&file))
        .unwrap_or_else(|e| panic!("{file}: {e}"));
      if dockerfile.lines().any(|line| line.contains("cargo build")) {
        compiling.push((file, dockerfile));
      }
    }
  }
  compiling.sort();
  assert_eq!(
    compiling
      .iter()
      .map(|(file, _)| file.as_str())
      .collect::<Vec<_>>(),
    [
      "bin/binaries.Dockerfile",
      "bin/chef.binaries.Dockerfile",
      "bin/core/aio.Dockerfile",
      "bin/periphery/aio.Dockerfile",
    ],
    "the Dockerfiles running cargo"
  );
  compiling
}

/// The images compiling the workspace copy each member the root
/// manifest names by its path (not by a glob such as `bin/*`, which
/// takes only the directories that are there): cargo refuses to load
/// a workspace whose named member has no manifest, so a member
/// missing from the build context stops the build at its first cargo
/// command (`e2e` once did, in every image but the chef one, which
/// copies the whole context).
#[test]
fn compiling_images_copy_every_named_member() {
  let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../../Cargo.toml");
  let members =
    workspace_members(&std::fs::read_to_string(manifest).unwrap());
  for member in ["bin/*", "client/rs", "e2e"] {
    assert!(
      members.iter().any(|listed| listed == member),
      "the members read from Cargo.toml ({members:?}) lack {member}"
    );
  }
  for (file, dockerfile) in compiling_dockerfiles() {
    // The chef image copies the whole build context.
    if has_line(&dockerfile, "COPY . .") {
      continue;
    }
    for member in
      members.iter().filter(|member| !member.contains('*'))
    {
      assert!(
        has_line(&dockerfile, &format!("COPY ./{member} ./{member}")),
        "{file} runs cargo without the workspace member {member}"
      );
    }
  }
}

/// The builds run only what they pin: the build tools are installed
/// `--locked` at fixed versions (`cargo strip` runs over the release
/// binaries, `cargo set-version` over the manifests: an unpinned
/// install compiles whatever the crates and their dependencies
/// publish that day), and every builder image is an exact Rust
/// release, one for all of them (no `latest` tag).
#[test]
fn compiling_images_pin_their_build_tools() {
  let mut rust = Vec::new();
  for (file, dockerfile) in compiling_dockerfiles() {
    let installs = dockerfile
      .lines()
      .filter_map(|line| {
        line.trim().strip_prefix("RUN cargo install ")
      })
      .collect::<Vec<_>>();
    assert_eq!(installs.len(), 1, "{file} installs its tools once");
    for install in installs {
      let mut args = install.split_whitespace();
      assert_eq!(args.next(), Some("--locked"), "{file}: {install}");
      for tool in args {
        let (name, version) = tool
          .split_once('@')
          .unwrap_or_else(|| panic!("{file}: {tool} has no version"));
        assert!(
          ["cargo-strip", "cargo-edit"].contains(&name)
            && version.split('.').count() == 3,
          "{file}: {tool}"
        );
      }
    }
    for base in dockerfile
      .lines()
      .filter_map(|line| line.trim().strip_prefix("FROM "))
      .filter(|base| {
        base.starts_with("rust:")
          || base.starts_with("lukemathwalker/cargo-chef:")
      })
    {
      assert!(!base.contains("latest"), "{file}: {base}");
      // The Rust release of the tag (`rust:1.100.1-trixie`,
      // `cargo-chef:0.1.78-rust-1.100.1-bookworm`), and the chef's
      // own release.
      let release = |tag: &str| {
        tag.split('-').next().unwrap_or_default().to_string()
      };
      let version = release(
        base
          .rsplit("rust")
          .next()
          .unwrap_or_default()
          .trim_start_matches([':', '-']),
      );
      if let Some(chef) =
        base.strip_prefix("lukemathwalker/cargo-chef:")
      {
        assert_eq!(
          release(chef).split('.').count(),
          3,
          "{file}: {base}"
        );
      }
      assert_eq!(version.split('.').count(), 3, "{file}: {base}");
      rust.push(version.to_string());
    }
  }
  rust.dedup();
  assert_eq!(rust.len(), 1, "the builders use Rust {rust:?}");
}

/// `env` is the binary's environment source, whose rules let the
/// file spell the login provider tables flat (`oidc_enabled`): the
/// file loads with it, over no variables, as the binary loads it,
/// and mogh_config names each key no field of `T` takes (D-L9: its
/// list, the one Core and Periphery log at startup).
fn check<T: DeserializeOwned>(
  file: &str,
  include_file_name: &'static str,
  env: Option<fn() -> mogh_config::EnvSource>,
) {
  let unknown = unknown_keys::<T>(
    &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
      .join("../../config")
      .join(file),
    include_file_name,
    env,
  );
  assert!(
    unknown.is_empty(),
    "{file} has keys {} doesn't know (renamed or removed fields?): {unknown:?}",
    std::any::type_name::<T>(),
  );
}

/// The paths (`oidc.client_id`, `logging.level`) of the keys of the
/// config file at `path` which no field of `T` takes, as mogh_config
/// reports them loading it like the binaries do. Every value has to
/// fit its field (a failing load panics), and a file holding no
/// settings (blank, or every line commented out) loads as an empty
/// config which would pass without checking anything: refused.
fn unknown_keys<T: DeserializeOwned>(
  path: &Path,
  include_file_name: &'static str,
  env: Option<fn() -> mogh_config::EnvSource>,
) -> Vec<String> {
  let file = path.display();
  let text = std::fs::read_to_string(path)
    .unwrap_or_else(|e| panic!("{file}: {e}"));
  assert!(
    text
      .lines()
      .map(str::trim)
      .any(|line| { !line.is_empty() && !line.starts_with('#') }),
    "{file} holds no settings to check"
  );
  let paths = [path];
  let loader = ConfigLoader {
    paths: &paths,
    match_wildcards: &[],
    include_file_name,
    merge_nested: true,
    extend_array: true,
    debug_print: false,
  };
  let loaded = match env {
    Some(env) => loader.load_with_env_reporting::<T>(
      &env().with_vars(Vec::<(String, String)>::new()),
    ),
    None => loader.load_reporting::<T>(),
  }
  .unwrap_or_else(|e| panic!("{file} doesn't load: {e}"));
  loaded
    .unknown_keys
    .into_iter()
    .map(|key| {
      assert_eq!(key.file, path, "the key's file");
      key.path
    })
    .collect()
}

/// The check finds a key no field takes: a typo of a top-level
/// field, of a nested one, and of one the file spells flat (the
/// login provider tables), each named by its path in the config.
/// The shipped files then hold none (the two tests above).
#[test]
fn a_mistyped_key_is_found() {
  let dir = std::env::temp_dir().join(format!(
    "cicada-core-unknown-keys-test-{}",
    std::process::id()
  ));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  let path = dir.join("core.config.toml");
  std::fs::write(
    &path,
    "title = \"Cicada\"\ntitel = \"typo\"\n\
     oidc_enabeld = true\n\
     [database]\nmax_conections = 4\n",
  )
  .unwrap();
  let mut unknown = unknown_keys::<CoreConfig>(
    &path,
    ".ccoreinclude",
    Some(super::env::core_env_source),
  );
  unknown.sort();
  let _ = std::fs::remove_dir_all(&dir);
  assert_eq!(
    unknown,
    ["database.max_conections", "oidc.enabeld", "titel"]
  );
}
