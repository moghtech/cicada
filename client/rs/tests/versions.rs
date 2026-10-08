//! The versions released together agree: the Rust client (this
//! crate), the application loader (`lib/loader`) and the TypeScript
//! client (`client/ts`, its package and its lock). A test of the
//! repository, which the published crate leaves out: it reads the
//! files around the crate.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::path::Path;

/// The file at `path`, relative to this crate's directory.
fn read(path: &str) -> String {
  let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
  std::fs::read_to_string(&path)
    .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The `version` of a Cargo.toml's `[package]`, when it is written
/// there (not inherited from the workspace).
fn package_version(manifest: &str) -> Option<String> {
  let mut in_package = false;
  for line in manifest.lines().map(str::trim) {
    if line.starts_with('[') {
      in_package = line == "[package]";
    } else if in_package
      && let Some(rest) = line.strip_prefix("version")
    {
      let value = rest.trim_start().strip_prefix('=')?.trim();
      return Some(value.trim_matches('"').to_string());
    }
  }
  None
}

#[test]
fn released_versions_agree() {
  let client = env!("CARGO_PKG_VERSION");
  let loader = package_version(&read("../../lib/loader/Cargo.toml"))
    .expect("lib/loader/Cargo.toml has no [package] version");
  assert_eq!(loader, client, "lib/loader and client/rs");
  let package: serde_json::Value =
    serde_json::from_str(&read("../ts/package.json")).unwrap();
  assert_eq!(
    package["version"], client,
    "client/ts/package.json and client/rs"
  );
  let lock: serde_json::Value =
    serde_json::from_str(&read("../ts/package-lock.json")).unwrap();
  for version in [&lock["version"], &lock["packages"][""]["version"]]
  {
    assert_eq!(
      *version, client,
      "client/ts/package-lock.json and client/rs"
    );
  }
}

#[test]
fn package_versions_are_read_from_the_package_section() {
  assert_eq!(
    package_version(
      "[package]\nname = \"x\"\nversion = \"1.2.3\"\n[dependencies]\nversion = \"9\"\n"
    )
    .as_deref(),
    Some("1.2.3")
  );
  assert_eq!(
    package_version("[dependencies]\nversion = \"9\"\n"),
    None
  );
  assert_eq!(
    package_version("[package]\nversion.workspace = true\n"),
    None
  );
}
