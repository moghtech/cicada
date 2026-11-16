//! The entities are the api's types: every type the entity modules
//! (`src/entities/*.rs`, the configuration apart) declare is
//! typeshared into the TypeScript client. Core's own database rows,
//! which hold what no api request returns (password hashes, TOTP
//! envelopes, encrypted data), live in Core
//! (`bin/core/src/db/records`), not in this published crate.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::path::Path;

/// The entity module types that are no api type by design.
const NOT_API_TYPES: &[&str] = &[
  // The parse error of `typeid`, and how it shows the id.
  "InvalidId",
  "Bounded",
  // The row type of the static built-in role table.
  "BuiltinRole",
];

/// The type a top level `pub struct` / `pub enum` / `pub type` line
/// declares.
fn declared_type(line: &str) -> Option<&str> {
  let rest = ["pub struct ", "pub enum ", "pub type "]
    .iter()
    .find_map(|prefix| line.strip_prefix(prefix))?;
  let end = rest
    .find(|c: char| !(c.is_alphanumeric() || c == '_'))
    .unwrap_or(rest.len());
  Some(&rest[..end])
}

#[test]
fn every_entity_type_is_an_api_type() {
  let dir =
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/entities");
  let mut not_typeshared = Vec::new();
  for entry in std::fs::read_dir(&dir).unwrap() {
    let path = entry.unwrap().path();
    if path.extension().is_none_or(|ext| ext != "rs") {
      continue;
    }
    let source = std::fs::read_to_string(&path).unwrap();
    let lines = source.lines().collect::<Vec<_>>();
    for (i, line) in lines.iter().enumerate() {
      let Some(name) = declared_type(line) else {
        continue;
      };
      // The docs and attributes right above the declaration (a
      // multi-line derive's lines included), up to the blank line
      // or the end of the item before.
      let typeshared = lines[..i]
        .iter()
        .rev()
        .take_while(|line| line.starts_with(['#', '/', ' ', ')']))
        .any(|line| line.starts_with("#[typeshare"));
      if !typeshared && !NOT_API_TYPES.contains(&name) {
        let file = path.file_name().unwrap().to_string_lossy();
        not_typeshared.push(format!("{file}: {name}"));
      }
    }
  }
  assert!(
    not_typeshared.is_empty(),
    "entity types no api request carries (Core's own rows belong in \
    bin/core/src/db/records): {not_typeshared:?}"
  );
}
