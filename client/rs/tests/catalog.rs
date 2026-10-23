//! The capability catalog against the files mirroring it: the
//! JSON the Terraform provider embeds to check capability names at
//! plan time, and the docs' roles and capabilities page.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use cicada_client::entities::capability::{
  Capability, CapabilityEntity,
};
use strum::IntoEnumIterator as _;

const PATH: &str = concat!(
  env!("CARGO_MANIFEST_DIR"),
  "/../../terraform/internal/provider/capabilities.json"
);

/// The catalog file matches the code. Rewrite it with
/// `CICADA_WRITE_CATALOG=1 cargo test -p cicada_client --test
/// catalog`.
#[test]
fn catalog_json_is_current() {
  let catalog = Capability::iter()
    .map(CapabilityEntity::from)
    .collect::<Vec<_>>();
  let json = serde_json::to_string_pretty(&catalog).unwrap() + "\n";
  if std::env::var_os("CICADA_WRITE_CATALOG").is_some() {
    std::fs::write(PATH, &json).unwrap();
  }
  let stored = std::fs::read_to_string(PATH).unwrap_or_default();
  assert!(
    stored == json,
    "{PATH} is stale: rerun with CICADA_WRITE_CATALOG=1"
  );
}

const ROLES_AND_CAPABILITIES: &str = concat!(
  env!("CARGO_MANIFEST_DIR"),
  "/../../docsite/docs/access-control/roles-and-capabilities.md"
);

/// The backticked tokens of a markdown table cell.
fn backticked(cell: &str) -> Vec<&str> {
  cell.split('`').skip(1).step_by(2).collect()
}

/// The roles and capabilities docs name every capability.
#[test]
fn docs_name_every_capability() {
  let docs = std::fs::read_to_string(ROLES_AND_CAPABILITIES).unwrap();
  let missing = Capability::iter()
    .filter(|capability| !docs.contains(&format!("`{capability}`")))
    .collect::<Vec<_>>();
  assert!(
    missing.is_empty(),
    "roles-and-capabilities.md lacks {missing:?}"
  );
}

/// The roles table of the roles and capabilities docs (its
/// `## Roles` section) lists every built-in role as the code defines
/// it: its description (backticks aside), then the roles it includes
/// before the `+` and its own capabilities.
#[test]
fn docs_roles_table_matches_the_code() {
  use cicada_client::entities::role::{BUILTIN_ROLES, builtin_role};
  use std::collections::BTreeSet;

  let docs = std::fs::read_to_string(ROLES_AND_CAPABILITIES).unwrap();
  let section = docs
    .split("\n## Roles\n")
    .nth(1)
    .expect("roles-and-capabilities.md has a '## Roles' section");
  let section = section.split("\n#").next().unwrap_or_default();
  let mut documented = BTreeSet::new();
  for line in section.lines().filter(|line| line.starts_with("| `")) {
    let cells = line.split('|').map(str::trim).collect::<Vec<_>>();
    let [_, name, description, capabilities, ..] = cells[..] else {
      panic!("malformed roles row: {line}");
    };
    let name = backticked(name)[0];
    let role = builtin_role(name).unwrap_or_else(|| {
      panic!("the docs name an unknown role {name}")
    });
    assert_eq!(
      description.replace('`', ""),
      role.description,
      "{name}: description"
    );
    let (includes, own): (Vec<_>, Vec<_>) = backticked(capabilities)
      .into_iter()
      .partition(|token| builtin_role(token).is_some());
    assert_eq!(includes, role.includes, "{name}: includes");
    let own = own
      .into_iter()
      .map(|token| {
        token.parse::<Capability>().unwrap_or_else(|_| {
          panic!("{name}: unknown capability {token}")
        })
      })
      .collect::<BTreeSet<_>>();
    assert_eq!(
      own,
      role.capabilities.iter().copied().collect::<BTreeSet<_>>(),
      "{name}: capabilities"
    );
    assert!(documented.insert(name), "{name} twice");
  }
  let undocumented = BUILTIN_ROLES
    .iter()
    .map(|role| role.name)
    .filter(|name| !documented.contains(name))
    .collect::<Vec<_>>();
  assert!(undocumented.is_empty(), "undocumented: {undocumented:?}");
}
