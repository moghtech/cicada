//! The capability catalog against the files mirroring it: the
//! JSON the TypeScript client package ships (the UI's test fixture),
//! the copy of it the Terraform provider embeds to check capability
//! names at plan time, and the docs' roles and capabilities page.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use cicada_client::entities::capability::{
  Capability, CapabilityEntity,
};
use strum::IntoEnumIterator as _;

/// The catalog as the client package ships it: the file the UI's
/// test fixture reads.
const PATH: &str =
  concat!(env!("CARGO_MANIFEST_DIR"), "/../ts/src/capabilities.json");

/// The provider's copy of the catalog, embedded in its binary.
/// Written with [PATH] while the provider lives in this repository.
const PROVIDER_PATH: &str = concat!(
  env!("CARGO_MANIFEST_DIR"),
  "/../../terraform/internal/provider/capabilities.json"
);

/// The catalog JSON of the code.
fn catalog_json() -> String {
  let catalog = Capability::iter()
    .map(CapabilityEntity::from)
    .collect::<Vec<_>>();
  serde_json::to_string_pretty(&catalog).unwrap() + "\n"
}

/// The catalog files match the code. Rewrite them with
/// `CICADA_WRITE_CATALOG=1 cargo test -p cicada_client --test
/// catalog`.
#[test]
fn catalog_json_is_current() {
  let json = catalog_json();
  if std::env::var_os("CICADA_WRITE_CATALOG").is_some() {
    write_catalog();
  }
  for path in [PATH, PROVIDER_PATH] {
    let stored = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
      stored == json,
      "{path} is stale: rerun with CICADA_WRITE_CATALOG=1"
    );
  }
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

/// A docs cell as the catalog spells it: links as their text, no
/// backticks.
fn plain(cell: &str) -> String {
  let mut out = String::new();
  let mut rest = cell;
  while let Some(start) = rest.find('[') {
    out.push_str(&rest[..start]);
    rest = &rest[start + 1..];
    let (Some(close), Some(end)) = (rest.find("]("), rest.find(')'))
    else {
      out.push('[');
      continue;
    };
    out.push_str(&rest[..close]);
    rest = &rest[end + 1..];
  }
  out.push_str(rest);
  out.replace('`', "")
}

/// Where a cell's first `count` sentences end, the dot included,
/// outside code spans, links and parentheses.
fn sentences_end(cell: &str, count: usize) -> usize {
  let bytes = cell.as_bytes();
  let (mut code, mut depth, mut seen) = (false, 0i32, 0);
  for (i, &b) in bytes.iter().enumerate() {
    match b {
      b'`' => code = !code,
      b'[' | b'(' if !code => depth += 1,
      b']' | b')' if !code => depth -= 1,
      b'.'
        if !code && depth <= 0 && bytes.get(i + 1) == Some(&b' ') =>
      {
        seen += 1;
        if seen == count {
          return i + 1;
        }
      }
      _ => {}
    }
  }
  cell.len()
}

/// A table line's cells, trimmed, `\|` kept inside a cell.
fn cells(line: &str) -> Vec<String> {
  let mut cells = vec![String::new()];
  let mut prev = '\0';
  for c in line.chars() {
    if c == '|' && prev != '\\' {
      cells.push(String::new());
    } else {
      cells.last_mut().unwrap().push(c);
    }
    prev = c;
  }
  cells[1..cells.len() - 1]
    .iter()
    .map(|c| c.trim().to_string())
    .collect()
}

/// Pads a table's cells to its widest, as the docs tables are kept.
fn realign(block: &mut [String]) {
  let rows: Vec<Vec<String>> =
    block.iter().map(|l| cells(l)).collect();
  let columns = rows[0].len();
  if rows.iter().any(|r| r.len() != columns) {
    return;
  }
  let widths: Vec<usize> = (0..columns)
    .map(|c| {
      rows
        .iter()
        .enumerate()
        .filter(|(k, _)| *k != 1)
        .map(|(_, r)| r[c].chars().count())
        .max()
        .unwrap_or(3)
        .max(3)
    })
    .collect();
  for (k, line) in block.iter_mut().enumerate() {
    let parts: Vec<String> = (0..columns)
      .map(|c| {
        if k == 1 {
          "-".repeat(widths[c])
        } else {
          let cell = &rows[k][c];
          let pad = widths[c] - cell.chars().count();
          format!("{cell}{}", " ".repeat(pad))
        }
      })
      .collect();
    *line = format!("| {} |", parts.join(" | "));
  }
}

/// The sentences of a description.
fn sentence_count(text: &str) -> usize {
  text[..sentences_end(text, usize::MAX)]
    .matches(". ")
    .count()
    + 1
}

/// The docs rows whose cell does not open with the catalog
/// description: each as its line index, capability, scope, cell and
/// the description it should open with.
fn drifted_rows(
  lines: &[String],
) -> Vec<(usize, Capability, String, String, String)> {
  let mut drifted = Vec::new();
  for capability in Capability::iter() {
    let token = format!("| `{capability}` ");
    let Some(n) = lines.iter().position(|l| l.starts_with(&token))
    else {
      panic!("roles-and-capabilities.md has no row for {capability}");
    };
    let row = cells(&lines[n]);
    let [_, scope, description] = &row[..] else {
      panic!("malformed capability row: {}", lines[n]);
    };
    let expected = capability.description();
    let (have, want) = (plain(description), plain(&expected));
    if have == want || have.starts_with(&format!("{want} ")) {
      continue;
    }
    drifted.push((
      n,
      capability,
      scope.clone(),
      description.clone(),
      expected,
    ));
  }
  drifted
}

/// `CICADA_WRITE_CATALOG=1`: rewrites the drifted docs rows, then
/// the catalog files. A drifted cell that still opens with the
/// description the JSON held loses exactly that and gets the new
/// one, so a description growing or shrinking keeps the docs-only
/// sentences after it. A cell opening with something else loses its
/// first sentence. Once per test run, whichever test asks first.
fn write_catalog() {
  static ONCE: std::sync::Once = std::sync::Once::new();
  ONCE.call_once(|| {
    let previous: std::collections::HashMap<String, String> =
      std::fs::read_to_string(PATH)
        .ok()
        .and_then(|json| {
          serde_json::from_str::<Vec<serde_json::Value>>(&json).ok()
        })
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| {
          Some((
            entry.get("capability")?.as_str()?.to_string(),
            entry.get("description")?.as_str()?.to_string(),
          ))
        })
        .collect();
    let docs =
      std::fs::read_to_string(ROLES_AND_CAPABILITIES).unwrap();
    let mut lines: Vec<String> =
      docs.lines().map(String::from).collect();
    let drifted = drifted_rows(&lines);
    for (n, capability, scope, description, expected) in &drifted {
      let old = previous.get(&capability.to_string());
      let count = match old {
        Some(old)
          if plain(description)
            .starts_with(&format!("{} ", plain(old)))
            || plain(description) == plain(old) =>
        {
          sentence_count(old)
        }
        _ => 1,
      };
      let rest = &description[sentences_end(description, count)..];
      lines[*n] =
        format!("| `{capability}` | {scope} | {expected}{rest} |");
    }
    if !drifted.is_empty() {
      // Re-pad every table a rewritten row sits in, then save.
      let mut i = 0;
      while i < lines.len() {
        if !lines[i].starts_with('|') {
          i += 1;
          continue;
        }
        let start = i;
        while i < lines.len() && lines[i].starts_with('|') {
          i += 1;
        }
        let block = &mut lines[start..i];
        if block.iter().any(|l| {
          Capability::iter()
            .any(|c| l.starts_with(&format!("| `{c}` ")))
        }) {
          realign(block);
        }
      }
      let mut text = lines.join("\n");
      if docs.ends_with('\n') {
        text.push('\n');
      }
      std::fs::write(ROLES_AND_CAPABILITIES, text).unwrap();
    }
    let json = catalog_json();
    for path in [PATH, PROVIDER_PATH] {
      std::fs::write(path, &json).unwrap();
    }
  });
}

/// Every capability row of the docs opens with the catalog
/// description, the sentence or two `ListCapabilities` serves and
/// the UI shows, and may say more after it. `CICADA_WRITE_CATALOG=1`
/// rewrites the rows that drifted, see [write_catalog].
#[test]
fn docs_capability_rows_open_with_the_catalog_description() {
  if std::env::var_os("CICADA_WRITE_CATALOG").is_some() {
    write_catalog();
  }
  let docs = std::fs::read_to_string(ROLES_AND_CAPABILITIES).unwrap();
  let lines: Vec<String> = docs.lines().map(String::from).collect();
  let drifted = drifted_rows(&lines)
    .into_iter()
    .map(|(_, capability, _, description, expected)| {
      format!(
        "{capability}: {description:?} should open with {expected:?}"
      )
    })
    .collect::<Vec<_>>();
  assert!(
    drifted.is_empty(),
    "roles-and-capabilities.md drifted from the catalog, rerun with \
     CICADA_WRITE_CATALOG=1:\n{}",
    drifted.join("\n")
  );
}
