//! Every status a request's docs name is listed in its OpenAPI
//! `responses` (decision D-C17): the `/docs` page and every client
//! generated from the OpenAPI document present the whole error
//! contract, a status added to a request's doc comment fails here
//! until its `#[utoipa::path]` lists it too. The docs read are the
//! request struct's (its doc comment and its fields'), from the
//! `pub fn` the path annotates to the end of the struct. A test of
//! the sources: it reads the crate's `src/api`.

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

use std::{
  collections::BTreeSet,
  path::{Path, PathBuf},
};

/// The statuses a doc comment names and a `responses` list must
/// then hold: the client errors the api answers and the server
/// errors of their own meaning (200 and 500 are on every path).
const STATUSES: [&str; 11] = [
  "400", "401", "403", "404", "405", "409", "413", "422", "429",
  "503", "508",
];

/// The `.rs` files below `dir`, recursively.
fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
  for entry in std::fs::read_dir(dir).unwrap() {
    let path = entry.unwrap().path();
    if path.is_dir() {
      rust_files(&path, files);
    } else if path.extension().is_some_and(|ext| ext == "rs") {
      files.push(path);
    }
  }
}

/// The [STATUSES] `text` names: each standing alone, not part of a
/// longer number or word (`4096 bytes` names none).
fn named(text: &str) -> BTreeSet<&'static str> {
  let alone = |c: Option<char>| {
    c.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
  };
  STATUSES
    .into_iter()
    .filter(|status| {
      text.match_indices(status).any(|(at, _)| {
        alone(text[..at].chars().next_back())
          && alone(text[at + status.len()..].chars().next())
      })
    })
    .collect()
}

/// Each `#[utoipa::path]` of `text`: its function's name, the
/// statuses its `responses` list, and the docs of its request.
fn paths(text: &str) -> Vec<(String, BTreeSet<String>, String)> {
  const PATH: &str = "#[utoipa::path(";
  const NEXT: &str = "#[cfg(feature = \"utoipa\")]";
  let mut found = Vec::new();
  let mut rest = text;
  while let Some(start) = rest.find(PATH) {
    let after = &rest[start..];
    let at_fn = after.find("pub fn ").expect("a path annotates a fn");
    let listed = after[..at_fn]
      .split("status = ")
      .skip(1)
      .map(|tail| {
        tail.chars().take_while(char::is_ascii_digit).collect()
      })
      .collect();
    let body = &after[at_fn..];
    let name = body["pub fn ".len()..]
      .split('(')
      .next()
      .unwrap()
      .to_string();
    // Up to the next path, then to the end of the request struct.
    let span =
      &body[..body[1..].find(NEXT).map_or(body.len(), |n| n + 1)];
    let span = match span.find("pub struct ") {
      Some(at) => match span[at..].find("\n}") {
        Some(end) => &span[..at + end],
        None => span,
      },
      None => span,
    };
    let docs = span
      .lines()
      .filter_map(|line| line.trim().strip_prefix("///"))
      .collect::<Vec<_>>()
      .join(" ");
    found.push((name, listed, docs));
    rest = body;
  }
  found
}

#[test]
fn the_scanner_reads_statuses_alone() {
  assert_eq!(
    named("refused (400), a 409, `403 Forbidden`, 503."),
    BTreeSet::from(["400", "403", "409", "503"])
  );
  assert!(
    named("at most 4096 bytes, 1400 terms, x404, 409a").is_empty()
  );
}

#[test]
fn every_status_a_request_names_is_in_its_responses() {
  let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api");
  let mut files = Vec::new();
  rust_files(&root, &mut files);
  files.sort();
  let mut checked = 0;
  let mut missing = Vec::new();
  for file in &files {
    let text = std::fs::read_to_string(file).unwrap();
    for (name, listed, docs) in paths(&text) {
      checked += 1;
      for status in named(&docs) {
        if !listed.contains(status) {
          missing.push(format!(
            "{}: {name} names {status}, its responses list {listed:?}",
            file.strip_prefix(&root).unwrap().display()
          ));
        }
      }
    }
  }
  // The scan found the api (a parse gone wrong finds nothing).
  assert!(checked > 150, "only {checked} paths found");
  assert!(
    missing.is_empty(),
    "statuses named in a request's docs but missing from its \
     #[utoipa::path] responses:\n{}",
    missing.join("\n")
  );
}
