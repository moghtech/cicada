//! Typed loads: a loaded file read into a type by its name (toml,
//! yaml, json, or an env file), the way `mogh_config` reads the same
//! source, so a struct fills the same through either.

use std::path::Path;

use anyhow::{Context as _, anyhow, bail};
use mogh_env_parser::{
  is_env_file, parse_env_file_object, redact_prefixed_serde_message,
  redact_serde_error, redact_serde_message,
};
use serde::de::DeserializeOwned;

/// Reads `contents`, the file at `path` (inside Cicada, with the
/// filesystem first; its name picks the format), into `T`: toml,
/// yaml / yml or json by extension, or an env file (`.env`,
/// `*.env`) by [mogh_env_parser]'s rules (names lowercased and
/// nested on dots). The document is read into a json value first and
/// then into `T` with string values coerced into the fields' types
/// ([mogh_env_parser::Lenient]), as `mogh_config` reads every source:
/// a `port: "8080"` fills a `u16` here as there. A document holding
/// nothing (blank, comments only, a yaml or json `null`) is an empty
/// object, so `#[serde(default)]` fields take their defaults.
///
/// Errors name the path, the location and what was expected, never
/// a value: the contents hold the secrets Core interpolated into
/// them, and an error tends to end up in a log.
pub(crate) fn parse_as<T: DeserializeOwned>(
  path: &Path,
  contents: &str,
) -> anyhow::Result<T> {
  let value = parse_value(path, contents)
    .with_context(|| format!("Failed to parse {}", path.display()))?;
  mogh_env_parser::deserialize(value).with_context(|| {
    format!("Failed to deserialize {}", path.display())
  })
}

/// The document as a json value, an empty object when it holds
/// nothing. Parse errors are redacted, see [parse_as].
fn parse_value(
  path: &Path,
  contents: &str,
) -> anyhow::Result<serde_json::Value> {
  if is_env_file(path) {
    // Its messages name the line and what was expected, never a
    // value (the grammar is the one every Cicada export is read by).
    let object =
      parse_env_file_object(contents).map_err(|e| anyhow!("{e}"))?;
    return Ok(serde_json::Value::Object(object));
  }
  let extension = path
    .extension()
    .and_then(|e| e.to_str())
    .map(str::to_ascii_lowercase);
  // `None` for a document holding no settings.
  let value: Option<serde_json::Value> = match extension.as_deref() {
    // Blank or comments only is an empty table already.
    Some("toml") => {
      Some(toml::from_str(contents).map_err(|e| {
        anyhow!("{}", redact_toml_error(&e, contents))
      })?)
    }
    // Blank or comments only is an empty document already, `null`
    // (`~`, `--- ~`) is `None`.
    Some("yaml" | "yml") => serde_yaml_ng::from_str(contents)
      .map_err(|e| {
        anyhow!("{}", redact_prefixed_serde_message(&e.to_string()))
      })?,
    // json has no comments: blank is no document at all.
    Some("json") if contents.trim().is_empty() => None,
    Some("json") => Some(
      serde_json::from_str(contents)
        .map_err(|e| anyhow!("{}", redact_serde_error(&e)))?,
    ),
    Some(_) | None => bail!(
      "not a toml, yaml, json or env file (by its name); `load` gives the contents of any file"
    ),
  };
  Ok(match value {
    Some(serde_json::Value::Null) | None => {
      serde_json::Value::Object(Default::default())
    }
    Some(value) => value,
  })
}

/// The message of a toml error, redacted like
/// [mogh_env_parser::redact_serde_error], with the line and column
/// of its span in `contents`. Not the error's `Display`, which quotes
/// the offending line, nor its `Debug`, which includes all of
/// `contents`. The rule `mogh_config` reads its toml sources by.
fn redact_toml_error(e: &toml::de::Error, contents: &str) -> String {
  let message = redact_serde_message(e.message().trim_end());
  let Some((line, column)) =
    e.span().and_then(|span| line_column(contents, span.start))
  else {
    return message;
  };
  format!("{message} at line {line} column {column}")
}

/// The 1 based line and column (in chars) of a byte offset.
fn line_column(
  contents: &str,
  offset: usize,
) -> Option<(usize, usize)> {
  let before = contents.get(..offset)?;
  let line = before.matches('\n').count() + 1;
  let column = before
    .rsplit('\n')
    .next()
    .map_or(0, |line| line.chars().count())
    + 1;
  Some((line, column))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[derive(Debug, serde::Deserialize, PartialEq)]
  struct Database {
    address: String,
    port: u16,
  }

  #[derive(Debug, serde::Deserialize, PartialEq)]
  struct Config {
    debug: bool,
    hosts: Vec<String>,
    database: Database,
    #[serde(default)]
    missing: Option<u32>,
  }

  fn expected() -> Config {
    Config {
      debug: true,
      hosts: vec!["a.example.com".into(), "b.example.com".into()],
      database: Database {
        address: "db:5432".into(),
        port: 5432,
      },
      missing: None,
    }
  }

  /// Every format a `mogh_config` path list loads, read by the same
  /// rules: typed where the format types, strings coerced where it
  /// does not (`port = "5432"`, `hosts: "a, b"`), an env file nested
  /// on dots.
  #[test]
  fn reads_every_config_format_like_mogh_config() {
    let toml = "debug = true\nhosts = [\"a.example.com\", \"b.example.com\"]\n\n[database]\naddress = \"db:5432\"\nport = \"5432\"\n";
    assert_eq!(
      parse_as::<Config>(Path::new("app/config.toml"), toml).unwrap(),
      expected()
    );
    let yaml = "debug: \"True\"\nhosts: a.example.com, b.example.com,\ndatabase:\n  address: db:5432\n  port: 5432\n";
    for name in ["app/conf/config.yaml", "app/config.YML"] {
      assert_eq!(
        parse_as::<Config>(Path::new(name), yaml).unwrap(),
        expected()
      );
    }
    let json = "{\"debug\": true, \"hosts\": [\"a.example.com\", \"b.example.com\"], \"database\": {\"address\": \"db:5432\", \"port\": \"5432\"}}";
    assert_eq!(
      parse_as::<Config>(Path::new("app/config.json"), json).unwrap(),
      expected()
    );
    let env = "# as Core renders it\nDEBUG=True\nHOSTS=\"a.example.com, b.example.com,\"\nDATABASE.ADDRESS=db:5432\nDATABASE.PORT=' 5432 '\n";
    for name in ["app/.env", "app/secrets.env", ".env"] {
      assert_eq!(
        parse_as::<Config>(Path::new(name), env).unwrap(),
        expected()
      );
    }
  }

  /// A document holding nothing is the type's defaults, in every
  /// format, rather than an error or a missing field.
  #[test]
  fn an_empty_document_is_the_defaults() {
    #[derive(Debug, serde::Deserialize, PartialEq, Default)]
    #[serde(default)]
    struct Defaults {
      port: u16,
    }
    for (name, contents) in [
      ("app/a.toml", ""),
      ("app/a.toml", "# nothing\n"),
      ("app/a.yaml", ""),
      ("app/a.yaml", "# nothing\n"),
      ("app/a.yaml", "~\n"),
      ("app/a.yml", "--- ~\n"),
      ("app/a.json", ""),
      ("app/a.json", "null"),
      ("app/a.json", "{}"),
      ("app/.env", ""),
      ("app/.env", "# nothing\n"),
    ] {
      assert_eq!(
        parse_as::<Defaults>(Path::new(name), contents).unwrap(),
        Defaults::default(),
        "{name}: {contents:?}"
      );
    }
    // A missing field without a default is still missing.
    let e =
      parse_as::<Config>(Path::new("app/a.toml"), "").unwrap_err();
    assert!(format!("{e:#}").contains("missing field"), "{e:#}");
  }

  /// A file the loader can't type by its name is an error saying
  /// so; `load` still gives its contents.
  #[test]
  fn an_unknown_format_is_refused() {
    for name in ["app/config", "app/config.txt", "app/config.ini"] {
      let e =
        parse_as::<Config>(Path::new(name), "x = 1").unwrap_err();
      let message = format!("{e:#}");
      assert!(message.contains(name), "{message}");
      assert!(
        message.contains("not a toml, yaml, json or env file"),
        "{message}"
      );
    }
  }

  /// Errors name the path, the location and what was expected, and
  /// never a value: the contents carry the secrets Core
  /// interpolated.
  #[test]
  fn errors_name_the_path_and_redact_values() {
    let cases: [(&str, &str, &str); 7] = [
      // A value the type can't take, in each format.
      (
        "app/config.toml",
        "debug = \"hunter2\"\nhosts = []\n[database]\naddress = \"x\"\nport = 1\n",
        "expected a boolean",
      ),
      (
        "app/config.yaml",
        "debug: true\nhosts: []\ndatabase:\n  address: x\n  port: hunter2\n",
        "expected u16",
      ),
      (
        "app/config.json",
        "{\"debug\": true, \"hosts\": [], \"database\": {\"address\": \"x\", \"port\": \"hunter2\"}}",
        "expected u16",
      ),
      (
        "app/.env",
        "DEBUG=true\nHOSTS=\nDATABASE.ADDRESS=x\nDATABASE.PORT=hunter2\n",
        "expected u16",
      ),
      // Syntax errors, with their location.
      ("app/config.toml", "debug = hunter2\n", "line 1"),
      ("app/config.yaml", "debug: [hunter2\n", "line"),
      ("app/config.json", "{\"debug\": hunter2}", "line 1"),
    ];
    for (name, contents, expected) in cases {
      let e =
        parse_as::<Config>(Path::new(name), contents).unwrap_err();
      let message = format!("{e:#}");
      assert!(message.contains(name), "{name}: {message}");
      assert!(message.contains(expected), "{name}: {message}");
      assert!(!message.contains("hunter2"), "{name}: {message}");
      assert!(!format!("{e:?}").contains("hunter2"), "{name}: {e:?}");
    }
    // The failing field is named.
    let e = parse_as::<Config>(
      Path::new("app/config.yaml"),
      "debug: true\nhosts: []\ndatabase:\n  address: x\n  port: hunter2\n",
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("database.port"), "{e:#}");
  }
}
