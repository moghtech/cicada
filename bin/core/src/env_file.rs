//! Local secrets in `.env` file syntax (GetEnvironmentEnvFile /
//! UpdateEnvironmentEnvFile), in `mogh_env_parser`'s grammar: the
//! one every app reading an export parses it with (`mogh_config`'s
//! `cicada://.env` source, `cicada_loader::load_env_as`), so an
//! exported file can be edited and imported back with only real
//! edits registering as changes. `#` comment lines directly above a
//! `NAME=value` line are that secret's description; see
//! [mogh_env_parser::parse_env_file] and
//! [mogh_env_parser::serialize_env_file] for the rest.
//!
//! What is Cicada's here: an import refuses a name no secret may
//! hold, and the status codes the api answers with.

use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

pub use mogh_env_parser::{EnvFileEntry, representable_env_name};

fn bad_request(
  line: usize,
  message: impl std::fmt::Display,
) -> mogh_error::Error {
  anyhow!("Invalid env file on line {line}: {message}")
    .status_code(StatusCode::BAD_REQUEST)
}

/// Parses an imported env file into its entries, in file order: 400
/// naming the line for a file the grammar refuses, for a comment (a
/// description) holding a NUL, and for a name no secret may hold
/// ([representable_env_name]): the import
/// creates secrets straight from these names, so the parse is where
/// they are validated. Messages never carry a value.
pub fn parse(content: &str) -> mogh_error::Result<Vec<EnvFileEntry>> {
  let entries = mogh_env_parser::parse_env_file(content)
    .map_err(|e| bad_request(e.line, e.message))?;
  // Eg. `export #A=1` or `export export A=1`: the prefix is
  // stripped once, leaving a name the export could not write back.
  if let Some(entry) = entries
    .iter()
    .find(|entry| !representable_env_name(&entry.name))
  {
    return Err(bad_request(
      entry.line,
      format_args!(
        "{:?} cannot be a secret name (it starts with '#', \
        'export ' or a byte order mark, or contains a line break)",
        entry.name
      ),
    ));
  }
  // The comments become the secrets' descriptions, which Postgres
  // text cannot hold a NUL in (a NUL in a name is the name
  // validation's to refuse).
  if let Some(entry) = entries
    .iter()
    .find(|entry| entry.description.contains('\0'))
  {
    return Err(bad_request(
      entry.line,
      "the comment above it holds a NUL (U+0000), which a \
      description cannot store. Remove it.",
    ));
  }
  Ok(entries)
}

/// Writes the entries as an env file. 409 for a name the syntax
/// can't hold (a secret named so through another path), or given
/// twice: the environment can't be served as a file until it is
/// renamed.
pub fn serialize(
  entries: impl IntoIterator<Item = EnvFileEntry>,
) -> mogh_error::Result<String> {
  mogh_env_parser::serialize_env_file(entries).map_err(|e| {
    mogh_error::anyhow::Error::from(e)
      .context("The secrets cannot be written as an env file")
      .status_code(StatusCode::CONFLICT)
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn entry(
    name: &str,
    value: &str,
    description: &str,
  ) -> EnvFileEntry {
    EnvFileEntry {
      name: name.to_string(),
      value: value.to_string(),
      description: description.to_string(),
      ..Default::default()
    }
  }

  /// The grammar's own refusals, the names no secret may hold and
  /// a description holding a NUL are 400s naming the line: one
  /// `export ` prefix is stripped, a `#` after it is no comment, a
  /// byte order mark only strips at the start of the file, and a
  /// lone CR does not end a line.
  #[test]
  fn imports_refuse_malformed_lines_and_names() {
    for (content, message) in [
      ("KEY", "line 1"),
      ("=value", "line 1"),
      ("A=1\nA=2", "line 2"),
      ("A=\"unterminated", "line 1"),
      ("A=\"closed\" extra", "line 1"),
      ("export #A=1", "line 1"),
      ("A=1\nexport export A=1", "line 2"),
      ("A=1\n\u{FEFF}B=2", "line 2"),
      ("A\rB=1", "line 1"),
      (
        "A=1\n# a\0b\nB=2",
        "line 3: the comment above it holds a NUL",
      ),
    ] {
      let error = parse(content).unwrap_err();
      assert_eq!(
        error.status,
        StatusCode::BAD_REQUEST,
        "{content:?}"
      );
      let error = format!("{:#}", error.error);
      assert!(
        error.contains(message),
        "{content:?}: {error} missing {message:?}"
      );
    }
  }

  /// A file of representable names parses, descriptions included,
  /// and is written back as it was read.
  #[test]
  fn imports_round_trip() {
    let file =
      "KEY=value\n\n# A described secret\nI_HAVE=\"a description\"\n";
    let entries = parse(file).unwrap();
    assert_eq!(
      entries,
      [
        EnvFileEntry {
          line: 1,
          ..entry("KEY", "value", "")
        },
        EnvFileEntry {
          line: 4,
          ..entry("I_HAVE", "a description", "A described secret")
        },
      ]
    );
    assert_eq!(serialize(entries).unwrap(), file);
  }

  /// D-L12 (mogh_env_parser 1.1): a value holding a character
  /// another env file parser takes for a line break (VT, FF, NEL,
  /// the Unicode line and paragraph separators, FS / GS / RS) is
  /// exported double quoted with each as `\uXXXX`, never raw (a
  /// splitlines or Node dotenv reader would take the rest of the
  /// value for an entry), with a `$` too; the import reads the
  /// escape back, so the round trip is exact. A malformed escape is
  /// the import's 400, naming the line, never the digits.
  #[test]
  fn exports_escape_the_line_breaks_of_other_parsers() {
    let breaks = [
      '\u{0b}', '\u{0c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}',
      '\u{2028}', '\u{2029}',
    ];
    let value =
      format!("a{}b $HOME", breaks.iter().collect::<String>());
    let file = serialize([entry("TOKEN", &value, "")]).unwrap();
    assert_eq!(
      file,
      "TOKEN=\"a\\u000b\\u000c\\u001c\\u001d\\u001e\\u0085\\u2028\\u2029b $HOME\"\n"
    );
    assert!(!file.contains(breaks), "{file:?}");
    let entries = parse(&file).unwrap();
    assert_eq!(entries[0].value, value);
    let error = parse("A=1\nTOKEN=\"\\u12x4\"\n").unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    let message = format!("{:#}", error.error);
    assert!(message.contains("line 2"), "{message}");
    assert!(!message.contains("12x4"), "{message}");
  }

  /// A name the syntax can't hold, or given twice, makes the
  /// export a conflict (409), naming the secret, never a value.
  #[test]
  fn exports_refuse_names_the_syntax_cannot_hold() {
    for entries in [
      vec![entry("A=B", "hunter2", "")],
      vec![entry("A", "hunter2", ""), entry("A", "other", "")],
    ] {
      let error = serialize(entries).unwrap_err();
      assert_eq!(error.status, StatusCode::CONFLICT);
      let error = format!("{:#}", error.error);
      assert!(error.contains("\"A=B\"") || error.contains("`A`"));
      assert!(!error.contains("hunter2"), "{error}");
    }
  }
}
