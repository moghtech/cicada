//! Parse and serialize local secrets in `.env` file syntax
//! (GetEnvironmentEnvFile / UpdateEnvironmentEnvFile).
//!
//! `#` comment lines directly above a `NAME=value` line are that
//! secret's description, one comment line per description line;
//! a blank line detaches preceding comments. Values are unquoted,
//! single quoted (literal), or double quoted with `\n` / `\r` /
//! `\t` / `\"` / `\\` escapes; serialization single quotes a value
//! containing `$` when it can (see [write_value]) and double quotes
//! any other value that would not survive unquoted. The two directions
//! round trip: parsing a serialized file yields the same
//! (name, value, description) triples, so an exported file can be
//! edited and imported back with only real edits registering as
//! changes.

use std::collections::HashSet;

use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

/// One secret in the file: `NAME=value` plus the description held
/// by the comment lines directly above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvFileEntry {
  pub name: String,
  pub value: String,
  pub description: String,
}

fn bad_request(
  line: usize,
  message: impl std::fmt::Display,
) -> mogh_error::Error {
  anyhow!("Invalid env file on line {line}: {message}")
    .status_code(StatusCode::BAD_REQUEST)
}

/// Parse an env file into entries, in file order. Errors carry the
/// offending line number and map to BAD_REQUEST, including a name
/// no secret may hold (see [representable_name]): the import
/// creates secrets straight from these names, so the parse is
/// where they are validated.
pub fn parse(content: &str) -> mogh_error::Result<Vec<EnvFileEntry>> {
  // A byte order mark (editors on Windows save one) is not part of
  // the first name, as in mogh_config's parser of the same syntax.
  let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
  let mut entries: Vec<EnvFileEntry> = Vec::new();
  let mut seen: HashSet<&str> = HashSet::new();
  let mut comments: Vec<&str> = Vec::new();
  for (idx, raw) in content.lines().enumerate() {
    let number = idx + 1;
    let line = raw.trim();
    if line.is_empty() {
      comments.clear();
      continue;
    }
    if let Some(comment) = line.strip_prefix('#') {
      // A serialized description line is `# <line>`: strip the
      // single separating space, keeping any further indentation.
      comments.push(comment.strip_prefix(' ').unwrap_or(comment));
      continue;
    }
    // Real env files often carry `export NAME=value`.
    let line = line
      .strip_prefix("export ")
      .map(str::trim_start)
      .unwrap_or(line);
    let Some((name, value)) = line.split_once('=') else {
      return Err(bad_request(
        number,
        "expected `NAME=value`, a `#` comment, or a blank line",
      ));
    };
    let name = name.trim();
    if name.is_empty() {
      return Err(bad_request(number, "missing name before `=`"));
    }
    // Eg. `export #A=1` or `export export A=1`: the prefix is
    // stripped once, leaving a name the export could not write
    // back.
    if !representable_name(name) {
      return Err(bad_request(
        number,
        format_args!(
          "{name:?} cannot be a secret name (it starts with '#', \
          'export ' or a byte order mark, or contains a line break)"
        ),
      ));
    }
    if !seen.insert(name) {
      return Err(bad_request(
        number,
        format_args!("duplicate entry for `{name}`"),
      ));
    }
    entries.push(EnvFileEntry {
      name: name.to_string(),
      value: parse_value(value.trim(), number)?,
      description: comments.join("\n"),
    });
    comments.clear();
  }
  Ok(entries)
}

/// A value after `=`, already trimmed: unquoted (taken literally to
/// the end of the line), single quoted (literal), or double quoted
/// with escapes.
fn parse_value(
  value: &str,
  number: usize,
) -> mogh_error::Result<String> {
  let mut chars = value.chars();
  match chars.next() {
    Some('"') => {
      let mut out = String::new();
      loop {
        match chars.next() {
          Some('\\') => match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(c @ ('"' | '\\')) => out.push(c),
            Some(c) => {
              return Err(bad_request(
                number,
                format_args!("unsupported escape `\\{c}`"),
              ));
            }
            None => {
              return Err(bad_request(
                number,
                "unterminated double quoted value",
              ));
            }
          },
          Some('"') => break,
          Some(c) => out.push(c),
          None => {
            return Err(bad_request(
              number,
              "unterminated double quoted value",
            ));
          }
        }
      }
      if !chars.as_str().trim().is_empty() {
        return Err(bad_request(
          number,
          "unexpected content after closing quote",
        ));
      }
      Ok(out)
    }
    Some('\'') => {
      let rest = chars.as_str();
      let Some(end) = rest.rfind('\'') else {
        return Err(bad_request(
          number,
          "unterminated single quoted value",
        ));
      };
      if !rest[end + 1..].trim().is_empty() {
        return Err(bad_request(
          number,
          "unexpected content after closing quote",
        ));
      }
      Ok(rest[..end].to_string())
    }
    _ => Ok(value.to_string()),
  }
}

/// Whether a name can be written to an env file and parsed back:
/// parse() trims names, splits on the first `=`, treats `#` lines
/// as comments, strips one `export ` prefix and a leading byte
/// order mark, so an unrepresentable name would not round trip.
pub fn representable_name(name: &str) -> bool {
  name.trim() == name
    && !name.is_empty()
    && !name.starts_with('#')
    && !name.starts_with("export ")
    && !name.starts_with('\u{FEFF}')
    && !name.contains(['=', '\n', '\r'])
}

/// Serialize entries into an env file. An entry with a description
/// gets its comment lines directly above it, separated from the
/// previous entry by a blank line so the comments unambiguously
/// attach to it. Errors on a name the syntax cannot represent.
pub fn serialize(
  entries: impl IntoIterator<Item = EnvFileEntry>,
) -> mogh_error::Result<String> {
  let mut out = String::new();
  for entry in entries {
    if !representable_name(&entry.name) {
      return Err(
        anyhow!(
          "Secret name {:?} cannot be represented in env file \
          syntax",
          entry.name
        )
        .status_code(StatusCode::CONFLICT),
      );
    }
    if !entry.description.is_empty() {
      if !out.is_empty() {
        out.push('\n');
      }
      for line in entry.description.split('\n') {
        if line.is_empty() {
          out.push_str("#\n");
        } else {
          out.push_str("# ");
          out.push_str(line);
          out.push('\n');
        }
      }
    }
    out.push_str(&entry.name);
    out.push('=');
    write_value(&mut out, &entry.value);
    out.push('\n');
  }
  Ok(out)
}

/// Write a value. One containing `$` is single quoted when it holds
/// no `'` and no line break: Compose's `env_file:`, systemd and
/// dotenv libraries take a single quoted value literally, where
/// they would substitute `$NAME` / `${NAME}` in an unquoted or
/// double quoted one. Any other value is double quoted when it
/// would not survive an unquoted round trip (whitespace gets
/// trimmed, `#` starts a comment on some dotenv dialects, quotes
/// would be read as quoting), else written as is.
fn write_value(out: &mut String, value: &str) {
  if value.contains('$') && !value.contains(['\'', '\n', '\r']) {
    out.push('\'');
    out.push_str(value);
    out.push('\'');
    return;
  }
  let needs_quoting = value.chars().any(|c| {
    c.is_whitespace() || matches!(c, '"' | '\'' | '#' | '\\')
  });
  if !needs_quoting {
    out.push_str(value);
    return;
  }
  out.push('"');
  for c in value.chars() {
    match c {
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      c => out.push(c),
    }
  }
  out.push('"');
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
    }
  }

  #[test]
  fn parses_comments_as_descriptions() {
    let parsed = parse(
      "KEY=value\n\
      \n\
      # Comments are one to one with\n\
      # the secret below's description\n\
      I_HAVE=\"a description\"\n",
    )
    .unwrap();
    assert_eq!(
      parsed,
      vec![
        entry("KEY", "value", ""),
        entry(
          "I_HAVE",
          "a description",
          "Comments are one to one with\n\
          the secret below's description"
        ),
      ]
    );
  }

  #[test]
  fn blank_line_detaches_comments() {
    let parsed = parse("# floating comment\n\nKEY=1\n").unwrap();
    assert_eq!(parsed, vec![entry("KEY", "1", "")]);
  }

  #[test]
  fn parses_quoting_and_export() {
    let parsed = parse(
      "A='literal \\n kept'\n\
      B=\"escaped\\nnewline\"\n\
      export C= spaced out \n\
      D=\n",
    )
    .unwrap();
    assert_eq!(
      parsed,
      vec![
        entry("A", "literal \\n kept", ""),
        entry("B", "escaped\nnewline", ""),
        entry("C", "spaced out", ""),
        entry("D", "", ""),
      ]
    );
  }

  #[test]
  fn strips_a_leading_byte_order_mark() {
    assert_eq!(
      parse("\u{FEFF}A=1\nB=2\n").unwrap(),
      vec![entry("A", "1", ""), entry("B", "2", "")]
    );
    // Before a description line, the comment still attaches.
    assert_eq!(
      parse("\u{FEFF}# described\nA=1\n").unwrap(),
      vec![entry("A", "1", "described")]
    );
  }

  #[test]
  fn rejects_malformed_lines() {
    for (content, message) in [
      ("KEY", "line 1"),
      ("=value", "line 1"),
      ("A=1\nA=2", "line 2"),
      ("A=\"unterminated", "line 1"),
      ("A='unterminated", "line 1"),
      ("A=\"closed\" extra", "line 1"),
      ("A=\"bad \\x escape\"", "line 1"),
      // Names the export could not write back: one `export `
      // prefix is stripped, a `#` after it is no comment, a byte
      // order mark only strips at the start of the file, and a
      // lone CR does not end a line.
      ("export #A=1", "line 1"),
      ("A=1\nexport export A=1", "line 2"),
      ("A=1\n\u{FEFF}B=2", "line 2"),
      ("A\rB=1", "line 1"),
    ] {
      let error = parse(content).unwrap_err();
      let error = format!("{:#}", error.error);
      assert!(
        error.contains(message),
        "{content:?}: {error} missing {message:?}"
      );
    }
  }

  #[test]
  fn serializes_like_the_example() {
    let out = serialize([
      entry("KEY", "value", ""),
      entry("I_HAVE", "a description", "A described secret"),
    ])
    .unwrap();
    assert_eq!(
      out,
      "KEY=value\n\
      \n\
      # A described secret\n\
      I_HAVE=\"a description\"\n"
    );
  }

  #[test]
  fn round_trips() {
    let entries = vec![
      entry("PLAIN", "value", ""),
      entry("EMPTY", "", ""),
      entry("SPACED", "  keeps  spaces  ", "multi\nline\n\ndesc"),
      entry("ESCAPES", "line1\nline2\ttabbed \"quoted\" \\ #tag", ""),
      entry("SINGLE", "it's quoted", "described"),
      entry("HASH", "not # a comment", ""),
      entry("DOLLAR", "pa$$word", ""),
      entry("DOLLAR_SPACED", " ${HOME} \\ #x\t$ ", ""),
      entry("DOLLAR_QUOTE", "it's $5", ""),
      entry("DOLLAR_LINES", "$a\n$b\r", ""),
    ];
    let serialized = serialize(entries.clone()).unwrap();
    assert_eq!(parse(&serialized).unwrap(), entries);
  }

  #[test]
  fn single_quotes_dollar_values() {
    let out = serialize([
      entry("A", "pa$$word", ""),
      entry("B", "${HOME}/x y", ""),
      entry("C", "a\\$b", ""),
      // Not representable single quoted: double quoted as before.
      entry("D", "it's $5", ""),
      entry("E", "$a\nb", ""),
      entry("F", "$a\rb", ""),
      // No `$`: unchanged.
      entry("G", "plain", ""),
      entry("H", "has space", ""),
    ])
    .unwrap();
    assert_eq!(
      out,
      "A='pa$$word'\n\
      B='${HOME}/x y'\n\
      C='a\\$b'\n\
      D=\"it's $5\"\n\
      E=\"$a\\nb\"\n\
      F=\"$a\\rb\"\n\
      G=plain\n\
      H=\"has space\"\n"
    );
  }

  #[test]
  fn rejects_unrepresentable_names() {
    for name in
      ["", " PAD ", "#NAME", "A=B", "NEW\nLINE", "\u{FEFF}NAME"]
    {
      let err = serialize([entry(name, "v", "")])
        .expect_err(&format!("{name:?} should not serialize"));
      // The export surfaces it as a CONFLICT: the secret exists,
      // it just cannot be represented in this format.
      assert_eq!(err.status, StatusCode::CONFLICT, "{name:?}");
    }
  }
}
