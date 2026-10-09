//! Loading secret environments directly: a stack of environments
//! as an env file, as name / value pairs, or deserialized into a
//! struct with `envy`, as if they were the process environment.

use cicada_client::entities::config::REDACTED;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::loader;

/// One secret of a loaded environment stack.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvVar {
  /// The secret name (an env file `NAME`).
  pub name: String,
  /// The value, verbatim. Zeroized when dropped.
  pub value: Zeroizing<String>,
  /// The secret's description, or for an entry resolved through a
  /// secret mapping a note naming the mapping.
  pub description: String,
}

/// The value never reaches a log.
impl std::fmt::Debug for EnvVar {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("EnvVar")
      .field("name", &self.name)
      .field("value", &REDACTED)
      .field("description", &self.description)
      .finish()
  }
}

/// Loads the given environments merged in order (later ones win on
/// secret name collisions, entries resolved through secret mappings
/// included) in `.env` syntax, as Core renders it: `NAME=value`
/// lines, descriptions as `#` comments above them, values containing
/// `$` single quoted (literal) when they hold no `'` or line break,
/// other values double quoted with escapes where needed. The same as
/// [crate::load] of the reserved path `.env`. An empty list means
/// the environments in `CICADA_ENVIRONMENTS`.
///
/// An audited content read of every listed environment; the device
/// must be granted them.
pub fn load_env(environments: Vec<String>) -> anyhow::Result<String> {
  let loader = loader()?;
  let environments = loader.env.default_environments(environments);
  loader.load_env_file(environments)
}

/// [load_env] as name / value pairs, values verbatim, ordered by
/// name.
pub fn load_env_vars(
  environments: Vec<String>,
) -> anyhow::Result<Vec<EnvVar>> {
  let loader = loader()?;
  let environments = loader.env.default_environments(environments);
  loader.load_env_vars(environments)
}

/// [load_env_vars] deserialized into `T` by `envy`, as if the
/// secrets were the process environment: secret names match the
/// struct's fields case-insensitively (`DB_PASSWORD` fills
/// `db_password`), values coerce into the field's type (numbers,
/// booleans, `Option`, comma separated `Vec`s), and
/// `#[serde(default)]` covers what the environments do not hold.
///
/// It is plain `envy`, so flat and strict: names do not nest on
/// dots (`DATABASE.PASSWORD` stays one key, `database.password`,
/// rather than filling a `database` struct), list entries are
/// not trimmed and empty ones are kept (`a, b` gives `["a", " b"]`),
/// and booleans must be exactly `true` / `false`. `mogh_config`'s
/// `cicada://.env` source reads the same environments leniently
/// instead: dots nest, list entries are trimmed with empty ones
/// dropped, and booleans match in any case.
///
/// An error names the secret (or the field) and what was expected,
/// never a value: the values are secrets, and an error tends to end
/// up in a log. envy and serde quote the value which does not fit;
/// it is left out (a `Deserialize` impl of the application's own
/// has its quoted text redacted, see [envy_error]).
///
/// ```no_run
/// # fn main() -> anyhow::Result<()> {
/// #[derive(serde::Deserialize)]
/// struct AppEnv {
///   db_password: String,
///   port: u16,
///   #[serde(default)]
///   allowed_hosts: Vec<String>,
/// }
/// let env: AppEnv =
///   cicada_loader::load_env_as(vec!["base".into(), "prod".into()])?;
/// # let _ = (env.db_password, env.port, env.allowed_hosts);
/// # Ok(()) }
/// ```
pub fn load_env_as<T: DeserializeOwned>(
  environments: Vec<String>,
) -> anyhow::Result<T> {
  let loader = loader()?;
  let environments = loader.env.default_environments(environments);
  let vars = loader.load_env_vars(environments.clone())?;
  envy::from_iter(
    vars
      .into_iter()
      .map(|var| (var.name, var.value.to_string())),
  )
  .map_err(|e| {
    anyhow::anyhow!(
      "Failed to deserialize the environments {} | {}",
      environments.join("+"),
      envy_error(&e)
    )
  })
}

/// What envy says of the secrets it could not deserialize, without
/// the value it may quote:
///
/// - a number or switch which doesn't parse (`{error} while parsing
///   value '{value}' provided by {NAME}`): the secret's name and the
///   parse error, which names no value.
/// - serde's messages naming the value they got (`invalid type:
///   string "..", expected u16`, `unknown variant `..`, expected one
///   of ..`): what was expected.
/// - a missing, unknown or duplicate field: as it is, a name.
/// - anything else (an application's own `Deserialize` impl): with
///   its quoted text (`".."`, `` `..` ``, `'..'`) redacted, as serde
///   quotes the values it shows.
fn envy_error(e: &envy::Error) -> String {
  let message = match e {
    envy::Error::MissingValue(field) => {
      return format!("missing value for field {field}");
    }
    envy::Error::Custom(message) => message,
  };
  // envy's own message starts with the parse error of a number or
  // switch (std's, which names no value), then the value, then the
  // name: what a value holds can't be taken for any of it.
  if let Some(error) = PARSE_ERRORS.iter().find(|error| {
    message
      .strip_prefix(**error)
      .is_some_and(|rest| rest.starts_with(" while parsing value '"))
  }) && let Some((_, name)) = message.rsplit_once("' provided by ")
  {
    return format!("{name} does not fit its field's type: {error}");
  }
  const VALUE_HIDDEN: &str = "(the value is not shown)";
  for kind in ["invalid type", "invalid value", "unknown variant"] {
    if message.starts_with(kind) {
      // What was expected comes last, after the value.
      return match message.rfind(", expected ") {
        Some(start) => {
          format!("{kind}{} {VALUE_HIDDEN}", &message[start..])
        }
        None => format!("{kind} {VALUE_HIDDEN}"),
      };
    }
  }
  if ["missing field `", "unknown field `", "duplicate field `"]
    .iter()
    .any(|kind| message.starts_with(kind))
  {
    return message.clone();
  }
  redact_quoted(message)
}

/// What std says of a number or switch which doesn't parse, which
/// envy puts ahead of the value (`{error} while parsing value
/// '{value}' provided by {NAME}`): the messages of `ParseIntError`,
/// `ParseFloatError` and `ParseBoolError`.
const PARSE_ERRORS: [&str; 8] = [
  "cannot parse integer from empty string",
  "invalid digit found in string",
  "number too large to fit in target type",
  "number too small to fit in target type",
  "number would be zero for non-zero type",
  "cannot parse float from empty string",
  "invalid float literal",
  "provided string was not `true` or `false`",
];

/// `message` with what it quotes (`".."` with its escapes,
/// `` `..` `` and `'..'`) replaced by `[redacted]`, an unterminated
/// quote to the end.
fn redact_quoted(message: &str) -> String {
  let mut out = String::with_capacity(message.len());
  let mut chars = message.chars();
  while let Some(c) = chars.next() {
    if !matches!(c, '"' | '`' | '\'') {
      out.push(c);
      continue;
    }
    out.push_str("[redacted]");
    let mut escaped = false;
    for inner in chars.by_ref() {
      if escaped {
        escaped = false;
      } else if c == '"' && inner == '\\' {
        escaped = true;
      } else if inner == c {
        break;
      }
    }
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A secret which doesn't fit its field is named with what was
  /// expected, never shown: whatever the field's type, and wherever
  /// the value would sit in the message.
  #[test]
  fn deserialize_errors_never_show_a_value() {
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    enum Mode {
      Fast,
      Slow,
    }
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct App {
      #[serde(default)]
      port: u16,
      #[serde(default)]
      debug: bool,
      #[serde(default)]
      ratio: f64,
      mode: Option<Mode>,
      initial: Option<char>,
      #[serde(default)]
      ids: Vec<u8>,
      #[serde(default, deserialize_with = "own")]
      own: (),
    }
    // An application's own impl, quoting the value it got.
    fn own<'de, D: serde::Deserializer<'de>>(
      deserializer: D,
    ) -> Result<(), D::Error> {
      let value =
        <String as serde::Deserialize>::deserialize(deserializer)?;
      Err(serde::de::Error::custom(format!(
        "no use for '{value}' or \"{value}\""
      )))
    }
    // A value holding the markers of envy's message, and quotes.
    let secret = "hunter2' provided by X while parsing value '\"`";
    for (name, value, shown) in [
      (
        "PORT",
        secret,
        "PORT does not fit its field's type: invalid digit",
      ),
      (
        "DEBUG",
        secret,
        "DEBUG does not fit its field's type: provided",
      ),
      (
        "RATIO",
        secret,
        "RATIO does not fit its field's type: invalid",
      ),
      ("IDS", &format!("1,{secret}") as &str, "IDS does not fit"),
      ("MODE", secret, "unknown variant, expected `Fast` or `Slow`"),
      ("INITIAL", secret, "invalid value, expected a character"),
      ("OWN", secret, "no use for [redacted]"),
      ("OWN", "hunter2", "no use for [redacted] or [redacted]"),
    ] {
      let e = envy::from_iter::<_, App>([(
        name.to_string(),
        value.to_string(),
      )])
      .unwrap_err();
      let error = envy_error(&e);
      assert!(error.contains(shown), "{name}: {error}");
      assert!(!error.contains("hunter2"), "{name}: {error}");
    }
    // A missing field is named.
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Needs {
      db_password: String,
    }
    let e =
      envy::from_iter::<_, Needs>(Vec::<(String, String)>::new())
        .unwrap_err();
    assert_eq!(envy_error(&e), "missing value for field db_password");
  }

  #[test]
  fn debug_redacts_the_value() {
    let var = EnvVar {
      name: "DB_PASSWORD".into(),
      value: Zeroizing::new("hunter2".into()),
      description: String::new(),
    };
    let debug = format!("{var:?}");
    assert!(debug.contains("DB_PASSWORD"));
    assert!(!debug.contains("hunter2"));
  }
}
