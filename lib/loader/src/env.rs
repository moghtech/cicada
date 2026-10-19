//! Loading secret environments directly: a stack of environments
//! as an env file, as name / value pairs, or deserialized into a
//! struct the way `mogh_config` reads a `cicada://.env` source.

use anyhow::Context as _;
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

/// [load_env] deserialized into `T`, the way `mogh_config` reads a
/// `cicada://.env` source (both parse Core's env file with
/// `mogh_env_parser`, see [mogh_env_parser::from_str]): secret
/// names are lowercased to match the struct's fields (`DB_PASSWORD`
/// fills `db_password`) and nest on dots (`DATABASE.PASSWORD` fills
/// `password` of a `database` struct; a name with an empty segment,
/// `.dockerconfigjson`, stays one flat key), values coerce into the
/// field's type (numbers and booleans trimmed, a boolean in any
/// case, comma separated lists with entries trimmed and empty ones
/// dropped, `Option`, unit enum variants), and `#[serde(default)]`
/// covers what the environments do not hold. A name that is both a
/// value and an object (`DATABASE` next to `DATABASE.ADDRESS`), or
/// two names equal once lowercased (`DB` and `db`), is an error
/// naming both.
///
/// An error names the secret (or the field) and what was expected,
/// never a value: the values are secrets, and an error tends to end
/// up in a log.
///
/// ```no_run
/// # fn main() -> anyhow::Result<()> {
/// #[derive(serde::Deserialize)]
/// struct Database {
///   address: String,
///   port: u16,
/// }
/// #[derive(serde::Deserialize)]
/// struct AppEnv {
///   db_password: String,
///   #[serde(default)]
///   allowed_hosts: Vec<String>,
///   // DATABASE.ADDRESS and DATABASE.PORT
///   database: Database,
/// }
/// let env: AppEnv =
///   cicada_loader::load_env_as(vec!["base".into(), "prod".into()])?;
/// # let _ = (env.db_password, env.allowed_hosts, env.database.port);
/// # Ok(()) }
/// ```
pub fn load_env_as<T: DeserializeOwned>(
  environments: Vec<String>,
) -> anyhow::Result<T> {
  let loader = loader()?;
  let environments = loader.env.default_environments(environments);
  let file = loader.env_file(environments.clone())?;
  deserialize_env(&environments, &file)
}

/// Core's rendering of `environments` read into `T`, see
/// [load_env_as]. The error names the environments and the field,
/// never a value.
pub(crate) fn deserialize_env<T: DeserializeOwned>(
  environments: &[String],
  file: &str,
) -> anyhow::Result<T> {
  mogh_env_parser::from_str(file).with_context(|| {
    format!(
      "Failed to deserialize the environments {}",
      environments.join("+")
    )
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The rules of a `cicada://.env` source: nesting, lenient
  /// coercion, and a secret which doesn't fit its field named with
  /// what was expected, never shown.
  #[test]
  fn deserializes_like_a_mogh_config_env_source() {
    #[derive(Debug, serde::Deserialize, PartialEq)]
    struct Database {
      address: String,
      port: u16,
    }
    #[derive(Debug, serde::Deserialize, PartialEq)]
    struct App {
      debug: bool,
      hosts: Vec<String>,
      database: Database,
      #[serde(default)]
      missing: Option<u32>,
    }
    let environments = vec!["base".to_string(), "prod".to_string()];
    let app: App = deserialize_env(
      &environments,
      "# as Core renders it\n\
       DEBUG=True\n\
       HOSTS=\"a.example.com, b.example.com,\"\n\
       DATABASE.ADDRESS=db:5432\n\
       DATABASE.PORT=' 5432 '\n",
    )
    .unwrap();
    assert_eq!(
      app,
      App {
        debug: true,
        hosts: vec!["a.example.com".into(), "b.example.com".into()],
        database: Database {
          address: "db:5432".into(),
          port: 5432,
        },
        missing: None,
      }
    );

    for (file, expected) in [
      (
        "DEBUG=hunter2\nHOSTS=\nDATABASE.ADDRESS=x\nDATABASE.PORT=1",
        "at 'debug': invalid value: string [redacted], expected a boolean",
      ),
      (
        "DEBUG=true\nHOSTS=\nDATABASE.ADDRESS=x\nDATABASE.PORT=hunter2",
        "at 'database.port': invalid value: string [redacted], expected u16",
      ),
      (
        "DEBUG=true\nHOSTS=\nDATABASE=hunter2\nDATABASE.PORT=1",
        "line 4: `DATABASE.PORT` conflicts with `DATABASE` (line 3)",
      ),
      ("DEBUG=true", "missing field `hosts`"),
    ] {
      let err =
        deserialize_env::<App>(&environments, file).unwrap_err();
      let message = format!("{err:#}");
      assert!(
        message.starts_with(
          "Failed to deserialize the environments base+prod"
        ),
        "{message}"
      );
      assert!(message.contains(expected), "{file:?}: {message}");
      assert!(!message.contains("hunter2"), "{message}");
      assert!(!format!("{err:?}").contains("hunter2"), "{err:?}");
    }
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
