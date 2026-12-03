//! Loading secret environments directly: a stack of environments
//! as an env file, as name / value pairs, or deserialized into a
//! struct the way `mogh_config` reads a `cicada://.env` source.

use anyhow::Context as _;
use cicada_client::entities::config::REDACTED;
use mogh_env_parser::EnvFileEntry;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::loader;

/// One secret of a loaded environment stack.
///
/// `#[non_exhaustive]`: it carries what Cicada sends of a secret,
/// and a later release can add a field without a break. Read the
/// fields, or match with `..`.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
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
/// [crate::load] of the reserved path `.env`. At least one
/// environment is needed.
///
/// An audited content read of every listed environment; the device
/// must be granted them.
pub fn load_env(environments: Vec<String>) -> anyhow::Result<String> {
  let loader = loader()?;
  loader.load_env_file(environments, Vec::new())
}

/// [load_env] as name / value pairs, values verbatim, ordered by
/// name.
pub fn load_env_vars(
  environments: Vec<String>,
) -> anyhow::Result<Vec<EnvVar>> {
  let loader = loader()?;
  loader.load_env_vars(environments, Vec::new())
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
  let file = loader.env_file(environments.clone(), Vec::new())?;
  deserialize_env(&environments, &file)
}

/// The environments do not have a secret that `keys=` names. A load
/// of the entry gives this error. A refresh drops the entry from the
/// cache, the same as when Cicada rejects the entry, and the change
/// notification lists the entry. The loader does not load only some
/// of the named secrets, and it does not keep a secret that Cicada
/// does not have.
#[derive(Debug)]
pub(crate) struct MissingSecrets {
  /// The environments of the entry, in sequence.
  environments: Vec<String>,
  /// The names that have no secret.
  names: Vec<String>,
}

impl std::fmt::Display for MissingSecrets {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "The environments {} have no secret {} | add the secret in Cicada, or correct keys=",
      self.environments.join("+"),
      self
        .names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect::<Vec<_>>()
        .join(", ")
    )
  }
}

impl std::error::Error for MissingSecrets {}

/// Tells if the error is [MissingSecrets].
pub(crate) fn lacks_secrets(e: &anyhow::Error) -> bool {
  e.downcast_ref::<MissingSecrets>().is_some()
}

/// Selects the secrets that `keys` names from `vars`, the secrets of
/// `environments`. Cicada selects them too. The selection here is
/// for a Cicada that does not know `keys`, and it finds the names
/// that have no secret: the result is then [MissingSecrets]. With no
/// `keys`, the result is `vars`.
pub(crate) fn select(
  vars: Vec<EnvVar>,
  environments: &[String],
  keys: &[String],
) -> anyhow::Result<Vec<EnvVar>> {
  if keys.is_empty() {
    return Ok(vars);
  }
  let names = keys
    .iter()
    .filter(|name| !vars.iter().any(|var| &&var.name == name))
    .cloned()
    .collect::<Vec<_>>();
  if !names.is_empty() {
    return Err(
      MissingSecrets {
        environments: environments.to_vec(),
        names,
      }
      .into(),
    );
  }
  Ok(
    vars
      .into_iter()
      .filter(|var| keys.contains(&var.name))
      .collect(),
  )
}

/// Writes `vars` as an env file, with the function that Cicada uses
/// for its env file ([mogh_env_parser::serialize_env_file]). The
/// description of a secret is a `#` comment above its line. The
/// function clears the values of its copies from memory after it
/// wrote them.
///
/// The loader writes the env file of `keys=` from the secrets
/// ([select]), because the env file of Cicada does not tell which
/// names have no secret.
pub(crate) fn render(
  vars: &[EnvVar],
) -> anyhow::Result<Zeroizing<String>> {
  let mut entries = vars
    .iter()
    .map(|var| EnvFileEntry {
      name: var.name.clone(),
      value: var.value.to_string(),
      description: var.description.clone(),
      ..Default::default()
    })
    .collect::<Vec<_>>();
  let written =
    mogh_env_parser::serialize_env_file(&entries).map(Zeroizing::new);
  for entry in &mut entries {
    drop(Zeroizing::new(std::mem::take(&mut entry.value)));
  }
  written.context("The secrets cannot be written as an env file")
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

  fn var(name: &str, value: &str, description: &str) -> EnvVar {
    EnvVar {
      name: name.into(),
      value: Zeroizing::new(value.into()),
      description: description.into(),
    }
  }

  /// `keys=` selects the named secrets, in the sequence of Cicada.
  /// A name with no secret gives [MissingSecrets] with all such
  /// names. No `keys=` selects all secrets.
  #[test]
  fn select_takes_the_named_secrets() {
    let environments = vec!["base".to_string(), "prod".to_string()];
    let vars = || {
      vec![var("A", "1", ""), var("B", "2", ""), var("C", "3", "")]
    };
    // A Cicada that does not know keys sends all secrets.
    let selected =
      select(vars(), &environments, &["C".into(), "A".into()])
        .unwrap();
    assert_eq!(
      selected
        .iter()
        .map(|var| var.name.as_str())
        .collect::<Vec<_>>(),
      ["A", "C"]
    );
    assert_eq!(select(vars(), &environments, &[]).unwrap().len(), 3);
    let e = select(
      vars(),
      &environments,
      &["A".into(), "X".into(), "Y".into()],
    )
    .unwrap_err();
    assert!(lacks_secrets(&e));
    assert_eq!(
      e.to_string(),
      "The environments base+prod have no secret \"X\", \"Y\" | add the secret in Cicada, or correct keys="
    );
  }

  /// The loader writes the env file of `keys=` with the function of
  /// Cicada: a description is a comment above its line, and the
  /// parser reads the values back as they are.
  #[test]
  fn render_writes_an_env_file_as_cicada_does() {
    let vars = vec![
      var("DB_PASSWORD", "p$ss word", "The database password"),
      var("DB_USER", "app", ""),
    ];
    let file = render(&vars).unwrap();
    assert!(
      file.starts_with("# The database password\nDB_PASSWORD="),
      "{}",
      file.as_str()
    );
    let parsed = mogh_env_parser::parse_env_file(&file).unwrap();
    assert_eq!(
      parsed
        .iter()
        .map(|entry| (entry.name.as_str(), entry.value.as_str()))
        .collect::<Vec<_>>(),
      [("DB_PASSWORD", "p$ss word"), ("DB_USER", "app")]
    );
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
