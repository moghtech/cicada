//! Loading secret environments directly: a stack of environments
//! as an env file, as name / value pairs, or deserialized into a
//! struct the way `envy` reads the process environment.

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
      .field("value", &"<redacted>")
      .field("description", &self.description)
      .finish()
  }
}

/// Loads the given environments merged in order (later ones win on
/// secret name collisions, entries resolved through secret mappings
/// included) in `.env` syntax, as Core renders it: `NAME=value`
/// lines, descriptions as `#` comments above them, values double
/// quoted with escapes where needed. The same as
/// [crate::load] of the reserved path `.env`. An empty list means
/// the environments in `CICADA_ENVIRONMENTS`.
///
/// An audited content read of every listed environment; the device
/// must be granted them by policy.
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

/// [load_env_vars] deserialized into `T` the way `envy` reads the
/// process environment: secret names match the struct's fields
/// case-insensitively (`DB_PASSWORD` fills `db_password`), values
/// coerce into the field's type (numbers, booleans, `Option`,
/// comma separated `Vec`s), and `#[serde(default)]` covers what the
/// environments do not hold.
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
      "Failed to deserialize the environments {} | {e}",
      environments.join("+")
    )
  })
}

#[cfg(test)]
mod tests {
  use super::*;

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
