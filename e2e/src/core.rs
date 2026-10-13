//! A throwaway Core: the freshly built `target/debug/ccore` on a
//! database of its own (created and dropped by the harness on the
//! Postgres `DATABASE_URL` names), configured from the shipped
//! config with an init admin, logging to the module's scratch
//! directory, with a typed client logged in as that admin.
//!
//! TODO(e2e): port from the scratchpad recipes: the config is the
//! shipped `config/core.config.toml` with `host`, `port`, `local_auth`,
//! `init_admin_username` / `init_admin_password`, `database.uri`,
//! `first_key_path`, `repo_cache_path` and `ui_path` set, plus whatever
//! the module appends (a `[[trusted_issuers]]` block goes at the END
//! of the file). Core has no `/health` route: readiness is the login
//! answering. Pods inside a cluster reach the host Core at the docker
//! bridge address, which `extra_hosts` has to carry for signed
//! requests.

use std::path::PathBuf;

use cicada_client::sync::CicadaClient;
use mogh_error::anyhow;

/// How a module wants its Core.
pub struct CoreOptions {
  /// The module's name: names the database (`cicada_e2e_{module}`)
  /// and the scratch directory.
  pub module: String,
  /// The port Core listens on (127.0.0.1); each module its own, so
  /// a module's leftovers never answer another's requests.
  pub port: u16,
  /// Appended to the config file (TOML), after the generated part.
  pub config_tail: String,
  /// Hosts Core accepts signed requests for besides its own
  /// (`extra_hosts`): the docker bridge address, for pods.
  pub extra_hosts: Vec<String>,
}

/// A running Core, stopped and its database dropped when dropped.
pub struct Core {
  /// `http://127.0.0.1:{port}`.
  pub address: String,
  /// The admin's client, for the module's setup and assertions.
  pub client: CicadaClient,
  /// Where the config, keys and `core.log` are.
  pub scratch: PathBuf,
}

impl Core {
  pub fn start(_options: CoreOptions) -> anyhow::Result<Core> {
    todo!("start ccore on a fresh database: see the module docs")
  }

  /// The log so far, for assertions on what Core said.
  pub fn log(&self) -> String {
    std::fs::read_to_string(self.scratch.join("core.log"))
      .unwrap_or_default()
  }
}
