use std::{ffi::OsString, path::PathBuf, sync::OnceLock};

use cicada_client::entities::config::{
  cicada_config_sources, core::CoreConfig, is_cicada_config_source,
};
use colored::Colorize as _;
use mogh_config::{ConfigLoader, UnknownKey};
use mogh_error::anyhow::Context as _;

mod env;

/// This Core's id, which only tells one Core from another: served
/// at `GET /id` and by `GetCoreInfo`, for another Core using this
/// one as a provider to check the endpoint is not itself. No
/// request is verified with it, and no client needs it.
///
/// Derived from the database by [init_core_id] at startup (so it
/// survives restarts), before anything gets here. The tests, which run without a startup, get a random one.
pub fn core_id() -> &'static str {
  #[cfg(test)]
  {
    CORE_ID.get_or_init(random_core_id)
  }
  #[cfg(not(test))]
  {
    CORE_ID.get().expect("Core's id is derived at startup")
  }
}

static CORE_ID: OnceLock<String> = OnceLock::new();

/// Derives Core's id from the database
/// ([derive_core_id](crate::db::derive_core_id)), once the pool is
/// up: an opaque hash of the Postgres cluster's identifier and the
/// database's oid, so nothing is configured or stored for it. A
/// role that may not ask (`pg_control_system()` revoked from
/// PUBLIC) leaves this process with a random id of its own, with a
/// warning: the probe of a Cicada provider pointing at another
/// instance on the same database then takes it for another Core.
pub async fn init_core_id() -> &'static str {
  if let Some(id) = CORE_ID.get() {
    return id;
  }
  let id = match crate::db::derive_core_id(crate::db::pool()).await {
    Ok(id) => id,
    Err(e) => {
      warn!(
        "Failed to derive Core's id from the database, using one \
        for this process alone (a Cicada provider pointing at \
        another Core instance on this database is not refused as \
        this Core itself). Core's role needs EXECUTE on \
        pg_control_system(), which every role has unless revoked | \
        {:#}",
        e.error
      );
      random_core_id()
    }
  };
  CORE_ID.get_or_init(|| id)
}

/// A random id in the form of a derived one (64 lowercase hex
/// characters): the fallback of [init_core_id], and the tests'.
pub fn random_core_id() -> String {
  data_encoding::HEXLOWER.encode(&rand::random::<[u8; 32]>())
}

/// The hosts Core takes signed requests for (devices, signing keys,
/// other Cores using this one as a provider): the host of `host`
/// and of each of `extra_hosts`, as a client signs it
/// ([cicada_client::url_host]).
///
/// An address no host can be read from is an error, for startup to
/// stop on rather than have requests never verify. The error names
/// the entry and never repeats it (an address may carry userinfo).
pub fn signed_request_hosts(
  config: &CoreConfig,
) -> mogh_error::anyhow::Result<Vec<String>> {
  let mut hosts = Vec::new();
  let host = origin_host(&config.host).context(
    "Invalid 'host' config: not an address like https://cicada.example.com",
  )?;
  hosts.push(host);
  for (index, address) in config.extra_hosts.iter().enumerate() {
    let host = origin_host(address).with_context(|| {
        format!(
          "Invalid 'extra_hosts' config: entry {} of {} is not an address like http://cicada-core:9220",
          index + 1,
          config.extra_hosts.len()
        )
      })?;
    if !hosts.contains(&host) {
      hosts.push(host);
    }
  }
  Ok(hosts)
}

/// The host a client signs for to reach an origin of the config
/// ([cicada_client::url_host]). The address a client is given may
/// carry the credentials of a proxy in front of Core, which
/// `url_host` leaves out of the host (mogh_auth_client 11.1). An
/// origin Core is configured with carries none: `user:password@`
/// there is a mistake, which the auth library refuses for every
/// signed request, so startup stops on it.
fn origin_host(origin: &str) -> mogh_error::anyhow::Result<String> {
  let credentials =
    reqwest::Url::parse(origin.trim()).is_ok_and(|url| {
      !url.username().is_empty() || url.password().is_some()
    });
  if credentials {
    mogh_error::anyhow::bail!(
      "the address carries credentials (user:password@)"
    );
  }
  cicada_client::url_host(origin)
}

/// Core's config, loaded once: see [load_core_config]. A config
/// Core can't load stops it (before logging is set up), with an
/// error naming the file or variable, never a value. The keys of
/// its files no field takes are kept for [warn_unknown_config_keys].
pub fn core_config() -> &'static CoreConfig {
  static CORE_CONFIG: OnceLock<CoreConfig> = OnceLock::new();
  CORE_CONFIG.get_or_init(|| {
    let (config, unknown) = load_core_config_reporting(
      std::env::vars_os().collect(),
      ConfigSources::All,
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    UNKNOWN_CONFIG_KEYS.get_or_init(|| unknown);
    config
  })
}

/// The keys of Core's config files which no config field takes,
/// found loading [core_config] (mogh_config's [UnknownKey]).
static UNKNOWN_CONFIG_KEYS: OnceLock<Vec<UnknownKey>> =
  OnceLock::new();

/// Logs a warning for each key of Core's config files which no
/// config field takes (a typo such as `disable_user_registraton`,
/// or a field renamed or removed): ignored, the setting it meant
/// does nothing. The file and the key are named, never a value. Run
/// once the logger is up (the config loads before it); a correct
/// config logs nothing.
pub fn warn_unknown_config_keys() {
  for key in UNKNOWN_CONFIG_KEYS.get().into_iter().flatten() {
    warn!("{key}");
  }
}

/// The include file of a Core config directory.
const INCLUDE_FILE_NAME: &str = ".ccoreinclude";

/// Which of the config sources [load_core_config] loads.
#[derive(Clone, Copy)]
enum ConfigSources {
  /// Every one: Core's own config, `cicada:` sources included
  /// (mogh_config's `cicada` feature).
  All,
  /// No `cicada:` source, see [probe_config].
  Local,
}

/// The config `ccore --health` probes with: the local config
/// sources and the environment, never a `cicada:` source (C1-19).
///
/// The probe runs as a process of its own every healthcheck
/// interval, and needs `bind_ip`, `port` and `ssl_enabled` only. A
/// `cicada:` source would start a loader device and fetch from the
/// remote Core on each run, and fail while that Core is away,
/// making the orchestrator cycle a healthy Core (what the probe
/// leaves the database and providers out for). A listed `cicada:`
/// source is left out, and the include files are not followed when
/// one of them lists such a source. Set those three where the probe
/// reads them (`CICADA_PORT`, `CICADA_BIND_IP`,
/// `CICADA_SSL_ENABLED`, or a local file) when only a `cicada:`
/// source holds them.
pub fn probe_config() -> mogh_error::anyhow::Result<CoreConfig> {
  // The keys no field takes are the running Core's to report: the
  // probe, a process of its own every interval, stays quiet.
  load_core_config(
    std::env::vars_os().collect(),
    ConfigSources::Local,
  )
}

/// Core's config from the environment `vars`: the config files
/// `CICADA_CONFIG_PATHS` names ([env::loader_env]), then the
/// variables of [env::core_env_source] over them (L2-11: one table
/// of names, mogh_config applying them, instead of a struct
/// mirroring the config and a line per field copying it over).
///
/// What the config files and variables can't say is settled here,
/// after the load: the init admin's username is trimmed, and an
/// empty one names none; the entries of `extra_hosts` are trimmed,
/// blank ones dropped (a list variable's entries already are, the
/// config file's are not).
fn load_core_config(
  vars: Vec<(OsString, OsString)>,
  sources: ConfigSources,
) -> mogh_error::anyhow::Result<CoreConfig> {
  load_core_config_reporting(vars, sources).map(|(config, _)| config)
}

/// [load_core_config], with the keys of the config files which no
/// field takes ([UnknownKey], mogh_config's list: each named by file
/// and path, in the order the files load), returned rather than
/// printed before the logger is up.
fn load_core_config_reporting(
  vars: Vec<(OsString, OsString)>,
  sources: ConfigSources,
) -> mogh_error::anyhow::Result<(CoreConfig, Vec<UnknownKey>)> {
  let loader = env::loader_env()
    .read_vars(vars.iter().cloned())
    .context("Failed to read the config loading variables")?;
  let mut paths = loader
    .config_paths
    .iter()
    .map(PathBuf::as_path)
    .collect::<Vec<_>>();
  let mut include_file_name = INCLUDE_FILE_NAME;
  match sources {
    ConfigSources::All if paths.is_empty() => println!(
      "{}: No config paths found, using default config",
      "INFO".green(),
    ),
    ConfigSources::All => println!(
      "{}: {}: {:?}",
      "INFO".green(),
      "Config File Keywords".dimmed(),
      loader.config_keywords,
    ),
    ConfigSources::Local => {
      // mogh_config loads every include line it reaches, a
      // `cicada:` one too: the includes are left out with it.
      if cicada_config_sources(&paths, include_file_name)
        .iter()
        .any(|source| source.include_file.is_some())
      {
        include_file_name = "";
      }
      paths.retain(|path| !is_cicada_config_source(path));
    }
  }
  let loaded = ConfigLoader {
    paths: &paths,
    match_wildcards: &loader
      .config_keywords
      .iter()
      .map(String::as_str)
      .collect::<Vec<_>>(),
    include_file_name,
    merge_nested: loader.merge_nested_config,
    extend_array: loader.extend_config_arrays,
    debug_print: loader.config_debug,
  }
  .load_with_env_reporting::<CoreConfig>(
    &env::core_env_source().with_vars(vars),
  )
  .context("Failed to load the Cicada Core config")?;
  let mut config = loaded.config;
  config.init_admin_username = config
    .init_admin_username
    .map(|username| username.trim().to_string())
    .filter(|username| !username.is_empty());
  // A PEM key ends in a newline; an empty one is no key.
  config.init_admin_signing_key = config
    .init_admin_signing_key
    .map(|key| key.trim().to_string())
    .filter(|key| !key.is_empty());
  config.extra_hosts = config
    .extra_hosts
    .into_iter()
    .map(|host| host.trim().to_string())
    .filter(|host| !host.is_empty())
    .collect();
  Ok((config, loaded.unknown_keys))
}

/// Startup refuses an auth rate limiter which wouldn't do what it
/// says: zero attempts refuses every authentication attempt,
/// locking the instance out, and a zero window forgets every
/// failure at once, turning the limiter off unannounced (which
/// `auth_rate_limit_disabled` is for, and then the window counts
/// for nothing).
pub fn check_auth_rate_limit(
  config: &CoreConfig,
) -> mogh_error::anyhow::Result<()> {
  if config.auth_rate_limit_max_attempts < 1 {
    return Err(mogh_error::anyhow::anyhow!(
      "Invalid 'auth_rate_limit_max_attempts' config: must be at \
       least 1 (use 'auth_rate_limit_disabled' to turn the \
       limiter off)"
    ));
  }
  if !config.auth_rate_limit_disabled
    && config.auth_rate_limit_window_seconds < 1
  {
    return Err(mogh_error::anyhow::anyhow!(
      "Invalid 'auth_rate_limit_window_seconds' config: must be at \
       least 1 (use 'auth_rate_limit_disabled' to turn the \
       limiter off)"
    ));
  }
  Ok(())
}

/// The longest `database.statement_timeout_secs`: Postgres takes
/// `statement_timeout` in milliseconds up to `i32::MAX`.
pub const MAX_STATEMENT_TIMEOUT_SECS: u64 = i32::MAX as u64 / 1000;

/// Startup refuses a database pool which can't work: no connection
/// at all (`database.max_connections` 0) runs no query, and a
/// `database.statement_timeout_secs` past what Postgres takes fails
/// every connection.
pub fn check_database_pool(
  config: &CoreConfig,
) -> mogh_error::anyhow::Result<()> {
  if config.database.max_connections < 1 {
    return Err(mogh_error::anyhow::anyhow!(
      "Invalid 'database.max_connections' config: must be at least 1"
    ));
  }
  if config.database.statement_timeout_secs
    > MAX_STATEMENT_TIMEOUT_SECS
  {
    return Err(mogh_error::anyhow::anyhow!(
      "Invalid 'database.statement_timeout_secs' config: at most \
       {MAX_STATEMENT_TIMEOUT_SECS} (0 sets none)"
    ));
  }
  Ok(())
}

/// Whether `host` is the example value of the config, however it
/// is written (a trailing slash, the default port, another case):
/// by the host requests are signed for ([cicada_client::url_host]).
pub fn is_example_host(host: &str) -> bool {
  match (
    cicada_client::url_host(host),
    cicada_client::url_host(&CoreConfig::default().host),
  ) {
    (Ok(host), Ok(example)) => host == example,
    _ => false,
  }
}

#[cfg(test)]
mod shipped_files;

#[cfg(test)]
mod tests {
  use super::*;

  /// C1-19 / D15: Core keeps `cicada:` config sources, but the
  /// health probe never loads one: it would start a loader device
  /// and fetch from the remote Core on every probe, and fail (the
  /// orchestrator cycling a healthy Core) while that Core is away.
  /// The probe reads `bind_ip` / `port` / `ssl_enabled` from the
  /// local sources and the environment: a listed `cicada:` source
  /// is left out, and include files are not followed when one of
  /// them lists such a source.
  #[test]
  fn the_health_probe_loads_no_cicada_source() {
    let dir = std::env::temp_dir().join(format!(
      "cicada-core-probe-config-test-{}",
      std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let included = dir.join("included");
    std::fs::create_dir_all(&included).unwrap();
    std::fs::write(
      dir.join("core.config.toml"),
      "port = 9123\nbind_ip = \"127.0.0.2\"\n",
    )
    .unwrap();
    std::fs::write(
      included.join("core.config.toml"),
      "ssl_enabled = true\n",
    )
    .unwrap();
    let probe = |paths: &str, vars: &[(&str, &str)]| {
      load_core_config(
        [("CICADA_CONFIG_PATHS", paths)]
          .iter()
          .chain(vars)
          .map(|(key, value)| (key.into(), value.into()))
          .collect(),
        ConfigSources::Local,
      )
      .unwrap_or_else(|e| panic!("{e:#}"))
    };
    let dir_path = dir.display().to_string();

    // A listed cicada source is left out.
    let config = probe(
      &format!("{dir_path},cicada://core/core.config.toml?env=core"),
      &[],
    );
    assert_eq!(
      (config.port, config.bind_ip.as_str()),
      (9123, "127.0.0.2")
    );
    // Local includes are followed...
    std::fs::write(dir.join(INCLUDE_FILE_NAME), "included\n")
      .unwrap();
    assert!(probe(&dir_path, &[]).ssl_enabled);
    // ...unless an include lists a cicada source: then none is.
    std::fs::write(
      dir.join(INCLUDE_FILE_NAME),
      "included\ncicada:core/override.toml\n",
    )
    .unwrap();
    let config = probe(&dir_path, &[("CICADA_PORT", "9124")]);
    assert!(!config.ssl_enabled);
    // The environment applies as for Core.
    assert_eq!(config.port, 9124);
    let _ = std::fs::remove_dir_all(&dir);
  }

  /// The limiter needs at least one attempt and a window of at least
  /// a second (a 0 window forgets every failure at once, which turns
  /// the limiter off unannounced), unless it is disabled.
  #[test]
  fn auth_rate_limit_is_validated() {
    let check = |max_attempts: u16, window: u64, disabled: bool| {
      check_auth_rate_limit(&CoreConfig {
        auth_rate_limit_max_attempts: max_attempts,
        auth_rate_limit_window_seconds: window,
        auth_rate_limit_disabled: disabled,
        ..Default::default()
      })
    };
    check(5, 15, false).unwrap();
    check(1, 1, false).unwrap();
    let e = format!("{:#}", check(0, 15, false).unwrap_err());
    assert!(e.contains("auth_rate_limit_max_attempts"), "{e}");
    let e = format!("{:#}", check(5, 0, false).unwrap_err());
    assert!(e.contains("auth_rate_limit_window_seconds"), "{e}");
    // A disabled limiter's window counts for nothing.
    check(5, 0, true).unwrap();
  }

  /// The database pool settings: their defaults (a config file
  /// without them included: a statement is cancelled after 60
  /// seconds, so no request holds a pooled connection
  /// indefinitely), and the startup check (at least one connection,
  /// a timeout Postgres takes). Their variables are in
  /// [env](super::env)'s tests.
  #[test]
  fn database_pool_settings_are_read_and_validated() {
    use cicada_client::entities::config::core::DatabaseConfig;
    let defaults = CoreConfig::default().database;
    assert_eq!(
      (defaults.max_connections, defaults.statement_timeout_secs),
      (10, 60)
    );
    let from_file = serde_json::from_value::<DatabaseConfig>(
      serde_json::json!({ "uri": "postgres://db:5432/cicada" }),
    )
    .unwrap();
    assert_eq!(
      (from_file.max_connections, from_file.statement_timeout_secs),
      (10, 60)
    );
    let from_file =
      serde_json::from_value::<DatabaseConfig>(serde_json::json!({
        "max_connections": 4,
        "statement_timeout_secs": 0,
      }))
      .unwrap();
    assert_eq!(
      (from_file.max_connections, from_file.statement_timeout_secs),
      (4, 0)
    );

    let check = |max_connections: u32,
                 statement_timeout_secs: u64| {
      let mut config = CoreConfig::default();
      config.database.max_connections = max_connections;
      config.database.statement_timeout_secs = statement_timeout_secs;
      check_database_pool(&config)
    };
    check(10, 0).unwrap();
    check(1, MAX_STATEMENT_TIMEOUT_SECS).unwrap();
    let e = format!("{:#}", check(0, 0).unwrap_err());
    assert!(e.contains("database.max_connections"), "{e}");
    let e = format!(
      "{:#}",
      check(10, MAX_STATEMENT_TIMEOUT_SECS + 1).unwrap_err()
    );
    assert!(e.contains("database.statement_timeout_secs"), "{e}");
  }

  /// The example `host` is recognized however it is written.
  #[test]
  fn example_host_is_recognized() {
    for host in [
      "https://cicada.example.com",
      "https://cicada.example.com/",
      "https://Cicada.Example.com:443",
    ] {
      assert!(is_example_host(host), "{host}");
    }
    for host in [
      "https://cicada.mycorp.com",
      "https://cicada.example.com:8443",
      "",
    ] {
      assert!(!is_example_host(host), "{host}");
    }
  }

  /// `CICADA_EXTRA_HOSTS` is a comma separated list, and signed
  /// requests are taken for the host of `host` and of each entry.
  #[test]
  fn signed_request_hosts_come_from_host_and_extra_hosts() {
    let config = |vars: &[(&str, &str)]| {
      load_core_config(
        [("CICADA_CONFIG_PATHS", "")]
          .iter()
          .chain(vars)
          .map(|(key, value)| (key.into(), value.into()))
          .collect(),
        ConfigSources::All,
      )
      .unwrap_or_else(|e| panic!("{e:#}"))
    };

    // Only `host` by default.
    let only_host =
      config(&[("CICADA_HOST", "https://Cicada.Example.com/")]);
    assert!(only_host.extra_hosts.is_empty());
    assert_eq!(
      signed_request_hosts(&only_host).unwrap(),
      ["cicada.example.com"]
    );

    // Each entry by its host, a repeat once, blanks dropped.
    let more = config(&[
      ("CICADA_HOST", "https://cicada.example.com"),
      (
        "CICADA_EXTRA_HOSTS",
        "http://cicada-core:9220, http://10.0.0.5:9220,https://cicada.example.com:443,",
      ),
    ]);
    assert_eq!(
      more.extra_hosts,
      [
        "http://cicada-core:9220",
        "http://10.0.0.5:9220",
        "https://cicada.example.com:443"
      ]
    );
    assert_eq!(
      signed_request_hosts(&more).unwrap(),
      ["cicada.example.com", "cicada-core:9220", "10.0.0.5:9220"]
    );
    assert!(
      config(&[("CICADA_EXTRA_HOSTS", "")]).extra_hosts.is_empty()
    );

    // What no host can be read from stops startup, named by its
    // place and never repeated.
    let refused = |vars: &[(&str, &str)]| {
      format!(
        "{:#}",
        signed_request_hosts(&config(vars)).unwrap_err()
      )
    };
    let e = refused(&[("CICADA_HOST", "cicada.example.com")]);
    assert!(e.starts_with("Invalid 'host' config"), "{e}");
    let e = refused(&[(
      "CICADA_HOST",
      "https://admin:secret@cicada.example.com",
    )]);
    assert!(e.starts_with("Invalid 'host' config"), "{e}");
    assert!(e.contains("carries credentials"), "{e}");
    assert!(!e.contains("secret"), "{e}");
    for entry in [
      "cicada-core:9220",
      "https://",
      "https://*.example.com",
      "https://user:secret@",
      // An address with credentials is none requests are signed for.
      "https://user:secret@cicada-core:9220",
      "https://secret@cicada.example.com",
    ] {
      let e = refused(&[
        ("CICADA_HOST", "https://cicada.example.com"),
        ("CICADA_EXTRA_HOSTS", &format!("http://a:9220,{entry}")),
      ]);
      assert!(
        e.starts_with("Invalid 'extra_hosts' config: entry 2 of 2"),
        "{entry}: {e}"
      );
      assert!(!e.contains("secret"), "{e}");
    }
  }
}
