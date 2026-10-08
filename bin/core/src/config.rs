use std::{path::PathBuf, sync::OnceLock};

use cicada_client::entities::config::{
  IgnoredEnvVar,
  core::{CoreConfig, DatabaseConfig, ENV_ALIASES, Env},
  default_config_keywords, env_list,
  logger::LogEnv,
  resolve_env_aliases,
};
use colored::Colorize as _;
use mogh_auth_client::config::{
  NamedOauthConfig, OidcConfig, TokenExchangeConfig,
};
use mogh_config::ConfigLoader;
use mogh_error::anyhow::Context as _;
use mogh_secret_file::{
  maybe_read_item_from_file, maybe_read_list_from_file,
};

/// This Core's id, which only tells one Core from another: served
/// at `GET /id` and by `GetCoreInfo`, for another Core using this
/// one as a provider to check the endpoint is not itself. No
/// request is verified with it, and no client needs it.
///
/// Derived from the database by [init_core_id] at startup (the
/// instances sharing a database share it), before anything gets
/// here. The tests, which run without a startup, get a random one.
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
  let host = cicada_client::url_host(&config.host).context(
    "Invalid 'host' config: not an address like https://cicada.example.com",
  )?;
  hosts.push(host);
  for (index, address) in config.extra_hosts.iter().enumerate() {
    let host =
      cicada_client::url_host(address).with_context(|| {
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

pub fn core_config() -> &'static CoreConfig {
  static CORE_CONFIG: OnceLock<CoreConfig> = OnceLock::new();
  CORE_CONFIG.get_or_init(|| {
    let (env, log_env) = match read_env(std::env::vars()) {
      Ok(env) => env,
      Err(e) => {
        panic!("{e:?}");
      }
    };

    let config = if env.cicada_config_paths.is_empty() {
      println!(
        "{}: No config paths found, using default config",
        "INFO".green(),
      );
      CoreConfig::default()
    } else {
      let config_keywords = config_keywords(&env);
      let config_keywords = config_keywords
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();

      println!(
        "{}: {}: {config_keywords:?}",
        "INFO".green(),
        "Config File Keywords".dimmed(),
      );

      (ConfigLoader {
        paths: &env
          .cicada_config_paths
          .iter()
          .map(PathBuf::as_path)
          .collect::<Vec<_>>(),
        match_wildcards: &config_keywords,
        include_file_name: ".ccoreinclude",
        merge_nested: env.cicada_merge_nested_config,
        extend_array: env.cicada_extend_config_arrays,
        debug_print: env.cicada_config_debug,
      })
      .load::<CoreConfig>()
      .expect("Failed at parsing config from paths")
    };

    apply_env_overrides(env, &log_env, config)
  })
}

/// Core's variables among `vars`, and the logging ones it shares
/// with Periphery. A field set under both of its names (an alias
/// and the canonical one) is read under one, with a warning
/// ([resolve_env_aliases]), rather than fail the environment.
fn read_env(
  vars: impl IntoIterator<Item = (String, String)>,
) -> mogh_error::anyhow::Result<(Env, LogEnv)> {
  let (vars, ignored) = resolve_env_aliases(vars, ENV_ALIASES);
  for IgnoredEnvVar { used, ignored } in ignored {
    // Before logger init: printed like the other startup notes.
    println!(
      "{}: Both {used} and {ignored} are set, using {used} and ignoring {ignored}",
      "WARN".yellow(),
    );
  }
  let env = envy::from_iter(vars.clone())
    .context("Failed to parse Cicada Core environment")?;
  let log_env = envy::from_iter(vars)
    .context("Failed to parse Cicada Core logging environment")?;
  Ok((env, log_env))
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

/// `CICADA_CONFIG_KEYWORDS`, its entries trimmed ([env_list]). Left
/// blank it counts as unset, the default patterns, rather than as
/// one matching no file.
fn config_keywords(env: &Env) -> Vec<String> {
  env_list(Some(env.cicada_config_keywords.clone()))
    .unwrap_or_else(default_config_keywords)
}

/// The config with the environment's overrides applied: each set
/// variable replaces its field, and a `_FILE` variant (a path to a
/// file holding the value, eg. a docker / kubernetes secret) takes
/// precedence over the plain variable. A list variable's entries
/// are trimmed, and one left blank counts as unset ([env_list]).
fn apply_env_overrides(
  env: Env,
  log_env: &LogEnv,
  config: CoreConfig,
) -> CoreConfig {
  CoreConfig {
    title: env.cicada_title.unwrap_or(config.title),
    host: env.cicada_host.unwrap_or(config.host),
    // The config file's blank entries name no address either.
    extra_hosts: env_list(env.cicada_extra_hosts).unwrap_or_else(
      || env_list(Some(config.extra_hosts)).unwrap_or_default(),
    ),
    port: env.cicada_port.unwrap_or(config.port),
    bind_ip: env.cicada_bind_ip.unwrap_or(config.bind_ip),
    jwt_secret: maybe_read_item_from_file(
      env.cicada_jwt_secret_file,
      env.cicada_jwt_secret,
    )
    .unwrap_or(config.jwt_secret),
    jwt_ttl: env.cicada_jwt_ttl.unwrap_or(config.jwt_ttl),
    database: DatabaseConfig {
      uri: maybe_read_item_from_file(
        env.cicada_database_uri_file,
        env.cicada_database_uri,
      )
      .unwrap_or(config.database.uri),
      username: maybe_read_item_from_file(
        env.cicada_database_username_file,
        env.cicada_database_username,
      )
      .unwrap_or(config.database.username),
      password: maybe_read_item_from_file(
        env.cicada_database_password_file,
        env.cicada_database_password,
      )
      .unwrap_or(config.database.password),
      db_name: env
        .cicada_database_db_name
        .unwrap_or(config.database.db_name),
      max_connections: env
        .cicada_database_max_connections
        .unwrap_or(config.database.max_connections),
      statement_timeout_secs: env
        .cicada_database_statement_timeout_secs
        .unwrap_or(config.database.statement_timeout_secs),
    },
    local_auth: env.cicada_local_auth.unwrap_or(config.local_auth),
    // The username set to nothing (an empty variable, or an empty
    // string in the file) names no init admin.
    init_admin_username: maybe_read_item_from_file(
      env.cicada_init_admin_username_file,
      env.cicada_init_admin_username,
    )
    .or(config.init_admin_username)
    .map(|username| username.trim().to_string())
    .filter(|username| !username.is_empty()),
    init_admin_password: maybe_read_item_from_file(
      env.cicada_init_admin_password_file,
      env.cicada_init_admin_password,
    )
    .unwrap_or(config.init_admin_password),
    disable_user_registration: env
      .cicada_disable_user_registration
      .unwrap_or(config.disable_user_registration),
    enable_new_users: env
      .cicada_enable_new_users
      .unwrap_or(config.enable_new_users),
    lock_login_credentials_for: env_list(
      env.cicada_lock_login_credentials_for,
    )
    .unwrap_or(config.lock_login_credentials_for),
    oidc: OidcConfig {
      enabled: env.cicada_oidc_enabled.unwrap_or(config.oidc.enabled),
      provider: env
        .cicada_oidc_provider
        .unwrap_or(config.oidc.provider),
      redirect_host: env
        .cicada_oidc_redirect_host
        .unwrap_or(config.oidc.redirect_host),
      client_id: maybe_read_item_from_file(
        env.cicada_oidc_client_id_file,
        env.cicada_oidc_client_id,
      )
      .unwrap_or(config.oidc.client_id),
      client_secret: maybe_read_item_from_file(
        env.cicada_oidc_client_secret_file,
        env.cicada_oidc_client_secret,
      )
      .unwrap_or(config.oidc.client_secret),
      use_full_email: env
        .cicada_oidc_use_full_email
        .unwrap_or(config.oidc.use_full_email),
      additional_audiences: maybe_read_list_from_file(
        env.cicada_oidc_additional_audiences_file,
        env_list(env.cicada_oidc_additional_audiences),
      )
      .unwrap_or(config.oidc.additional_audiences),
      auto_redirect: env
        .cicada_oidc_auto_redirect
        .unwrap_or(config.oidc.auto_redirect),
      additional_scopes: env_list(env.cicada_oidc_additional_scopes)
        .unwrap_or(config.oidc.additional_scopes),
      groups_claim: env
        .cicada_oidc_groups_claim
        .unwrap_or(config.oidc.groups_claim),
      allowed_groups: env_list(env.cicada_oidc_allowed_groups)
        .unwrap_or(config.oidc.allowed_groups),
      admin_groups: env_list(env.cicada_oidc_admin_groups)
        .unwrap_or(config.oidc.admin_groups),
    },
    github_oauth: NamedOauthConfig {
      enabled: env
        .cicada_github_oauth_enabled
        .unwrap_or(config.github_oauth.enabled),
      client_id: maybe_read_item_from_file(
        env.cicada_github_oauth_client_id_file,
        env.cicada_github_oauth_client_id,
      )
      .unwrap_or(config.github_oauth.client_id),
      client_secret: maybe_read_item_from_file(
        env.cicada_github_oauth_client_secret_file,
        env.cicada_github_oauth_client_secret,
      )
      .unwrap_or(config.github_oauth.client_secret),
    },
    google_oauth: NamedOauthConfig {
      enabled: env
        .cicada_google_oauth_enabled
        .unwrap_or(config.google_oauth.enabled),
      client_id: maybe_read_item_from_file(
        env.cicada_google_oauth_client_id_file,
        env.cicada_google_oauth_client_id,
      )
      .unwrap_or(config.google_oauth.client_id),
      client_secret: maybe_read_item_from_file(
        env.cicada_google_oauth_client_secret_file,
        env.cicada_google_oauth_client_secret,
      )
      .unwrap_or(config.google_oauth.client_secret),
    },
    oidc_token_exchange: TokenExchangeConfig {
      enabled: env
        .cicada_oidc_token_exchange_enabled
        .unwrap_or(config.oidc_token_exchange.enabled),
      audiences: env_list(env.cicada_oidc_token_exchange_audiences)
        .unwrap_or(config.oidc_token_exchange.audiences),
      max_token_age_secs: env
        .cicada_oidc_token_exchange_max_token_age_secs
        .unwrap_or(config.oidc_token_exchange.max_token_age_secs),
    },
    google_oauth_token_exchange: TokenExchangeConfig {
      enabled: env
        .cicada_google_oauth_token_exchange_enabled
        .unwrap_or(config.google_oauth_token_exchange.enabled),
      audiences: env_list(
        env.cicada_google_oauth_token_exchange_audiences,
      )
      .unwrap_or(config.google_oauth_token_exchange.audiences),
      max_token_age_secs: env
        .cicada_google_oauth_token_exchange_max_token_age_secs
        .unwrap_or(
          config.google_oauth_token_exchange.max_token_age_secs,
        ),
    },
    // Config file only: the rules don't fit environment variables.
    trusted_issuers: config.trusted_issuers,
    reauthentication_window_seconds: env
      .cicada_reauthentication_window_seconds
      .unwrap_or(config.reauthentication_window_seconds),
    signed_request_timestamp_tolerance_ms: env
      .cicada_signed_request_timestamp_tolerance_ms
      .unwrap_or(config.signed_request_timestamp_tolerance_ms),
    auth_rate_limit_disabled: env
      .cicada_auth_rate_limit_disabled
      .unwrap_or(config.auth_rate_limit_disabled),
    auth_rate_limit_max_attempts: env
      .cicada_auth_rate_limit_max_attempts
      .unwrap_or(config.auth_rate_limit_max_attempts),
    auth_rate_limit_window_seconds: env
      .cicada_auth_rate_limit_window_seconds
      .unwrap_or(config.auth_rate_limit_window_seconds),
    trusted_proxies: env_list(env.cicada_trusted_proxies)
      .unwrap_or(config.trusted_proxies),
    header_read_timeout_secs: env
      .cicada_header_read_timeout_secs
      .unwrap_or(config.header_read_timeout_secs),
    cors_allowed_origins: env_list(env.cicada_cors_allowed_origins)
      .unwrap_or(config.cors_allowed_origins),
    cors_allow_credentials: env
      .cicada_cors_allow_credentials
      .unwrap_or(config.cors_allow_credentials),
    session_allow_cross_site: env
      .cicada_session_allow_cross_site
      .unwrap_or(config.session_allow_cross_site),
    disable_implied_group_access: env
      .cicada_disable_implied_group_access
      .unwrap_or(config.disable_implied_group_access),
    audit_read_dedupe_disabled: env
      .cicada_audit_read_dedupe_disabled
      .unwrap_or(config.audit_read_dedupe_disabled),
    audit_log_retention_days: env
      .cicada_audit_log_retention_days
      .unwrap_or(config.audit_log_retention_days),
    logging: log_env.logging(config.logging),
    pretty_startup_config: log_env
      .pretty_startup_config(config.pretty_startup_config),
    unsafe_unsanitized_startup_config: log_env
      .unsafe_unsanitized_startup_config(
        config.unsafe_unsanitized_startup_config,
      ),
    ssl_enabled: env.cicada_ssl_enabled.unwrap_or(config.ssl_enabled),
    ssl_key_file: env
      .cicada_ssl_key_file
      .unwrap_or(config.ssl_key_file),
    ssl_cert_file: env
      .cicada_ssl_cert_file
      .unwrap_or(config.ssl_cert_file),
    repo_cache_path: env
      .cicada_repo_cache_path
      .unwrap_or(config.repo_cache_path),
    first_key_path: env
      .cicada_first_key_path
      .unwrap_or(config.first_key_path),
    skip_first_key_creation: env
      .cicada_skip_first_key_creation
      .unwrap_or(config.skip_first_key_creation),
    ui_path: env.cicada_ui_path.unwrap_or(config.ui_path),
    ui_index_force_no_cache: env
      .cicada_ui_index_force_no_cache
      .unwrap_or(config.ui_index_force_no_cache),
  }
}

#[cfg(test)]
mod shipped_files;

#[cfg(test)]
mod tests {
  use super::*;

  /// The `_FILE` variants of the login provider credentials are
  /// read (trimmed; a list comma separated) and take precedence
  /// over the plain variables, the aliases included.
  #[test]
  fn file_overrides_apply_to_the_login_providers() {
    let dir = std::env::temp_dir().join(format!(
      "cicada-core-config-test-{}",
      std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, contents: &str| {
      let path = dir.join(name);
      std::fs::write(&path, contents).unwrap();
      path.display().to_string()
    };
    let vars = [
      ("CICADA_OIDC_CLIENT_ID_FILE", file("oidc_id", "oidc-id\n")),
      ("CICADA_OIDC_CLIENT_SECRET", String::from("plain-secret")),
      (
        "CICADA_OIDC_CLIENT_SECRET_FILE",
        file("oidc_secret", "oidc-secret\n"),
      ),
      (
        "CICADA_OIDC_ADDITIONAL_AUDIENCES_FILE",
        file("oidc_audiences", "aud-a, aud-b,\n"),
      ),
      ("CICADA_GITHUB_OAUTH_ID_FILE", file("github_id", "gh-id")),
      (
        "CICADA_GITHUB_OAUTH_CLIENT_SECRET_FILE",
        file("github_secret", "gh-secret"),
      ),
      (
        "CICADA_GOOGLE_OAUTH_CLIENT_ID_FILE",
        file("google_id", "google-id"),
      ),
      (
        "CICADA_GOOGLE_OAUTH_SECRET_FILE",
        file("google_secret", "google-secret"),
      ),
    ];
    let env: Env = envy::from_iter(
      vars
        .into_iter()
        .map(|(key, value)| (key.to_string(), value)),
    )
    .unwrap();
    let config = apply_env_overrides(
      env,
      &LogEnv::default(),
      CoreConfig::default(),
    );
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(config.oidc.client_id, "oidc-id");
    assert_eq!(config.oidc.client_secret, "oidc-secret");
    assert_eq!(config.oidc.additional_audiences, ["aud-a", "aud-b"]);
    assert_eq!(config.github_oauth.client_id, "gh-id");
    assert_eq!(config.github_oauth.client_secret, "gh-secret");
    assert_eq!(config.google_oauth.client_id, "google-id");
    assert_eq!(config.google_oauth.client_secret, "google-secret");

    // The plain variables apply without a file.
    let env: Env = envy::from_iter([(
      String::from("CICADA_OIDC_CLIENT_SECRET"),
      String::from("plain-secret"),
    )])
    .unwrap();
    let config = apply_env_overrides(
      env,
      &LogEnv::default(),
      CoreConfig::default(),
    );
    assert_eq!(config.oidc.client_secret, "plain-secret");
  }

  /// The logging variables, read like Periphery reads them
  /// ([LogEnv]), apply over the config file's logging and the
  /// startup config log switches.
  #[test]
  fn logging_env_overrides_apply() {
    use cicada_client::entities::config::logger::{
      LogConfig, LogLevel,
    };
    let log_env: LogEnv = envy::from_iter(
      [
        ("CICADA_LOGGING_LEVEL", "debug"),
        ("CICADA_LOGGING_PRETTY", "true"),
        ("CICADA_LOGGING_OTLP_ENDPOINT", "http://otel:4318"),
        ("CICADA_PRETTY_STARTUP_CONFIG", "true"),
        ("CICADA_UNSAFE_UNSANITIZED_STARTUP_CONFIG", "true"),
      ]
      .map(|(key, value)| (key.to_string(), value.to_string())),
    )
    .unwrap();
    let env = || -> Env {
      envy::from_iter(std::iter::empty::<(String, String)>()).unwrap()
    };
    let config =
      apply_env_overrides(env(), &log_env, CoreConfig::default());
    assert_eq!(config.logging.level, LogLevel::Debug);
    assert!(config.logging.pretty);
    assert_eq!(config.logging.otlp_endpoint, "http://otel:4318");
    assert_eq!(
      config.logging.opentelemetry_service_name,
      LogConfig::default().opentelemetry_service_name
    );
    assert!(config.pretty_startup_config);
    assert!(config.unsafe_unsanitized_startup_config);
    // Unset: the config file's values.
    let file = CoreConfig {
      logging: LogConfig {
        level: LogLevel::Warn,
        ..Default::default()
      },
      pretty_startup_config: true,
      ..Default::default()
    };
    let config = apply_env_overrides(env(), &LogEnv::default(), file);
    assert_eq!(config.logging.level, LogLevel::Warn);
    assert!(config.pretty_startup_config);
    assert!(!config.unsafe_unsanitized_startup_config);
  }

  /// A variable set under both of its names (a serde alias and the
  /// canonical one, eg. from an old compose file and a new one)
  /// doesn't fail the environment (a panic before logging is set
  /// up): the canonical name wins, unless it is set but blank.
  #[test]
  fn env_aliases_set_with_their_canonical_names_resolve() {
    let read = |vars: &[(&str, &str)]| {
      read_env(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
      )
      .map(|(env, _)| env)
    };
    let env = read(&[
      ("CICADA_GITHUB_OAUTH_ID", "old-id"),
      ("CICADA_GITHUB_OAUTH_CLIENT_ID", "new-id"),
      ("cicada_google_oauth_client_secret_file", "/run/new"),
      ("CICADA_GOOGLE_OAUTH_SECRET_FILE", "/run/old"),
      ("CICADA_CONFIG_PATH", "/config/old"),
      ("CICADA_CONFIG_PATHS", "/config/new"),
      ("CICADA_CONFIG_KEYWORD", "*old.*"),
      ("CICADA_CONFIG_KEYWORDS", "*new.*"),
    ])
    .unwrap();
    assert_eq!(
      env.cicada_github_oauth_client_id.as_deref(),
      Some("new-id")
    );
    assert_eq!(
      env.cicada_google_oauth_client_secret_file,
      Some(PathBuf::from("/run/new"))
    );
    assert_eq!(
      env.cicada_config_paths,
      [PathBuf::from("/config/new")]
    );
    assert_eq!(env.cicada_config_keywords, ["*new.*"]);
    // A blank canonical name doesn't shadow the alias.
    let env = read(&[
      ("CICADA_GITHUB_OAUTH_CLIENT_SECRET", " "),
      ("CICADA_GITHUB_OAUTH_SECRET", "old-secret"),
    ])
    .unwrap();
    assert_eq!(
      env.cicada_github_oauth_client_secret.as_deref(),
      Some("old-secret")
    );
    // Either name alone, as before.
    let env = read(&[("CICADA_GOOGLE_OAUTH_ID", "id")]).unwrap();
    assert_eq!(
      env.cicada_google_oauth_client_id.as_deref(),
      Some("id")
    );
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
  /// without them included), the environment's overrides, and the
  /// startup check (at least one connection, a timeout Postgres
  /// takes).
  #[test]
  fn database_pool_settings_are_read_and_validated() {
    use cicada_client::entities::config::core::DatabaseConfig;
    let defaults = CoreConfig::default().database;
    assert_eq!(
      (defaults.max_connections, defaults.statement_timeout_secs),
      (10, 0)
    );
    let from_file = serde_json::from_value::<DatabaseConfig>(
      serde_json::json!({ "uri": "postgres://db:5432/cicada" }),
    )
    .unwrap();
    assert_eq!(
      (from_file.max_connections, from_file.statement_timeout_secs),
      (10, 0)
    );
    let from_file =
      serde_json::from_value::<DatabaseConfig>(serde_json::json!({
        "max_connections": 4,
        "statement_timeout_secs": 60,
      }))
      .unwrap();
    assert_eq!(
      (from_file.max_connections, from_file.statement_timeout_secs),
      (4, 60)
    );

    let with_env = |vars: &[(&str, &str)]| {
      let env: Env = envy::from_iter(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
      )
      .unwrap();
      let mut config = CoreConfig::default();
      config.database.max_connections = 4;
      config.database.statement_timeout_secs = 60;
      apply_env_overrides(env, &LogEnv::default(), config)
    };
    // Unset, the file's values stay.
    let config = with_env(&[]);
    assert_eq!(
      (
        config.database.max_connections,
        config.database.statement_timeout_secs
      ),
      (4, 60)
    );
    let config = with_env(&[
      ("CICADA_DATABASE_MAX_CONNECTIONS", "25"),
      ("CICADA_DATABASE_STATEMENT_TIMEOUT_SECS", "0"),
    ]);
    assert_eq!(
      (
        config.database.max_connections,
        config.database.statement_timeout_secs
      ),
      (25, 0)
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

  /// The init admin's username and password come from the file
  /// variants first, then the plain variables, then the config
  /// file; an empty username names no init admin.
  #[test]
  fn init_admin_env_overrides_apply() {
    let dir = std::env::temp_dir().join(format!(
      "cicada-core-config-init-admin-test-{}",
      std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, contents: &str| {
      let path = dir.join(name);
      std::fs::write(&path, contents).unwrap();
      path.display().to_string()
    };
    let config = |vars: &[(&str, String)]| {
      let env: Env = envy::from_iter(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.clone())),
      )
      .unwrap();
      apply_env_overrides(
        env,
        &LogEnv::default(),
        CoreConfig::default(),
      )
    };

    // Nothing set: no init admin, the default password.
    let none = config(&[]);
    assert_eq!(none.init_admin_username, None);
    assert_eq!(
      none.init_admin_password,
      cicada_client::entities::config::core::DEFAULT_INIT_ADMIN_PASSWORD
    );

    // The plain variables.
    let plain = config(&[
      ("CICADA_INIT_ADMIN_USERNAME", String::from(" admin ")),
      ("CICADA_INIT_ADMIN_PASSWORD", String::from("plain-password")),
    ]);
    assert_eq!(plain.init_admin_username.as_deref(), Some("admin"));
    assert_eq!(plain.init_admin_password, "plain-password");

    // The file variants win over the plain ones (trimmed).
    let files = config(&[
      ("CICADA_INIT_ADMIN_USERNAME", String::from("plain-admin")),
      (
        "CICADA_INIT_ADMIN_USERNAME_FILE",
        file("username", "file-admin\n"),
      ),
      ("CICADA_INIT_ADMIN_PASSWORD", String::from("plain-password")),
      (
        "CICADA_INIT_ADMIN_PASSWORD_FILE",
        file("password", "file-password\n"),
      ),
    ]);
    assert_eq!(
      files.init_admin_username.as_deref(),
      Some("file-admin")
    );
    assert_eq!(files.init_admin_password, "file-password");

    // An empty username (a blank variable, or a blank file) is no
    // init admin, and does not fall back to the config file's.
    for empty in [String::new(), String::from("  ")] {
      let env: Env = envy::from_iter([(
        String::from("CICADA_INIT_ADMIN_USERNAME"),
        empty,
      )])
      .unwrap();
      let config = apply_env_overrides(
        env,
        &LogEnv::default(),
        CoreConfig {
          init_admin_username: Some(String::from("from-file")),
          ..Default::default()
        },
      );
      assert_eq!(config.init_admin_username, None);
    }
    let env: Env = envy::from_iter([(
      String::from("CICADA_INIT_ADMIN_USERNAME_FILE"),
      file("blank", "\n"),
    )])
    .unwrap();
    assert_eq!(
      apply_env_overrides(
        env,
        &LogEnv::default(),
        CoreConfig::default()
      )
      .init_admin_username,
      None
    );
    // The config file's own value applies without a variable, and
    // an empty one there is none either.
    let env: Env =
      envy::from_iter(std::iter::empty::<(String, String)>())
        .unwrap();
    let from_config = apply_env_overrides(
      env.clone(),
      &LogEnv::default(),
      CoreConfig {
        init_admin_username: Some(String::from("config-admin")),
        ..Default::default()
      },
    );
    assert_eq!(
      from_config.init_admin_username.as_deref(),
      Some("config-admin")
    );
    let from_config = apply_env_overrides(
      env,
      &LogEnv::default(),
      CoreConfig {
        init_admin_username: Some(String::new()),
        ..Default::default()
      },
    );
    assert_eq!(from_config.init_admin_username, None);
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// Every list variable is comma separated: each entry trimmed,
  /// blank ones dropped, so `a, b,` is `a` and `b` (the consumers
  /// compare entries exactly). A variable left blank counts as
  /// unset: the config file's list stays.
  #[test]
  fn list_overrides_are_trimmed() {
    let config = |vars: &[(&str, &str)], config: CoreConfig| {
      let env: Env = envy::from_iter(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
      )
      .unwrap();
      apply_env_overrides(env, &LogEnv::default(), config)
    };
    let lists = [
      "CICADA_LOCK_LOGIN_CREDENTIALS_FOR",
      "CICADA_OIDC_ADDITIONAL_AUDIENCES",
      "CICADA_OIDC_ADDITIONAL_SCOPES",
      "CICADA_OIDC_ALLOWED_GROUPS",
      "CICADA_OIDC_ADMIN_GROUPS",
      "CICADA_OIDC_TOKEN_EXCHANGE_AUDIENCES",
      "CICADA_GOOGLE_OAUTH_TOKEN_EXCHANGE_AUDIENCES",
      "CICADA_TRUSTED_PROXIES",
      "CICADA_CORS_ALLOWED_ORIGINS",
      "CICADA_EXTRA_HOSTS",
    ];
    let all = |config: &CoreConfig| {
      [
        config.lock_login_credentials_for.clone(),
        config.oidc.additional_audiences.clone(),
        config.oidc.additional_scopes.clone(),
        config.oidc.allowed_groups.clone(),
        config.oidc.admin_groups.clone(),
        config.oidc_token_exchange.audiences.clone(),
        config.google_oauth_token_exchange.audiences.clone(),
        config.trusted_proxies.clone(),
        config.cors_allowed_origins.clone(),
        config.extra_hosts.clone(),
      ]
    };
    let set = lists.map(|name| (name, " a, b ,, "));
    for (name, list) in
      lists.iter().zip(all(&config(&set, Default::default())))
    {
      assert_eq!(list, ["a", "b"], "{name}");
    }
    // Blank: the config file's list stays (for `allowed_groups`, an
    // empty list would admit everyone, a blank entry no one).
    let file = CoreConfig {
      lock_login_credentials_for: vec![String::from("file")],
      oidc: OidcConfig {
        additional_audiences: vec![String::from("file")],
        additional_scopes: vec![String::from("file")],
        allowed_groups: vec![String::from("file")],
        admin_groups: vec![String::from("file")],
        ..Default::default()
      },
      oidc_token_exchange: TokenExchangeConfig {
        audiences: vec![String::from("file")],
        ..Default::default()
      },
      google_oauth_token_exchange: TokenExchangeConfig {
        audiences: vec![String::from("file")],
        ..Default::default()
      },
      trusted_proxies: vec![String::from("file")],
      cors_allowed_origins: vec![String::from("file")],
      extra_hosts: vec![String::from("file")],
      ..Default::default()
    };
    let keywords = |value: &str| {
      config_keywords(
        &envy::from_iter([(
          String::from("CICADA_CONFIG_KEYWORDS"),
          String::from(value),
        )])
        .unwrap(),
      )
    };
    assert_eq!(
      keywords(" *config.*, *local.* ,"),
      ["*config.*", "*local.*"]
    );
    for blank in ["", " ", " , "] {
      assert_eq!(keywords(blank), ["*config.*"], "{blank:?}");
      let set = lists.map(|name| (name, blank));
      for (name, list) in
        lists.iter().zip(all(&config(&set, file.clone())))
      {
        assert_eq!(list, ["file"], "{name} = {blank:?}");
      }
    }
  }

  /// `CICADA_EXTRA_HOSTS` is a comma separated list, and signed
  /// requests are taken for the host of `host` and of each entry.
  #[test]
  fn signed_request_hosts_come_from_host_and_extra_hosts() {
    let config = |vars: &[(&str, &str)]| {
      let env: Env = envy::from_iter(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
      )
      .unwrap();
      apply_env_overrides(
        env,
        &LogEnv::default(),
        CoreConfig::default(),
      )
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

  /// Implied group access is on unless the config or
  /// `CICADA_DISABLE_IMPLIED_GROUP_ACCESS` turns it off.
  #[test]
  fn implied_group_access_env_override() {
    let with = |vars: &[(&str, &str)]| {
      let env: Env = envy::from_iter(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
      )
      .unwrap();
      apply_env_overrides(
        env,
        &LogEnv::default(),
        CoreConfig::default(),
      )
      .disable_implied_group_access
    };
    assert!(!with(&[]));
    assert!(with(&[("CICADA_DISABLE_IMPLIED_GROUP_ACCESS", "true")]));
    assert!(!with(&[(
      "CICADA_DISABLE_IMPLIED_GROUP_ACCESS",
      "false"
    )]));
  }
}
