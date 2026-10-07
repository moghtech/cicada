use std::{path::PathBuf, sync::OnceLock};

use cicada_client::entities::config::{
  core::{CoreConfig, DatabaseConfig, Env},
  logger::LogConfig,
};
use colored::Colorize as _;
use mogh_auth_client::config::{
  NamedOauthConfig, OidcConfig, TokenExchangeConfig,
};
use mogh_config::ConfigLoader;
use mogh_error::anyhow::Context as _;
use mogh_pki::RotatableKeyPair;
use mogh_secret_file::{
  maybe_read_item_from_file, maybe_read_list_from_file,
};

/// Core's key pair, which only identifies this Core (its public
/// key tells one Core from another): no request is verified with
/// it. An X25519 pair, as it always was.
///
/// Loaded by [init_core_keys] at startup. Panics when the
/// `private_key` config is no key Core can use, which startup
/// reports as an error before anything gets here.
pub fn core_keys() -> &'static RotatableKeyPair {
  init_core_keys().expect("Core's key pair is loaded at startup")
}

/// Loads Core's key pair (once), for startup to fail with an error
/// on a `private_key` Core can't use, such as an Ed25519 key.
pub fn init_core_keys()
-> mogh_error::anyhow::Result<&'static RotatableKeyPair> {
  static CORE_KEYS: OnceLock<Result<RotatableKeyPair, String>> =
    OnceLock::new();
  CORE_KEYS
    .get_or_init(|| {
      // The tests run without a config (the default key file is
      // outside their reach): a key pair of their own, in memory.
      #[cfg(test)]
      let private_key =
        mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Mutual)
          .unwrap()
          .private
          .as_str()
          .to_string();
      #[cfg(not(test))]
      let private_key = core_config().private_key.clone();
      RotatableKeyPair::from_private_key_spec(
        mogh_pki::PkiKind::Mutual,
        &private_key,
      )
      .map_err(|e| format!("{e:#}"))
    })
    .as_ref()
    .map_err(|e| {
      mogh_error::anyhow::anyhow!(
        "Invalid 'private_key' config (Core's own key pair is an X25519 pair, or a 'file:' path to have one generated) | {e}"
      )
    })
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
    let env: Env = match envy::from_env()
      .context("Failed to parse Cicada Core environment")
    {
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
      let config_keywords = env
        .cicada_config_keywords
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

    apply_env_overrides(env, config)
  })
}

/// The config with the environment's overrides applied: each set
/// variable replaces its field, and a `_FILE` variant (a path to a
/// file holding the value, eg. a docker / kubernetes secret) takes
/// precedence over the plain variable.
fn apply_env_overrides(env: Env, config: CoreConfig) -> CoreConfig {
  CoreConfig {
    title: env.cicada_title.unwrap_or(config.title),
    host: env.cicada_host.unwrap_or(config.host),
    // Blank entries (a trailing comma in the variable) name no
    // address.
    extra_hosts: env
      .cicada_extra_hosts
      .unwrap_or(config.extra_hosts)
      .into_iter()
      .map(|address| address.trim().to_string())
      .filter(|address| !address.is_empty())
      .collect(),
    port: env.cicada_port.unwrap_or(config.port),
    bind_ip: env.cicada_bind_ip.unwrap_or(config.bind_ip),
    jwt_secret: maybe_read_item_from_file(
      env.cicada_jwt_secret_file,
      env.cicada_jwt_secret,
    )
    .unwrap_or(config.jwt_secret),
    jwt_ttl: env.cicada_jwt_ttl.unwrap_or(config.jwt_ttl),
    private_key: maybe_read_item_from_file(
      env.cicada_private_key_file,
      env.cicada_private_key,
    )
    .unwrap_or(config.private_key),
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
    lock_login_credentials_for: env
      .cicada_lock_login_credentials_for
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
        env.cicada_oidc_additional_audiences,
      )
      .unwrap_or(config.oidc.additional_audiences),
      auto_redirect: env
        .cicada_oidc_auto_redirect
        .unwrap_or(config.oidc.auto_redirect),
      additional_scopes: env
        .cicada_oidc_additional_scopes
        .unwrap_or(config.oidc.additional_scopes),
      groups_claim: env
        .cicada_oidc_groups_claim
        .unwrap_or(config.oidc.groups_claim),
      allowed_groups: env
        .cicada_oidc_allowed_groups
        .unwrap_or(config.oidc.allowed_groups),
      admin_groups: env
        .cicada_oidc_admin_groups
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
      audiences: env
        .cicada_oidc_token_exchange_audiences
        .unwrap_or(config.oidc_token_exchange.audiences),
      max_token_age_secs: env
        .cicada_oidc_token_exchange_max_token_age_secs
        .unwrap_or(config.oidc_token_exchange.max_token_age_secs),
    },
    google_oauth_token_exchange: TokenExchangeConfig {
      enabled: env
        .cicada_google_oauth_token_exchange_enabled
        .unwrap_or(config.google_oauth_token_exchange.enabled),
      audiences: env
        .cicada_google_oauth_token_exchange_audiences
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
    trusted_proxies: env
      .cicada_trusted_proxies
      .unwrap_or(config.trusted_proxies),
    header_read_timeout_secs: env
      .cicada_header_read_timeout_secs
      .unwrap_or(config.header_read_timeout_secs),
    cors_allowed_origins: env
      .cicada_cors_allowed_origins
      .unwrap_or(config.cors_allowed_origins),
    cors_allow_credentials: env
      .cicada_cors_allow_credentials
      .unwrap_or(config.cors_allow_credentials),
    session_allow_cross_site: env
      .cicada_session_allow_cross_site
      .unwrap_or(config.session_allow_cross_site),
    audit_read_dedupe_disabled: env
      .cicada_audit_read_dedupe_disabled
      .unwrap_or(config.audit_read_dedupe_disabled),
    audit_log_retention_days: env
      .cicada_audit_log_retention_days
      .unwrap_or(config.audit_log_retention_days),
    logging: LogConfig {
      level: env.cicada_logging_level.unwrap_or(config.logging.level),
      stdio: env.cicada_logging_stdio.unwrap_or(config.logging.stdio),
      pretty: env
        .cicada_logging_pretty
        .unwrap_or(config.logging.pretty),
      location: env
        .cicada_logging_location
        .unwrap_or(config.logging.location),
      ansi: env.cicada_logging_ansi.unwrap_or(config.logging.ansi),
      timestamps: env
        .cicada_logging_timestamps
        .unwrap_or(config.logging.timestamps),
      otlp_endpoint: env
        .cicada_logging_otlp_endpoint
        .unwrap_or(config.logging.otlp_endpoint),
      opentelemetry_service_name: env
        .cicada_logging_opentelemetry_service_name
        .unwrap_or(config.logging.opentelemetry_service_name),
      opentelemetry_scope_name: env
        .cicada_logging_opentelemetry_scope_name
        .unwrap_or(config.logging.opentelemetry_scope_name),
    },
    pretty_startup_config: env
      .cicada_pretty_startup_config
      .unwrap_or(config.pretty_startup_config),
    unsafe_unsanitized_startup_config: env
      .cicada_unsafe_unsanitized_startup_config
      .unwrap_or(config.unsafe_unsanitized_startup_config),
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
    let config = apply_env_overrides(env, CoreConfig::default());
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
    let config = apply_env_overrides(env, CoreConfig::default());
    assert_eq!(config.oidc.client_secret, "plain-secret");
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
      apply_env_overrides(env, CoreConfig::default())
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
      apply_env_overrides(env, CoreConfig::default())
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
      CoreConfig {
        init_admin_username: Some(String::new()),
        ..Default::default()
      },
    );
    assert_eq!(from_config.init_admin_username, None);
    std::fs::remove_dir_all(&dir).unwrap();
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
      apply_env_overrides(env, CoreConfig::default())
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
