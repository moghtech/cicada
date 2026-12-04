//! Core's environment, read as the last config source by
//! mogh_config's [EnvSource] (L2-11): each variable of
//! [core_env_source] overrides one config field, whatever the config
//! files hold. Every variable follows the [EnvSource] rules: names
//! in any case, `<NAME>_FILE` holding the value in a file (eg. a
//! docker secret, read trimmed, winning over `<NAME>`), a blank
//! value counting as unset (the config file's value stays), the
//! older names still read (with a warning when the current name is
//! set too), and errors naming the variable, never its value.

use cicada_client::entities::config::core::CoreConfig;
use mogh_config::{EnvSource, LoaderEnv};

/// The settings of the config loading itself, read from the
/// environment before the config files (they say which files):
/// mogh_config's table of them under `CICADA_`
/// (`CICADA_CONFIG_PATHS` / `_PATH`, `CICADA_CONFIG_KEYWORDS` /
/// `_KEYWORD`, `CICADA_MERGE_NESTED_CONFIG`,
/// `CICADA_EXTEND_CONFIG_ARRAYS`, `CICADA_CONFIG_DEBUG`). The config
/// paths default to `/config`, which in the image holds the bundled
/// default config (`/config/.default.config.toml`); set blank, no
/// config file is loaded (the defaults, with the environment). A
/// `cicada://` path loads from another Cicada (never in the health
/// probe, see [super::probe_config]).
pub(super) fn loader_env() -> LoaderEnv {
  LoaderEnv::new("CICADA_")
    .default_paths(["/config"])
    .allow_empty_paths()
}

/// The older names of variables, still read: `(older, current)`.
/// With both set, the current one is used and the older one ignored
/// with a warning (unless the current one is blank).
pub(super) const ALIASES: [(&str, &str); 4] = [
  ("CICADA_GITHUB_OAUTH_ID", "CICADA_GITHUB_OAUTH_CLIENT_ID"),
  (
    "CICADA_GITHUB_OAUTH_SECRET",
    "CICADA_GITHUB_OAUTH_CLIENT_SECRET",
  ),
  ("CICADA_GOOGLE_OAUTH_ID", "CICADA_GOOGLE_OAUTH_CLIENT_ID"),
  (
    "CICADA_GOOGLE_OAUTH_SECRET",
    "CICADA_GOOGLE_OAUTH_CLIENT_SECRET",
  ),
];

/// The config fields the config type also takes under another key
/// (`#[serde(alias)]`), which a config file may use: `(field, key)`.
/// The file's value moves to the field's own key before a variable
/// sets the field, so the field isn't there twice.
const KEY_ALIASES: [(&str, &str); 6] = [
  ("oidc.client_id", "id"),
  ("oidc.client_secret", "secret"),
  ("github_oauth.client_id", "id"),
  ("github_oauth.client_secret", "secret"),
  ("google_oauth.client_id", "id"),
  ("google_oauth.client_secret", "secret"),
];

/// The login provider tables a config file may also spell flat, as
/// top-level keys with a prefix (`oidc_enabled` for `oidc.enabled`):
/// `(table, prefix)`. The spelling of the config template and the
/// docs; the table spelling loads too, and the variables are the
/// same either way (`CICADA_OIDC_ENABLED`).
const FLAT_PREFIXES: [(&str, &str); 5] = [
  ("oidc", "oidc_"),
  ("oidc_token_exchange", "oidc_token_exchange_"),
  ("github_oauth", "github_oauth_"),
  ("google_oauth", "google_oauth_"),
  (
    "google_oauth_token_exchange",
    "google_oauth_token_exchange_",
  ),
];

/// Core's environment variables, see the module docs. The table is
/// derived from the config type: every leaf of `CoreConfig::default()`
/// (as it serializes, so a field added to the config gets its
/// variable with it), named `CICADA_` and its path uppercased. The
/// older names, the keys a field is also read under and the tables
/// spelled flat are listed here, as the type doesn't carry them.
pub(super) fn core_env_source() -> EnvSource {
  let env = ALIASES.into_iter().fold(
    EnvSource::new("CICADA_").fields_of(&CoreConfig::default()),
    |env, (older, current)| env.alias(older, current),
  );
  let env = KEY_ALIASES
    .into_iter()
    .fold(env, |env, (path, key)| env.key_alias(path, key));
  FLAT_PREFIXES
    .into_iter()
    .fold(env, |env, (path, prefix)| env.flat_prefix(path, prefix))
    // A security header is left out when empty, which the
    // environment must be able to say: blank sends no header,
    // rather than leaving the default policy.
    .allow_empty(["CICADA_CONTENT_SECURITY_POLICY"])
}

#[cfg(test)]
mod tests {
  use std::{ffi::OsString, path::PathBuf};

  use cicada_client::entities::{
    Timelength,
    config::{
      core::CoreConfig,
      logger::{LogLevel, StdioLogMode},
    },
  };
  use mogh_auth_client::config::PostQuantumSignatures;

  use super::{
    super::{ConfigSources, load_core_config},
    ALIASES, core_env_source, loader_env,
  };

  /// A temporary directory, removed on drop.
  struct TestDir(PathBuf);

  impl TestDir {
    fn new(name: &str) -> TestDir {
      let path = std::env::temp_dir().join(format!(
        "cicada-core-env-test-{}-{name}",
        std::process::id()
      ));
      let _ = std::fs::remove_dir_all(&path);
      std::fs::create_dir_all(&path).unwrap();
      TestDir(path)
    }

    fn write(&self, file: &str, contents: &str) -> String {
      let path = self.0.join(file);
      std::fs::write(&path, contents).unwrap();
      path.display().to_string()
    }

    fn path(&self) -> String {
      self.0.display().to_string()
    }
  }

  impl Drop for TestDir {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  /// Loads the config as Core does, with `vars` as its whole
  /// environment. Without a CICADA_CONFIG_PATH(S) of its own, no
  /// config file is read (not the `/config` of the test host).
  fn load(
    vars: &[(&str, &str)],
  ) -> mogh_error::anyhow::Result<CoreConfig> {
    let mut env = vars
      .iter()
      .map(|(name, value)| {
        (OsString::from(name), OsString::from(value))
      })
      .collect::<Vec<_>>();
    if !vars.iter().any(|(name, _)| {
      name.to_ascii_uppercase().starts_with("CICADA_CONFIG_PATH")
    }) {
      env.push(("CICADA_CONFIG_PATHS".into(), "".into()));
    }
    load_core_config(env, ConfigSources::All)
  }

  /// D-L9: the keys of the config files which no field takes come
  /// back beside the config, as mogh_config names them (file and
  /// path, never a value), for Core to log once its logger is up; a
  /// correct file gives none, and the variables are never checked.
  #[test]
  fn unknown_config_keys_are_reported() {
    let dir = TestDir::new("unknown-keys");
    let report = |contents: &str| {
      let path = dir.write("core.config.toml", contents);
      let (config, unknown) =
        super::super::load_core_config_reporting(
          vec![
            ("CICADA_CONFIG_PATHS".into(), path.into()),
            ("CICADA_TITEL".into(), "not checked".into()),
          ],
          ConfigSources::All,
        )
        .unwrap();
      (
        config.title,
        unknown
          .iter()
          .map(|key| (key.path.clone(), key.to_string()))
          .collect::<Vec<_>>(),
      )
    };
    assert_eq!(report("title = \"Fine\"\n"), ("Fine".into(), vec![]));
    let (title, unknown) =
      report("title = \"Kept\"\ntitel = \"hunter2\"\n");
    assert_eq!(title, "Kept");
    assert_eq!(unknown.len(), 1, "{unknown:?}");
    assert_eq!(unknown[0].0, "titel");
    assert!(
      unknown[0].1.contains("is no config field"),
      "{unknown:?}"
    );
    assert!(!unknown[0].1.contains("hunter2"), "{unknown:?}");
  }

  /// A variable, a value of it, and whether the config holds it.
  struct Row {
    var: &'static str,
    value: &'static str,
    check: fn(&CoreConfig) -> bool,
  }

  macro_rules! rows {
    ($($var:literal = $value:literal => $check:expr;)*) => {
      &[$(Row { var: $var, value: $value, check: $check },)*]
    };
  }

  /// Every variable Core reads, by the name it had before the
  /// environment became a mogh_config source (the fields of the
  /// `Env` and `LogEnv` structs it was read into): each keeps
  /// working under that name. Each value differs from the default.
  const ROWS: &[Row] = rows! {
    "CICADA_TITLE" = "Env Title" => |c| c.title == "Env Title";
    "CICADA_HOST" = "https://cicada.env.example" => |c| c.host == "https://cicada.env.example";
    "CICADA_EXTRA_HOSTS" = "http://cicada-core:9220, http://10.0.0.5:9220," => |c| c.extra_hosts == ["http://cicada-core:9220", "http://10.0.0.5:9220"];
    "CICADA_PORT" = "9999" => |c| c.port == 9999;
    "CICADA_BIND_IP" = "127.0.0.2" => |c| c.bind_ip == "127.0.0.2";
    "CICADA_JWT_SECRET" = "env-jwt-secret" => |c| c.jwt_secret == "env-jwt-secret";
    "CICADA_JWT_TTL" = "3-day" => |c| c.jwt_ttl == Timelength::ThreeDays;
    "CICADA_DATABASE_URI" = "postgres://env:5432/cicada" => |c| c.database.uri == "postgres://env:5432/cicada";
    "CICADA_DATABASE_USERNAME" = "env-user" => |c| c.database.username == "env-user";
    "CICADA_DATABASE_PASSWORD" = "env-password" => |c| c.database.password == "env-password";
    "CICADA_DATABASE_DB_NAME" = "env_db" => |c| c.database.db_name == "env_db";
    "CICADA_DATABASE_MAX_CONNECTIONS" = "25" => |c| c.database.max_connections == 25;
    "CICADA_DATABASE_STATEMENT_TIMEOUT_SECS" = "0" => |c| c.database.statement_timeout_secs == 0;
    "CICADA_LOCAL_AUTH" = "true" => |c| c.local_auth;
    "CICADA_INIT_ADMIN_USERNAME" = " env-admin " => |c| c.init_admin_username.as_deref() == Some("env-admin");
    "CICADA_INIT_ADMIN_PASSWORD" = "env-admin-password" => |c| c.init_admin_password == "env-admin-password";
    "CICADA_INIT_ADMIN_SIGNING_KEY" = "MCowBQYDK2VwAyEAenvpublickey" => |c| c.init_admin_signing_key.as_deref() == Some("MCowBQYDK2VwAyEAenvpublickey");
    "CICADA_INIT_ADMIN_SIGNING_KEY_NAME" = "terraform" => |c| c.init_admin_signing_key_name == "terraform";
    "CICADA_INIT_ADMIN_SIGNING_KEY_EXPIRES" = "90d" => |c| c.init_admin_signing_key_expires == "90d";
    "CICADA_INIT_ADMIN_SIGNING_KEY_CIDR_WHITELIST" = "10.0.0.0/8, 192.168.1.1" => |c| c.init_admin_signing_key_cidr_whitelist == ["10.0.0.0/8", "192.168.1.1"];
    "CICADA_DISABLE_USER_REGISTRATION" = "true" => |c| c.disable_user_registration;
    "CICADA_ENABLE_NEW_USERS" = "true" => |c| c.enable_new_users;
    "CICADA_LOCK_LOGIN_CREDENTIALS_FOR" = "demo, admin" => |c| c.lock_login_credentials_for == ["demo", "admin"];
    "CICADA_OIDC_ENABLED" = "true" => |c| c.oidc.enabled;
    "CICADA_OIDC_PROVIDER" = "https://oidc.env.example" => |c| c.oidc.provider == "https://oidc.env.example";
    "CICADA_OIDC_REDIRECT_HOST" = "https://oidc.public.example" => |c| c.oidc.redirect_host == "https://oidc.public.example";
    "CICADA_OIDC_CLIENT_ID" = "env-oidc-client" => |c| c.oidc.client_id == "env-oidc-client";
    "CICADA_OIDC_CLIENT_SECRET" = "env-oidc-secret" => |c| c.oidc.client_secret == "env-oidc-secret";
    "CICADA_OIDC_USE_FULL_EMAIL" = "true" => |c| c.oidc.use_full_email;
    "CICADA_OIDC_ADDITIONAL_AUDIENCES" = "cli, other" => |c| c.oidc.additional_audiences == ["cli", "other"];
    "CICADA_OIDC_AUTO_REDIRECT" = "true" => |c| c.oidc.auto_redirect;
    "CICADA_OIDC_ADDITIONAL_SCOPES" = "groups,roles" => |c| c.oidc.additional_scopes == ["groups", "roles"];
    "CICADA_OIDC_GROUPS_CLAIM" = "realm_access.roles" => |c| c.oidc.groups_claim == "realm_access.roles";
    "CICADA_OIDC_ALLOWED_GROUPS" = " users ,ops," => |c| c.oidc.allowed_groups == ["users", "ops"];
    "CICADA_GITHUB_OAUTH_ENABLED" = "true" => |c| c.github_oauth.enabled;
    "CICADA_GITHUB_OAUTH_CLIENT_ID" = "env-github-id" => |c| c.github_oauth.client_id == "env-github-id";
    "CICADA_GITHUB_OAUTH_CLIENT_SECRET" = "env-github-secret" => |c| c.github_oauth.client_secret == "env-github-secret";
    "CICADA_GOOGLE_OAUTH_ENABLED" = "true" => |c| c.google_oauth.enabled;
    "CICADA_GOOGLE_OAUTH_CLIENT_ID" = "env-google-id" => |c| c.google_oauth.client_id == "env-google-id";
    "CICADA_GOOGLE_OAUTH_CLIENT_SECRET" = "env-google-secret" => |c| c.google_oauth.client_secret == "env-google-secret";
    "CICADA_OIDC_TOKEN_EXCHANGE_ENABLED" = "true" => |c| c.oidc_token_exchange.enabled;
    "CICADA_OIDC_TOKEN_EXCHANGE_AUDIENCES" = "cli" => |c| c.oidc_token_exchange.audiences == ["cli"];
    "CICADA_OIDC_TOKEN_EXCHANGE_MAX_TOKEN_AGE_SECS" = "300" => |c| c.oidc_token_exchange.max_token_age_secs == 300;
    "CICADA_GOOGLE_OAUTH_TOKEN_EXCHANGE_ENABLED" = "true" => |c| c.google_oauth_token_exchange.enabled;
    "CICADA_GOOGLE_OAUTH_TOKEN_EXCHANGE_AUDIENCES" = "a, b" => |c| c.google_oauth_token_exchange.audiences == ["a", "b"];
    "CICADA_GOOGLE_OAUTH_TOKEN_EXCHANGE_MAX_TOKEN_AGE_SECS" = "120" => |c| c.google_oauth_token_exchange.max_token_age_secs == 120;
    "CICADA_REAUTHENTICATION_WINDOW_SECONDS" = "60" => |c| c.reauthentication_window_seconds == 60;
    "CICADA_SIGNED_REQUEST_TIMESTAMP_TOLERANCE_MS" = "5000" => |c| c.signed_request_timestamp_tolerance_ms == 5000;
    "CICADA_SIGNED_REQUEST_POST_QUANTUM_SIGNATURES" = "required" => |c| c.signed_request_post_quantum_signatures == PostQuantumSignatures::Required;
    "CICADA_AUTH_RATE_LIMIT_DISABLED" = "true" => |c| c.auth_rate_limit_disabled;
    "CICADA_AUTH_RATE_LIMIT_MAX_ATTEMPTS" = "9" => |c| c.auth_rate_limit_max_attempts == 9;
    "CICADA_AUTH_RATE_LIMIT_WINDOW_SECONDS" = "45" => |c| c.auth_rate_limit_window_seconds == 45;
    "CICADA_AUTH_LOGIN_START_LIMIT" = "10" => |c| c.auth_login_start_limit == 10;
    "CICADA_AUTH_LOGIN_START_WINDOW_SECONDS" = "30" => |c| c.auth_login_start_window_seconds == 30;
    "CICADA_TRUSTED_PROXIES" = "10.0.0.1, private" => |c| c.trusted_proxies == ["10.0.0.1", "private"];
    "CICADA_HEADER_READ_TIMEOUT_SECS" = "620" => |c| c.header_read_timeout_secs == 620;
    "CICADA_CORS_ALLOWED_ORIGINS" = "https://a.example, https://b.example" => |c| c.cors_allowed_origins == ["https://a.example", "https://b.example"];
    "CICADA_CORS_ALLOW_CREDENTIALS" = "true" => |c| c.cors_allow_credentials;
    "CICADA_SESSION_ALLOW_CROSS_SITE" = "true" => |c| c.session_allow_cross_site;
    "CICADA_CONTENT_SECURITY_POLICY" = "default-src 'none'" => |c| c.content_security_policy == "default-src 'none'";
    "CICADA_DISABLE_IMPLIED_GROUP_ACCESS" = "true" => |c| c.disable_implied_group_access;
    "CICADA_DISABLE_USER_IMPLIED_GROUP_ACCESS" = "true" => |c| c.disable_user_implied_group_access == Some(true);
    "CICADA_DISABLE_DEVICE_IMPLIED_GROUP_ACCESS" = "false" => |c| c.disable_device_implied_group_access == Some(false);
    "CICADA_AUDIT_READ_DEDUPE_DISABLED" = "true" => |c| c.audit_read_dedupe_disabled;
    "CICADA_AUDIT_LOG_RETENTION_DAYS" = "30" => |c| c.audit_log_retention_days == 30;
    "CICADA_DEVICE_LOG_RETENTION_CAP" = "100" => |c| c.device_log_retention_cap == 100;
    "CICADA_DEVICE_LOG_RETENTION_DAYS" = "14" => |c| c.device_log_retention_days == 14;
    "CICADA_DEFAULT_CHECKPOINT_RETENTION" = "3" => |c| c.default_checkpoint_retention == 3;
    "CICADA_LOGGING_LEVEL" = "debug" => |c| c.logging.level == LogLevel::Debug;
    "CICADA_LOGGING_STDIO" = "json" => |c| c.logging.stdio == StdioLogMode::Json;
    "CICADA_LOGGING_PRETTY" = "true" => |c| c.logging.pretty;
    "CICADA_LOGGING_LOCATION" = "true" => |c| c.logging.location;
    "CICADA_LOGGING_ANSI" = "false" => |c| !c.logging.ansi;
    "CICADA_LOGGING_TIMESTAMPS" = "false" => |c| !c.logging.timestamps;
    "CICADA_LOGGING_OTLP_ENDPOINT" = "http://otel:4318" => |c| c.logging.otlp_endpoint == "http://otel:4318";
    "CICADA_LOGGING_OPENTELEMETRY_SERVICE_NAME" = "env-service" => |c| c.logging.opentelemetry_service_name == "env-service";
    "CICADA_LOGGING_OPENTELEMETRY_SCOPE_NAME" = "env-scope" => |c| c.logging.opentelemetry_scope_name == "env-scope";
    "CICADA_PRETTY_STARTUP_CONFIG" = "true" => |c| c.pretty_startup_config;
    "CICADA_UNSAFE_UNSANITIZED_STARTUP_CONFIG" = "true" => |c| c.unsafe_unsanitized_startup_config;
    "CICADA_SSL_ENABLED" = "true" => |c| c.ssl_enabled;
    "CICADA_SSL_KEY_FILE" = "/env/ssl/key.pem" => |c| c.ssl_key_file == "/env/ssl/key.pem";
    "CICADA_SSL_CERT_FILE" = "/env/ssl/cert.pem" => |c| c.ssl_cert_file == "/env/ssl/cert.pem";
    "CICADA_REPO_CACHE_DIRECTORY" = "/env/repo-cache" => |c| c.repo_cache_directory == "/env/repo-cache";
    "CICADA_KEY_DIRECTORY" = "/env/keys" => |c| c.key_directory == "/env/keys";
    "CICADA_SKIP_FIRST_KEY_CREATION" = "true" => |c| c.skip_first_key_creation;
    "CICADA_SKIP_BASE_POLICY_CREATION" = "true" => |c| c.skip_base_policy_creation;
    "CICADA_UI_DIRECTORY" = "/env/ui" => |c| c.ui_directory == "/env/ui";
    "CICADA_UI_INDEX_FORCE_NO_CACHE" = "true" => |c| c.ui_index_force_no_cache;
  };

  /// The older names, still read.
  const OLD_NAME_ROWS: &[Row] = rows! {
    "CICADA_GITHUB_OAUTH_ID" = "old-github-id" => |c| c.github_oauth.client_id == "old-github-id";
    "CICADA_GITHUB_OAUTH_SECRET" = "old-github-secret" => |c| c.github_oauth.client_secret == "old-github-secret";
    "CICADA_GOOGLE_OAUTH_ID" = "old-google-id" => |c| c.google_oauth.client_id == "old-google-id";
    "CICADA_GOOGLE_OAUTH_SECRET" = "old-google-secret" => |c| c.google_oauth.client_secret == "old-google-secret";
  };

  fn check_values(rows: &[Row]) {
    for Row { var, value, check } in rows {
      let config = load(&[(var, value)])
        .unwrap_or_else(|e| panic!("{var} | {e:#}"));
      assert!(check(&config), "{var}={value}");
      // In any case, as envy read them.
      let lower = var.to_ascii_lowercase();
      let config = load(&[(&lower, value)])
        .unwrap_or_else(|e| panic!("{lower} | {e:#}"));
      assert!(check(&config), "{lower}={value}");
    }
  }

  fn check_files(rows: &[Row], dir: &TestDir) {
    for (index, Row { var, value, check }) in rows.iter().enumerate()
    {
      // Docker secrets end in a newline: the contents are trimmed.
      let path =
        dir.write(&format!("{var}.{index}"), &format!("{value}\n"));
      let file_var = format!("{var}_FILE");
      let config = load(&[(&file_var, &path)])
        .unwrap_or_else(|e| panic!("{file_var} | {e:#}"));
      assert!(check(&config), "{file_var} holding {value}");
    }
  }

  #[test]
  fn every_variable_sets_its_field() {
    check_values(ROWS);
  }

  /// Every variable can be given as a file (a docker secret), not
  /// only the 13 secret-bearing ones which had a `_FILE` before.
  #[test]
  fn every_variable_can_be_given_as_a_file() {
    check_files(ROWS, &TestDir::new("files"));
  }

  #[test]
  fn the_old_variable_names_still_set_their_field() {
    check_values(OLD_NAME_ROWS);
    check_files(OLD_NAME_ROWS, &TestDir::new("old-names"));
    // With both names set, the current one wins (the old one is
    // ignored with a warning), unless it is blank.
    let config = load(&[
      ("CICADA_GITHUB_OAUTH_ID", "old-id"),
      ("CICADA_GITHUB_OAUTH_CLIENT_ID", "new-id"),
      ("CICADA_GOOGLE_OAUTH_SECRET", "old-secret"),
      ("cicada_google_oauth_client_secret", "new-secret"),
      ("CICADA_GITHUB_OAUTH_CLIENT_SECRET", " "),
      ("CICADA_GITHUB_OAUTH_SECRET", "old-github-secret"),
    ])
    .unwrap();
    assert_eq!(config.github_oauth.client_id, "new-id");
    assert_eq!(config.google_oauth.client_secret, "new-secret");
    assert_eq!(
      config.github_oauth.client_secret,
      "old-github-secret"
    );
  }

  /// A `_FILE` variable wins over the plain one of its name. The
  /// variable's own name, plain or `_FILE`, wins over its old name in
  /// either form (the old name is read only while the own one is
  /// unset), as mogh_config's one alias rule says.
  #[test]
  fn a_file_wins_over_the_plain_variable() {
    let dir = TestDir::new("file-wins");
    let file = dir.write("secret", "from-the-file\n");
    let secret = |vars: &[(&str, &str)]| {
      load(vars).unwrap().github_oauth.client_secret
    };
    for (plain, file_var) in [
      (
        "CICADA_GITHUB_OAUTH_CLIENT_SECRET",
        "CICADA_GITHUB_OAUTH_CLIENT_SECRET_FILE",
      ),
      (
        "CICADA_GITHUB_OAUTH_SECRET",
        "CICADA_GITHUB_OAUTH_SECRET_FILE",
      ),
    ] {
      assert_eq!(
        secret(&[(plain, "plain-value"), (file_var, &file)]),
        "from-the-file",
        "{file_var}"
      );
    }
    assert_eq!(
      secret(&[
        ("CICADA_GITHUB_OAUTH_CLIENT_SECRET", "plain-value"),
        ("CICADA_GITHUB_OAUTH_SECRET_FILE", &file),
      ]),
      "plain-value"
    );
    assert_eq!(
      secret(&[
        ("CICADA_GITHUB_OAUTH_CLIENT_SECRET_FILE", &file),
        ("CICADA_GITHUB_OAUTH_SECRET", "plain-value"),
      ]),
      "from-the-file"
    );
    let config = load(&[
      ("CICADA_JWT_SECRET", "plain-value"),
      ("CICADA_JWT_SECRET_FILE", &file),
    ])
    .unwrap();
    assert_eq!(config.jwt_secret, "from-the-file");
  }

  /// Compose files template optional variables as `${X:-}`, which
  /// sets them blank: a blank variable (or `_FILE`, or a file holding
  /// nothing) leaves the config file's value, a list of nothing but
  /// commas too. A blank string used to set "" (a blank init admin
  /// username named none, ignoring the file's), and a blank number,
  /// boolean or timelength stopped Core.
  #[test]
  fn blank_variables_leave_the_config_file_value() {
    let dir = TestDir::new("blank");
    dir.write(
      "core.config.toml",
      "title = \"File Title\"\nport = 9221\nlocal_auth = true\n\
       jwt_ttl = \"2-day\"\njwt_secret = \"file-jwt-secret\"\n\
       init_admin_username = \"file-admin\"\n\
       trusted_proxies = [\"10.0.0.1\"]\n\
       [oidc]\nclient_secret = \"file-secret\"\n\
       allowed_groups = [\"file-group\"]\n",
    );
    let empty = dir.write("empty", "\n");
    let config = load(&[
      ("CICADA_CONFIG_PATHS", &dir.path()),
      ("CICADA_TITLE", ""),
      ("CICADA_INIT_ADMIN_USERNAME", " "),
      ("CICADA_OIDC_ALLOWED_GROUPS", " , "),
      ("CICADA_TRUSTED_PROXIES", ""),
      ("CICADA_PORT", ""),
      ("CICADA_LOCAL_AUTH", " "),
      ("CICADA_JWT_TTL", ""),
      ("CICADA_JWT_SECRET_FILE", ""),
      ("CICADA_OIDC_CLIENT_SECRET_FILE", &empty),
    ])
    .unwrap();
    assert_eq!(config.title, "File Title");
    assert_eq!(
      config.init_admin_username.as_deref(),
      Some("file-admin")
    );
    assert_eq!(config.oidc.allowed_groups, ["file-group"]);
    assert_eq!(config.trusted_proxies, ["10.0.0.1"]);
    assert_eq!(config.port, 9221);
    assert!(config.local_auth);
    assert_eq!(config.jwt_ttl, Timelength::TwoDays);
    assert_eq!(config.jwt_secret, "file-jwt-secret");
    assert_eq!(config.oidc.client_secret, "file-secret");
    // A blank `_FILE` leaves the plain variable.
    let config = load(&[
      ("CICADA_JWT_SECRET_FILE", " "),
      ("CICADA_JWT_SECRET", "a-plain-secret"),
    ])
    .unwrap();
    assert_eq!(config.jwt_secret, "a-plain-secret");
  }

  /// The Content-Security-Policy is sent by default, the policy
  /// mogh_ui's README names ("Content Security Policy", copied
  /// exactly; the config template states it too), and the
  /// environment can empty it: set blank, no header, rather than
  /// the config file's value (or the default) staying.
  #[test]
  fn the_content_security_policy_is_on_by_default_and_empties() {
    use cicada_client::entities::config::core::DEFAULT_CONTENT_SECURITY_POLICY;
    assert_eq!(
      DEFAULT_CONTENT_SECURITY_POLICY,
      "default-src 'self'; style-src 'self' 'unsafe-inline'; \
      img-src 'self' data: https:; worker-src 'self' blob:; \
      object-src 'none'; base-uri 'self'; frame-ancestors 'self'; \
      form-action 'self'"
    );
    assert_eq!(
      load(&[]).unwrap().content_security_policy,
      DEFAULT_CONTENT_SECURITY_POLICY
    );
    let dir = TestDir::new("csp");
    let template = std::fs::read_to_string(concat!(
      env!("CARGO_MANIFEST_DIR"),
      "/../../config/core.config.toml"
    ))
    .unwrap();
    dir.write("core.config.toml", &template);
    let config =
      load(&[("CICADA_CONFIG_PATHS", &dir.path())]).unwrap();
    assert_eq!(
      config.content_security_policy,
      DEFAULT_CONTENT_SECURITY_POLICY
    );
    for blank in ["", " "] {
      let config = load(&[
        ("CICADA_CONFIG_PATHS", &dir.path()),
        ("CICADA_CONTENT_SECURITY_POLICY", blank),
      ])
      .unwrap();
      assert_eq!(config.content_security_policy, "", "{blank:?}");
    }
  }

  /// The policy reaches every response through the server config
  /// (mogh_server's security headers), and an empty one sends no
  /// header at all.
  #[tokio::test]
  async fn the_content_security_policy_is_sent_unless_empty() {
    use axum::{Router, body::Body, http::Request, routing::get};
    use cicada_client::entities::config::core::DEFAULT_CONTENT_SECURITY_POLICY;
    use tower::ServiceExt as _;
    let sent = async |config: CoreConfig| {
      let app = mogh_server::configure_app(
        Router::new().route("/", get(|| async { "ok" })),
        &&config,
      )
      .unwrap();
      app
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap()
        .headers()
        .get("content-security-policy")
        .map(|value| value.to_str().unwrap().to_string())
    };
    assert_eq!(
      sent(CoreConfig::default()).await.as_deref(),
      Some(DEFAULT_CONTENT_SECURITY_POLICY)
    );
    assert_eq!(
      sent(CoreConfig {
        content_security_policy: String::new(),
        ..CoreConfig::default()
      })
      .await,
      None
    );
  }

  /// Core's own app under the DEFAULT policy (D-C18, mogh_server
  /// 4.0): `/docs` is answered with the policy plus the two sources
  /// the Scalar page loads (its script from jsDelivr, its fonts),
  /// so it renders without an operator adding them; the UI's pages
  /// and the api keep the plain policy, without them.
  #[tokio::test]
  async fn the_docs_page_gets_its_sources_and_the_ui_does_not() {
    use axum::{body::Body, http::Request};
    use cicada_client::entities::config::core::DEFAULT_CONTENT_SECURITY_POLICY;
    use tower::ServiceExt as _;
    const SCRIPT: &str = "https://cdn.jsdelivr.net/npm/@scalar/";
    const FONTS: &str = "https://fonts.scalar.com";
    let config = CoreConfig::default();
    assert_eq!(
      config.content_security_policy,
      DEFAULT_CONTENT_SECURITY_POLICY
    );
    let app = mogh_server::configure_app(crate::api::app(), &&config)
      .unwrap();
    let policy = async |path: &str| {
      let response = app
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
      response
        .headers()
        .get("content-security-policy")
        .map(|value| value.to_str().unwrap().to_string())
        .unwrap_or_else(|| panic!("{path}: no policy"))
    };
    let docs = policy("/docs").await;
    assert!(
      docs.starts_with(DEFAULT_CONTENT_SECURITY_POLICY),
      "{docs}"
    );
    assert!(
      docs.contains(&format!("script-src 'self' {SCRIPT}")),
      "{docs}"
    );
    assert!(
      docs.contains(&format!("font-src 'self' {FONTS}")),
      "{docs}"
    );
    for path in ["/", "/environments", "/version"] {
      assert_eq!(
        policy(path).await,
        DEFAULT_CONTENT_SECURITY_POLICY,
        "{path}"
      );
    }
  }

  /// A value the field can't take stops Core with an error naming the
  /// variable, never the value (which may be a secret: envy's error
  /// quoted it). Booleans and numbers are read trimmed, booleans in
  /// any case.
  #[test]
  fn errors_name_the_variable_never_the_value() {
    for (var, value) in [
      ("CICADA_PORT", "hunter2"),
      ("CICADA_JWT_TTL", "hunter2"),
      ("CICADA_LOCAL_AUTH", "hunter2"),
      ("CICADA_LOGGING_LEVEL", "hunter2"),
      ("CICADA_DATABASE_MAX_CONNECTIONS", "hunter2"),
    ] {
      let e = format!("{:#}", load(&[(var, value)]).unwrap_err());
      assert!(e.contains(var), "{var} | {e}");
      assert!(!e.contains("hunter2"), "{var} | {e}");
    }
    let dir = TestDir::new("errors");
    let missing = dir.0.join("missing").display().to_string();
    let e = format!(
      "{:#}",
      load(&[("CICADA_DATABASE_PASSWORD_FILE", &missing)])
        .unwrap_err()
    );
    assert!(e.contains("CICADA_DATABASE_PASSWORD_FILE"), "{e}");
    assert!(e.contains(&missing), "{e}");
    let config = load(&[
      ("CICADA_PORT", " 9221 "),
      ("CICADA_LOCAL_AUTH", "TRUE"),
      ("CICADA_SSL_ENABLED", " true\n"),
    ])
    .unwrap();
    assert_eq!(config.port, 9221);
    assert!(config.local_auth && config.ssl_enabled);
  }

  /// A variable of a config file section sets that field only: the
  /// file's other fields of the section stay, also those under a
  /// field's other key in the file (`id` for `client_id`).
  #[test]
  fn variables_set_one_field_of_a_config_file_section() {
    let dir = TestDir::new("sections");
    dir.write(
      "core.config.toml",
      "[database]\nuri = \"postgres://file:5432/cicada\"\n\
       max_connections = 4\n\n\
       [github_oauth]\nenabled = true\nid = \"file-id\"\n\
       secret = \"file-secret\"\n\n\
       [logging]\nlevel = \"warn\"\nansi = false\n",
    );
    let config = load(&[
      ("CICADA_CONFIG_PATHS", &dir.path()),
      ("CICADA_DATABASE_PASSWORD", "env-password"),
      ("CICADA_GITHUB_OAUTH_CLIENT_SECRET", "env-github-secret"),
      ("CICADA_LOGGING_PRETTY", "true"),
    ])
    .unwrap();
    assert_eq!(config.database.uri, "postgres://file:5432/cicada");
    assert_eq!(config.database.max_connections, 4);
    assert_eq!(config.database.password, "env-password");
    assert!(config.github_oauth.enabled);
    assert_eq!(config.github_oauth.client_id, "file-id");
    assert_eq!(
      config.github_oauth.client_secret,
      "env-github-secret"
    );
    assert_eq!(config.logging.level, LogLevel::Warn);
    assert!(!config.logging.ansi && config.logging.pretty);
    // The variable of a field the file sets under its other key wins.
    let config = load(&[
      ("CICADA_CONFIG_PATHS", &dir.path()),
      ("CICADA_GITHUB_OAUTH_ID", "env-id"),
    ])
    .unwrap();
    assert_eq!(config.github_oauth.client_id, "env-id");
    assert_eq!(config.github_oauth.client_secret, "file-secret");
  }

  /// The login provider tables spelled flat, as the config template
  /// does (`oidc_enabled`), or as tables (`[google_oauth]`): both
  /// load, the longest prefix tells `oidc_token_exchange_enabled`
  /// from the `oidc` fields, `github_oauth_id` reaches `client_id`
  /// through its key alias, and the variables override either
  /// spelling.
  #[test]
  fn the_login_provider_tables_load_flat_or_as_tables() {
    let dir = TestDir::new("flat-providers");
    dir.write(
      "core.config.toml",
      "oidc_enabled = true\n\
       oidc_provider = \"https://oidc.file.example\"\n\
       oidc_client_id = \"file-client\"\n\
       oidc_allowed_groups = [\"a\", \"b\"]\n\
       oidc_token_exchange_enabled = true\n\
       oidc_token_exchange_audiences = [\"cli\"]\n\
       github_oauth_enabled = true\n\
       github_oauth_id = \"file-github\"\n\
       google_oauth_token_exchange_max_token_age_secs = 300\n\n\
       [google_oauth]\nenabled = true\nclient_id = \"file-google\"\n",
    );
    let config = load(&[
      ("CICADA_CONFIG_PATHS", &dir.path()),
      ("CICADA_OIDC_CLIENT_SECRET", "env-secret"),
      ("CICADA_OIDC_TOKEN_EXCHANGE_ENABLED", "false"),
    ])
    .unwrap();
    assert!(config.oidc.enabled);
    assert_eq!(config.oidc.provider, "https://oidc.file.example");
    assert_eq!(config.oidc.client_id, "file-client");
    assert_eq!(config.oidc.client_secret, "env-secret");
    assert_eq!(config.oidc.allowed_groups, ["a", "b"]);
    assert!(!config.oidc_token_exchange.enabled);
    assert_eq!(config.oidc_token_exchange.audiences, ["cli"]);
    assert!(config.github_oauth.enabled);
    assert_eq!(config.github_oauth.client_id, "file-github");
    assert!(config.google_oauth.enabled);
    assert_eq!(config.google_oauth.client_id, "file-google");
    assert_eq!(
      config.google_oauth_token_exchange.max_token_age_secs,
      300
    );
    // A field spelled both ways in one file is an error naming
    // both spellings.
    dir.write(
      "core.config.toml",
      "oidc_enabled = true\n[oidc]\nenabled = true\n",
    );
    let error =
      load(&[("CICADA_CONFIG_PATHS", &dir.path())]).unwrap_err();
    let message = format!("{error:#}");
    assert!(
      message.contains("oidc_enabled and oidc.enabled"),
      "{message}"
    );
  }

  /// Kept after the load: the init admin's username is trimmed, and
  /// an empty one (from the file, the variable or its file) names no
  /// init admin.
  #[test]
  fn the_init_admin_username_is_trimmed_and_empty_is_none() {
    let dir = TestDir::new("init-admin");
    assert_eq!(load(&[]).unwrap().init_admin_username, None);
    dir.write("core.config.toml", "init_admin_username = \"  \"\n");
    let config =
      load(&[("CICADA_CONFIG_PATHS", &dir.path())]).unwrap();
    assert_eq!(config.init_admin_username, None);
    dir.write("core.config.toml", "init_admin_username = \" a \"\n");
    let config =
      load(&[("CICADA_CONFIG_PATHS", &dir.path())]).unwrap();
    assert_eq!(config.init_admin_username.as_deref(), Some("a"));
    let file = dir.write("username", " file-admin \n");
    let config = load(&[
      ("CICADA_INIT_ADMIN_USERNAME", "plain-admin"),
      ("CICADA_INIT_ADMIN_USERNAME_FILE", &file),
    ])
    .unwrap();
    assert_eq!(
      config.init_admin_username.as_deref(),
      Some("file-admin")
    );
  }

  /// Kept after the load: the init admin's signing key is trimmed
  /// (a PEM key ends in a newline), and an empty one names no key.
  #[test]
  fn the_init_admin_signing_key_is_trimmed_and_empty_is_none() {
    let dir = TestDir::new("init-admin-signing-key");
    assert_eq!(load(&[]).unwrap().init_admin_signing_key, None);
    dir
      .write("core.config.toml", "init_admin_signing_key = \"  \"\n");
    let config =
      load(&[("CICADA_CONFIG_PATHS", &dir.path())]).unwrap();
    assert_eq!(config.init_admin_signing_key, None);
    let pem = "-----BEGIN PUBLIC KEY-----\n\
      MCowBQYDK2VwAyEAfilepublickey\n\
      -----END PUBLIC KEY-----";
    let file = dir.write("signing-key.pem", &format!("{pem}\n\n"));
    let config = load(&[
      ("CICADA_INIT_ADMIN_SIGNING_KEY", "plain-key"),
      ("CICADA_INIT_ADMIN_SIGNING_KEY_FILE", &file),
    ])
    .unwrap();
    assert_eq!(config.init_admin_signing_key.as_deref(), Some(pem));
    // The other key settings keep their defaults.
    assert_eq!(config.init_admin_signing_key_name, "init-admin");
    assert_eq!(config.init_admin_signing_key_expires, "0");
    assert!(config.init_admin_signing_key_cidr_whitelist.is_empty());
  }

  /// Kept after the load: the entries of `extra_hosts` are trimmed
  /// and blank ones dropped, the config file's too (the variable's
  /// are already: a list variable's entries always are).
  #[test]
  fn extra_hosts_entries_are_trimmed() {
    let dir = TestDir::new("extra-hosts");
    dir.write(
      "core.config.toml",
      "extra_hosts = [\" http://a:9220 \", \"\", \"http://b:9220\"]\n",
    );
    let config =
      load(&[("CICADA_CONFIG_PATHS", &dir.path())]).unwrap();
    assert_eq!(
      config.extra_hosts,
      ["http://a:9220", "http://b:9220"]
    );
  }

  /// Without config files (or variables), the config is the defaults.
  #[test]
  fn without_config_files_the_config_is_the_default() {
    assert_eq!(
      format!("{:?}", load(&[]).unwrap()),
      format!("{:?}", CoreConfig::default())
    );
  }

  /// CICADA_CONFIG_PATH(S) and CICADA_CONFIG_KEYWORD(S) choose the
  /// files (the current names winning over the old ones), the
  /// keywords trimmed; blank keywords are the default ones, blank
  /// paths load no file.
  #[test]
  fn the_loader_variables_choose_the_config_files() {
    let dir = TestDir::new("loader");
    dir.write("core.config.toml", "title = \"Core\"\n");
    dir.write("other.toml", "title = \"Other\"\n");
    let path = dir.path();
    for (paths, keywords) in [
      ("CICADA_CONFIG_PATHS", "CICADA_CONFIG_KEYWORDS"),
      ("CICADA_CONFIG_PATH", "CICADA_CONFIG_KEYWORD"),
    ] {
      let title = |keyword: &str| {
        load(&[(paths, &path), (keywords, keyword)]).unwrap().title
      };
      assert_eq!(title("core.*"), "Core");
      assert_eq!(title(" other.* , none.*,"), "Other");
      assert_eq!(title(" "), "Core");
    }
    let title = |vars: &[(&str, &str)]| load(vars).unwrap().title;
    assert_eq!(title(&[("CICADA_CONFIG_PATHS", &path)]), "Core");
    assert_eq!(
      title(&[
        ("CICADA_CONFIG_PATHS", &path),
        ("CICADA_CONFIG_PATH", "/nowhere"),
        ("CICADA_CONFIG_KEYWORDS", "other.*"),
        ("CICADA_CONFIG_KEYWORD", "core.*"),
      ]),
      "Other"
    );
    assert_eq!(title(&[("CICADA_CONFIG_PATHS", " ")]), "Cicada");
  }

  /// The table is the variables of [ROWS]: each old name kept, and
  /// each variable tested.
  #[test]
  fn the_environment_keeps_its_variable_names() {
    let mut names = core_env_source().names().unwrap();
    names.sort();
    let mut rows = ROWS.iter().map(|row| row.var).collect::<Vec<_>>();
    rows.sort();
    assert_eq!(names, rows);
    let names = loader_env().names().unwrap();
    assert_eq!(
      names,
      [
        "CICADA_CONFIG_PATHS",
        "CICADA_CONFIG_KEYWORDS",
        "CICADA_MERGE_NESTED_CONFIG",
        "CICADA_EXTEND_CONFIG_ARRAYS",
        "CICADA_CONFIG_DEBUG",
      ]
    );
  }

  /// The words of `text` which are variable names: uppercase letters,
  /// digits and `_`, starting with `CICADA_` (and not ending with
  /// `_`, a prefix in prose).
  fn variables_in(text: &str) -> impl Iterator<Item = &str> {
    text
      .split(|c: char| {
        !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
      })
      .filter(|word| {
        word.starts_with("CICADA_") && !word.ends_with('_')
      })
  }

  /// Every variable the docs name for Core (the config template's
  /// `Env:` lines, the compose file, the variable tables of the setup
  /// docs) is one Core reads: a variable of the table or the
  /// loader's, an older name, or the `_FILE` of one of them.
  #[test]
  fn the_documented_variables_are_read() {
    let read = |file: &str| {
      std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
          .join("../..")
          .join(file),
      )
      .unwrap_or_else(|e| panic!("{file}: {e}"))
    };
    let template = read("config/core.config.toml");
    let compose = read("compose/core.compose.yaml");
    let setup = read("docsite/docs/setup/advanced.mdx");
    let mut names = core_env_source().names().unwrap();
    names.extend(loader_env().names().unwrap());
    names.extend(ALIASES.iter().map(|(older, _)| older.to_string()));
    names.extend(loader_env().alias_names());
    let is_read = |var: &str| {
      names.iter().any(|name| {
        name == var
          || var.strip_suffix("_FILE") == Some(name.as_str())
      })
    };
    let documented = template
      .lines()
      .filter(|line| line.contains("Env:"))
      .flat_map(variables_in)
      .chain(variables_in(&compose))
      // The cells naming variables of the tables (`| `title` |
      // `CICADA_TITLE` | ...`, `| `CICADA_CONFIG_PATHS` | ...`).
      .chain(
        setup
          .lines()
          .filter(|line| line.starts_with('|'))
          .flat_map(|line| line.split('|').skip(1).take(2))
          .filter(|cell| cell.trim().starts_with("`CICADA_"))
          .flat_map(variables_in),
      )
      .collect::<Vec<_>>();
    assert!(documented.len() > 75, "{documented:?}");
    for var in &documented {
      assert!(is_read(var), "{var} is documented, but not read");
    }
    // And the other way round: the table is derived from the config
    // type, so a field added to it gets a variable, which has to be
    // documented (an `Env:` line in the config template), under its
    // own name or an older one.
    let undocumented = core_env_source()
      .names()
      .unwrap()
      .into_iter()
      .filter(|name| {
        !documented.contains(&name.as_str())
          && !ALIASES.iter().any(|(older, current)| {
            current == name && documented.contains(older)
          })
      })
      .collect::<Vec<_>>();
    assert!(
      undocumented.is_empty(),
      "read, but not documented in config/core.config.toml: {undocumented:?}"
    );
  }
}
