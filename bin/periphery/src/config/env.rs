//! Periphery's environment, read as the last config source by
//! mogh_config's [EnvSource] (L2-11): each variable of
//! [periphery_env_source] overrides one config field, whatever the
//! config files hold. Every variable follows the [EnvSource] rules:
//! names in any case, `<NAME>_FILE` holding the value in a file (eg.
//! a docker secret, read trimmed, winning over `<NAME>`), a blank
//! value counting as unset (the config file's value stays), the
//! older names still read (with a warning naming both when the
//! current name is set too, never their values), and errors naming
//! the variable, never its value. The container engines' own
//! `CONTAINER_HOST` and `DOCKER_HOST` are read for
//! `CICADA_CONTAINER_HOST` when it is unset (see [FALLBACKS]).

use std::{ffi::OsString, path::PathBuf};

use cicada_client::entities::config::logger::LogLevel;
use mogh_config::{ConfigLoader, EnvSource};
use serde::Deserialize;

/// The settings of the config loading itself, read from the
/// environment before the config files (they say which files).
#[derive(Debug, Deserialize)]
pub(super) struct LoaderEnv {
  /// `CICADA_CONFIG_PATHS` (or `CICADA_CONFIG_PATH`): the config
  /// files or folders, merged in order (later ones override earlier
  /// ones). A `cicada:` source is refused (D15, see
  /// [super::load_periphery_config]). Default: none (the defaults,
  /// with the environment); the images set `/config`.
  #[serde(default)]
  pub config_paths: Vec<PathBuf>,
  /// `CICADA_CONFIG_KEYWORDS` (or `CICADA_CONFIG_KEYWORD`): the
  /// files of the config folders which load, those whose name
  /// matches one of these wildcard patterns. Default: `*config.*`.
  #[serde(default = "default_config_keywords")]
  pub config_keywords: Vec<String>,
  /// `CICADA_MERGE_NESTED_CONFIG`: merge nested config objects across
  /// the config files. Default: `true`.
  #[serde(default = "default_true")]
  pub merge_nested_config: bool,
  /// `CICADA_EXTEND_CONFIG_ARRAYS`: extend config arrays across the
  /// config files. Default: `true`.
  #[serde(default = "default_true")]
  pub extend_config_arrays: bool,
  /// `CICADA_LOGGING_LEVEL`, read before the config files too: at
  /// `debug` or `trace`, the config loading prints which files and
  /// variables (by name only) it loads.
  #[serde(default)]
  pub logging: LoaderLogging,
}

/// See [LoaderEnv::logging].
#[derive(Debug, Default, Deserialize)]
pub(super) struct LoaderLogging {
  #[serde(default)]
  pub level: Option<LogLevel>,
}

impl LoaderEnv {
  /// Whether the config loading prints what it loads.
  pub fn debug_print(&self) -> bool {
    matches!(
      self.logging.level,
      Some(LogLevel::Debug | LogLevel::Trace)
    )
  }
}

fn default_config_keywords() -> Vec<String> {
  vec![String::from("*config.*")]
}

fn default_true() -> bool {
  true
}

/// The variables of [LoaderEnv].
pub(super) fn loader_env_source() -> EnvSource {
  EnvSource::new("CICADA_")
    .fields([
      "config_paths",
      "config_keywords",
      "merge_nested_config",
      "extend_config_arrays",
      "logging.level",
    ])
    .alias("CICADA_CONFIG_PATH", "CICADA_CONFIG_PATHS")
    .alias("CICADA_CONFIG_KEYWORD", "CICADA_CONFIG_KEYWORDS")
}

/// [LoaderEnv] from the environment `vars`.
pub(super) fn loader_env(
  vars: &[(OsString, OsString)],
) -> mogh_config::Result<LoaderEnv> {
  ConfigLoader {
    paths: &[],
    match_wildcards: &[],
    include_file_name: "",
    merge_nested: true,
    extend_array: false,
    debug_print: false,
  }
  .load_with_env(&loader_env_source().with_vars(vars.to_vec()))
}

/// The config fields with a variable named after them: `CICADA_`
/// and the path, uppercased (`logging.level` is
/// `CICADA_LOGGING_LEVEL`). Listed rather than derived from the
/// config type, which doesn't serialize.
const FIELDS: [&str; 44] = [
  "address",
  "tls_insecure_skip_verify",
  "connect_timeout_secs",
  "request_timeout_secs",
  "default_transport",
  "ws_silence_timeout_secs",
  "ws_reconnect_max_backoff_secs",
  "sync_debounce_ms",
  "hook_debounce_ms",
  "private_key",
  "onboarding_key",
  "onboarding_token",
  "recovery_key",
  "device_name",
  "device_cidr_whitelist",
  "key_rotation_interval",
  "filesystems",
  "environments",
  "hooks",
  "disable_hook_reports",
  "default_sync_interval",
  "default_mount_root",
  "default_mount_root_perm",
  "default_mount_root_user",
  "default_mount_root_group",
  "ready_marker",
  "auto_shutdown",
  "run_without_mounts",
  "container_host",
  "kubernetes_api",
  "kubernetes_token_path",
  "kubernetes_ca_path",
  "kubernetes_namespace",
  "logging.level",
  "logging.stdio",
  "logging.pretty",
  "logging.location",
  "logging.ansi",
  "logging.timestamps",
  "logging.otlp_endpoint",
  "logging.opentelemetry_service_name",
  "logging.opentelemetry_scope_name",
  "pretty_startup_config",
  "unsafe_unsanitized_startup_config",
];

/// The other names of variables, still read: `(other, current)`.
/// With both set, the current one is used and the other ignored
/// with a warning naming both (unless the current one is blank).
pub(super) const ALIASES: [(&str, &str); 4] = [
  ("CICADA_FILESYSTEM", "CICADA_FILESYSTEMS"),
  ("CICADA_ENVIRONMENT", "CICADA_ENVIRONMENTS"),
  ("CICADA_HOOK", "CICADA_HOOKS"),
  ("CICADA_DOCKER_HOST", "CICADA_CONTAINER_HOST"),
];

/// The config fields the config type also takes under another key
/// (`#[serde(alias)]`), which a config file may use: `(field, key)`,
/// the order of [EnvSource::key_alias] (as [ALIASES] and [FALLBACKS]
/// follow [EnvSource::alias] and [EnvSource::fallback]). The file's
/// value moves to the field's own key before a variable sets the
/// field, so the field isn't there twice.
const KEY_ALIASES: [(&str, &str); 1] =
  [("container_host", "docker_host")];

/// The variables of other programs read for a variable of the table
/// when it is unset under its own names: `(other, variable)`, the
/// first set winning. The container engines' own: Podman's
/// `CONTAINER_HOST` and Docker's `DOCKER_HOST` point at the engine's
/// API the way `container_host` does.
const FALLBACKS: [(&str, &str); 2] = [
  ("CONTAINER_HOST", "CICADA_CONTAINER_HOST"),
  ("DOCKER_HOST", "CICADA_CONTAINER_HOST"),
];

/// Periphery's environment variables, see the module docs.
pub(super) fn periphery_env_source() -> EnvSource {
  let env = ALIASES.into_iter().fold(
    EnvSource::new("CICADA_").fields(FIELDS),
    |env, (other, current)| env.alias(other, current),
  );
  let env = KEY_ALIASES
    .into_iter()
    .fold(env, |env, (path, key)| env.key_alias(path, key));
  FALLBACKS
    .into_iter()
    .fold(env, |env, (other, name)| env.fallback(other, name))
    // `CICADA_PRIVATE_KEY_FILE` names the key file itself, the same
    // as `CICADA_PRIVATE_KEY=file:<path>`: the key is generated there
    // when missing and rewritten there by key rotation, which a key
    // read in from the file could not be. `CICADA_ONBOARDING_TOKEN_FILE`
    // the same: the token is read from the file at every onboarding,
    // its platform rotating it.
    .file_spec(["CICADA_PRIVATE_KEY", "CICADA_ONBOARDING_TOKEN"])
}

#[cfg(test)]
mod tests {
  use std::{
    ffi::OsString,
    path::{Path, PathBuf},
  };

  use cicada_client::entities::config::{
    logger::{LogLevel, StdioLogMode},
    periphery::PeripheryConfig,
  };

  use super::{
    super::load_periphery_config, ALIASES, FIELDS, loader_env,
    loader_env_source, periphery_env_source,
  };

  /// Every `PeripheryConfig` field has its row in [FIELDS] (itself,
  /// or its `<name>.` flattened keys for a nested config), so its
  /// `CICADA_*` (and `_FILE`) variable exists. The table is kept by
  /// hand — the struct does not serialize — and this destructure
  /// breaks the build when a field is added without a row here.
  #[test]
  fn fields_cover_the_config() {
    macro_rules! field_names {
      ($($field:ident),* $(,)?) => {{
        let PeripheryConfig { $($field: _,)* } =
          PeripheryConfig::default();
        [$(stringify!($field)),*]
      }};
    }
    let fields = field_names!(
      address,
      tls_insecure_skip_verify,
      connect_timeout_secs,
      request_timeout_secs,
      default_transport,
      ws_silence_timeout_secs,
      ws_reconnect_max_backoff_secs,
      sync_debounce_ms,
      hook_debounce_ms,
      private_key,
      onboarding_key,
      onboarding_token,
      recovery_key,
      device_name,
      device_cidr_whitelist,
      key_rotation_interval,
      environments,
      filesystems,
      hooks,
      disable_hook_reports,
      container_host,
      kubernetes_api,
      kubernetes_token_path,
      kubernetes_ca_path,
      kubernetes_namespace,
      default_sync_interval,
      default_mount_root,
      default_mount_root_perm,
      default_mount_root_user,
      default_mount_root_group,
      ready_marker,
      auto_shutdown,
      run_without_mounts,
      logging,
      pretty_startup_config,
      unsafe_unsanitized_startup_config,
    );
    for field in fields {
      assert!(
        FIELDS.contains(&field)
          || FIELDS
            .iter()
            .any(|row| row.starts_with(&format!("{field}."))),
        "PeripheryConfig.{field} has no FIELDS row: its CICADA_* \
        variable does not exist"
      );
    }
  }

  /// A temporary directory, removed on drop.
  struct TestDir(PathBuf);

  impl TestDir {
    fn new(name: &str) -> TestDir {
      TestDir(crate::tests::util::temp_root(&format!(
        "config-env-{name}"
      )))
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

  fn vars(vars: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    vars
      .iter()
      .map(|(name, value)| {
        (OsString::from(name), OsString::from(value))
      })
      .collect()
  }

  /// Loads the config as Periphery does, with `vars` as its whole
  /// environment.
  fn load(vars_: &[(&str, &str)]) -> anyhow::Result<PeripheryConfig> {
    load_periphery_config(vars(vars_))
  }

  /// A variable, a value of it, and whether the config holds it.
  struct Row {
    var: &'static str,
    value: &'static str,
    check: fn(&PeripheryConfig) -> bool,
  }

  macro_rules! rows {
    ($($var:literal = $value:literal => $check:expr;)*) => {
      &[$(Row { var: $var, value: $value, check: $check },)*]
    };
  }

  /// Every variable Periphery reads, by its current name. Each
  /// value differs from the default.
  const ROWS: &[Row] = rows! {
    "CICADA_ADDRESS" = " https://cicada.env.example\n" => |c| c.address == "https://cicada.env.example";
    "CICADA_TLS_INSECURE_SKIP_VERIFY" = "true" => |c| c.tls_insecure_skip_verify;
    "CICADA_CONNECT_TIMEOUT_SECS" = "7" => |c| c.connect_timeout_secs == 7;
    "CICADA_REQUEST_TIMEOUT_SECS" = "20" => |c| c.request_timeout_secs == 20;
    "CICADA_DEFAULT_TRANSPORT" = "http" => |c| c.default_transport == "http";
    "CICADA_WS_SILENCE_TIMEOUT_SECS" = "90" => |c| c.ws_silence_timeout_secs == 90;
    "CICADA_WS_RECONNECT_MAX_BACKOFF_SECS" = "60" => |c| c.ws_reconnect_max_backoff_secs == 60;
    "CICADA_SYNC_DEBOUNCE_MS" = "250" => |c| c.sync_debounce_ms == 250;
    "CICADA_HOOK_DEBOUNCE_MS" = "750" => |c| c.hook_debounce_ms == 750;
    "CICADA_PRIVATE_KEY" = "file:/env/keys/device.key" => |c| c.private_key == "file:/env/keys/device.key";
    "CICADA_ONBOARDING_KEY" = "O_env_O" => |c| c.onboarding_key.as_deref() == Some("O_env_O");
    "CICADA_ONBOARDING_TOKEN" = "eyJ.env.token" => |c| c.onboarding_token.as_deref() == Some("eyJ.env.token");
    "CICADA_RECOVERY_KEY" = "R_env_R" => |c| c.recovery_key.as_deref() == Some("R_env_R");
    "CICADA_DEVICE_NAME" = "env-device" => |c| c.device_name == "env-device";
    "CICADA_DEVICE_CIDR_WHITELIST" = " 192.168.0.1 , ,10.1.0.0/16" => |c| c.device_cidr_whitelist == ["192.168.0.1", "10.1.0.0/16"];
    "CICADA_KEY_ROTATION_INTERVAL" = "30d" => |c| c.key_rotation_interval == "30d";
    "CICADA_FILESYSTEMS" = "app1|env=base,prod; app2|allow=1001:rw,1002\napp3;" => |c| c.filesystems == ["app1|env=base,prod", "app2|allow=1001:rw,1002", "app3"];
    "CICADA_ENVIRONMENTS" = "prod|mount=app.env; base,dev|mount=dev.env|uid=1000" => |c| c.environments == ["prod|mount=app.env", "base,dev|mount=dev.env|uid=1000"];
    "CICADA_HOOKS" = "app+prod|container=app|signal=HUP; prometheus|http=http://prometheus:9090/-/reload\n*|exec=true" => |c| c.hooks == ["app+prod|container=app|signal=HUP", "prometheus|http=http://prometheus:9090/-/reload", "*|exec=true"];
    "CICADA_DISABLE_HOOK_REPORTS" = "true" => |c| c.disable_hook_reports;
    "CICADA_DEFAULT_SYNC_INTERVAL" = "60s" => |c| c.default_sync_interval == "60s";
    "CICADA_DEFAULT_MOUNT_ROOT" = "/env/mounts" => |c| c.default_mount_root == Path::new("/env/mounts");
    "CICADA_DEFAULT_MOUNT_ROOT_PERM" = "0711" => |c| c.default_mount_root_perm == "0711";
    "CICADA_DEFAULT_MOUNT_ROOT_USER" = "1000" => |c| c.default_mount_root_user == "1000";
    "CICADA_DEFAULT_MOUNT_ROOT_GROUP" = "1001" => |c| c.default_mount_root_group == "1001";
    "CICADA_READY_MARKER" = "/env/ready" => |c| c.ready_marker == Path::new("/env/ready");
    "CICADA_AUTO_SHUTDOWN" = "30s" => |c| c.auto_shutdown == "30s";
    "CICADA_RUN_WITHOUT_MOUNTS" = "true" => |c| c.run_without_mounts;
    "CICADA_CONTAINER_HOST" = "tcp://proxy:2375" => |c| c.container_host == "tcp://proxy:2375";
    "CICADA_KUBERNETES_API" = "https://10.96.0.1:443" => |c| c.kubernetes_api == "https://10.96.0.1:443";
    "CICADA_KUBERNETES_TOKEN_PATH" = "/var/run/token" => |c| c.kubernetes_token_path == Path::new("/var/run/token");
    "CICADA_KUBERNETES_CA_PATH" = "/var/run/ca.crt" => |c| c.kubernetes_ca_path == Path::new("/var/run/ca.crt");
    "CICADA_KUBERNETES_NAMESPACE" = "apps" => |c| c.kubernetes_namespace == "apps";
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
  };

  /// The other names, still read.
  const OLD_NAME_ROWS: &[Row] = rows! {
    "CICADA_FILESYSTEM" = "app1|env=base,prod;app2" => |c| c.filesystems == ["app1|env=base,prod", "app2"];
    "CICADA_ENVIRONMENT" = "base,dev|mount=dev.env" => |c| c.environments == ["base,dev|mount=dev.env"];
    "CICADA_HOOK" = "app|container=app" => |c| c.hooks == ["app|container=app"];
    "CICADA_DOCKER_HOST" = "tcp://old-proxy:2375" => |c| c.container_host == "tcp://old-proxy:2375";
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
      // The key file and token file variables name the file: see
      // the_private_key_file_variable_names_the_key_file.
      if *var == "CICADA_PRIVATE_KEY"
        || *var == "CICADA_ONBOARDING_TOKEN"
      {
        continue;
      }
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
  /// only the keys which had a `_FILE` before.
  #[test]
  fn every_variable_can_be_given_as_a_file() {
    check_files(ROWS, &TestDir::new("files"));
  }

  #[test]
  fn the_old_variable_names_still_set_their_field() {
    check_values(OLD_NAME_ROWS);
    check_files(OLD_NAME_ROWS, &TestDir::new("old-names"));
    // With both names set, the current one wins (the other is
    // ignored with a warning naming both, never the addresses),
    // unless it is blank (a compose `VAR: ${VAR:-}` left unset).
    let config = load(&[
      ("CICADA_HOOK", "old|container=old"),
      ("CICADA_HOOKS", "new|container=new"),
    ])
    .unwrap();
    assert_eq!(config.hooks, ["new|container=new"]);
    for blank in ["", "  "] {
      let config = load(&[
        ("CICADA_HOOKS", blank),
        ("CICADA_HOOK", "old|container=old"),
      ])
      .unwrap();
      assert_eq!(config.hooks, ["old|container=old"]);
    }
  }

  /// `container_host` is also read under `docker_host`, its name from
  /// when the `container=` hooks were spelled for Docker alone: in a
  /// config file (a serde alias) and as `CICADA_DOCKER_HOST`. A
  /// variable still wins over the file's value under either key. The
  /// engines' own `CONTAINER_HOST` and `DOCKER_HOST` are read last,
  /// Podman's first, blank counting as unset, without the old-name
  /// warning (other programs need them set) and without a `_FILE`.
  #[test]
  fn the_container_host_is_also_read_under_its_docker_names() {
    let dir = TestDir::new("container-host");
    dir.write(
      "periphery.config.toml",
      "docker_host = \"tcp://file-proxy:2375\"\n",
    );
    let path = dir.path();
    let paths = ("CICADA_CONFIG_PATHS", path.as_str());
    let host =
      |vars: &[(&str, &str)]| load(vars).unwrap().container_host;
    assert_eq!(host(&[paths]), "tcp://file-proxy:2375");
    assert_eq!(
      host(&[paths, ("CICADA_CONTAINER_HOST", "tcp://env:2375")]),
      "tcp://env:2375"
    );
    assert_eq!(
      host(&[paths, ("CICADA_DOCKER_HOST", "tcp://old-env:2375")]),
      "tcp://old-env:2375"
    );
    assert_eq!(
      host(&[
        ("CICADA_DOCKER_HOST", "tcp://old-env:2375"),
        ("DOCKER_HOST", "tcp://docker:2375"),
      ]),
      "tcp://old-env:2375"
    );
    assert_eq!(
      host(&[
        ("DOCKER_HOST", "tcp://docker:2375"),
        ("CONTAINER_HOST", "unix:///run/podman/podman.sock"),
      ]),
      "unix:///run/podman/podman.sock"
    );
    assert_eq!(
      host(&[("DOCKER_HOST", "tcp://docker:2375")]),
      "tcp://docker:2375"
    );
    assert_eq!(host(&[("DOCKER_HOST", " ")]), "");
    assert_eq!(host(&[("DOCKER_HOST_FILE", "/nowhere")]), "");
  }

  /// `CICADA_PRIVATE_KEY_FILE` names the key file itself, the same
  /// `file:` key as `CICADA_PRIVATE_KEY=file:<path>` (generated there
  /// when missing, rewritten there by key rotation): never read in.
  /// It wins over `CICADA_PRIVATE_KEY`, and blank it is unset. The
  /// onboarding and recovery key files are read (trimmed).
  #[test]
  fn the_private_key_file_variable_names_the_key_file() {
    let dir = TestDir::new("key-file");
    // Need not exist: Periphery generates it.
    let key = dir.0.join("device.key").display().to_string();
    let onboarding = dir.write("onboarding", " O_from_file_O\n");
    let config = load(&[
      ("CICADA_PRIVATE_KEY", "inline-private-key"),
      ("CICADA_PRIVATE_KEY_FILE", &key),
      ("CICADA_ONBOARDING_KEY", "O_plain_O"),
      ("CICADA_ONBOARDING_KEY_FILE", &onboarding),
    ])
    .unwrap();
    assert_eq!(config.private_key, format!("file:{key}"));
    assert_eq!(
      config.onboarding_key.as_deref(),
      Some("O_from_file_O")
    );
    // The onboarding token file is named too, never read in: the
    // platform rotates the token, and it is read at onboarding.
    let token = dir.0.join("token").display().to_string();
    let config = load(&[
      ("CICADA_ONBOARDING_TOKEN", "inline-token"),
      ("CICADA_ONBOARDING_TOKEN_FILE", &token),
    ])
    .unwrap();
    assert_eq!(
      config.onboarding_token.as_deref(),
      Some(format!("file:{token}").as_str())
    );
    let config = load(&[
      ("CICADA_PRIVATE_KEY", "inline-private-key"),
      ("CICADA_PRIVATE_KEY_FILE", " "),
    ])
    .unwrap();
    assert_eq!(config.private_key, "inline-private-key");
    let config = load(&[("CICADA_PRIVATE_KEY_FILE", "")]).unwrap();
    assert_eq!(
      config.private_key,
      PeripheryConfig::default().private_key
    );
  }

  /// The mount and hook specs hold commas themselves
  /// (`env=app/prod,app2/prod`), so a variable (or an env file
  /// config source) separates them with `;` or newlines, never `,`.
  /// A config file's list is taken as it is.
  #[test]
  fn spec_lists_split_on_semicolons_and_newlines_only() {
    let dir = TestDir::new("specs");
    let toml = TestDir::new("specs-toml");
    dir.write(
      "periphery.config.env",
      "FILESYSTEMS=\"app1|env=base,prod; app2|allow=1001:rw,1002\"\n\
       HOOKS=app|container=app\n",
    );
    let config = load(&[
      ("CICADA_CONFIG_PATHS", &dir.path()),
      ("CICADA_CONFIG_KEYWORDS", "*config.env"),
    ])
    .unwrap();
    assert_eq!(
      config.filesystems,
      ["app1|env=base,prod", "app2|allow=1001:rw,1002"]
    );
    assert_eq!(config.hooks, ["app|container=app"]);
    toml.write(
      "periphery.config.toml",
      "filesystems = [\"app1|env=base,prod;x\", \" app2 \"]\n\
       environments = []\n",
    );
    let config =
      load(&[("CICADA_CONFIG_PATHS", &toml.path())]).unwrap();
    assert_eq!(
      config.filesystems,
      ["app1|env=base,prod;x", " app2 "]
    );
    assert!(config.environments.is_empty());
  }

  /// Compose files template optional variables as `${X:-}`, which
  /// sets them blank: a blank variable (or `_FILE`, or a file holding
  /// nothing) leaves the config file's value, a list too (for the
  /// whitelist, an empty one would onboard without one). A blank
  /// string used to set "", and a blank number or boolean stopped
  /// Periphery. A spec list of nothing but `;` used to count as blank
  /// too: it is a list of no spec now.
  #[test]
  fn blank_variables_leave_the_config_file_value() {
    let dir = TestDir::new("blank");
    dir.write(
      "periphery.config.toml",
      "address = \"https://file.example.com\"\n\
       device_name = \"file-device\"\n\
       onboarding_key = \"O_file_O\"\n\
       connect_timeout_secs = 3\n\
       tls_insecure_skip_verify = true\n\
       device_cidr_whitelist = [\"10.0.0.0/8\"]\n\
       filesystems = [\"app\"]\n\
       environments = [\"app/prod\"]\n\
       hooks = [\"app|container=app\"]\n",
    );
    let empty = dir.write("empty", "\n");
    let config = load(&[
      ("CICADA_CONFIG_PATHS", &dir.path()),
      ("CICADA_ADDRESS", ""),
      ("CICADA_DEVICE_NAME", ""),
      ("CICADA_ONBOARDING_KEY_FILE", &empty),
      ("CICADA_DEVICE_CIDR_WHITELIST", " , "),
      ("CICADA_FILESYSTEMS", " "),
      ("CICADA_ENVIRONMENTS", "\n"),
      ("CICADA_HOOKS", ""),
      ("CICADA_CONNECT_TIMEOUT_SECS", ""),
      ("CICADA_TLS_INSECURE_SKIP_VERIFY", " "),
    ])
    .unwrap();
    assert_eq!(config.address, "https://file.example.com");
    assert_eq!(config.device_name, "file-device");
    assert_eq!(config.onboarding_key.as_deref(), Some("O_file_O"));
    assert_eq!(config.device_cidr_whitelist, ["10.0.0.0/8"]);
    assert_eq!(config.filesystems, ["app"]);
    assert_eq!(config.environments, ["app/prod"]);
    assert_eq!(config.hooks, ["app|container=app"]);
    assert_eq!(config.connect_timeout_secs, 3);
    assert!(config.tls_insecure_skip_verify);
    // Separators alone are no blank value but a list of no spec: the
    // way to drop the file's mounts or hooks from the environment.
    let config = load(&[
      ("CICADA_CONFIG_PATHS", &dir.path()),
      ("CICADA_ENVIRONMENTS", ";"),
      ("CICADA_HOOKS", " ; \n"),
    ])
    .unwrap();
    assert!(
      config.environments.is_empty() && config.hooks.is_empty()
    );
    assert_eq!(config.filesystems, ["app"]);
  }

  /// A value the field can't take stops Periphery with an error
  /// naming the variable, never the value (which may be a key:
  /// envy's error quoted it). Booleans and numbers are read trimmed,
  /// booleans in any case.
  #[test]
  fn errors_name_the_variable_never_the_value() {
    for (var, value) in [
      ("CICADA_CONNECT_TIMEOUT_SECS", "hunter2"),
      ("CICADA_TLS_INSECURE_SKIP_VERIFY", "hunter2"),
      ("CICADA_LOGGING_STDIO", "hunter2"),
      ("CICADA_HOOK_DEBOUNCE_MS", "hunter2"),
    ] {
      let e = format!("{:#}", load(&[(var, value)]).unwrap_err());
      assert!(e.contains(var), "{var} | {e}");
      assert!(!e.contains("hunter2"), "{var} | {e}");
    }
    let dir = TestDir::new("errors");
    let missing = dir.0.join("missing").display().to_string();
    let e = format!(
      "{:#}",
      load(&[("CICADA_ONBOARDING_KEY_FILE", &missing)]).unwrap_err()
    );
    assert!(e.contains("CICADA_ONBOARDING_KEY_FILE"), "{e}");
    assert!(e.contains(&missing), "{e}");
    let config = load(&[
      ("CICADA_SYNC_DEBOUNCE_MS", " 100 "),
      ("CICADA_TLS_INSECURE_SKIP_VERIFY", "TRUE"),
    ])
    .unwrap();
    assert_eq!(config.sync_debounce_ms, 100);
    assert!(config.tls_insecure_skip_verify);
  }

  /// Kept after the load: Cicada's address is trimmed, and the
  /// whitelist's entries are trimmed with blank ones dropped, the
  /// config file's too: `10.0.0.0/8, ` is one range, not an invalid
  /// entry Core refuses the onboarding for.
  #[test]
  fn the_address_and_whitelist_entries_are_trimmed() {
    let dir = TestDir::new("trimmed");
    dir.write(
      "periphery.config.toml",
      "address = \" https://file.example.com \"\n\
       device_cidr_whitelist = [\" 10.0.0.0/8 \", \" \"]\n",
    );
    let config =
      load(&[("CICADA_CONFIG_PATHS", &dir.path())]).unwrap();
    assert_eq!(config.address, "https://file.example.com");
    assert_eq!(config.device_cidr_whitelist, ["10.0.0.0/8"]);
  }

  /// Without config files (or variables), the config is the defaults.
  #[test]
  fn without_config_files_the_config_is_the_default() {
    assert_eq!(
      format!("{:?}", load(&[]).unwrap()),
      format!("{:?}", PeripheryConfig::default())
    );
  }

  /// CICADA_CONFIG_PATH(S) and CICADA_CONFIG_KEYWORD(S) choose the
  /// files (the current names winning over the old ones, a blank
  /// current name giving way), the keywords trimmed; blank keywords
  /// are the default ones. CICADA_LOGGING_LEVEL at debug (or trace)
  /// makes the loading print what it loads.
  #[test]
  fn the_loader_variables_choose_the_config_files() {
    let dir = TestDir::new("loader");
    dir.write("periphery.config.toml", "device_name = \"default\"\n");
    dir.write("other.toml", "device_name = \"other\"\n");
    let path = dir.path();
    for (paths, keywords) in [
      ("CICADA_CONFIG_PATHS", "CICADA_CONFIG_KEYWORDS"),
      ("CICADA_CONFIG_PATH", "CICADA_CONFIG_KEYWORD"),
    ] {
      let name = |keyword: &str| {
        load(&[(paths, &path), (keywords, keyword)])
          .unwrap()
          .device_name
      };
      assert_eq!(name("periphery.*"), "default");
      assert_eq!(name(" other.* , none.*,"), "other");
      assert_eq!(name(" "), "default");
    }
    let name =
      |vars: &[(&str, &str)]| load(vars).unwrap().device_name;
    assert_eq!(
      name(&[
        ("CICADA_CONFIG_PATHS", &path),
        ("CICADA_CONFIG_PATH", "/nowhere"),
        ("CICADA_CONFIG_KEYWORDS", "other.*"),
        ("CICADA_CONFIG_KEYWORD", "periphery.*"),
      ]),
      "other"
    );
    assert_eq!(
      name(&[
        ("CICADA_CONFIG_PATHS", " "),
        ("CICADA_CONFIG_PATH", &path),
      ]),
      "default"
    );
    assert_eq!(name(&[("CICADA_CONFIG_PATHS", "")]), "");
    for (level, debug) in [
      ("debug", true),
      ("trace", true),
      ("info", false),
      ("", false),
    ] {
      let loader =
        loader_env(&vars(&[("CICADA_LOGGING_LEVEL", level)]))
          .unwrap();
      assert_eq!(loader.debug_print(), debug, "{level}");
    }
  }

  /// The table is the variables of [ROWS]: each old name kept, and
  /// each variable tested.
  #[test]
  fn the_environment_keeps_its_variable_names() {
    let mut names = periphery_env_source().names().unwrap();
    names.sort();
    let mut rows = ROWS.iter().map(|row| row.var).collect::<Vec<_>>();
    rows.sort();
    assert_eq!(names, rows);
    let names = loader_env_source().names().unwrap();
    assert_eq!(
      names,
      [
        "CICADA_CONFIG_PATHS",
        "CICADA_CONFIG_KEYWORDS",
        "CICADA_MERGE_NESTED_CONFIG",
        "CICADA_EXTEND_CONFIG_ARRAYS",
        "CICADA_LOGGING_LEVEL",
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

  /// Every variable the docs name for Periphery (the config
  /// template's `Env:` lines, the compose file, the images'
  /// Dockerfiles, the variable table of the device setup docs) is one
  /// Periphery reads: a variable of the table or the loader's, an
  /// other name, or the `_FILE` of one of them.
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
    let template = read("config/periphery.config.toml");
    let compose = read("compose/periphery.compose.yaml");
    let dockerfiles = ["aio", "single-arch", "multi-arch"]
      .map(|image| read(&format!("bin/periphery/{image}.Dockerfile")))
      .join("\n");
    let setup = read("docsite/docs/setup/connect-devices.mdx");
    let mut names = periphery_env_source().names().unwrap();
    names.extend(loader_env_source().names().unwrap());
    names.extend(ALIASES.iter().map(|(other, _)| other.to_string()));
    names.extend(
      ["CICADA_CONFIG_PATH", "CICADA_CONFIG_KEYWORD"]
        .map(String::from),
    );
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
      .chain(variables_in(&dockerfiles))
      // The first cells of the variable table (`| `CICADA_...` |`).
      .chain(
        setup
          .lines()
          .filter(|line| line.starts_with("| `CICADA_"))
          .filter_map(|line| line.split('|').nth(1))
          .flat_map(variables_in),
      )
      .collect::<Vec<_>>();
    assert!(documented.len() > 37, "{documented:?}");
    for var in documented {
      assert!(is_read(var), "{var} is documented, but not read");
    }
  }
}
