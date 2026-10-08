use std::{path::PathBuf, sync::OnceLock, time::Duration};

use cicada_client::{
  api::read::ListFilesystems,
  entities::config::{
    IgnoredEnvVar, default_config_keywords, env_list,
    logger::{LogEnv, LogLevel},
    periphery::{
      ENV_ALIASES, Env, PeripheryConfig, sanitize_hook_spec,
    },
    resolve_env_aliases,
  },
};
use colored::Colorize;
use mogh_config::ConfigLoader;
use mogh_secret_file::maybe_read_item_from_file;

use crate::{
  hooks::{Hook, ParseContext},
  options::{EnvironmentMountOptions, FilesystemMountOptions},
};

/// The configured filesystem specs, empty entries dropped: a blank
/// line or a trailing `;` in `CICADA_FILESYSTEMS`, or an empty
/// string left in the TOML array, is not a mount. It must neither
/// warn on every start nor withhold the ready marker (which counts
/// specs, see [crate::ready::init]).
pub fn filesystem_specs() -> impl Iterator<Item = &'static str> {
  non_empty(&periphery_config().filesystems)
}

/// See [filesystem_specs].
pub fn environment_specs() -> impl Iterator<Item = &'static str> {
  non_empty(&periphery_config().environments)
}

/// See [filesystem_specs].
pub fn hook_specs() -> impl Iterator<Item = &'static str> {
  non_empty(&periphery_config().hooks)
}

fn non_empty(
  specs: &'static [String],
) -> impl Iterator<Item = &'static str> {
  specs
    .iter()
    .map(|spec| spec.trim())
    .filter(|spec| !spec.is_empty())
}

static FILESYSTEM_MOUNT_OPTIONS: OnceLock<
  Vec<FilesystemMountOptions>,
> = OnceLock::new();

/// Loads the mount options, listing filesystems from Core
/// on first call. Must be called from a blocking context.
///
/// A failing list (a connection blip right after startup, a
/// transient Core error) retries until it works or shutdown is
/// requested — mounting cannot proceed without it, and exiting
/// would just restart the same wait.
///
/// Transport: http whenever no mount rides the websocket — with a
/// ws default but all-http mount overrides, startup deliberately
/// did not wait for a socket that may never connect, so the list
/// must not depend on one either. When some mount is ws, startup
/// already waited for the connection, and the default transport
/// is safe.
pub fn filesystem_mount_options() -> &'static [FilesystemMountOptions]
{
  FILESYSTEM_MOUNT_OPTIONS
    .get_or_init(resolve_filesystem_mount_options)
    .as_slice()
}

/// The one-time resolution behind [filesystem_mount_options]: lists
/// every filesystem on Core (waiting for the connection first) and
/// parses the specs against it. One span for that startup step.
#[instrument("ResolveFilesystemMounts")]
fn resolve_filesystem_mount_options() -> Vec<FilesystemMountOptions> {
  // No filesystem mounts: nothing to resolve, never list
  // (env-file-only configs must not wait on this).
  if filesystem_specs().next().is_none() {
    return Vec::new();
  }
  let transport = if crate::options::any_ws_transport() {
    crate::options::default_transport()
  } else {
    crate::options::Transport::Http
  };
  let filesystems = loop {
    // limit 0 = the full list: mount resolution needs every
    // filesystem, never a default-sized page.
    match crate::api(transport).read(ListFilesystems::all()) {
      Ok(filesystems) => break filesystems,
      Err(e) => {
        if crate::api::core_unreachable(&e) {
          debug!(
            "Waiting for the Core connection to list filesystems"
          );
        } else {
          error!(
            "Failed to list cicada filesystems, retrying | {e:#}"
          );
        }
        if crate::sleep_unless_shutdown(
          std::time::Duration::from_secs(3),
        ) {
          // Shutdown: no mounts will be set up.
          break Vec::new();
        }
      }
    }
  };
  filesystem_specs()
    .flat_map(|filesystem_spec| {
      FilesystemMountOptions::parse(filesystem_spec, &filesystems)
        .inspect_err(|e| warn!("Failed to parse options from filesystem spec: '{filesystem_spec}' | {e:#}"))
        .ok()
    })
    .collect()
}

/// The mount options, only if they have already been loaded.
/// Unlike [filesystem_mount_options], this never reaches out to Core,
/// so it is safe to call from async context (eg. during shutdown).
pub fn loaded_filesystem_mount_options()
-> Option<&'static [FilesystemMountOptions]> {
  FILESYSTEM_MOUNT_OPTIONS.get().map(Vec::as_slice)
}

/// Parses the configured environment file mounts. Pure config
/// parsing, no request to Core: the environment references are
/// passed through to GetEnvironmentEnvFile as given (id or path,
/// eg. `app/prod`).
pub fn environment_mount_options()
-> &'static [EnvironmentMountOptions] {
  static ENVIRONMENT_MOUNT_OPTIONS: OnceLock<
    Vec<EnvironmentMountOptions>,
  > = OnceLock::new();
  ENVIRONMENT_MOUNT_OPTIONS
    .get_or_init(|| {
      environment_specs()
        .flat_map(|environment_spec| {
          EnvironmentMountOptions::parse(environment_spec)
            .inspect_err(|e| warn!("Failed to parse options from environment spec: '{environment_spec}' | {e:#}"))
            .ok()
        })
        .collect()
    })
    .as_slice()
}

/// Parses the configured change hooks. Pure config parsing (a
/// `ca=` file and an `http=file:` url file are read, nothing is
/// contacted); a spec that fails to parse is skipped with a
/// warning, like a mount spec.
pub fn hook_options() -> &'static [Hook] {
  static HOOKS: OnceLock<Vec<Hook>> = OnceLock::new();
  HOOKS
    .get_or_init(|| {
      let config = periphery_config();
      let ctx = ParseContext {
        default_mount_root: &config.default_mount_root,
        docker_host: &config.docker_host,
      };
      hook_specs()
        .flat_map(|spec| {
          Hook::parse(spec, &ctx)
            .inspect_err(|e| {
              warn!(
                "Failed to parse hook spec '{}' | {e:#}",
                sanitize_hook_spec(spec)
              )
            })
            .ok()
        })
        .collect()
    })
    .as_slice()
}

/// The configured `hook_debounce_ms`.
pub fn hook_debounce() -> Duration {
  Duration::from_millis(periphery_config().hook_debounce_ms)
}

pub fn periphery_config() -> &'static PeripheryConfig {
  static PERIPHERY_CONFIG: OnceLock<PeripheryConfig> =
    OnceLock::new();
  PERIPHERY_CONFIG.get_or_init(|| {
    let (env, log_env) = read_env(std::env::vars());

    let config_paths = &env.cicada_config_paths;

    let config = if config_paths.is_empty() {
      println!(
        "{}: No config paths found, using default config",
        "INFO".green(),
      );
      PeripheryConfig::default()
    } else {
      (ConfigLoader {
        paths: &config_paths
          .iter()
          .map(PathBuf::as_path)
          .collect::<Vec<_>>(),
        match_wildcards: &config_keywords(&env)
          .iter()
          .map(String::as_str)
          .collect::<Vec<_>>(),
        include_file_name: ".cicadainclude",
        merge_nested: env.cicada_merge_nested_config,
        extend_array: env.cicada_extend_config_arrays,
        debug_print: log_env
          .cicada_logging_level
          .map(|level| {
            matches!(level, LogLevel::Debug | LogLevel::Trace)
          })
          .unwrap_or_default(),
      })
      .load()
      .expect("failed at parsing config from paths")
    };

    apply_env_overrides(env, &log_env, config)
  })
}

/// Periphery's variables among `vars`, and the logging ones it
/// shares with Core. A field set under both of its names (an alias
/// and the canonical one) is read under one, with a warning
/// ([resolve_env_aliases]), rather than fail the environment.
fn read_env(
  vars: impl IntoIterator<Item = (String, String)>,
) -> (Env, LogEnv) {
  let (vars, ignored) = resolve_env_aliases(vars, ENV_ALIASES);
  for IgnoredEnvVar { used, ignored } in ignored {
    // Before logger init: printed like the other startup notes.
    println!(
      "{}: Both {used} and {ignored} are set, using {used} and ignoring {ignored}",
      "WARN".yellow(),
    );
  }
  let env = envy::from_iter(vars.clone())
    .expect("failed to parse cicada periphery environment");
  let log_env = envy::from_iter(vars)
    .expect("failed to parse cicada periphery logging environment");
  (env, log_env)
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
/// file holding the value, or for the private key the key file
/// itself, see [private_key_from_env]) takes precedence over the
/// plain variable. A list variable's entries are trimmed, blank ones
/// dropped, and one left blank counts as unset ([env_list]): the
/// config file's list stays.
fn apply_env_overrides(
  env: Env,
  log_env: &LogEnv,
  config: PeripheryConfig,
) -> PeripheryConfig {
  PeripheryConfig {
    core_address: core_address_from_env(
      env.cicada_core_address,
      env.cicada_address,
    )
    .unwrap_or(config.core_address),
    core_tls_insecure_skip_verify: env
      .cicada_core_tls_insecure_skip_verify
      .unwrap_or(config.core_tls_insecure_skip_verify),
    core_connect_timeout_secs: env
      .cicada_core_connect_timeout_secs
      .unwrap_or(config.core_connect_timeout_secs),
    core_request_timeout_secs: env
      .cicada_core_request_timeout_secs
      .unwrap_or(config.core_request_timeout_secs),
    default_transport: env
      .cicada_default_transport
      .unwrap_or(config.default_transport),
    ws_silence_timeout_secs: env
      .cicada_ws_silence_timeout_secs
      .unwrap_or(config.ws_silence_timeout_secs),
    ws_reconnect_max_backoff_secs: env
      .cicada_ws_reconnect_max_backoff_secs
      .unwrap_or(config.ws_reconnect_max_backoff_secs),
    sync_debounce_ms: env
      .cicada_sync_debounce_ms
      .unwrap_or(config.sync_debounce_ms),
    hook_debounce_ms: env
      .cicada_hook_debounce_ms
      .unwrap_or(config.hook_debounce_ms),
    private_key: private_key_from_env(
      env.cicada_private_key_file,
      env.cicada_private_key,
    )
    .unwrap_or(config.private_key),
    recovery_key: maybe_read_item_from_file(
      env.cicada_recovery_key_file,
      env.cicada_recovery_key,
    )
    .or(config.recovery_key),
    onboarding_key: maybe_read_item_from_file(
      env.cicada_onboarding_key_file,
      env.cicada_onboarding_key,
    )
    .or(config.onboarding_key),
    device_name: env.cicada_device_name.unwrap_or(config.device_name),
    // Trimmed, the file's too: `10.0.0.0/8, ` is one range, not an
    // invalid entry Core refuses the onboarding for.
    device_cidr_whitelist: env_list(env.cicada_device_cidr_whitelist)
      .or_else(|| env_list(Some(config.device_cidr_whitelist)))
      .unwrap_or_default(),
    key_rotation_interval: env
      .cicada_key_rotation_interval
      .unwrap_or(config.key_rotation_interval),
    default_mount_root: env
      .cicada_default_mount_root
      .unwrap_or(config.default_mount_root),
    default_mount_root_perm: env
      .cicada_default_mount_root_perm
      .unwrap_or(config.default_mount_root_perm),
    default_mount_root_user: env
      .cicada_default_mount_root_user
      .unwrap_or(config.default_mount_root_user),
    default_mount_root_group: env
      .cicada_default_mount_root_group
      .unwrap_or(config.default_mount_root_group),
    ready_marker: env
      .cicada_ready_marker
      .unwrap_or(config.ready_marker),
    auto_shutdown: env
      .cicada_auto_shutdown
      .unwrap_or(config.auto_shutdown),
    default_sync_interval: env
      .cicada_default_sync_interval
      .unwrap_or(config.default_sync_interval),
    filesystems: env_list(env.cicada_filesystems)
      .unwrap_or(config.filesystems),
    environments: env_list(env.cicada_environments)
      .unwrap_or(config.environments),
    hooks: env_list(env.cicada_hooks).unwrap_or(config.hooks),
    docker_host: env.cicada_docker_host.unwrap_or(config.docker_host),
    logging: log_env.logging(config.logging),
    pretty_startup_config: log_env
      .pretty_startup_config(config.pretty_startup_config),
    unsafe_unsanitized_startup_config: log_env
      .unsafe_unsanitized_startup_config(
        config.unsafe_unsanitized_startup_config,
      ),
  }
}

/// `CICADA_CORE_ADDRESS`, or its documented alias
/// `CICADA_ADDRESS` (the shorter name the compose examples use).
/// With both set the canonical one wins, with a warning: they are
/// merged here rather than through a serde alias because envy
/// fails the whole environment ("duplicate field") when both are
/// present (a panic before logging is even initialized).
///
/// A variable set but blank counts as unset, as it does for the
/// loader: a compose `CICADA_CORE_ADDRESS: ${CICADA_CORE_ADDRESS}`
/// with the host variable unset must neither override
/// `CICADA_ADDRESS` nor blank out the config file's
/// `core_address`. The value kept is trimmed.
fn core_address_from_env(
  canonical: Option<String>,
  alias: Option<String>,
) -> Option<String> {
  let set = |value: Option<String>| {
    value
      .map(|value| value.trim().to_string())
      .filter(|value| !value.is_empty())
  };
  match (set(canonical), set(alias)) {
    (Some(canonical), Some(alias)) => {
      // Before logger init: printed like the other startup notes.
      println!(
        "{}: Both CICADA_CORE_ADDRESS and CICADA_ADDRESS are set, using CICADA_CORE_ADDRESS ({canonical}) and ignoring CICADA_ADDRESS ({alias})",
        "WARN".yellow(),
      );
      Some(canonical)
    }
    (Some(canonical), None) => Some(canonical),
    (None, Some(alias)) => Some(alias),
    (None, None) => None,
  }
}

/// `CICADA_PRIVATE_KEY_FILE` names the key file itself, the same as
/// `CICADA_PRIVATE_KEY=file:<path>`: the key is generated there when
/// missing and rewritten there by key rotation, which a key read
/// in from the file could not do. It wins over
/// `CICADA_PRIVATE_KEY`, as every `_FILE` variable wins over its
/// plain one. Set but blank, it counts as unset.
fn private_key_from_env(
  file: Option<PathBuf>,
  key: Option<String>,
) -> Option<String> {
  match file {
    Some(path) if !path.to_string_lossy().trim().is_empty() => {
      Some(format!("file:{}", path.display()))
    }
    _ => key,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn core_address_env_alias_merges_without_panicking() {
    let address = |canonical: Option<&str>, alias: Option<&str>| {
      core_address_from_env(
        canonical.map(String::from),
        alias.map(String::from),
      )
    };
    // Alias alone (what the compose files set).
    assert_eq!(
      address(None, Some("https://alias.example.com")).as_deref(),
      Some("https://alias.example.com")
    );
    // Canonical alone.
    assert_eq!(
      address(Some("https://core.example.com"), None).as_deref(),
      Some("https://core.example.com")
    );
    // Both: canonical wins, and nothing panics (envy used to fail
    // parsing the environment over the duplicate field).
    assert_eq!(
      address(
        Some("https://core.example.com"),
        Some("https://alias.example.com")
      )
      .as_deref(),
      Some("https://core.example.com")
    );
    // Neither: the config file value applies.
    assert_eq!(address(None, None), None);

    // Set but blank (compose `VAR: ${VAR}` with VAR unset) is
    // unset, in either order, and never shadows the other.
    for blank in ["", "  "] {
      assert_eq!(
        address(Some(blank), Some("https://alias.example.com"))
          .as_deref(),
        Some("https://alias.example.com")
      );
      assert_eq!(
        address(Some("https://core.example.com"), Some(blank))
          .as_deref(),
        Some("https://core.example.com")
      );
      assert_eq!(address(Some(blank), None), None);
      assert_eq!(address(None, Some(blank)), None);
      assert_eq!(address(Some(blank), Some(blank)), None);
    }
    // Surrounding whitespace is not part of the address.
    assert_eq!(
      address(Some(" https://core.example.com\n"), None).as_deref(),
      Some("https://core.example.com")
    );
  }

  /// The logging variables, read like Core reads them ([LogEnv]),
  /// apply over the config file's logging and the startup config
  /// log switches.
  #[test]
  fn logging_env_overrides_apply() {
    use cicada_client::entities::config::logger::LogConfig;
    let log_env: LogEnv = envy::from_iter(
      [
        ("CICADA_LOGGING_LEVEL", "debug"),
        ("CICADA_LOGGING_ANSI", "false"),
        ("CICADA_LOGGING_OTLP_ENDPOINT", "http://otel:4318"),
        ("CICADA_PRETTY_STARTUP_CONFIG", "true"),
      ]
      .map(|(key, value)| (key.to_string(), value.to_string())),
    )
    .unwrap();
    let env = || -> Env {
      envy::from_iter(std::iter::empty::<(String, String)>()).unwrap()
    };
    let config = apply_env_overrides(
      env(),
      &log_env,
      PeripheryConfig::default(),
    );
    assert_eq!(config.logging.level, LogLevel::Debug);
    assert!(!config.logging.ansi);
    assert_eq!(config.logging.otlp_endpoint, "http://otel:4318");
    assert!(config.pretty_startup_config);
    assert!(!config.unsafe_unsanitized_startup_config);
    // Unset: the config file's values.
    let file = PeripheryConfig {
      logging: LogConfig {
        level: LogLevel::Warn,
        ..Default::default()
      },
      unsafe_unsanitized_startup_config: true,
      ..Default::default()
    };
    let config = apply_env_overrides(env(), &LogEnv::default(), file);
    assert_eq!(config.logging.level, LogLevel::Warn);
    assert!(config.logging.ansi);
    assert!(config.unsafe_unsanitized_startup_config);
  }

  /// A spec list set under both of its names (`CICADA_HOOK` and
  /// `CICADA_HOOKS`, say) doesn't fail the environment (a panic
  /// before logging is set up): the canonical name wins.
  #[test]
  fn env_aliases_set_with_their_canonical_names_resolve() {
    let (env, _) = read_env(
      [
        ("CICADA_HOOK", "old|docker=old"),
        ("CICADA_HOOKS", "new|docker=new"),
        ("CICADA_CONFIG_PATH", "/config/old"),
        ("CICADA_CONFIG_PATHS", "/config/new"),
        ("CICADA_FILESYSTEMS", "app"),
      ]
      .map(|(key, value)| (key.to_string(), value.to_string())),
    );
    assert_eq!(env.cicada_hooks.unwrap(), ["new|docker=new"]);
    assert_eq!(
      env.cicada_config_paths,
      [PathBuf::from("/config/new")]
    );
    assert_eq!(env.cicada_filesystems.unwrap(), ["app"]);
  }

  /// A list variable set but blank (a compose default left empty)
  /// counts as unset, as on Core: the config file's list stays,
  /// rather than an empty one overriding it (for the whitelist,
  /// silently onboarding without one). Entries are trimmed and blank
  /// ones dropped either way: `10.0.0.0/8, ` is one range, not an
  /// invalid entry Core refuses the onboarding for.
  #[test]
  fn blank_list_variables_leave_the_config_lists() {
    let file = || PeripheryConfig {
      device_cidr_whitelist: vec!["10.0.0.0/8".into(), " ".into()],
      filesystems: vec!["app".into()],
      environments: vec!["app/prod".into()],
      hooks: vec!["app|docker=app".into()],
      ..Default::default()
    };
    let apply = |vars: &[(&str, &str)]| {
      let (env, log_env) = read_env(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
      );
      apply_env_overrides(env, &log_env, file())
    };
    let config = apply(&[
      ("CICADA_DEVICE_CIDR_WHITELIST", ""),
      ("CICADA_FILESYSTEMS", " "),
      ("CICADA_ENVIRONMENTS", ";"),
      ("CICADA_HOOKS", ""),
    ]);
    assert_eq!(config.device_cidr_whitelist, ["10.0.0.0/8"]);
    assert_eq!(config.filesystems, ["app"]);
    assert_eq!(config.environments, ["app/prod"]);
    assert_eq!(config.hooks, ["app|docker=app"]);
    let config = apply(&[
      (
        "CICADA_DEVICE_CIDR_WHITELIST",
        " 192.168.0.1 , ,10.1.0.0/16",
      ),
      ("CICADA_FILESYSTEMS", "other; more"),
    ]);
    assert_eq!(
      config.device_cidr_whitelist,
      ["192.168.0.1", "10.1.0.0/16"]
    );
    assert_eq!(config.filesystems, ["other", "more"]);

    // Left blank, the config file patterns are the default ones,
    // not one matching no file.
    let keywords = |value: &str| {
      config_keywords(
        &read_env([(
          "CICADA_CONFIG_KEYWORDS".to_string(),
          value.to_string(),
        )])
        .0,
      )
    };
    assert_eq!(keywords(" "), default_config_keywords());
    assert_eq!(keywords("a.toml , b.*,"), ["a.toml", "b.*"]);
  }

  /// Every `_FILE` variable wins over its plain variable, as in the
  /// loader. `CICADA_PRIVATE_KEY_FILE` names the key file rather
  /// than reading it in: the same `file:` key as
  /// `CICADA_PRIVATE_KEY=file:<path>`, generated there when missing
  /// and rewritten there by key rotation.
  #[test]
  fn file_variables_win_and_the_key_file_is_a_path() {
    let dir = crate::test_util::temp_root("config-file-variables");
    let onboarding = dir.join("onboarding");
    std::fs::write(&onboarding, " O_from_file_O\n").unwrap();
    let recovery = dir.join("recovery");
    std::fs::write(&recovery, "R_from_file_R\n").unwrap();
    // Need not exist: Periphery generates it.
    let key = dir.join("device.key");
    let (onboarding, recovery, key) = (
      onboarding.display().to_string(),
      recovery.display().to_string(),
      key.display().to_string(),
    );
    let apply = |vars: &[(&str, &str)]| {
      let (env, log_env) = read_env(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
      );
      apply_env_overrides(env, &log_env, PeripheryConfig::default())
    };

    let config = apply(&[
      ("CICADA_PRIVATE_KEY", "inline-private-key"),
      ("CICADA_PRIVATE_KEY_FILE", &key),
      ("CICADA_ONBOARDING_KEY", "O_plain_O"),
      ("CICADA_ONBOARDING_KEY_FILE", &onboarding),
      ("CICADA_RECOVERY_KEY", "R_plain_R"),
      ("CICADA_RECOVERY_KEY_FILE", &recovery),
    ]);
    assert_eq!(config.private_key, format!("file:{key}"));
    assert_eq!(
      config.onboarding_key.as_deref(),
      Some("O_from_file_O")
    );
    assert_eq!(config.recovery_key.as_deref(), Some("R_from_file_R"));

    // The key file alone, and the plain variables alone.
    let config = apply(&[("CICADA_PRIVATE_KEY_FILE", &key)]);
    assert_eq!(config.private_key, format!("file:{key}"));
    let config = apply(&[
      ("CICADA_PRIVATE_KEY", "inline-private-key"),
      ("CICADA_ONBOARDING_KEY", "O_plain_O"),
    ]);
    assert_eq!(config.private_key, "inline-private-key");
    assert_eq!(config.onboarding_key.as_deref(), Some("O_plain_O"));

    // A blank key file variable is unset.
    let config = apply(&[
      ("CICADA_PRIVATE_KEY", "inline-private-key"),
      ("CICADA_PRIVATE_KEY_FILE", " "),
    ]);
    assert_eq!(config.private_key, "inline-private-key");
    let config = apply(&[("CICADA_PRIVATE_KEY_FILE", "")]);
    assert_eq!(
      config.private_key,
      PeripheryConfig::default().private_key
    );
    std::fs::remove_dir_all(dir).unwrap();
  }
}
