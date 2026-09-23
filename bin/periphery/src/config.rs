use std::{path::PathBuf, sync::OnceLock, time::Duration};

use cicada_client::{
  api::read::ListFilesystems,
  entities::config::{
    logger::{LogConfig, LogLevel},
    periphery::{Env, PeripheryConfig, sanitize_hook_spec},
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
    let env: Env = envy::from_env()
      .expect("failed to parse cicada periphery environment");

    let config_paths = env.cicada_config_paths;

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
        match_wildcards: &env
          .cicada_config_keywords
          .iter()
          .map(String::as_str)
          .collect::<Vec<_>>(),
        include_file_name: ".cicadainclude",
        merge_nested: env.cicada_merge_nested_config,
        extend_array: env.cicada_extend_config_arrays,
        debug_print: env
          .cicada_logging_level
          .map(|level| {
            matches!(level, LogLevel::Debug | LogLevel::Trace)
          })
          .unwrap_or_default(),
      })
      .load()
      .expect("failed at parsing config from paths")
    };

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
      private_key: maybe_read_item_from_file(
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
      device_name: env
        .cicada_device_name
        .unwrap_or(config.device_name),
      device_cidr_whitelist: normalize_cidr_whitelist(
        env
          .cicada_device_cidr_whitelist
          .unwrap_or(config.device_cidr_whitelist),
      ),
      core_public_key: env
        .cicada_core_public_key
        .unwrap_or(config.core_public_key),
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
      filesystems: env
        .cicada_filesystems
        .unwrap_or(config.filesystems),
      environments: env
        .cicada_environments
        .unwrap_or(config.environments),
      hooks: env.cicada_hooks.unwrap_or(config.hooks),
      docker_host: env
        .cicada_docker_host
        .unwrap_or(config.docker_host),
      logging: LogConfig {
        level: env
          .cicada_logging_level
          .unwrap_or(config.logging.level),
        stdio: env
          .cicada_logging_stdio
          .unwrap_or(config.logging.stdio),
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
    }
  })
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

/// Trims the configured device whitelist and drops empty entries:
/// `CICADA_DEVICE_CIDR_WHITELIST="10.0.0.0/8, "` (a trailing comma,
/// or a stray space) is a list of one range, not an invalid entry
/// that makes Core refuse the onboarding request forever.
fn normalize_cidr_whitelist(whitelist: Vec<String>) -> Vec<String> {
  whitelist
    .into_iter()
    .map(|entry| entry.trim().to_string())
    .filter(|entry| !entry.is_empty())
    .collect()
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

  #[test]
  fn cidr_whitelist_entries_are_trimmed_and_empties_dropped() {
    assert_eq!(
      normalize_cidr_whitelist(vec![
        "10.0.0.0/8".into(),
        " 192.168.0.1 ".into(),
        " ".into(),
        String::new(),
      ]),
      vec!["10.0.0.0/8".to_string(), "192.168.0.1".to_string()]
    );
    assert!(normalize_cidr_whitelist(Vec::new()).is_empty());
  }
}
