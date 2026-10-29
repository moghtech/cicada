use std::{
  ffi::OsString, path::PathBuf, sync::OnceLock, time::Duration,
};

use anyhow::Context as _;
use cicada_client::{
  api::read::ListFilesystems,
  entities::config::{
    cicada_config_sources, periphery::PeripheryConfig,
  },
};
use colored::Colorize;
use mogh_config::ConfigLoader;

use crate::{
  hooks::{Hook, ParseContext, hook_label},
  options::{EnvironmentMountOptions, FilesystemMountOptions},
};

mod env;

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
      let mountpoints = loaded_filesystem_mount_options()
        .unwrap_or_default()
        .iter()
        .map(|options| options.local_mountpoint.clone())
        .chain(
          environment_mount_options()
            .iter()
            .map(|options| options.local_mountpoint.clone()),
        )
        .collect::<Vec<_>>();
      let ctx = ParseContext {
        default_mount_root: &config.default_mount_root,
        container_host: &config.container_host,
        mountpoints: &mountpoints,
      };
      hook_specs()
        .flat_map(|spec| {
          Hook::parse(spec, &ctx)
            .inspect_err(|e| {
              warn!(
                "Failed to parse hook spec '{}' | {e:#}",
                hook_label(spec)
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

/// Periphery's config, loaded once: see [load_periphery_config]. A
/// config Periphery can't load stops it (before logging is set up),
/// with an error naming the file or variable, never a value.
pub fn periphery_config() -> &'static PeripheryConfig {
  static PERIPHERY_CONFIG: OnceLock<PeripheryConfig> =
    OnceLock::new();
  PERIPHERY_CONFIG.get_or_init(|| {
    load_periphery_config(std::env::vars_os().collect())
      .unwrap_or_else(|e| panic!("{e:?}"))
  })
}

/// The include file of a Periphery config directory.
const INCLUDE_FILE_NAME: &str = ".cicadainclude";

/// Periphery's config from the environment `vars`: the config files
/// `CICADA_CONFIG_PATHS` names ([env::LoaderEnv]), then the variables
/// of [env::periphery_env_source] over them (L2-11: one table of
/// names, mogh_config applying them, instead of a struct mirroring
/// the config and a line per field copying it over).
///
/// Periphery's configuration never comes from Cicada (decision D15):
/// a `cicada:` source, listed or a line of an include file, is
/// refused before any source is read. It would start a second
/// device (cicada_loader's, with its own key and onboarding) inside
/// the device, fetch with blocking I/O, and make the agent's startup
/// depend on the Core it connects to. The manifest leaves
/// mogh_config's `cicada` feature out, but a workspace build unifies
/// Core's into the one mogh_config both binaries link: so the
/// refusal is Periphery's own, the same in every build.
///
/// What the config files and variables can't say is settled here,
/// after the load: Core's address is trimmed, and the whitelist's
/// entries are trimmed with blank ones dropped (a list variable's
/// entries already are, the config file's are not): `10.0.0.0/8, `
/// is one range, not an invalid entry Core refuses the onboarding
/// for.
fn load_periphery_config(
  vars: Vec<(OsString, OsString)>,
) -> anyhow::Result<PeripheryConfig> {
  let loader = env::loader_env(&vars)
    .context("Failed to read the config loading variables")?;
  let paths = loader
    .config_paths
    .iter()
    .map(PathBuf::as_path)
    .collect::<Vec<_>>();
  if let Some(source) =
    cicada_config_sources(&paths, INCLUDE_FILE_NAME).first()
  {
    return Err(anyhow::anyhow!(
      "Periphery loads no configuration from Cicada: the {source} \
      is a `cicada:` source. Configure Periphery with local files \
      and its environment"
    ));
  }
  if paths.is_empty() {
    println!(
      "{}: No config paths found, using default config",
      "INFO".green(),
    );
  }
  let mut config = ConfigLoader {
    paths: &paths,
    match_wildcards: &loader
      .config_keywords
      .iter()
      .map(String::as_str)
      .collect::<Vec<_>>(),
    include_file_name: INCLUDE_FILE_NAME,
    merge_nested: loader.merge_nested_config,
    extend_array: loader.extend_config_arrays,
    debug_print: loader.debug_print(),
  }
  .load_with_env::<PeripheryConfig>(
    &env::periphery_env_source().with_vars(vars),
  )
  .context("Failed to load the Cicada Periphery config")?;
  config.core_address = config.core_address.trim().to_string();
  config.device_cidr_whitelist = config
    .device_cidr_whitelist
    .into_iter()
    .map(|entry| entry.trim().to_string())
    .filter(|entry| !entry.is_empty())
    .collect();
  Ok(config)
}

#[cfg(test)]
mod tests {
  use super::*;

  /// D15 (C1-19): Periphery's configuration never comes from
  /// Cicada. A `cicada:` source is refused, listed or in an include
  /// file, before any config is read, whatever mogh_config's
  /// `cicada` feature is in this build (a workspace build unifies
  /// Core's into it): no device of the loader is started, no Core
  /// contacted.
  #[test]
  fn cicada_config_sources_are_refused() {
    let root = crate::test_util::temp_root("config-cicada-sources");
    std::fs::write(
      root.join("periphery.config.toml"),
      "device_name = \"from-the-file\"\n",
    )
    .unwrap();
    let load = |paths: &str| {
      load_periphery_config(vec![(
        OsString::from("CICADA_CONFIG_PATHS"),
        OsString::from(paths),
      )])
    };
    let refusal =
      |paths: &str| format!("{:#}", load(paths).unwrap_err());

    let listed = refusal(&format!(
      "{},cicada://periphery/periphery.config.toml?env=edge",
      root.display()
    ));
    assert!(
      listed
        .starts_with("Periphery loads no configuration from Cicada"),
      "{listed}"
    );
    assert!(
      listed.contains("cicada://periphery/periphery.config.toml"),
      "{listed}"
    );

    std::fs::write(
      root.join(INCLUDE_FILE_NAME),
      "cicada:periphery/edge.toml\n",
    )
    .unwrap();
    let included = refusal(&root.display().to_string());
    assert!(
      included
        .starts_with("Periphery loads no configuration from Cicada"),
      "{included}"
    );
    assert!(
      included.contains("cicada:periphery/edge.toml")
        && included.contains(INCLUDE_FILE_NAME),
      "{included}"
    );

    // Local sources load as before.
    std::fs::write(root.join(INCLUDE_FILE_NAME), "# none\n").unwrap();
    let config = load(&root.display().to_string()).unwrap();
    assert_eq!(config.device_name, "from-the-file");
    let _ = std::fs::remove_dir_all(&root);
  }
}
