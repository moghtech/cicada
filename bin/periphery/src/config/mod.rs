use std::{
  ffi::OsString,
  path::PathBuf,
  sync::{Mutex, OnceLock},
  time::Duration,
};

use anyhow::Context as _;
use cicada_client::{
  api::read::ListFilesystems,
  entities::config::{
    cicada_config_sources, periphery::PeripheryConfig,
  },
};
use colored::Colorize;
use mogh_config::{ConfigLoader, UnknownKey};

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

/// The filesystem specs with a filesystem that Core did not list
/// (refer to [unlisted_filesystem_specs]).
static UNLISTED_FILESYSTEM_SPECS: OnceLock<Vec<&'static str>> =
  OnceLock::new();

/// Gets the filesystem specs with a filesystem that Core did not list
/// ([crate::options::NotListed]) when Periphery read the specs
/// ([filesystem_mount_options]). Such a spec gives no mount. The
/// result is `None` before Periphery read the specs.
pub fn unlisted_filesystem_specs() -> Option<&'static [&'static str]>
{
  UNLISTED_FILESYSTEM_SPECS.get().map(Vec::as_slice)
}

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
    let _ = UNLISTED_FILESYSTEM_SPECS.set(Vec::new());
    return Vec::new();
  }
  let transport = crate::options::unbound_transport();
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
  let mut options = Vec::new();
  let mut unlisted = Vec::new();
  for (index, filesystem_spec) in filesystem_specs().enumerate() {
    match FilesystemMountOptions::parse(filesystem_spec, &filesystems)
    {
      Ok(parsed) => options.push(parsed),
      Err(e) => {
        // The target of such a spec is cleared at the stop when a
        // previous start left it (see crate::mount::clear_not_started).
        if e.downcast_ref::<crate::options::NotListed>().is_some() {
          unlisted.push(filesystem_spec);
        }
        unparsed("filesystem", index + 1, filesystem_spec, &e);
      }
    }
  }
  let _ = UNLISTED_FILESYSTEM_SPECS.set(unlisted);
  options
}

/// A mount spec which could not be parsed (a bad option, a
/// filesystem Core does not list for this device): logged, and told
/// to who waits for the mounts ([crate::ready::spec_refused]). The
/// specs are read once, at the start: its files never appear,
/// whatever changes on Core, until Periphery starts again.
///
/// The log and the refused marker get the spec with its unknown
/// parts cut down ([crate::options::spec_label]). A spec that
/// Periphery cannot read possibly has a credential in an incorrect
/// position. The entry of the refused marker has the position of
/// the spec in its list as its name (`position`, from 1). Two specs
/// can have the same text after the cut.
fn unparsed(
  kind: &str,
  position: usize,
  spec: &str,
  e: &anyhow::Error,
) {
  let spec = crate::options::spec_label(spec);
  let failed = format!(
    "Failed to parse options from {kind} spec: '{spec}' | {e:#}"
  );
  warn!("{failed}");
  UNREAD_SPECS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .push(format!("{kind} spec {position} '{spec}'"));
  crate::ready::spec_refused(
    &format!("{kind} spec {position}"),
    &failed,
  );
}

/// The mount specs of the configuration that Periphery could not
/// read ([unparsed]), each as `<kind> spec <position> '<label>'`.
static UNREAD_SPECS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Gets the mount specs of the configuration that Periphery could
/// not read, as the log names them (`filesystem spec 2
/// 'app|kind=nfs'`). Such a spec gives no mount. A Periphery with
/// declared mounts names them when no mount of its configuration is
/// in operation (refer to [crate::mount::mounts]).
pub fn unread_mount_specs() -> Vec<String> {
  UNREAD_SPECS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clone()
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
        .enumerate()
        .flat_map(|(index, environment_spec)| {
          EnvironmentMountOptions::parse(environment_spec)
            .inspect_err(|e| {
              unparsed("environment", index + 1, environment_spec, e)
            })
            .ok()
        })
        .collect()
    })
    .as_slice()
}

/// Parses the configured change hooks. Pure config parsing (a
/// `ca=` file and an `http=file:` url file are read, nothing is
/// contacted).
///
/// A spec that Periphery cannot read gives no hook. Its error goes
/// to the log and to the refused marker, as the error of a mount
/// spec ([crate::ready::spec_refused]). Without the hook, a change
/// does not get to the application: Periphery does not write the
/// ready marker ([refused_hook_specs]).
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
      let total = hook_specs().count();
      hook_specs()
        .enumerate()
        .flat_map(|(index, spec)| {
          Hook::parse(spec, &ctx)
            .inspect_err(|e| {
              // The label of the spec has no credentials (see
              // crate::hooks::hook_label). The position tells which
              // spec it is, also when the label shows nothing of it.
              let label = hook_label(spec);
              let position = index + 1;
              let failed = format!(
                "Failed to parse hook spec '{label}' ({position} of {total} in hooks) | {e:#}"
              );
              warn!("{failed}");
              crate::ready::spec_refused(
                &format!("hook spec {position}"),
                &failed,
              );
            })
            .ok()
        })
        .collect()
    })
    .as_slice()
}

/// Gets the number of the hook specs of the configuration that
/// Periphery cannot read ([hook_options]). The ready marker waits
/// for each of them, as for a mount spec with an error
/// ([crate::ready::init]): it is not written.
pub fn refused_hook_specs() -> usize {
  hook_specs().count().saturating_sub(hook_options().len())
}

/// The configured `hook_debounce_ms`.
pub fn hook_debounce() -> Duration {
  Duration::from_millis(periphery_config().hook_debounce_ms)
}

/// Periphery's config, loaded once: see
/// [load_periphery_config_reporting]. A config Periphery can't load
/// stops it (before logging is set up), with an error naming the
/// file or variable, never a value. The keys of its files no field
/// takes are kept for [warn_unknown_config_keys].
pub fn periphery_config() -> &'static PeripheryConfig {
  static PERIPHERY_CONFIG: OnceLock<PeripheryConfig> =
    OnceLock::new();
  PERIPHERY_CONFIG.get_or_init(|| {
    let (config, unknown) =
      load_periphery_config_reporting(std::env::vars_os().collect())
        .unwrap_or_else(|e| panic!("{e:?}"));
    UNKNOWN_CONFIG_KEYS.get_or_init(|| unknown);
    config
  })
}

/// The keys of Periphery's config files which no config field
/// takes, found loading [periphery_config] (mogh_config's
/// [UnknownKey]).
static UNKNOWN_CONFIG_KEYS: OnceLock<Vec<UnknownKey>> =
  OnceLock::new();

/// Logs a warning for each key of Periphery's config files which no
/// config field takes (a typo, or a field renamed or removed):
/// ignored, the setting it meant does nothing. The file and the key
/// are named, never a value. Run once the logger is up (the config
/// loads before it); a correct config logs nothing.
pub fn warn_unknown_config_keys() {
  for key in UNKNOWN_CONFIG_KEYS.get().into_iter().flatten() {
    warn!("{key}");
  }
}

/// The include file of a Periphery config directory.
const INCLUDE_FILE_NAME: &str = ".cicadainclude";

/// [load_periphery_config_reporting] without the keys no field
/// takes: the tests'.
#[cfg(test)]
fn load_periphery_config(
  vars: Vec<(OsString, OsString)>,
) -> anyhow::Result<PeripheryConfig> {
  load_periphery_config_reporting(vars).map(|(config, _)| config)
}

/// Periphery's config from the environment `vars`: the config files
/// `CICADA_CONFIG_PATHS` names ([env::loader_env]), then the variables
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
/// after the load: Cicada's address is trimmed, and the whitelist's
/// entries are trimmed with blank ones dropped (a list variable's
/// entries already are, the config file's are not): `10.0.0.0/8, `
/// is one range, not an invalid entry Core refuses the onboarding
/// for.
///
/// The keys of the config files which no field takes come back
/// beside the config ([UnknownKey], mogh_config's list: each named
/// by file and path, in the order the files load), rather than
/// printed before the logger is up.
fn load_periphery_config_reporting(
  vars: Vec<(OsString, OsString)>,
) -> anyhow::Result<(PeripheryConfig, Vec<UnknownKey>)> {
  let loader = env::loader_env()
    .read_vars(vars.iter().cloned())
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
  let loaded = ConfigLoader {
    paths: &paths,
    match_wildcards: &loader
      .config_keywords
      .iter()
      .map(String::as_str)
      .collect::<Vec<_>>(),
    include_file_name: INCLUDE_FILE_NAME,
    merge_nested: loader.merge_nested_config,
    extend_array: loader.extend_config_arrays,
    debug_print: loader.config_debug,
  }
  .load_with_env_reporting::<PeripheryConfig>(
    &env::periphery_env_source().with_vars(vars),
  )
  .context("Failed to load the Cicada Periphery config")?;
  let mut config = loaded.config;
  config.address = config.address.trim().to_string();
  config.device_cidr_whitelist = config
    .device_cidr_whitelist
    .into_iter()
    .map(|entry| entry.trim().to_string())
    .filter(|entry| !entry.is_empty())
    .collect();
  Ok((config, loaded.unknown_keys))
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
    let root = crate::tests::util::temp_root("config-cicada-sources");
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
