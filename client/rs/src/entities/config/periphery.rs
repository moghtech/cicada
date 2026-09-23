//! # Configuring the Cicada Periphery Agent
//!
//! The periphery configuration is passed in two ways:
//! 1. Environment Variables ([Env])
//! 2. Configuration File ([PeripheryConfig])
//!
//! The final configuration is built by combining parameters
//! passed through the different methods. The priority of the args is
//! strictly hierarchical, meaning params passed with [Env] have top priority,
//! followed by those passed in the configuration file.
//!

use std::path::PathBuf;

use mogh_auth_client::config::empty_or_redacted;
use serde::Deserialize;

use crate::entities::config::logger::{
  LogConfig, LogLevel, StdioLogMode,
};

/// # Periphery Environment Variables
///
/// The variables should be passed in the traditional `UPPER_SNAKE_CASE` format,
/// although the lower case format can still be parsed.
#[derive(Debug, Deserialize)]
pub struct Env {
  /// Specify the config paths (files or folders) used to build up the
  /// final [PeripheryConfig].
  /// If not provided, will use Default config.
  #[serde(default, alias = "cicada_config_path")]
  pub cicada_config_paths: Vec<PathBuf>,

  /// If specifying folders, use this to narrow down which
  /// files will be matched to parse into the final [PeripheryConfig].
  /// Only files inside the folders which have names containing a keywords
  /// provided to `config_keywords` will be included.
  /// Keywords support wildcard matching syntax.
  #[serde(
    default = "super::default_config_keywords",
    alias = "cicada_config_keyword"
  )]
  pub cicada_config_keywords: Vec<String>,

  /// Will merge nested config object (eg. secrets, providers) across multiple
  /// config files. Default: `true`
  #[serde(default = "super::default_merge_nested_config")]
  pub cicada_merge_nested_config: bool,

  /// Will extend config arrays (eg. `allowed_ips`, `passkeys`) across multiple config files.
  /// Default: `true`
  #[serde(default = "super::default_extend_config_arrays")]
  pub cicada_extend_config_arrays: bool,

  /// Override `core_address`
  pub cicada_core_address: Option<String>,
  /// Alias of `CICADA_CORE_ADDRESS`.
  /// When both are set, `CICADA_CORE_ADDRESS` wins and periphery
  /// warns (they are merged in the periphery's config loading, not
  /// by serde: a serde alias makes envy fail to parse the
  /// environment when both variables are present).
  pub cicada_address: Option<String>,
  /// Override `core_tls_insecure_skip_verify`
  pub cicada_core_tls_insecure_skip_verify: Option<bool>,
  /// Override `core_connect_timeout_secs`
  pub cicada_core_connect_timeout_secs: Option<u64>,
  /// Override `core_request_timeout_secs`
  pub cicada_core_request_timeout_secs: Option<u64>,
  /// Override `default_transport`
  pub cicada_default_transport: Option<String>,
  /// Override `ws_silence_timeout_secs`
  pub cicada_ws_silence_timeout_secs: Option<u64>,
  /// Override `ws_reconnect_max_backoff_secs`
  pub cicada_ws_reconnect_max_backoff_secs: Option<u64>,
  /// Override `sync_debounce_ms`
  pub cicada_sync_debounce_ms: Option<u64>,

  /// Override `private_key`
  pub cicada_private_key: Option<String>,
  /// Override `private_key` with file
  pub cicada_private_key_file: Option<PathBuf>,
  /// Override `onboarding_key`
  pub cicada_onboarding_key: Option<String>,
  /// Override `onboarding_key` from file
  pub cicada_onboarding_key_file: Option<PathBuf>,
  /// Override `recovery_key`
  pub cicada_recovery_key: Option<String>,
  /// Override `recovery_key` from file
  pub cicada_recovery_key_file: Option<PathBuf>,
  /// Override `device_name`
  pub cicada_device_name: Option<String>,
  /// Override `device_cidr_whitelist` (comma separated)
  pub cicada_device_cidr_whitelist: Option<Vec<String>>,
  /// Override `core_public_key`
  pub cicada_core_public_key: Option<String>,
  /// Override `key_rotation_interval`
  pub cicada_key_rotation_interval: Option<String>,

  /// Override `filesystems`.
  ///
  /// Filesystem specs are separated by `;` (or newlines), since `,`
  /// is used for lists inside a spec (`env=app/prod,app2/prod`). Eg:
  /// `CICADA_FILESYSTEMS="app1|env=app/prod; app2|env=app/dev"`
  #[serde(
    alias = "cicada_filesystem",
    default,
    deserialize_with = "deserialize_filesystem_specs"
  )]
  pub cicada_filesystems: Option<Vec<String>>,
  /// Override `environments`.
  ///
  /// Environment file mount specs are separated by `;` (or
  /// newlines), like `CICADA_FILESYSTEMS`. Eg:
  /// `CICADA_ENVIRONMENTS="prod|mount=app.env; base,dev|mount=dev.env"`
  #[serde(
    alias = "cicada_environment",
    default,
    deserialize_with = "deserialize_filesystem_specs"
  )]
  pub cicada_environments: Option<Vec<String>>,
  /// Override `default_sync_interval`
  pub cicada_default_sync_interval: Option<String>,
  /// Override `default_mount_root`
  pub cicada_default_mount_root: Option<PathBuf>,
  /// Override `default_mount_root_perm`
  pub cicada_default_mount_root_perm: Option<String>,
  /// Override `default_mount_root_user`
  pub cicada_default_mount_root_user: Option<String>,
  /// Override `default_mount_root_group`
  pub cicada_default_mount_root_group: Option<String>,
  /// Override `ready_marker`
  pub cicada_ready_marker: Option<PathBuf>,
  /// Override `auto_shutdown`
  pub cicada_auto_shutdown: Option<String>,

  // LOGGING
  /// Override `logging.level`
  pub cicada_logging_level: Option<LogLevel>,
  /// Override `logging.stdio`
  pub cicada_logging_stdio: Option<StdioLogMode>,
  /// Override `logging.pretty`
  pub cicada_logging_pretty: Option<bool>,
  /// Override `logging.location`
  pub cicada_logging_location: Option<bool>,
  /// Override `logging.ansi`
  pub cicada_logging_ansi: Option<bool>,
  /// Override `logging.timestamps`
  pub cicada_logging_timestamps: Option<bool>,
  /// Override `logging.otlp_endpoint`
  pub cicada_logging_otlp_endpoint: Option<String>,
  /// Override `logging.opentelemetry_service_name`
  pub cicada_logging_opentelemetry_service_name: Option<String>,
  /// Override `logging.opentelemetry_scope_name`
  pub cicada_logging_opentelemetry_scope_name: Option<String>,
  /// Override `pretty_startup_config`
  pub cicada_pretty_startup_config: Option<bool>,
  /// Override `unsafe_unsanitized_startup_config`
  pub cicada_unsafe_unsanitized_startup_config: Option<bool>,
}

/// # Periphery Configuration File
///
/// Refer to the [example file](https://github.com/moghtech/cicada/blob/main/config/periphery.config.toml) for a full example.
#[derive(Debug, Clone, Deserialize)]
pub struct PeripheryConfig {
  /// Address of Cicada Core
  #[serde(default)]
  pub core_address: String,

  /// Allow Periphery to connect to Core
  /// without validating the Core certs
  #[serde(default)]
  pub core_tls_insecure_skip_verify: bool,

  /// Timeout in seconds for establishing connections to Cicada Core.
  ///
  /// Keep this low. Filesystem requests are served by synchronous calls
  /// to Core, and a long timeout means every filesystem operation
  /// hangs that long when Core is unreachable.
  ///
  /// Default: `5`
  #[serde(default = "default_core_connect_timeout_secs")]
  pub core_connect_timeout_secs: u64,

  /// Timeout in seconds for requests to Cicada Core.
  ///
  /// Keep this low. Filesystem requests are served by synchronous calls
  /// to Core, and a long timeout means every filesystem operation
  /// hangs that long when Core is unresponsive.
  ///
  /// Default: `10`
  #[serde(default = "default_core_request_timeout_secs")]
  pub core_request_timeout_secs: u64,

  /// Which transport mount syncs ride by default: `"ws"` — the
  /// realtime websocket, with changes pushed to the device — or
  /// `"http"`, plain signed requests for deployments whose
  /// proxies cannot carry websockets. Individual mounts override
  /// with the `transport=` spec parameter. With `"http"`, the
  /// websocket is still attempted for liveness / push wakes, but
  /// startup no longer requires it, and mounts fall back to their
  /// `sync` interval when it is down — consider a shorter
  /// `default_sync_interval` (or per-mount `sync=`) then.
  ///
  /// Default: `ws`
  #[serde(default = "default_transport")]
  pub default_transport: String,

  /// Treat the Core websocket as dead after this many seconds
  /// without any inbound frame, and reconnect. Core pings every
  /// 20s, so the default tolerates two missed pings.
  ///
  /// Default: `50`
  #[serde(default = "default_ws_silence_timeout_secs")]
  pub ws_silence_timeout_secs: u64,

  /// Maximum backoff in seconds between Core websocket reconnect
  /// attempts (the backoff starts at 1s and doubles).
  ///
  /// Default: `300`
  #[serde(default = "default_ws_reconnect_max_backoff_secs")]
  pub ws_reconnect_max_backoff_secs: u64,

  /// After a pushed change notification, wait this many
  /// milliseconds before syncing, so a burst of changes collapses
  /// into one sync.
  ///
  /// Default: `500`
  #[serde(default = "default_sync_debounce_ms")]
  pub sync_debounce_ms: u64,

  /// Private key to use with Noise handshake to authenticate with Cicada Core.
  ///
  /// Supports openssl generated pem file, `openssl genpkey -algorithm X25519 -out private.key`.
  /// To load from file, use `private_key = "file:/path/to/private.key"`.
  ///
  /// If a file is specified and does not exist, will try to generate one at the path
  /// and use it going forward.
  ///
  /// Default: `file:/etc/cicada/keys/cperiphery.key`
  /// (the Docker images override this to `file:/config/keys/cperiphery.key`).
  #[serde(default = "default_private_key")]
  pub private_key: String,

  /// Provide an onboarding key to use with the new Device
  /// creation flow.
  pub onboarding_key: Option<String>,

  /// A single-use recovery key an admin created for this device
  /// (device page, Recovery keys), for when the device's own key
  /// no longer authenticates: expired, lost with its volume, or
  /// replaced. On a refused key, Periphery generates a new key
  /// pair, and the recovery key replaces the device's public keys
  /// on Core with the new one. Ignored (with a warning to remove
  /// it) while the device's key authenticates. Needs a `file:`
  /// `private_key`.
  pub recovery_key: Option<String>,

  /// The device name to onboard as.
  /// Note. This name is only used during onboarding.
  /// Every device needs a unique name paired with public key.
  #[serde(default)]
  pub device_name: String,

  /// The source ip whitelist to onboard the device with: CIDR
  /// ranges (`10.0.0.0/8`) or bare ips Core accepts this device's
  /// requests from. Only used during onboarding, and only when set:
  /// empty inherits the onboarding key's whitelist. Admins change
  /// it on Core afterwards.
  #[serde(default)]
  pub device_cidr_whitelist: Vec<String>,

  /// Specify the core public key to use with authentication signature.
  /// If not specified, will be retreived from the Core '/public_key' route.
  #[serde(default)]
  pub core_public_key: String,

  /// Rotate the device key pair on its own once the key is this
  /// old: a new pair is generated, its public key registered
  /// on Core (signed with the current key) and verified, the new
  /// key made live, and the old one retired on Core (signed with
  /// the new key). No operator involved, and a rotation
  /// interrupted at any step resumes on the next start. Measured
  /// from when Core added the key to the device (by Core's clock,
  /// so restarts, copies of the key file and this host's clock
  /// do not matter), and checked at every start (a short lived
  /// periphery with `auto_shutdown` still rotates) and hourly
  /// after. Only for a
  /// `file:` `private_key` in a writable directory
  /// (`CICADA_PRIVATE_KEY_FILE` passes the contents inline). An
  /// admin can also trigger a rotation from the device page while
  /// the device is connected.
  ///
  /// Supports `90` (seconds), `30s`, `5m`, `12h`, `30d` syntax,
  /// at least 60s.
  ///
  /// Default: empty (disabled)
  #[serde(default)]
  pub key_rotation_interval: String,

  /// Specify environment mounts: the secrets of one or more
  /// environments written to a file in `.env` syntax, or to a
  /// directory holding one file per secret, using
  /// `environment_names|mount=/path/to/file|uid=$UID|sync=60` syntax.
  ///
  /// Before the first `|`, one or more environments (by id or path,
  /// eg. `app/prod`) separated by `,`. They are merged by Core in
  /// order, so when several hold the same secret name, the later
  /// environment wins. A child environment inherits its parents
  /// (`app/prod` already covers `app`), and entries resolved
  /// through the environments' secret mappings are included, local
  /// secrets taking priority. The device must be granted read on
  /// every listed environment by a policy.
  ///
  /// After the environments, the order of the parameters does not
  /// matter:
  /// - `kind` (or `format`): the layout. `env` (default) writes one
  ///   file in `.env` syntax, secret descriptions as `#` comments
  ///   above their entries. `dir` writes a directory with one file
  ///   per secret, named after the secret and holding its value
  ///   verbatim (no trailing newline, descriptions dropped): the
  ///   layout of docker secrets and Kubernetes secret volumes.
  ///   Secrets whose name is not a plain file name (contains `/`,
  ///   is `.` or `..`) are skipped with a warning.
  /// - `mount` (or `local`): the file to write, or with `kind=dir`
  ///   the directory. Relative paths are relative to
  ///   `$default_mount_root`; when omitted the target is
  ///   `$default_mount_root/<names joined with '-'>/.env`, or
  ///   `$default_mount_root/<names joined with '-'>/` with
  ///   `kind=dir` (the env file lives in its own directory so it
  ///   can be bind mounted without exposing the mount root). The
  ///   mountpoint may not be the mount root itself or one of its
  ///   parents. When the target is not RAM backed (tmpfs), a
  ///   warning is logged, as the secrets are then written to
  ///   persistent storage.
  /// - `uid` / `gid`: owner of the file(s). Defaults to the
  ///   periphery user, `gid` inherits `uid`.
  /// - `mode` (or `perm`): octal mode of the file(s), default
  ///   `0600`. With `kind=dir` the directory gets `0700`, opened
  ///   to `0750` / `0755` when the mode lets the group / others
  ///   read the files (eg. `mode=0444` for docker-secrets-like
  ///   files).
  /// - `sync` (or `interval`): how often the secrets are
  ///   re-fetched, like the filesystem `sync` parameter
  ///   (default: `default_sync_interval`).
  /// - `clear`: whether the file contents are cleared (truncated)
  ///   on shutdown, like the filesystem `clear` parameter. Set
  ///   `clear=false` to keep the secrets available across periphery
  ///   restarts (default: `true`).
  ///
  /// When passing environment mounts through the
  /// `CICADA_ENVIRONMENTS` env var, separate the specs with `;`
  /// (or newlines).
  ///
  /// Example:
  ///
  /// ```toml
  /// environments = [
  ///   "app/prod",                 # app/prod's secrets (app's included) to /run/cicada/app/prod/.env
  ///   "env1|mount=app1.env",      # writes env1 secrets to /run/cicada/app1.env
  ///   "env2,env3|mount=app2.env", # env2 and env3 merged, env3 overrides env2, to /run/cicada/app2.env
  ///   "env4|uid=1000|sync=30",    # /run/cicada/env4/.env owned by 1000:1000, re-fetched every 30s
  ///   "env5|kind=dir|mount=app5", # one file per secret under /run/cicada/app5/
  /// ]
  /// ```
  #[serde(default)]
  pub environments: Vec<String>,

  /// Specify the filesystems to mount using `filesystem_name|mount=/path/to/mount|uid=$UID|gid=$GID|rw=true` syntax.
  ///
  /// After the `filesystem_name`, the order of the parameters does not matter.
  /// Parameters taking a list (`allow=`, `env=`) use `,` as separator.
  /// When passing filesystems through the `CICADA_FILESYSTEMS` env var,
  /// separate the specs with `;` (or newlines).
  ///
  /// For the `mount` parameter, relative paths are relative to `$default_mount_root/$name`.
  /// If omitted, mounts to `$default_mount_root/$name`, or when a remote `path` is given,
  /// to `$default_mount_root/$name/<last component of path>`.
  /// The resulting mountpoint may not be `$default_mount_root` itself or one of its
  /// parents (it would put the shared mount root under one mount's control), and a
  /// filesystem whose name is not a plain path component is refused.
  ///
  /// The `kind` (or `type`) parameter selects the mount implementation:
  /// - `tmpfs` (default): mounts a RAM backed tmpfs and keeps the source filesystem
  ///   contents synced into it, initially and then every `sync` (or `interval`)
  ///   duration, eg. `sync=90` (seconds), `sync=30s`, `sync=5m`, `sync=2h`, `sync=1d`
  ///   (default: `default_sync_interval`). If the mountpoint is already on a tmpfs
  ///   (eg. `default_mount_root = "/run/cicada"`) it is used as is, no privileges needed.
  ///   Otherwise a tmpfs is mounted there, which requires root / CAP_SYS_ADMIN.
  ///   When `path` names a single file, the mount target is that file rather than a
  ///   directory, eg. `netbird|path=config.yaml` syncs to `/run/cicada/netbird/config.yaml`.
  ///   This requires the target to be under an existing tmpfs.
  ///   The tmpfs lifecycle is independent of periphery (so it can be mounted into
  ///   containers): an existing tmpfs is reused on start, and on shutdown its contents
  ///   are cleared (files truncated) while the mount itself is left in place. Set
  ///   `clear=false` to keep the contents available across periphery restarts; the sync
  ///   state is then kept alongside (in a `.cicada-base` file), so with `rw=true` edits
  ///   made while periphery was not running are pushed on the next start.
  ///   With `rw=true`, local changes are pushed back to Cicada on each sync. If a file
  ///   changed both locally and in Cicada in between, the Cicada version wins. With
  ///   `clear=true` (the default), changes made while periphery is not running are lost.
  ///   `rw=true` cannot be combined with `interpolated=true` (it would write resolved
  ///   secrets back into the source).
  /// - `fuse`: serves the filesystem live over FUSE, every read hits Cicada Core.
  ///
  /// Secret environments: `env=app/prod` (also `environments=`) selects the secret
  /// environments (by id or path) used for interpolation. A child environment
  /// inherits its parents, so `app/prod` already covers `app`; several are applied
  /// in order (`env=app/prod,app2/prod`), so when the same secret name exists in
  /// several, the later environment wins. The device must be granted each listed
  /// environment by a policy. Without `env`, no secrets are available to
  /// interpolate.
  ///
  /// Example:
  ///
  /// ```toml
  /// filesystems = [
  ///   "app1",                                      # mounts app1 to /run/cicada/app1
  ///   "app2|mount=relative/path",                  # mounts app2 to /run/cicada/app2/relative/path
  ///   "app3|mount=/custom/app3",                   # mounts app3 to /custom/app3
  ///   "app4|mount=/custom/app4|uid=1000|rw=true",  # mounts app4 to /custom/app4 with files owned by UID 1000 and GID 1000 with rw
  ///   "app5|mount=/custom/app5|uid=1000|gid=999",  # mounts app5 to /custom/app5 with files owned by UID 1000 and GID 999
  ///   "app6|kind=fuse|mount=/custom/fuse",         # serves app6 over FUSE at /custom/fuse
  ///   "app7|kind=tmpfs|sync=30",                   # tmpfs at /run/cicada/app7, resynced every 30s
  ///   "app8|clear=false",                          # tmpfs at /run/cicada/app8, contents kept on shutdown
  ///   "app9|env=app/prod",                         # tmpfs at /run/cicada/app9 with secrets from 'app/prod' (and 'app', which it inherits)
  /// ]
  /// ```
  #[serde(default)]
  pub filesystems: Vec<String>,

  /// The reconcile interval for tmpfs and environment file mounts
  /// which do not specify their own `sync` parameter: the maximum
  /// staleness bound. Changes normally arrive as pushed change
  /// notifications over the Core websocket and sync within a
  /// second; a full sync additionally runs at least this often to
  /// cover anything push cannot detect (external secret providers
  /// whose state cannot be fingerprinted, a dropped notification).
  /// Mounts on environments with such volatile external secrets
  /// may want a shorter per-mount `sync=` again.
  /// Supports `90` (seconds), `30s`, `5m`, `2h`, `1d` syntax.
  ///
  /// Default: `300s`
  #[serde(default = "default_sync_interval")]
  pub default_sync_interval: String,

  /// Specify the default filesystem mount root when
  /// mount points are ommitted or relative.
  /// Entries under it which are no longer configured (removed, or
  /// moved to a custom `mount`) are left in place, never removed:
  /// the root may be shared with other periphery instances or other
  /// software. Clean them up by hand.
  ///
  /// Default: `/run/cicada`
  #[serde(default = "default_mount_root")]
  pub default_mount_root: PathBuf,

  /// Permissions to ensure on the default mount root at startup,
  /// as an octal mode. The root is created if missing.
  ///
  /// When empty, `0700` is used (only the periphery user, and root, eg.
  /// the container runtime bind mounting sub paths, can traverse it),
  /// unless a mount grants access to another uid (`uid=` or `allow=`),
  /// in which case `0711` (traversable but not listable) is used so
  /// those users can reach their files. An existing root keeps any
  /// group / other execute bits it already has (another periphery
  /// sharing the root may need them), and only loses read / write.
  /// This default is best effort: when the root is owned by another
  /// user its mode is left alone, as long as it stays writable by
  /// periphery. An explicit perm is always applied, and it is an
  /// error when it cannot be.
  ///
  /// Default: empty (`0700`, or `0711` when a mount needs it)
  #[serde(default)]
  pub default_mount_root_perm: String,

  /// User to ensure as owner of the default mount root at startup,
  /// as a name or numeric uid. Empty leaves the owner unchanged.
  /// Changing ownership to another user requires root; an already
  /// matching owner is left alone.
  ///
  /// Default: empty
  #[serde(default)]
  pub default_mount_root_user: String,

  /// Group to ensure on the default mount root at startup,
  /// as a name or numeric gid. Empty uses the primary group of
  /// `default_mount_root_user` when that is set, otherwise leaves
  /// the group unchanged.
  ///
  /// Default: empty
  #[serde(default)]
  pub default_mount_root_group: String,

  /// Path of the ready marker file. Once every configured mount has
  /// completed its first sync (or is being served, for fuse), the
  /// file is written; it is removed on start and on shutdown, and
  /// when a mount gives up for good. Wait for the file to know every
  /// configured file is in place. Parent directories are created.
  ///
  /// The path must be private to this periphery: two instances
  /// sharing one marker report each other's state. The periphery
  /// images set `CICADA_READY_MARKER=/run/cperiphery/ready`, a path
  /// local to the container (the mount root is typically bind
  /// mounted from the host and shared), and their healthcheck tests
  /// that file, so containers consuming the mounts can wait with
  /// `depends_on: condition: service_healthy`.
  ///
  /// Default: empty (`$default_mount_root/.cicada-ready`)
  #[serde(default)]
  pub ready_marker: PathBuf,

  /// Shut Periphery down on its own this long after every
  /// configured mount is ready (the moment the ready marker is
  /// written). Shutdown is the same as on SIGTERM: mounts with
  /// `clear=true` (the default) truncate their contents, so the
  /// secrets are gone from the tmpfs / env files afterwards. For
  /// apps which read their config once on startup and never again:
  /// give them time to start, after which nothing needs to stay
  /// on disk. Never fires while a mount is still failing to sync
  /// for the first time.
  ///
  /// Supports `90` (seconds), `30s`, `5m`, `2h`, `1d` syntax.
  ///
  /// Default: empty (disabled)
  #[serde(default)]
  pub auto_shutdown: String,

  /// Logging configuration
  #[serde(default)]
  pub logging: LogConfig,

  /// Pretty-log (multi-line) the startup config
  /// for easier human readability.
  #[serde(default)]
  pub pretty_startup_config: bool,

  /// Unsafe: logs unsanitized config on startup,
  /// in order to verify everything is being
  /// passed correctly.
  #[serde(default)]
  pub unsafe_unsanitized_startup_config: bool,
}

fn default_core_connect_timeout_secs() -> u64 {
  5
}

fn default_core_request_timeout_secs() -> u64 {
  10
}

fn default_transport() -> String {
  String::from("ws")
}

fn default_ws_silence_timeout_secs() -> u64 {
  50
}

fn default_ws_reconnect_max_backoff_secs() -> u64 {
  300
}

fn default_sync_debounce_ms() -> u64 {
  500
}

fn default_private_key() -> String {
  String::from("file:/etc/cicada/keys/cperiphery.key")
}

fn default_mount_root() -> PathBuf {
  PathBuf::from("/run/cicada")
}

fn default_sync_interval() -> String {
  String::from("300s")
}

impl Default for PeripheryConfig {
  fn default() -> Self {
    Self {
      core_address: Default::default(),
      core_tls_insecure_skip_verify: Default::default(),
      core_connect_timeout_secs: default_core_connect_timeout_secs(),
      core_request_timeout_secs: default_core_request_timeout_secs(),
      default_transport: default_transport(),
      ws_silence_timeout_secs: default_ws_silence_timeout_secs(),
      ws_reconnect_max_backoff_secs:
        default_ws_reconnect_max_backoff_secs(),
      sync_debounce_ms: default_sync_debounce_ms(),
      private_key: default_private_key(),
      onboarding_key: Default::default(),
      recovery_key: Default::default(),
      device_name: Default::default(),
      device_cidr_whitelist: Default::default(),
      core_public_key: Default::default(),
      key_rotation_interval: Default::default(),
      default_mount_root: default_mount_root(),
      default_mount_root_perm: Default::default(),
      default_mount_root_user: Default::default(),
      default_mount_root_group: Default::default(),
      ready_marker: Default::default(),
      auto_shutdown: Default::default(),
      default_sync_interval: default_sync_interval(),
      filesystems: Default::default(),
      environments: Default::default(),
      logging: Default::default(),
      pretty_startup_config: Default::default(),
      unsafe_unsanitized_startup_config: Default::default(),
    }
  }
}

impl PeripheryConfig {
  pub fn sanitized(&self) -> PeripheryConfig {
    PeripheryConfig {
      core_address: self.core_address.clone(),
      core_tls_insecure_skip_verify: self
        .core_tls_insecure_skip_verify,
      core_connect_timeout_secs: self.core_connect_timeout_secs,
      core_request_timeout_secs: self.core_request_timeout_secs,
      default_transport: self.default_transport.clone(),
      ws_silence_timeout_secs: self.ws_silence_timeout_secs,
      ws_reconnect_max_backoff_secs: self
        .ws_reconnect_max_backoff_secs,
      sync_debounce_ms: self.sync_debounce_ms,
      private_key: if self.private_key.starts_with("file:") {
        self.private_key.clone()
      } else {
        empty_or_redacted(&self.private_key)
      },
      onboarding_key: self
        .onboarding_key
        .as_ref()
        .map(|key| empty_or_redacted(key)),
      recovery_key: self
        .recovery_key
        .as_ref()
        .map(|key| empty_or_redacted(key)),
      device_name: self.device_name.clone(),
      device_cidr_whitelist: self.device_cidr_whitelist.clone(),
      core_public_key: self.core_public_key.clone(),
      key_rotation_interval: self.key_rotation_interval.clone(),
      default_mount_root: self.default_mount_root.clone(),
      default_mount_root_perm: self.default_mount_root_perm.clone(),
      default_mount_root_user: self.default_mount_root_user.clone(),
      default_mount_root_group: self.default_mount_root_group.clone(),
      ready_marker: self.ready_marker.clone(),
      auto_shutdown: self.auto_shutdown.clone(),
      default_sync_interval: self.default_sync_interval.clone(),
      filesystems: self.filesystems.clone(),
      environments: self.environments.clone(),
      logging: self.logging.clone(),
      pretty_startup_config: self.pretty_startup_config,
      unsafe_unsanitized_startup_config: self
        .unsafe_unsanitized_startup_config,
    }
  }
}

/// Splits the `CICADA_FILESYSTEMS` env var into filesystem specs
/// on `;` and newlines, dropping empty entries. Specs themselves
/// use `,` for lists (`allow=`, `env=`), so it cannot be the separator.
fn deserialize_filesystem_specs<'de, D>(
  deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let raw = Option::<String>::deserialize(deserializer)?;
  Ok(raw.map(|raw| split_filesystem_specs(&raw)))
}

/// See [deserialize_filesystem_specs].
pub(crate) fn split_filesystem_specs(raw: &str) -> Vec<String> {
  raw
    .split([';', '\n'])
    .map(str::trim)
    .filter(|spec| !spec.is_empty())
    .map(String::from)
    .collect()
}

#[cfg(test)]
mod tests {
  use super::split_filesystem_specs;

  #[test]
  fn env_var_parses_filesystem_specs() {
    // envy is what periphery uses to read [super::Env].
    let env: super::Env = envy::from_iter([(
      "CICADA_FILESYSTEMS".to_string(),
      "app1|env=base,prod;app2|allow=1001:rw,1002".to_string(),
    )])
    .unwrap();
    assert_eq!(
      env.cicada_filesystems.unwrap(),
      vec![
        "app1|env=base,prod".to_string(),
        "app2|allow=1001:rw,1002".to_string()
      ]
    );
    let env: super::Env =
      envy::from_iter(Vec::<(String, String)>::new()).unwrap();
    assert!(env.cicada_filesystems.is_none());
    assert!(env.cicada_environments.is_none());
  }

  /// `CICADA_ADDRESS` is an alias of `CICADA_CORE_ADDRESS`, but
  /// as a plain second field: as a serde alias, envy fails the
  /// whole environment with "duplicate field" when both are set —
  /// a panic before periphery has even initialized its logging.
  /// Periphery merges them (canonical wins, with a warning).
  #[test]
  fn env_var_accepts_the_core_address_alias() {
    let env: super::Env = envy::from_iter([
      (
        "CICADA_CORE_ADDRESS".to_string(),
        "https://core.example.com".to_string(),
      ),
      (
        "CICADA_ADDRESS".to_string(),
        "https://alias.example.com".to_string(),
      ),
    ])
    .unwrap();
    assert_eq!(
      env.cicada_core_address.as_deref(),
      Some("https://core.example.com")
    );
    assert_eq!(
      env.cicada_address.as_deref(),
      Some("https://alias.example.com")
    );

    let env: super::Env = envy::from_iter([(
      "CICADA_ADDRESS".to_string(),
      "https://alias.example.com".to_string(),
    )])
    .unwrap();
    assert!(env.cicada_core_address.is_none());
    assert_eq!(
      env.cicada_address.as_deref(),
      Some("https://alias.example.com")
    );
  }

  #[test]
  fn env_var_parses_environment_specs() {
    let env: super::Env = envy::from_iter([(
      "CICADA_ENVIRONMENTS".to_string(),
      "prod|mount=app.env; base,dev|mount=dev.env|uid=1000"
        .to_string(),
    )])
    .unwrap();
    assert_eq!(
      env.cicada_environments.unwrap(),
      vec![
        "prod|mount=app.env".to_string(),
        "base,dev|mount=dev.env|uid=1000".to_string()
      ]
    );
  }

  #[test]
  fn splits_specs_on_semicolon_and_newline_only() {
    assert_eq!(
      split_filesystem_specs(
        "app1|env=base,prod; app2|allow=1001:rw,1002\n\napp3;"
      ),
      vec![
        "app1|env=base,prod".to_string(),
        "app2|allow=1001:rw,1002".to_string(),
        "app3".to_string(),
      ]
    );
    assert!(split_filesystem_specs("  ").is_empty());
  }
}
