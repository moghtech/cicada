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

use serde::Deserialize;

use crate::entities::config::{
  EnvAlias, REDACTED, empty_or_redacted, logger::LogConfig,
  redact_unless_file, sanitize_address,
};

/// # Periphery Environment Variables
///
/// The variables should be passed in the traditional `UPPER_SNAKE_CASE` format,
/// although the lower case format can still be parsed.
///
/// The logging variables (`CICADA_LOGGING_*`, `CICADA_PRETTY_STARTUP_CONFIG`,
/// `CICADA_UNSAFE_UNSANITIZED_STARTUP_CONFIG`) are read into [LogEnv](super::logger::LogEnv), the same
/// for Core and Periphery.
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
  /// Override `hook_debounce_ms`
  pub cicada_hook_debounce_ms: Option<u64>,
  /// Override `docker_host`
  pub cicada_docker_host: Option<String>,

  /// Override `private_key`
  pub cicada_private_key: Option<String>,
  /// Override `private_key` with the key file's path, the same as
  /// `private_key = "file:<path>"`: the key is generated there when
  /// missing and rewritten there by key rotation. Wins over
  /// `CICADA_PRIVATE_KEY`, as every `_FILE` variable wins over its
  /// plain one.
  pub cicada_private_key_file: Option<PathBuf>,
  /// Override `onboarding_key`
  pub cicada_onboarding_key: Option<String>,
  /// Override `onboarding_key` from file (trimmed). Wins over
  /// `CICADA_ONBOARDING_KEY`.
  pub cicada_onboarding_key_file: Option<PathBuf>,
  /// Override `recovery_key`
  pub cicada_recovery_key: Option<String>,
  /// Override `recovery_key` from file (trimmed). Wins over
  /// `CICADA_RECOVERY_KEY`.
  pub cicada_recovery_key_file: Option<PathBuf>,
  /// Override `device_name`
  pub cicada_device_name: Option<String>,
  /// Override `device_cidr_whitelist` (comma separated)
  pub cicada_device_cidr_whitelist: Option<Vec<String>>,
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
  /// Override `hooks`.
  ///
  /// Hook specs are separated by `;` (or newlines), like
  /// `CICADA_FILESYSTEMS`. Eg:
  /// `CICADA_HOOKS="app+prod|docker=app|signal=HUP; prometheus|http=http://prometheus:9090/-/reload"`.
  /// A value holding a `;` (a header, an `exec=` argument) can
  /// only be passed through the config file.
  #[serde(
    alias = "cicada_hook",
    default,
    deserialize_with = "deserialize_filesystem_specs"
  )]
  pub cicada_hooks: Option<Vec<String>>,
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
}

/// The second names of [Env]'s variables (its `#[serde(alias)]`s),
/// which Periphery cuts down to one when both are set
/// ([resolve_env_aliases](super::resolve_env_aliases)). Every alias
/// of [Env] has to be listed: a test holds it to that.
/// (`CICADA_ADDRESS` is no serde alias, see [Env::cicada_address].)
pub const ENV_ALIASES: &[EnvAlias] = &[
  EnvAlias {
    canonical: "CICADA_CONFIG_PATHS",
    alias: "CICADA_CONFIG_PATH",
  },
  EnvAlias {
    canonical: "CICADA_CONFIG_KEYWORDS",
    alias: "CICADA_CONFIG_KEYWORD",
  },
  EnvAlias {
    canonical: "CICADA_FILESYSTEMS",
    alias: "CICADA_FILESYSTEM",
  },
  EnvAlias {
    canonical: "CICADA_ENVIRONMENTS",
    alias: "CICADA_ENVIRONMENT",
  },
  EnvAlias {
    canonical: "CICADA_HOOKS",
    alias: "CICADA_HOOK",
  },
];

/// # Periphery Configuration File
///
/// Refer to the [example file](https://github.com/moghtech/cicada/blob/main/config/periphery.config.toml) for a full example.
#[derive(Debug, Clone, Deserialize)]
pub struct PeripheryConfig {
  /// Address of Cicada Core. Requests are signed for its host, so
  /// it has to be an address Core is configured with: Core's
  /// `host`, or one of its `extra_hosts`.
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
  /// [PING_INTERVAL](crate::api::ws::PING_INTERVAL), so the default
  /// tolerates two missed pings; anything below two of those plus
  /// 5s (45s) reads as a typo and is raised to it.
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

  /// After a mount's contents changed, wait this many milliseconds
  /// for the other mounts a change hook selects to catch up, so an
  /// application with several mounts is restarted once per change
  /// wave rather than once per mount. The wait restarts with every
  /// further change, and runs out at five times this value at the
  /// latest. Individual hooks override it with `debounce=`, which
  /// takes a duration (`500ms`, `2s`; a bare number is seconds).
  ///
  /// Default: `1000`
  #[serde(default = "default_hook_debounce_ms")]
  pub hook_debounce_ms: u64,

  /// The device's private key (Ed25519), which signs its requests to Cicada Core.
  ///
  /// Supports openssl generated pem file, `openssl genpkey -algorithm ed25519 -out private.key`.
  /// To load from file, use `private_key = "file:/path/to/private.key"`.
  ///
  /// If a file is specified and does not exist, will try to generate one at the path
  /// and use it going forward. An existing key file is never
  /// replaced: one which holds no Ed25519 key is an error.
  /// `CICADA_PRIVATE_KEY_FILE=<path>` is the same as `file:<path>`.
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
  /// `file:` `private_key` (or `CICADA_PRIVATE_KEY_FILE`) in a
  /// writable directory. An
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
  ///   `$default_mount_root`. When omitted, one environment nests
  ///   by its path: `$default_mount_root/app/prod/.env`, or the
  ///   directory `$default_mount_root/app/prod/` with `kind=dir`
  ///   (the env file lives in its own directory so it can be bind
  ///   mounted without exposing the mount root). Several join
  ///   their paths with `-`, each `/` becoming `-`
  ///   (`app/prod,app2/prod` →
  ///   `$default_mount_root/app-prod-app2-prod/.env`), so set
  ///   `mount` for those. The
  ///   mountpoint may not be the mount root itself or one of its
  ///   parents, and an absolute one may not contain `..`. When the
  ///   target is not RAM backed (tmpfs), a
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
  /// parents (it would put the shared mount root under one mount's control), an absolute
  /// `mount` may not contain `..`, and a filesystem whose name is not a plain path
  /// component is refused.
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
  ///   What it delivers is its owner's alone (and root's): the mount directory and
  ///   folders without a perm in Cicada are 0700, files 0600 (write bits off unless
  ///   `rw=true`), owned by `uid` (default: the periphery user) and `gid` (default:
  ///   `uid`). Set `uid` to the user of the app reading the files.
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
  /// - `fuse`: serves the filesystem live over FUSE, opening a file hits Cicada Core
  ///   (reads of an open file are served from the contents fetched at open, which
  ///   further opens of the file share until a write or a change event).
  ///   Only the binary on the host serves it: the container images carry no FUSE.
  ///
  /// Secret environments: `env=app/prod` (also `environments=`) selects the secret
  /// environments (by id or path) used for interpolation. A child environment
  /// inherits its parents, so `app/prod` already covers `app`; several are applied
  /// in order (`env=app/prod,app2/prod`), so when the same secret name exists in
  /// several, the later environment wins (a child still wins over an ancestor
  /// listed after it: the ancestor is already in place, before the child). The
  /// device must be granted each listed environment by a policy. Without `env`,
  /// no secrets are available to interpolate.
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

  /// Change hooks: what to do once a mount's contents changed on
  /// disk, so the application consuming it reloads or restarts.
  /// Applications embedding `cicada_loader` learn of changes
  /// themselves; hooks are for everything else. Each hook is a
  /// spec `mounts|action=target|param=value|...`.
  ///
  /// Before the first `|`, the mounts the hook applies to,
  /// separated by `,`: a filesystem name, an environment mount as
  /// its environments joined with `+` (`app+prod`, or just
  /// `app/prod`), an absolute mountpoint, a path relative to
  /// `default_mount_root`, or `*` for every mount. The hook runs
  /// once per change wave, however many of its mounts changed.
  ///
  /// Exactly one action, with its own parameters:
  /// - `docker=<container name>` or `docker=label:<key>=<value>`
  ///   (every container carrying the label; `label:<key>` for any
  ///   value): restarts the container(s) through the Docker API at
  ///   `docker_host`, or sends them a signal with `signal=HUP`.
  ///   `timeout=` (whole seconds) is how long a restart waits for
  ///   the container to stop before killing it; without it the
  ///   container's own stop timeout applies (compose
  ///   `stop_grace_period`, 10s when unset). Periphery waits for a
  ///   restart up to that timeout plus 30s (5 minutes without
  ///   `timeout=`), for label matches one container after another.
  ///   `host=` overrides `docker_host`, `all=true` lets a label
  ///   match stopped containers too (a restart starts them).
  /// - `http=<url>`: a request, `POST` unless `method=` says
  ///   otherwise. `header=Name: value` (repeatable), `bearer=` for
  ///   an `Authorization: Bearer` header, `body=`, `content_type=`,
  ///   `timeout=` (default `10s`), `insecure=true` to skip TLS
  ///   verification, `ca=<pem file>` to trust extra roots, and
  ///   `unix=<socket>` to send over a unix socket. A `bearer=` or
  ///   header value of `file:<path>` is read from the file each
  ///   time the hook fires, and so is the url of `http=file:<path>`
  ///   (checked at startup when the file exists), for a webhook
  ///   whose token is part of the url's path (Slack, Discord,
  ///   Portainer): logs show only the file's path. The body may
  ///   hold `{{now}}` (RFC 3339, UTC), `{{mounts}}`,
  ///   `{{mountpoints}}`, `{{environments}}` and `{{trigger}}`,
  ///   replaced literally.
  /// - `exec=<command line>`: a command, split like a shell would
  ///   (quotes honored) but run without one, its process group
  ///   killed when it has not exited after `timeout=` (default
  ///   `60s`). The run ends when the command exits, whatever it
  ///   left running in the background. It inherits periphery's
  ///   environment minus every `CICADA_*` variable, plus
  ///   `CICADA_HOOK_MOUNTS`, `CICADA_HOOK_MOUNTPOINTS`,
  ///   `CICADA_HOOK_ENVIRONMENTS` and `CICADA_HOOK_TRIGGER`.
  /// - `kill=<signal>`: a signal (`HUP`, `USR1`, `TERM`, or a
  ///   number) to a process periphery shares a PID namespace with,
  ///   named by one of `pid=`, `pidfile=` (read when the hook
  ///   fires) or `comm=` (every process with that command name
  ///   whose parent is not named the same, so a master and not its
  ///   workers). PID 1 is never a target.
  ///
  /// Common parameters: `debounce=` (a duration: `500ms`, `2s`,
  /// `1m`; a bare number is seconds) overrides `hook_debounce_ms`
  /// for the hook, `retries=` how often a failed run is retried
  /// (default 3, with backoff). The `timeout=` of `http=` and
  /// `exec=` takes the same durations.
  ///
  /// A hook fires when a sync pass wrote different bytes, and for
  /// FUSE mounts (which write nothing) on the change events Core
  /// pushes. On a mount's first sync after a start it fires only
  /// when the target already held different, non-empty contents:
  /// with the default `clear=true` the shutdown truncated every
  /// file, so a periphery restart never restarts the applications;
  /// with `clear=false` a change made while periphery was down
  /// does. Values may not contain `|`; in `CICADA_HOOKS` they may
  /// not contain `;` either. The startup config log and the hook
  /// log lines redact `bearer=` and `header=` values, and the
  /// credentials and query of the `http=` url and the docker
  /// `host=` (see [sanitize_hook_spec]). A literal url's path is
  /// logged, and traced, verbatim.
  ///
  /// Example:
  ///
  /// ```toml
  /// hooks = [
  ///   "app+prod|docker=app",                              # restart the container 'app' when the app+prod env file changes
  ///   "app+prod,app-config|docker=app|signal=HUP",        # send it SIGHUP instead, once per wave over both mounts
  ///   "*|docker=label:cicada.reload=true|signal=HUP",     # every container with that label, on any change
  ///   "prometheus|http=http://prometheus:9090/-/reload",  # a reload endpoint
  ///   "app|http=file:/etc/cicada/portainer-webhook.url",  # a webhook whose token is in its path (a Portainer stack redeploy)
  ///   "nginx|exec=systemctl reload nginx",                # on a bare host
  ///   "app|kill=HUP|comm=app",                            # a sidecar sharing the PID namespace
  /// ]
  /// ```
  #[serde(default)]
  pub hooks: Vec<String>,

  /// Where the Docker API is for `docker=` hooks, in `DOCKER_HOST`
  /// syntax: `unix:///var/run/docker.sock` (bind the socket into
  /// the periphery container; anything that can talk to it can
  /// start a privileged container, so this is root equivalent),
  /// `tcp://host:2375` or `http://host:2375` (a socket proxy such
  /// as tecnativa/docker-socket-proxy with `POST=1
  /// ALLOW_RESTARTS=1`, which permits exactly stop, restart and
  /// kill by name; `label:` targets also need `CONTAINERS=1`).
  /// Individual hooks override it with `host=`. The daemon takes
  /// no credentials: any in the url are dropped with a warning,
  /// and the startup config log hides them.
  ///
  /// Default: `unix:///var/run/docker.sock`
  #[serde(default = "default_docker_host")]
  pub docker_host: String,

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

fn default_hook_debounce_ms() -> u64 {
  1000
}

fn default_docker_host() -> String {
  String::from("unix:///var/run/docker.sock")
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
      hook_debounce_ms: default_hook_debounce_ms(),
      private_key: default_private_key(),
      onboarding_key: Default::default(),
      recovery_key: Default::default(),
      device_name: Default::default(),
      device_cidr_whitelist: Default::default(),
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
      hooks: Default::default(),
      docker_host: default_docker_host(),
      logging: Default::default(),
      pretty_startup_config: Default::default(),
      unsafe_unsanitized_startup_config: Default::default(),
    }
  }
}

impl PeripheryConfig {
  pub fn sanitized(&self) -> PeripheryConfig {
    PeripheryConfig {
      core_address: sanitize_address(&self.core_address),
      core_tls_insecure_skip_verify: self
        .core_tls_insecure_skip_verify,
      core_connect_timeout_secs: self.core_connect_timeout_secs,
      core_request_timeout_secs: self.core_request_timeout_secs,
      default_transport: self.default_transport.clone(),
      ws_silence_timeout_secs: self.ws_silence_timeout_secs,
      ws_reconnect_max_backoff_secs: self
        .ws_reconnect_max_backoff_secs,
      sync_debounce_ms: self.sync_debounce_ms,
      hook_debounce_ms: self.hook_debounce_ms,
      private_key: redact_unless_file(&self.private_key),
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
      hooks: self
        .hooks
        .iter()
        .map(|spec| sanitize_hook_spec(spec))
        .collect(),
      docker_host: sanitize_url(&self.docker_host),
      logging: self.logging.sanitized(),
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

/// A hook spec with its credentials redacted, for logs: `bearer=`
/// values (unless a `file:` path), `header=` values (the name is
/// kept, a `file:` path too), and the credentials and query of the
/// `http=` url (unless an `http=file:` path) and of the docker
/// `host=` (see [sanitize_url]). Everything else, the body and a
/// url's path included, is kept as is.
///
/// Periphery's hook parser (`bin/periphery/src/hooks/spec.rs`)
/// defines these keys: a new credential-bearing parameter there
/// needs its arm in `sanitize_segment`, and a case in the parser's
/// `label_is_the_sanitized_spec` test.
pub fn sanitize_hook_spec(spec: &str) -> String {
  // Every segment, the first included: a spec missing its mount
  // list (`http=https://u:p@host|method=POST`) is refused by the
  // parser, and the refusal logs the sanitized spec.
  spec
    .trim()
    .split('|')
    .map(|segment| sanitize_segment(segment.trim()))
    .collect::<Vec<_>>()
    .join("|")
}

/// One `|`-separated segment: the mount list, or a `key=value`.
fn sanitize_segment(segment: &str) -> String {
  let Some((key, value)) = segment.split_once('=') else {
    return segment.to_string();
  };
  let (key, value) = (key.trim(), value.trim());
  let sanitized = match key.to_ascii_lowercase().as_str() {
    "bearer" => redact_unless_file(value),
    "header" => match value.split_once(':') {
      Some((name, value)) => {
        format!(
          "{}: {}",
          name.trim(),
          redact_unless_file(value.trim())
        )
      }
      None => empty_or_redacted(value),
    },
    // `http=file:<path>` names the file holding the url: a path,
    // kept like a `bearer=file:` one.
    "http" if value.starts_with("file:") => value.to_string(),
    "http" | "host" => sanitize_url(value),
    _ => value.to_string(),
  };
  format!("{key}={sanitized}")
}

/// The url without its `user:password@`, with its query redacted
/// (webhook tokens tend to live there) and its fragment kept, for
/// logs.
///
/// A url that parses is sanitized exactly. One that does not, or
/// one with an `@` past its parsed authority (an unencoded `/`,
/// `?` or `#` in a password ends the authority early, so what
/// parsed as the host and port was the credentials), has
/// everything up to its last `@` replaced by the redaction marker
/// (`https://<marker>@host/p`). The marker stays visible because
/// that `@` may sit in the path, so what follows it is not always
/// the host. When a `?` or `#` precedes that `@`, the rest may be
/// the query and is redacted whole. Both over-redact rather than
/// guess where the credentials end. Paths without a scheme
/// (`/var/run/docker.sock`) are kept as is.
pub fn sanitize_url(url: &str) -> String {
  if let Ok(parsed) = reqwest::Url::parse(url)
    && !parsed.cannot_be_a_base()
    && !parsed.path().contains('@')
    && !parsed.query().is_some_and(|query| query.contains('@'))
    && !parsed
      .fragment()
      .is_some_and(|fragment| fragment.contains('@'))
  {
    return sanitize_parsed_url(&parsed);
  }
  sanitize_unparsed_url(url)
}

/// [sanitize_url] of a url whose credentials, if any, the parser
/// found.
fn sanitize_parsed_url(url: &reqwest::Url) -> String {
  let mut url = url.clone();
  let _ = url.set_username("");
  let _ = url.set_password(None);
  let query = url.query().is_some();
  let fragment = url.fragment().map(str::to_string);
  url.set_query(None);
  url.set_fragment(None);
  // Built as a string: `set_query` would percent-encode the marker.
  let mut out = url.to_string();
  if query {
    out.push('?');
    out.push_str(REDACTED);
  }
  if let Some(fragment) = fragment {
    out.push('#');
    out.push_str(&fragment);
  }
  out
}

/// [sanitize_url] of a url the parser could not be trusted with.
fn sanitize_unparsed_url(url: &str) -> String {
  // A scheme only when it looks like one: `://` may also sit in
  // the query of a url without one.
  let (prefix, rest) = match url.split_once("://") {
    Some((scheme, rest))
      if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.chars().all(|c| {
          c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
        }) =>
    {
      (&url[..scheme.len() + 3], rest)
    }
    _ => ("", url),
  };
  let (rest, marker) = match rest.rsplit_once('@') {
    // The `@` may end credentials holding a `?` or `#`, or sit in
    // the query itself: what follows it cannot be told apart from
    // the query.
    Some((dropped, _)) if dropped.contains(['?', '#']) => {
      return format!("{prefix}{REDACTED}");
    }
    // Marked rather than dropped silently: the `@` may sit in the
    // path, so what follows it is not always the host.
    Some((_, rest)) => (rest, format!("{REDACTED}@")),
    None => (rest, String::new()),
  };
  let (rest, fragment) = match rest.split_once('#') {
    Some((rest, fragment)) => (rest, Some(fragment)),
    None => (rest, None),
  };
  let mut out = match rest.split_once('?') {
    Some((rest, _)) => format!("{prefix}{marker}{rest}?{REDACTED}"),
    None => format!("{prefix}{marker}{rest}"),
  };
  if let Some(fragment) = fragment {
    out.push('#');
    out.push_str(fragment);
  }
  out
}

#[cfg(test)]
mod tests {
  use super::{
    empty_or_redacted, sanitize_hook_spec, sanitize_url,
    split_filesystem_specs,
  };

  /// [super::ENV_ALIASES] lists every alias of [super::Env], each
  /// with the field it is an alias of.
  #[test]
  fn env_aliases_are_all_listed() {
    super::super::tests::assert_env_aliases_listed::<super::Env>(
      include_str!("periphery.rs"),
      super::ENV_ALIASES,
    );
  }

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
  fn env_var_parses_hook_specs_and_knobs() {
    let env: super::Env = envy::from_iter([
      (
        "CICADA_HOOKS".to_string(),
        "app+prod|docker=app|signal=HUP; prometheus|http=http://prometheus:9090/-/reload\n*|exec=true"
          .to_string(),
      ),
      ("CICADA_HOOK_DEBOUNCE_MS".to_string(), "250".to_string()),
      (
        "CICADA_DOCKER_HOST".to_string(),
        "tcp://proxy:2375".to_string(),
      ),
    ])
    .unwrap();
    assert_eq!(
      env.cicada_hooks.unwrap(),
      vec![
        "app+prod|docker=app|signal=HUP".to_string(),
        "prometheus|http=http://prometheus:9090/-/reload".to_string(),
        "*|exec=true".to_string(),
      ]
    );
    assert_eq!(env.cicada_hook_debounce_ms, Some(250));
    assert_eq!(
      env.cicada_docker_host.as_deref(),
      Some("tcp://proxy:2375")
    );

    // The singular alias alone.
    let env: super::Env = envy::from_iter([(
      "CICADA_HOOK".to_string(),
      "app|docker=app".to_string(),
    )])
    .unwrap();
    assert_eq!(
      env.cicada_hooks.unwrap(),
      vec!["app|docker=app".to_string()]
    );
    let env: super::Env =
      envy::from_iter(Vec::<(String, String)>::new()).unwrap();
    assert!(env.cicada_hooks.is_none());
    assert_eq!(env.cicada_hook_debounce_ms, None);
  }

  #[test]
  fn sanitize_hook_spec_redacts_credentials() {
    let redacted = empty_or_redacted("x");
    assert_eq!(
      sanitize_hook_spec(
        " app | http=https://user:pw@host:8443/hook?token=abc#frag | bearer=secret "
      ),
      format!(
        "app|http=https://host:8443/hook?{redacted}#frag|bearer={redacted}"
      )
    );
    // file: values are paths, not secrets; header names are kept.
    assert_eq!(
      sanitize_hook_spec(
        "app|http=http://host/p|bearer=file:/run/token|header=X-Token: t|header=X-File: file:/etc/f|header=Broken"
      ),
      format!(
        "app|http=http://host/p|bearer=file:/run/token|header=X-Token: {redacted}|header=X-File: file:/etc/f|header={redacted}"
      )
    );
    // So is an http= url file's (sanitize_url would turn it into a
    // file:// url).
    assert_eq!(
      sanitize_hook_spec("app|http= file:/run/secrets/webhook.url "),
      "app|http=file:/run/secrets/webhook.url"
    );
    // Nothing else is touched: the body, docker, exec and kill
    // specs, parameters without a value, a spec without an action.
    for spec in [
      "app|docker=app|signal=HUP|timeout=5",
      "*|exec=systemctl reload nginx",
      "app|kill=HUP|comm=nginx|bogus",
      "app|http=http://host/path|body={\"a\":\"{{now}}\"}|method=PATCH",
      "app",
      "http://host/x",
    ] {
      assert_eq!(sanitize_hook_spec(spec), spec);
    }
    // A spec missing its mount list still hides its credentials,
    // with or without the `|` that would make it a parameter.
    assert_eq!(
      sanitize_hook_spec("http=https://u:p@host/hook?token=abc"),
      format!("http=https://host/hook?{redacted}")
    );
    assert_eq!(
      sanitize_hook_spec(
        "http=https://u:p@host/hook?t=1|method=PATCH"
      ),
      format!("http=https://host/hook?{redacted}|method=PATCH")
    );
    // The docker host= drops its credentials and query too.
    assert_eq!(
      sanitize_hook_spec("app|docker=app|host=https://u:p@h:2376"),
      "app|docker=app|host=https://h:2376/"
    );
    assert_eq!(
      sanitize_hook_spec("app|docker=app|host=tcp://u:p@proxy?x=1"),
      format!("app|docker=app|host=tcp://proxy?{redacted}")
    );
    for spec in [
      "app|docker=app|host=unix:///var/run/docker.sock",
      "app|docker=app|host=/run/podman/podman.sock",
      "app|docker=app|host=tcp://proxy:2375",
    ] {
      assert_eq!(sanitize_hook_spec(spec), spec);
    }
  }

  #[test]
  fn sanitize_url_never_shows_credentials() {
    let redacted = empty_or_redacted("x");
    assert_eq!(sanitize_url("https://h/p"), "https://h/p");
    assert_eq!(sanitize_url("https://u@h"), "https://h/");
    assert_eq!(
      sanitize_url("user:pw@host/p"),
      format!("{redacted}@host/p")
    );
    assert_eq!(sanitize_url("plain"), "plain");
    assert_eq!(
      sanitize_url("https://a:b@h?x=1"),
      format!("https://h/?{redacted}")
    );
    assert_eq!(
      sanitize_url("https://u:p@h/p?q=1#f"),
      format!("https://h/p?{redacted}#f")
    );
    // An '@' in the password, and percent-encoded delimiters.
    assert_eq!(
      sanitize_url("https://admin:p@ss@host/p"),
      "https://host/p"
    );
    assert_eq!(
      sanitize_url("https://admin:a%2Fb%3Fc@host/p"),
      "https://host/p"
    );
    // Sockets and hosts without credentials are kept.
    for url in [
      "unix:///var/run/docker.sock",
      "/var/run/docker.sock",
      "tcp://h:2375",
      "http://127.0.0.1:2375/",
    ] {
      assert_eq!(sanitize_url(url), url);
    }
    assert_eq!(
      sanitize_url("tcp://u:p@proxy:2375"),
      "tcp://proxy:2375"
    );

    // An unencoded '/', '?' or '#' in a password ends the authority
    // early: the url does not parse (the password is read as a
    // port), or parses with the credentials as host and port.
    assert_eq!(
      sanitize_url("https://admin:abc/def==@grafana:3000/api/reload"),
      format!("https://{redacted}@grafana:3000/api/reload")
    );
    assert_eq!(
      sanitize_url("https://admin:abc/def==@grafana/hook?token=1#f"),
      format!("https://{redacted}@grafana/hook?{redacted}#f")
    );
    // An '@' in the path takes the same road, and the marker shows
    // what follows it is not passed off as the host.
    assert_eq!(
      sanitize_url("https://api.example.com/users/@me/reload"),
      format!("https://{redacted}@me/reload")
    );
    assert_eq!(
      sanitize_url(
        "https://hooks.example.com/notify/@channel?token=x"
      ),
      format!("https://{redacted}@channel?{redacted}")
    );
    for (url, secrets) in [
      ("https://admin:ab?cd@host/p", ["ab", "cd"]),
      ("https://admin:ab#cd@host/p", ["ab", "cd"]),
      ("https://admin:12/34@host/p", ["12", "34"]),
      ("https://admin:12?34@host/p", ["12", "34"]),
      ("https://admin:12#34@host/p", ["12", "34"]),
      ("https://tok/en@host/p", ["tok", "en"]),
      // An '@' in the query: the whole query may follow it.
      ("https://host/hook?mail=a@b.c&token=12", ["token", "12"]),
      ("host/hook?next=https://a@b&token=12", ["token", "12"]),
    ] {
      let sanitized = sanitize_url(url);
      for secret in secrets {
        assert!(
          !sanitized.contains(secret),
          "{url} -> {sanitized} shows {secret}"
        );
      }
      assert!(!sanitized.contains("admin"), "{url} -> {sanitized}");
    }
  }

  #[test]
  fn sanitized_config_redacts_hooks() {
    let config = super::PeripheryConfig {
      hooks: vec![
        "app|http=http://host/hook?t=1|bearer=secret".to_string(),
        "app|docker=app".to_string(),
      ],
      ..Default::default()
    };
    let redacted = empty_or_redacted("x");
    assert_eq!(
      config.sanitized().hooks,
      vec![
        format!(
          "app|http=http://host/hook?{redacted}|bearer={redacted}"
        ),
        "app|docker=app".to_string()
      ]
    );
    assert_eq!(config.hook_debounce_ms, 1000);
    assert_eq!(config.docker_host, "unix:///var/run/docker.sock");
    assert_eq!(
      config.sanitized().docker_host,
      "unix:///var/run/docker.sock"
    );

    // Keys: a file: spec is shown, anything else redacted.
    let config = super::PeripheryConfig {
      private_key: "MC4CAQAwBQYDK2VuBCIEI".to_string(),
      onboarding_key: Some("O-secret".to_string()),
      recovery_key: Some(String::new()),
      docker_host: "tcp://user:pass@proxy:2375".to_string(),
      logging: super::LogConfig {
        otlp_endpoint: "https://otel:hunter2@otel.example.com:4318"
          .to_string(),
        ..Default::default()
      },
      ..Default::default()
    };
    let sanitized = config.sanitized();
    assert_eq!(sanitized.private_key, redacted);
    assert_eq!(sanitized.onboarding_key, Some(redacted.clone()));
    assert_eq!(sanitized.recovery_key, Some(String::new()));
    assert_eq!(sanitized.docker_host, "tcp://proxy:2375");
    // The collector's credentials are not logged either.
    assert!(!format!("{sanitized:?}").contains("hunter2"));
    assert!(
      sanitized.logging.otlp_endpoint.contains("otel.example.com")
    );
    assert_eq!(
      super::PeripheryConfig::default().sanitized().private_key,
      super::PeripheryConfig::default().private_key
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
