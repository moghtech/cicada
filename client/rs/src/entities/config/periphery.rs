//! # Configuring the Cicada Periphery Agent
//!
//! Periphery loads its configuration ([PeripheryConfig]) from the
//! files (or folders) `CICADA_CONFIG_PATHS` names, then applies the
//! environment over them: each field has a variable, `CICADA_` and
//! the field's path uppercased (`device_name` is
//! `CICADA_DEVICE_NAME`, `logging.level` is `CICADA_LOGGING_LEVEL`),
//! and every variable can be given as a file instead
//! (`CICADA_ONBOARDING_KEY_FILE`, eg. a docker secret;
//! `CICADA_PRIVATE_KEY_FILE` names the key file itself). A variable
//! set blank counts as unset. Periphery's `config::env` module lists
//! the variables (mogh_config's `EnvSource`).

use std::path::PathBuf;

use serde::Deserialize;

use crate::entities::config::{
  empty_or_redacted, logger::LogConfig, redact_unless_file,
  redact_url_credentials, sanitize_address,
};

/// # Periphery Configuration File
///
/// Refer to the [example file](https://github.com/moghtech/cicada/blob/main/config/periphery.config.toml) for a full example.
#[derive(Debug, Clone, Deserialize)]
pub struct PeripheryConfig {
  /// Address of Cicada. Requests are signed for its host, so it has
  /// to be an address Cicada is configured with: its `host`, or one
  /// of its `extra_hosts`.
  #[serde(default)]
  pub address: String,

  /// Allow Periphery to connect to Cicada
  /// without validating the Cicada certs
  #[serde(default)]
  pub tls_insecure_skip_verify: bool,

  /// Timeout in seconds for establishing connections to Cicada.
  ///
  /// Keep this low. Filesystem requests are served by synchronous calls
  /// to Cicada, and a long timeout means every filesystem operation
  /// hangs that long when Cicada is unreachable. At least `1`: `0`
  /// would time every connection out at once, and is refused at
  /// startup.
  ///
  /// Default: `5`
  #[serde(default = "default_connect_timeout_secs")]
  pub connect_timeout_secs: u64,

  /// Timeout in seconds for requests to Cicada.
  ///
  /// Keep this low. Filesystem requests are served by synchronous calls
  /// to Cicada, and a long timeout means every filesystem operation
  /// hangs that long when Cicada is unresponsive. At least `1`: `0`
  /// would time every request out at once, and is refused at
  /// startup.
  ///
  /// Default: `10`
  #[serde(default = "default_request_timeout_secs")]
  pub request_timeout_secs: u64,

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
  /// Both transports reach Core through the same proxy: the one
  /// `HTTPS_PROXY` (for an https Core), `HTTP_PROXY` (http) or
  /// `ALL_PROXY` name, unless `NO_PROXY` names Core. The websocket
  /// takes an `http://` proxy only (a `CONNECT` tunnel): behind an
  /// `https://` or socks proxy, name Core in `NO_PROXY` or use
  /// `"http"`.
  ///
  /// A value that Periphery cannot read as a transport is an error:
  /// Periphery does not start.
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
  /// An inline key (no `file:`) is PKCS#8 (PEM or base64 DER) or
  /// exactly 32 raw bytes: a shorter raw value, which anyone could
  /// find from the public key, or one reading as a path is an
  /// error.
  ///
  /// Default: `file:/etc/cicada/keys/cperiphery.key`
  /// (the Docker images override this to `file:/config/keys/cperiphery.key`).
  #[serde(default = "default_private_key")]
  pub private_key: String,

  /// Provide an onboarding key to use with the new Device
  /// creation flow.
  pub onboarding_key: Option<String>,

  /// Onboard with a platform token instead of an onboarding key:
  /// the token of the pod's service account (Kubernetes) or of the
  /// job (a CI platform), accepted by a trusted issuer rule an
  /// onboarding key is bound to on Core. The token itself, or
  /// `file:<path>` (a projected token's path: read at every
  /// onboarding, the platform rotating it; `CICADA_ONBOARDING_TOKEN_FILE`
  /// names the file the same way). One of `onboarding_key` and
  /// `onboarding_token`, not both.
  pub onboarding_token: Option<String>,

  /// A single-use recovery key created for this device (device
  /// page, Recovery keys), for when the device's own key
  /// no longer authenticates: expired, lost with its volume, or
  /// replaced. Also how a device created without a key gets its
  /// first. On a refused key, Periphery generates a new key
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
  /// empty inherits the onboarding key's whitelist. It is changed
  /// on Core afterwards (`device:update`).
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
  /// writable directory. A user holding `device:command` can also
  /// trigger a rotation from the device page while the device is
  /// connected.
  ///
  /// Supports `90` (seconds), `30s`, `5m`, `12h`, `30d` syntax,
  /// at least 60s.
  ///
  /// Default: empty (disabled)
  #[serde(default)]
  pub key_rotation_interval: String,

  /// Specify environment mounts: the secrets of one or more
  /// environments written to a directory holding one file per
  /// secret, or to a file in `.env` syntax, using
  /// `environment_names|mount=/path/to/directory|uid=$UID|sync=60`
  /// syntax.
  ///
  /// Before the first `|`, one or more environments (by id or path,
  /// eg. `app/prod`) separated by `,`. They are merged by Core in
  /// order, so when several hold the same secret name, the later
  /// environment wins. A child environment inherits its parents
  /// (`app/prod` already covers `app`), and entries resolved
  /// through the environments' secret mappings are included, local
  /// secrets taking priority. The device must be granted read on
  /// every listed environment.
  ///
  /// After the environments, the order of the parameters does not
  /// matter:
  /// - `kind` (or `format`): the layout. `dir` (default) writes a
  ///   directory with one file per secret, named after the secret
  ///   and holding its value verbatim (no trailing newline,
  ///   descriptions dropped): the layout of docker secrets and
  ///   Kubernetes secret volumes. Secrets whose name is not a plain
  ///   file name (contains `/`, is `.` or `..`) are folded with `_`
  ///   (`app/db` lands at `app_db`); a folded name colliding with
  ///   another secret's is skipped with a warning. `env` writes one
  ///   file in `.env` syntax, secret descriptions as `#` comments
  ///   above their entries. `kubernetes`
  ///   writes the secrets into a Kubernetes `Secret` object through
  ///   the cluster's API (the `kubernetes_*` fields), one key per
  ///   secret: `secret=` names it (default: the environments,
  ///   `app/prod` → `app-prod`), `namespace=` places it (default:
  ///   `kubernetes_namespace`, else the pod's own), `secret_type=`
  ///   sets its type (default `Opaque`). Such a mount takes no
  ///   `mount`, `uid`, `gid`, `mode` or `clear`: the Secret is left
  ///   in place on shutdown. A Secret that exists without the label
  ///   `app.kubernetes.io/managed-by=cicada-periphery` is never
  ///   rewritten, and secrets whose name is not a Secret key
  ///   (alphanumerics, `-`, `_` and `.`) are folded with `_` the
  ///   same way, a collision with another secret's skipped with a
  ///   warning.
  /// - `mount` (or `local`): the directory to fill, or with
  ///   `kind=file` the file to write. Periphery removes each file in
  ///   the directory that is not a secret of the mount. For a
  ///   directory on a tmpfs that is not in `$default_mount_root`,
  ///   the first sync examines the files with contents that are
  ///   there. If one
  ///   of them does not have the name of a secret of the mount,
  ///   Periphery rejects the mount and removes no file. After a
  ///   sync that finds no such file, Periphery writes the record
  ///   `.<name>.cicada-mount` adjacent to the directory. With the
  ///   record, a subsequent start does not examine the directory.
  ///   It removes the file of a deleted secret, and it clears the
  ///   files if Cicada rejects the mount. Periphery clears an env
  ///   file (`kind=file`) that is not in `$default_mount_root` only
  ///   after one of its syncs wrote the file. Relative
  ///   paths are relative to `$default_mount_root`. When omitted,
  ///   one environment nests
  ///   by its path: the directory `$default_mount_root/app/prod/`,
  ///   or the file `$default_mount_root/app/prod/.env` with
  ///   `kind=file` (the env file lives in its own directory so it
  ///   can be bind mounted without exposing the mount root).
  ///   Several join their paths with `-`, each `/` becoming `-`
  ///   (`app/prod,app2/prod` →
  ///   `$default_mount_root/app-prod-app2-prod/`), so set `mount`
  ///   for those. Periphery rejects a mount that is in the
  ///   directory of a different mount. The default directory of
  ///   `app/prod` is in the default directory of `app`: if a device
  ///   mounts the two environments, set `mount` for `app/prod`.
  ///   The
  ///   mountpoint may not be the mount root itself or one of its
  ///   parents, and an absolute one may not contain `..`. The
  ///   target is RAM backed, the same as the target of a
  ///   `kind=tmpfs` filesystem mount. Periphery mounts a tmpfs on
  ///   a directory that is not on a tmpfs, for which root or
  ///   `CAP_SYS_ADMIN` is necessary. Applications then do not see
  ///   the files that the directory had. An env file (`kind=file`)
  ///   must be in a directory on a tmpfs. Periphery writes no secret
  ///   to a disk.
  /// - `uid` / `gid`: owner of the file(s). Defaults to the
  ///   periphery user, `gid` inherits `uid`.
  /// - `mode` (or `perm`): octal mode of the file(s), default
  ///   `0400`, read only for the owner as on a read-only filesystem
  ///   mount. With `kind=dir` the directory gets `0500`, opened
  ///   to `0550` / `0555` when the mode lets the group / others
  ///   read the files (eg. `mode=0444` for docker-secrets-like
  ///   files).
  /// - `keys` (or `key`): the names of the secrets that the mount
  ///   gets, with `,` between two names. Periphery reads only these
  ///   secrets from Cicada. Without `keys`, the mount gets each
  ///   secret of the environments. A change of a secret
  ///   that `keys` does not name does not change the mount, and no
  ///   change hook runs for it. If the environments do not have one
  ///   of the secrets, Periphery clears the mount until the secret
  ///   is there. A Periphery that starts in this condition does not
  ///   write the ready marker. With `kind=dir` and
  ///   `kind=kubernetes`, two names that get the same file or the
  ///   same key are an error.
  /// - `sync` (or `interval`): how often the secrets are
  ///   re-fetched, like the filesystem `sync` parameter
  ///   (default: `default_sync_interval`).
  /// - `clear`: whether the file contents are cleared (truncated)
  ///   on shutdown, like the filesystem `clear` parameter. Set
  ///   `clear=false` to keep the secrets available across periphery
  ///   restarts (default: `true`).
  ///
  /// Periphery rejects a spec that it cannot read. Such a spec has
  /// a parameter that is not for its mount, a parameter with no `=`,
  /// a parameter two times, or an incorrect value. The mount then does not
  /// start. The cause goes to the log and to the refused marker, and
  /// Periphery does not write the ready marker.
  ///
  /// When passing environment mounts through the
  /// `CICADA_ENVIRONMENTS` env var, separate the specs with `;`
  /// (or newlines).
  ///
  /// Example:
  ///
  /// ```toml
  /// environments = [
  ///   "app/prod",                 # app/prod's secrets (app's included), one file per secret under /run/cicada/app/prod/
  ///   "env1|mount=app1",          # one file per secret under /run/cicada/app1/
  ///   "env2,env3|mount=app2",     # env2 and env3 merged, env3 overrides env2, under /run/cicada/app2/
  ///   "env4|uid=1000|sync=30",    # /run/cicada/env4/ owned by 1000:1000, re-fetched every 30s
  ///   "env5|kind=file|mount=app5.env", # writes env5 secrets to the file /run/cicada/app5.env
  ///   "app/prod|keys=DB_PASSWORD,DB_USER|mount=db-secrets", # only these two secrets, under /run/cicada/db-secrets/
  ///   "app/prod|kind=kubernetes|secret=app|namespace=apps", # the Kubernetes Secret apps/app, one key per secret
  /// ]
  /// ```
  #[serde(default, deserialize_with = "spec_list")]
  pub environments: Vec<String>,

  /// Specify the filesystems to mount using `filesystem_name|mount=/path/to/mount|uid=$UID|gid=$GID|rw=true` syntax.
  ///
  /// After the `filesystem_name`, the order of the parameters does not matter.
  /// Parameters taking a list (`allow=`, `env=`) use `,` as separator.
  /// When passing filesystems through the `CICADA_FILESYSTEMS` env var,
  /// separate the specs with `;` (or newlines).
  ///
  /// Periphery rejects a spec that it cannot read. Such a spec has
  /// a parameter that is not for its mount, a parameter with no `=`,
  /// a parameter two times, or an incorrect value. The mount then does not
  /// start. The cause goes to the log and to the refused marker, and
  /// Periphery does not write the ready marker.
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
  ///   Otherwise a tmpfs is mounted there, which requires root / CAP_SYS_ADMIN. If the
  ///   mountpoint is not empty, applications do not see its files after that, and the
  ///   log has a warning. In a
  ///   container, a tmpfs mounted below a bound in mount root reaches the host only
  ///   through shared propagation (`:rshared`, Kubernetes `mountPropagation:
  ///   Bidirectional`): without it the mount is refused, since the applications would
  ///   never see it. A mount root on a tmpfs the applications share (the host's
  ///   `/run/cicada`) needs neither.
  ///   A mountpoint on a tmpfs that is not in `$default_mount_root` must be a directory
  ///   for the mount only. If it has a file with contents that is not a file of the
  ///   filesystem, the first sync rejects the mount and changes nothing. After a
  ///   first sync that finds no such file, the record `.<name>.cicada-mount` is
  ///   adjacent to the directory. It tells a subsequent start that the directory is
  ///   the directory of the mount.
  ///   When `path` names a single file, the mount target is that file rather than a
  ///   directory, eg. `netbird|path=config.yaml` syncs to `/run/cicada/netbird/config.yaml`.
  ///   This requires the target to be under an existing tmpfs.
  ///   What it delivers is its owner's alone (and root's): the mount directory and
  ///   folders without a perm in Cicada are 0500, files 0400 (0700 and 0600 with
  ///   `rw=true`), owned by `uid` (default: the periphery user) and `gid` (default:
  ///   `uid`). Set `uid` to the user of the app reading the files.
  ///   The tmpfs lifecycle is independent of periphery (so it can be mounted into
  ///   containers): an existing tmpfs is reused on start, and on shutdown its contents
  ///   are cleared (files truncated) while the mount itself is left in place. Set
  ///   `clear=false` to keep the contents available across periphery restarts; the sync
  ///   state is then kept alongside (in a `.cicada-base` file), so with `rw=true` edits
  ///   made while periphery was not running are pushed on the next start.
  ///   With `rw=true`, local changes are pushed back to Cicada on each sync. If a file
  ///   changed both locally and in Cicada in between, the Cicada version wins. A local
  ///   file larger than one Core request carries (2 MiB over http, 64 MiB over the
  ///   websocket) stays on the device unread: never pushed, nor removed. With
  ///   `clear=true` (the default), changes made while periphery is not running are lost.
  ///   `rw=true` cannot be combined with `interpolated=true` (it would write resolved
  ///   secrets back into the source).
  /// - `kubernetes`: writes the files directly under `path` (the filesystem's
  ///   root without it, or the one file `path` names) into a Kubernetes Secret
  ///   (`secret=<name>`, default: one named after the filesystem) or ConfigMap
  ///   (`configmap=<name>`) through the cluster's API (the `kubernetes_*`
  ///   fields), one key per file, interpolated with `env` unless
  ///   `interpolated=false`, in `namespace=` (default: `kubernetes_namespace`,
  ///   else the pod's own), a Secret of `secret_type` (default `Opaque`). A
  ///   folder below the path, and a file whose name is not a key
  ///   (alphanumerics, `-`, `_` and `.`), are skipped with a warning. Takes no
  ///   `mount`, `rw=true`, `uid`, `gid`, `allow` or `clear` (each is
  ///   refused): nothing is on the device, and the object stays on shutdown.
  ///   An object that exists without the label
  ///   `app.kubernetes.io/managed-by=cicada-periphery` is never rewritten.
  /// - `fuse`: serves the filesystem live over FUSE, opening a file hits Cicada Core
  ///   (reads of an open file are served from the contents fetched at open, which
  ///   further opens of the file share for 10 seconds at most, and until a write or a
  ///   change event).
  ///   Only the binary on the host serves it: the container images carry no FUSE.
  ///
  /// Secret environments: `env=app/prod` (also `environments=`) selects the secret
  /// environments (by id or path) used for interpolation. A child environment
  /// inherits its parents, so `app/prod` already covers `app`; several are applied
  /// in order (`env=app/prod,app2/prod`), so when the same secret name exists in
  /// several, the later environment wins (a child still wins over an ancestor
  /// listed after it: the ancestor is already in place, before the child). The
  /// device must be granted each listed environment. Without `env`,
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
  #[serde(default, deserialize_with = "spec_list")]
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
  /// `default_mount_root`, the object of a `kind=kubernetes` mount
  /// as `<namespace>/<name>`, or `*` for every mount. The hook runs
  /// once per change wave, however many of its mounts changed.
  ///
  /// Exactly one action, with its own parameters:
  /// - `container=<container name>` or `container=label:<key>=<value>`
  ///   (every container carrying the label; `label:<key>` for any
  ///   value): restarts the container(s) through the container
  ///   engine's API (Docker's, which Podman serves too) at
  ///   `container_host`, or sends them a signal with `signal=HUP`.
  ///   `timeout=` (whole seconds) is how long a restart waits for
  ///   the container to stop before killing it; without it the
  ///   container's own stop timeout applies (compose
  ///   `stop_grace_period`, 10s when unset). Periphery waits for a
  ///   restart up to that timeout plus 30s (5 minutes without
  ///   `timeout=`), for label matches one container after another.
  ///   `host=` overrides `container_host`, `all=true` lets a label
  ///   match stopped containers too (a restart starts them). A
  ///   container a label matches is not restarted when it is a task
  ///   of a Docker Swarm service (the hook warns, and names
  ///   `service=`): the engine would start it again beside the
  ///   replacement Swarm starts. A signal reaches it like any
  ///   container.
  /// - `service=<service name>` (a stack's service is
  ///   `<stack>_<service>`): restarts a Docker Swarm service the
  ///   way `docker service update --force` does, through the
  ///   engine's API at `container_host`, which has to be a Swarm
  ///   manager's. Swarm replaces the tasks as the service's own
  ///   `update_config` says. Every node's Periphery may run the
  ///   hook: a run leaves the service alone when a restart was
  ///   asked for since its own node's files changed, so nodes
  ///   whose files change together restart the service once. With
  ///   `signal=HUP` the service's tasks are signaled instead: the
  ///   ones on the node of the engine asked, which has to be the
  ///   hook's own node's, and no manager. `timeout=` bounds each
  ///   request (default `10s`), `host=` overrides `container_host`.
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
  ///   Portainer): logs show only the file's path. A url file can be
  ///   in a mount, or in the mount root. The persons who can write
  ///   the source of that mount in Cicada then select the url. The
  ///   request goes to that url with its `body=` and with the credentials of
  ///   `bearer=` and `header=`, or to the local API of `unix=`.
  ///   Periphery accepts such a hook. If the hook has `bearer=`,
  ///   `header=`, or `unix=`, Periphery writes a warning when it
  ///   starts. The body may
  ///   hold `{{now}}` (RFC 3339, UTC), `{{mounts}}`,
  ///   `{{mountpoints}}`, `{{environments}}` and `{{trigger}}`,
  ///   replaced literally.
  /// - `rollout=<kind>/<name>` (`deployment`, `statefulset` or
  ///   `daemonset`; a bare name is a deployment): restarts the
  ///   workload through the Kubernetes API the way `kubectl rollout
  ///   restart` does, in `namespace=` (default: `kubernetes_namespace`,
  ///   else the pod's own), with `timeout=` for the request
  ///   (default `10s`). The API is reached as `kind=kubernetes`
  ///   environment mounts reach it (the `kubernetes_*` fields),
  ///   with a service account allowed to `patch` the workload.
  /// - `exec=<command line>`: a command, split like a shell would
  ///   (quotes honored) but run without one, its process group
  ///   killed when it has not exited after `timeout=` (default
  ///   `60s`). The run ends when the command exits, whatever it
  ///   left running in the background. It inherits periphery's
  ///   environment minus every `CICADA_*` variable, plus
  ///   `CICADA_HOOK_MOUNTS`, `CICADA_HOOK_MOUNTPOINTS`,
  ///   `CICADA_HOOK_ENVIRONMENTS` and `CICADA_HOOK_TRIGGER`.
  /// - `process=<target>` with `signal=` (`HUP`, `USR1`, `TERM`, or
  ///   a number): a signal to a process periphery shares a PID
  ///   namespace with, the target a command name (every process
  ///   with that name whose parent is not named the same, so a
  ///   master and not its workers), `pid:<pid>` or `pidfile:<path>`
  ///   (read when the hook fires). PID 1 is never a target. A pid
  ///   file must be a regular file (a symlink at its name is
  ///   refused), and the process it names must run as the file's
  ///   owner or as a `uid=` of the hook's mounts, or it is not
  ///   signaled.
  ///
  /// Common parameters: `debounce=` (a duration: `500ms`, `2s`,
  /// `1m`; a bare number is seconds) overrides `hook_debounce_ms`
  /// for the hook, `retries=` how often a failed run is retried
  /// (default 3, with backoff). The `timeout=` of `service=`,
  /// `http=`, `exec=` and `rollout=` takes the same durations.
  ///
  /// A hook fires when a sync pass wrote different bytes, and for
  /// FUSE mounts (which write nothing) once what the mount serves
  /// moved, as the change events Core pushes tell: its environments'
  /// fingerprint for an environments change, the listing of its
  /// `path=` folder for a filesystem change, any change for a whole
  /// filesystem mount. On a mount's first sync after a start it fires only
  /// when the target already held different, non-empty contents:
  /// with the default `clear=true` the shutdown truncated every
  /// file, so a periphery restart never restarts the applications;
  /// with `clear=false` a change made while periphery was down
  /// does. Values may not contain `|`; in `CICADA_HOOKS` they may
  /// not contain `;` either. The startup config log and the hook
  /// log lines redact `bearer=` and `header=` values, and the
  /// credentials and query of the `http=` url and of `host=` (see
  /// [sanitize_hook_spec]). A literal url's path is logged, and
  /// traced, verbatim.
  ///
  /// Periphery rejects a hook spec that it cannot read. Such a spec
  /// has a parameter that is not for its action, a parameter with no
  /// `=`, a parameter two times, or an incorrect value. Only `header=` can
  /// be in a spec more than one time. The hook then does not run.
  /// The cause goes to the log and to the refused marker, and
  /// Periphery does not write the ready marker.
  ///
  /// Example:
  ///
  /// ```toml
  /// hooks = [
  ///   "app+prod|container=app",                              # restart the container 'app' when the app+prod mount changes
  ///   "app+prod,app-config|container=app|signal=HUP",        # send it SIGHUP instead, once per wave over both mounts
  ///   "*|container=label:cicada.reload=true|signal=HUP",     # every container with that label, on any change
  ///   "app+prod|service=mystack_app",                        # restart the Swarm service 'app' of the stack 'mystack', task by task
  ///   "prometheus|http=http://prometheus:9090/-/reload",  # a reload endpoint
  ///   "app|http=file:/etc/cicada/portainer-webhook.url",  # a webhook whose token is in its path (a Portainer stack redeploy)
  ///   "nginx|exec=systemctl reload nginx",                # on a bare host
  ///   "app|process=app|signal=HUP",                       # a sidecar sharing the PID namespace
  ///   "app/prod|rollout=deployment/app",                  # roll the Deployment reading the Secret or volume
  /// ]
  /// ```
  #[serde(default, deserialize_with = "spec_list")]
  pub hooks: Vec<String>,

  /// Periphery reports each change hook run to Core right after it
  /// finishes, for the device page's hook log: the hook, the
  /// change, the attempt, its duration, what the action reported
  /// and what it failed with, as redacted as the periphery's own
  /// log lines. This turns the reports off; the runs then show in
  /// the periphery's log alone.
  /// Default: false
  #[serde(default)]
  pub disable_hook_reports: bool,

  /// Where the container engine's API is for `container=` and
  /// `service=` hooks: the
  /// Docker Engine API, which Docker serves and Podman serves as its
  /// compatibility API (`podman.socket`). In `DOCKER_HOST` /
  /// `CONTAINER_HOST` syntax: `unix:///var/run/docker.sock` or
  /// `unix:///run/podman/podman.sock` (bind the socket into the
  /// periphery container; anything that can talk to it can start a
  /// privileged container, so this is root equivalent),
  /// `tcp://host:2375` or `http://host:2375` (a socket proxy such
  /// as tecnativa/docker-socket-proxy with `POST=1
  /// ALLOW_RESTARTS=1`, which permits exactly stop, restart and
  /// kill by name; `label:` targets also need `CONTAINERS=1`). A
  /// `service=` restart is asked of a Docker Swarm manager: the
  /// socket of a manager node, or such a proxy placed on the
  /// managers with `SERVICES=1 POST=1`.
  /// Individual hooks override it with `host=`. The engine takes
  /// no credentials: any in the url are dropped with a warning,
  /// and the startup config log hides them.
  ///
  /// Unset, Periphery reads `CONTAINER_HOST` then `DOCKER_HOST` from
  /// its own environment, else uses the first socket it finds of
  /// `/var/run/docker.sock`, `/run/podman/podman.sock` and the
  /// rootless Podman socket under `$XDG_RUNTIME_DIR`
  /// (`/run/user/<uid>`), else the Docker socket. Also read as
  /// `docker_host` / `CICADA_DOCKER_HOST`, its name from when the
  /// hooks were spelled for Docker alone.
  ///
  /// Default: empty, the engine socket found as above
  #[serde(default, alias = "docker_host")]
  pub container_host: String,

  /// The Kubernetes API server, for `kind=kubernetes` environment
  /// mounts and `rollout=` hooks, as a base url
  /// (`https://10.96.0.1:443`).
  ///
  /// Default: empty, the cluster the pod runs in
  /// (`KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`)
  #[serde(default)]
  pub kubernetes_api: String,

  /// The file holding the bearer token the Kubernetes API is
  /// called with, read on every request so a rotated projected
  /// service account token is always current.
  ///
  /// Default: `/var/run/secrets/kubernetes.io/serviceaccount/token`
  #[serde(default = "default_kubernetes_token_path")]
  pub kubernetes_token_path: PathBuf,

  /// The CA bundle the Kubernetes API server's certificate is
  /// verified with, when the file exists: its certificates are
  /// then the only roots trusted, as for kubectl. Without the
  /// file, the system's roots (and the custom CAs) are.
  ///
  /// Default: `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`
  #[serde(default = "default_kubernetes_ca_path")]
  pub kubernetes_ca_path: PathBuf,

  /// The namespace of the Secrets and workloads named without
  /// one.
  ///
  /// Default: empty, the pod's own
  /// (`/var/run/secrets/kubernetes.io/serviceaccount/namespace`)
  #[serde(default)]
  pub kubernetes_namespace: String,

  /// The namespaces in which Periphery reads the annotations of the
  /// workloads: Deployments, StatefulSets, DaemonSets, CronJobs and
  /// Jobs. A workload gives the Secrets and the ConfigMaps that it
  /// uses as mount specs in its annotations. No mount spec is
  /// necessary in this configuration for them:
  ///
  /// - `cicada.moghtech.com/environments`: environment mount specs,
  ///   with `;` between two specs (`app/prod|secret=app`). Each spec
  ///   is one Secret, with one key for each secret.
  /// - `cicada.moghtech.com/filesystems`: filesystem mount specs
  ///   (`app-config|configmap=app-config|env=app/prod`). Each spec is
  ///   one Secret (`secret=`) or one ConfigMap (`configmap=`), with
  ///   one key for each file.
  ///
  /// Periphery makes each object in the namespace of its workload,
  /// with the workload as its owner, and keeps it in sync. A pod
  /// starts only after its objects are there, and Kubernetes deletes
  /// an object with its workload. If Cicada rejects the source of an
  /// object, Periphery deletes the object: the pods in operation keep
  /// their keys, and a new pod waits. With the annotation
  /// `cicada.moghtech.com/restart: "true"`, Periphery restarts the
  /// workload each time the contents of its objects change. After
  /// `true`, the annotation can give the options `debounce=`,
  /// `retries=` and `timeout=` of a `rollout=` change hook
  /// (`true|debounce=30s`). A CronJob and a Job do not restart: each
  /// new pod of them reads the objects when it starts.
  ///
  /// A pod that waited for an object starts immediately after
  /// Periphery made the object. For this, the Role of Periphery must
  /// have the verbs `list`, `patch` and `delete` for pods, and the
  /// verb `list` for events. If the pod uses the object as
  /// environment variables, Periphery changes an annotation of the
  /// pod, and the kubelet starts the pod. If the pod uses the object
  /// as a volume, Periphery deletes the pod, and its workload makes a
  /// new pod to replace it. Periphery deletes a pod only if its
  /// events show that the kubelet could not mount the object. Without
  /// the verbs, the pod waits until the kubelet tries to start it
  /// again, and the kubelet tries only at intervals.
  ///
  /// The rule for the CronJobs and the Jobs is optional in the Role
  /// of Periphery. The rule gives the verbs `list` and `watch` for
  /// them, in the API group `batch`. Without the rule, Periphery does
  /// not read their annotations. It tells this one time in its log,
  /// and it tries again at intervals. Periphery does not delete the
  /// pod of a Job.
  ///
  /// `*` is all namespaces. A workload can get all that this device
  /// can read in Cicada. Give the device access only to the data of
  /// these namespaces.
  ///
  /// Default: empty (Periphery reads no workloads)
  #[serde(default)]
  pub kubernetes_discover: Vec<String>,

  /// The name of the Docker Swarm secret driver that this Periphery
  /// is. With a name, Periphery opens the socket
  /// `<swarm_plugin_directory>/<name>.sock`, and the container engine
  /// of the node finds the driver through this socket. A Swarm secret
  /// with `driver: <name>` has no value in the swarm. When a task
  /// starts, the engine of the manager gets the value from Periphery.
  /// Swarm sends the value only to the node of that task.
  ///
  /// A secret gives its source in its labels, and the configuration
  /// of Periphery has no mount spec for it. The label
  /// `cicada.environment` gives the environments of the secret
  /// (`app/prod`). With it, the label `cicada.secret` gives the name
  /// of one secret, and without `cicada.secret` the value is the
  /// `.env` file of the environments. The label `cicada.filesystem`
  /// gives a filesystem (`app-config|env=app/prod`), and
  /// `cicada.file` gives the path of a file in it. The label
  /// `cicada.environment` accepts the mount options `keys=`, `sync=`
  /// and `transport=`. `keys=` gives the names of the secrets of the
  /// `.env` file. The label `cicada.filesystem` accepts `sync=`,
  /// `transport=`, `remote=`, `env=` and `interpolated=`. The other
  /// mount options set the files of a mount on a device, and the
  /// driver rejects a secret that gives one of them. Swarm does not
  /// accept an empty file, or a file of 512000 bytes or more.
  ///
  /// Periphery starts the mount of a source when a task gets a secret
  /// of it for the first time. Periphery also starts the mount when
  /// it finds such a secret in the swarm. Periphery keeps the mount
  /// in sync. If it finds a secret with labels that are not correct,
  /// it writes a warning to its log. With the label `cicada.restart:
  /// "true"`, Periphery restarts the services that use the secret
  /// each time the secret gets a new value. After `true`, the label
  /// can give the options `debounce=`, `retries=` and `timeout=` of a
  /// `service=` change hook (`true|debounce=30s`). Periphery finds
  /// the secrets and restarts the services through the API of the
  /// container engine (`container_host`).
  ///
  /// Periphery must operate on each manager node, because the manager
  /// that is the leader gets the values. Mount the plugin directory
  /// of the node into the container. Each Periphery on a node must
  /// have a different name. A task gets the contents that the file
  /// has when the task starts.
  ///
  /// One driver gives the secrets of many services. Because of this,
  /// a source that Cicada rejects stops only the secrets of that
  /// source. The driver rejects them until Cicada gives access to the
  /// source. The ready marker and the refused marker of a driver do
  /// not follow mounts (refer to `ready_marker` and
  /// `refused_marker`). A mount in the configuration of a driver
  /// gives no secrets.
  ///
  /// The name can contain ASCII letters, digits, `-`, `_`, and `.`.
  /// The first character must be a letter or a digit. The maximum
  /// length is 64 characters.
  ///
  /// Default: empty (Periphery is not a secret driver)
  #[serde(default)]
  pub swarm_secret_driver: String,

  /// The directory where the container engine looks for the sockets
  /// of its plugins. Periphery does not make this directory.
  ///
  /// Default: `/run/docker/plugins`
  #[serde(default = "default_swarm_plugin_directory")]
  pub swarm_plugin_directory: PathBuf,

  /// The reconcile interval for tmpfs and environment mounts
  /// which do not specify their own `sync` parameter: the maximum
  /// staleness bound. Changes normally arrive as pushed change
  /// notifications over the Core websocket and sync within a
  /// second; a full sync additionally runs at least this often to
  /// cover anything push cannot detect (secret mappings on providers
  /// whose state cannot be fingerprinted, a dropped notification).
  /// Mounts on environments with such volatile external secrets
  /// may want a shorter per-mount `sync=` again.
  /// Supports `90` (seconds), `30s`, `5m`, `2h`, `1d` syntax.
  /// A value in a different syntax, or a time of zero, is an error:
  /// Periphery does not start.
  ///
  /// Default: `300s`
  #[serde(default = "default_sync_interval")]
  pub default_sync_interval: String,

  /// Specify the default filesystem mount root when
  /// mount points are omitted or relative. An absolute path: a
  /// relative (or empty) one is refused at startup.
  /// Entries under it which are no longer configured (removed, or
  /// moved to a custom `mount`) are left in place, never removed:
  /// the root may be shared with other periphery instances or other
  /// software. Clean them up by hand.
  ///
  /// Below the root, each target is reached from the root one
  /// directory at a time, never following a symlink: a stale
  /// symlink (or file) in a target's place is removed, and a
  /// directory on the way owned by anyone but root or the periphery
  /// user (a leftover of another setup) makes that mount refuse to
  /// start, naming it: remove it or chown it. So peripheries sharing
  /// a root run as the same user (or root) when their targets share
  /// directories. An absolute `mount=` elsewhere is the operator's
  /// path, resolved normally (its last component following a
  /// symlink): it must sit in a directory only root or the periphery
  /// user can change.
  ///
  /// Default: `/run/cicada`
  #[serde(default = "default_mount_root")]
  pub default_mount_root: PathBuf,

  /// Permissions to ensure on the default mount root at startup,
  /// as an octal mode. The root is created if missing.
  ///
  /// When empty, `0700` is used (only the periphery user, and root, eg.
  /// the container runtime bind mounting sub paths, can traverse it),
  /// unless a mount grants access to another uid (`uid=`, or `allow=`
  /// of a fuse mount),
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
  /// Periphery does not write the file if it cannot read a mount
  /// spec or a hook spec of the configuration.
  ///
  /// The path must be private to this periphery: two instances
  /// sharing one marker report each other's state. The periphery
  /// images set `CICADA_READY_MARKER=/run/cperiphery/ready`, a path
  /// local to the container (the mount root is typically bind
  /// mounted from the host and shared), and their healthcheck tests
  /// that file, so containers consuming the mounts can wait with
  /// `depends_on: condition: service_healthy`.
  ///
  /// A Swarm secret driver (`swarm_secret_driver`) waits for no
  /// mount. It writes the file after it connects to Cicada for the
  /// first time. A mount of a secret does not change the file, and a
  /// mount in the configuration of the driver does not change it.
  ///
  /// Default: empty (`$default_mount_root/.cicada-ready`)
  #[serde(default)]
  pub ready_marker: PathBuf,

  /// Path of the refused marker file. It is there while waiting
  /// does not get the mounts ready, and holds the reasons, one per
  /// line: Cicada refuses the device (it does not know the device's
  /// key and there is no key to onboard or recover with which it
  /// takes, the device is disabled or outside its whitelist, Cicada
  /// is not configured with the address the device uses, the
  /// onboarding token file can't be read), Cicada refuses what a
  /// mount delivers (not granted, or not there, its `remote=` path
  /// included), or a mount could not be set up. The file also has a
  /// line for a mount spec or a hook spec that Periphery cannot
  /// read. It has a line for a request of a mount that Cicada cannot
  /// read: Cicada and Periphery then have different versions. Removed
  /// once nothing is refused, on start and on shutdown. Never
  /// written while waiting may still help: Cicada can't be reached,
  /// or is rate limiting. Clocks that are different are not in the
  /// file at first: a host possibly sets its clock a short time
  /// after it starts. If the clocks stay different, the file has a
  /// line for them. Who waits for the ready marker
  /// stops waiting when this file is there. Parent directories are
  /// created.
  ///
  /// The path must be as private to this periphery as the ready
  /// marker. The periphery images set
  /// `CICADA_REFUSED_MARKER=/run/cperiphery/refused`, and their
  /// healthcheck fails at once on that file.
  ///
  /// The file of a Swarm secret driver (`swarm_secret_driver`) tells
  /// no mount. This includes the mounts of the secrets and the mounts
  /// in the configuration of the driver. The file tells a device that
  /// Cicada rejects.
  ///
  /// Default: empty (`$default_mount_root/.cicada-refused`)
  #[serde(default)]
  pub refused_marker: PathBuf,

  /// Shut Periphery down on its own this long after every
  /// configured mount is ready (the moment the ready marker is
  /// written). Shutdown is the same as on SIGTERM: mounts with
  /// `clear=true` (the default) truncate their contents, so the
  /// secrets are gone from the tmpfs / environment mounts afterwards. For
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

  /// Keep running with no mounts configured, staying connected to
  /// Core and serving its requests, instead of exiting with nothing
  /// to do. For a single purpose Periphery, such as a dedicated
  /// token reviewer in a cluster (a TokenReview issuer's
  /// `review_device`). A configured mount that fails still exits as
  /// usual: this only covers a configuration with no mounts at all.
  ///
  /// Default: false
  #[serde(default)]
  pub run_without_mounts: bool,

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

fn default_connect_timeout_secs() -> u64 {
  5
}

fn default_request_timeout_secs() -> u64 {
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

fn default_kubernetes_token_path() -> PathBuf {
  PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount/token")
}

fn default_kubernetes_ca_path() -> PathBuf {
  PathBuf::from(
    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
  )
}

fn default_swarm_plugin_directory() -> PathBuf {
  PathBuf::from("/run/docker/plugins")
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
      address: Default::default(),
      tls_insecure_skip_verify: Default::default(),
      connect_timeout_secs: default_connect_timeout_secs(),
      request_timeout_secs: default_request_timeout_secs(),
      default_transport: default_transport(),
      ws_silence_timeout_secs: default_ws_silence_timeout_secs(),
      ws_reconnect_max_backoff_secs:
        default_ws_reconnect_max_backoff_secs(),
      sync_debounce_ms: default_sync_debounce_ms(),
      hook_debounce_ms: default_hook_debounce_ms(),
      private_key: default_private_key(),
      onboarding_key: Default::default(),
      onboarding_token: Default::default(),
      recovery_key: Default::default(),
      device_name: Default::default(),
      device_cidr_whitelist: Default::default(),
      key_rotation_interval: Default::default(),
      default_mount_root: default_mount_root(),
      default_mount_root_perm: Default::default(),
      default_mount_root_user: Default::default(),
      default_mount_root_group: Default::default(),
      ready_marker: Default::default(),
      refused_marker: Default::default(),
      auto_shutdown: Default::default(),
      run_without_mounts: Default::default(),
      default_sync_interval: default_sync_interval(),
      filesystems: Default::default(),
      environments: Default::default(),
      hooks: Default::default(),
      disable_hook_reports: Default::default(),
      container_host: Default::default(),
      kubernetes_api: Default::default(),
      kubernetes_token_path: default_kubernetes_token_path(),
      kubernetes_ca_path: default_kubernetes_ca_path(),
      kubernetes_namespace: Default::default(),
      kubernetes_discover: Default::default(),
      swarm_secret_driver: Default::default(),
      swarm_plugin_directory: default_swarm_plugin_directory(),
      logging: Default::default(),
      pretty_startup_config: Default::default(),
      unsafe_unsanitized_startup_config: Default::default(),
    }
  }
}

impl PeripheryConfig {
  pub fn sanitized(&self) -> PeripheryConfig {
    PeripheryConfig {
      address: sanitize_address(&self.address),
      tls_insecure_skip_verify: self.tls_insecure_skip_verify,
      connect_timeout_secs: self.connect_timeout_secs,
      request_timeout_secs: self.request_timeout_secs,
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
      onboarding_token: self
        .onboarding_token
        .as_ref()
        .map(|token| redact_unless_file(token)),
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
      refused_marker: self.refused_marker.clone(),
      auto_shutdown: self.auto_shutdown.clone(),
      run_without_mounts: self.run_without_mounts,
      default_sync_interval: self.default_sync_interval.clone(),
      filesystems: self.filesystems.clone(),
      environments: self.environments.clone(),
      hooks: self
        .hooks
        .iter()
        .map(|spec| sanitize_hook_spec(spec))
        .collect(),
      disable_hook_reports: self.disable_hook_reports,
      container_host: redact_url_credentials(&self.container_host),
      kubernetes_api: redact_url_credentials(&self.kubernetes_api),
      kubernetes_token_path: self.kubernetes_token_path.clone(),
      kubernetes_ca_path: self.kubernetes_ca_path.clone(),
      kubernetes_namespace: self.kubernetes_namespace.clone(),
      kubernetes_discover: self.kubernetes_discover.clone(),
      swarm_secret_driver: self.swarm_secret_driver.clone(),
      swarm_plugin_directory: self.swarm_plugin_directory.clone(),
      logging: super::logger::sanitized(&self.logging),
      pretty_startup_config: self.pretty_startup_config,
      unsafe_unsanitized_startup_config: self
        .unsafe_unsanitized_startup_config,
    }
  }
}

/// The mount and hook specs ([PeripheryConfig::filesystems],
/// [PeripheryConfig::environments], [PeripheryConfig::hooks]): a
/// list as it is (a config file's array), or a string of specs
/// separated by `;` or newlines (their variables, or an env file
/// config source), each trimmed, blank ones dropped. Never by `,`,
/// which the specs use for their own lists (`env=app/prod,app2/prod`,
/// `allow=1001,1002`), so the string doesn't take the comma split of
/// the other list fields.
fn spec_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  struct Visitor;
  impl<'de> serde::de::Visitor<'de> for Visitor {
    type Value = Vec<String>;
    fn expecting(
      &self,
      f: &mut std::fmt::Formatter,
    ) -> std::fmt::Result {
      f.write_str("a list of specs, or specs separated by ';'")
    }
    fn visit_str<E>(self, specs: &str) -> Result<Vec<String>, E> {
      Ok(split_filesystem_specs(specs))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
      self,
      mut seq: A,
    ) -> Result<Vec<String>, A::Error> {
      let mut specs = Vec::new();
      while let Some(spec) = seq.next_element()? {
        specs.push(spec);
      }
      Ok(specs)
    }
  }
  deserializer.deserialize_any(Visitor)
}

/// See [spec_list].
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
/// `http=` url (unless an `http=file:` path) and of the `host=` of
/// `container=` and `service=` (see [redact_url_credentials]).
/// Everything else, the body
/// and a url's path included, is kept as is.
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
    "http" | "host" => redact_url_credentials(value),
    _ => value.to_string(),
  };
  format!("{key}={sanitized}")
}

#[cfg(test)]
mod tests {
  use super::{
    empty_or_redacted, redact_url_credentials, sanitize_hook_spec,
    split_filesystem_specs,
  };

  /// The spec lists take a config file's array as it is, and a
  /// string (a variable, an env file config source) split on `;` and
  /// newlines only: the specs hold commas themselves.
  #[test]
  fn spec_lists_take_a_list_or_a_separated_string() {
    let config: super::PeripheryConfig =
      serde_json::from_value(serde_json::json!({
        "filesystems":
          "app1|env=base,prod;app2|kind=fuse|allow=1001:rw,1002\n\n app3 ;",
        "environments": ["prod|kind=file|mount=app.env", "base,dev|uid=1000;x"],
        "hooks": "app+prod|container=app|signal=HUP",
      }))
      .unwrap();
    assert_eq!(
      config.filesystems,
      [
        "app1|env=base,prod",
        "app2|kind=fuse|allow=1001:rw,1002",
        "app3"
      ]
    );
    assert_eq!(
      config.environments,
      ["prod|kind=file|mount=app.env", "base,dev|uid=1000;x"]
    );
    assert_eq!(config.hooks, ["app+prod|container=app|signal=HUP"]);
    // Missing: none.
    let config: super::PeripheryConfig =
      serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(config.filesystems.is_empty() && config.hooks.is_empty());
    // Anything else is an error, not a list.
    assert!(
      serde_json::from_value::<super::PeripheryConfig>(
        serde_json::json!({ "hooks": 1 })
      )
      .is_err()
    );
  }

  #[test]
  fn sanitize_hook_spec_redacts_credentials() {
    let redacted = empty_or_redacted("x");
    // The url's credentials and query are redacted the way every
    // url in a log is (mogh_logger's redact_url_credentials).
    assert_eq!(
      sanitize_hook_spec(
        " app | http=https://user:pw@host:8443/hook?token=abc#frag | bearer=secret "
      ),
      format!(
        "app|http=https://{redacted}@host:8443/hook?{redacted}#frag|bearer={redacted}"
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
    // So is an http= url file's (the url redaction would turn it
    // into a file:// url).
    assert_eq!(
      sanitize_hook_spec("app|http= file:/run/secrets/webhook.url "),
      "app|http=file:/run/secrets/webhook.url"
    );
    // Nothing else is touched: the body, container, exec and process
    // specs, parameters without a value, a spec without an action.
    for spec in [
      "app|container=app|signal=HUP|timeout=5",
      "*|exec=systemctl reload nginx",
      "app|process=nginx|signal=HUP|bogus",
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
      format!("http=https://{redacted}@host/hook?{redacted}")
    );
    assert_eq!(
      sanitize_hook_spec(
        "http=https://u:p@host/hook?t=1|method=PATCH"
      ),
      format!(
        "http=https://{redacted}@host/hook?{redacted}|method=PATCH"
      )
    );
    // The container host= hides its credentials and query too.
    assert_eq!(
      sanitize_hook_spec("app|container=app|host=https://u:p@h:2376"),
      format!("app|container=app|host=https://{redacted}@h:2376/")
    );
    assert_eq!(
      sanitize_hook_spec(
        "app|container=app|host=tcp://u:p@proxy?x=1"
      ),
      format!(
        "app|container=app|host=tcp://{redacted}@proxy?{redacted}"
      )
    );
    for spec in [
      "app|container=app|host=unix:///var/run/docker.sock",
      "app|container=app|host=/run/podman/podman.sock",
      "app|container=app|host=tcp://proxy:2375",
    ] {
      assert_eq!(sanitize_hook_spec(spec), spec);
    }
  }

  /// The urls Cicada's configs log (the Core address, the container
  /// host, an otlp endpoint) go through mogh_logger's
  /// redact_url_credentials, which owns the rule and its tests: a
  /// credential never shows, an address without one is as written.
  #[test]
  fn logged_urls_never_show_credentials() {
    for url in [
      "https://admin:hunter2@grafana:3000/api/reload",
      "https://admin:abc/hunter2==@grafana/hook?token=1#f",
      "tcp://u:hunter2@proxy:2375",
      "user:hunter2@host/p",
      "https://host/hook?mail=a@b.c&token=hunter2",
    ] {
      for shown in [
        redact_url_credentials(url),
        super::super::sanitize_address(url),
      ] {
        assert!(!shown.contains("hunter2"), "{url} -> {shown}");
      }
    }
    for url in [
      "unix:///var/run/docker.sock",
      "/var/run/docker.sock",
      "tcp://h:2375",
      "https://cicada.example.com",
      "localhost:9120",
    ] {
      assert_eq!(redact_url_credentials(url), url);
      assert_eq!(super::super::sanitize_address(url), url);
    }
  }

  #[test]
  fn sanitized_config_redacts_hooks() {
    let config = super::PeripheryConfig {
      hooks: vec![
        "app|http=http://host/hook?t=1|bearer=secret".to_string(),
        "app|container=app".to_string(),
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
        "app|container=app".to_string()
      ]
    );
    assert_eq!(config.hook_debounce_ms, 1000);
    // Unset by default: the engine socket is found at hook parsing.
    assert_eq!(config.container_host, "");
    assert_eq!(config.sanitized().container_host, "");

    // Keys: a file: spec is shown, anything else redacted.
    let config = super::PeripheryConfig {
      private_key: "MC4CAQAwBQYDK2VuBCIEI".to_string(),
      onboarding_key: Some("O-secret".to_string()),
      recovery_key: Some(String::new()),
      container_host: "tcp://user:pass@proxy:2375".to_string(),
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
    assert_eq!(
      sanitized.container_host,
      format!("tcp://{redacted}@proxy:2375")
    );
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
        "app1|env=base,prod; app2|kind=fuse|allow=1001:rw,1002\n\napp3;"
      ),
      vec![
        "app1|env=base,prod".to_string(),
        "app2|kind=fuse|allow=1001:rw,1002".to_string(),
        "app3".to_string(),
      ]
    );
    assert!(split_filesystem_specs("  ").is_empty());
  }
}
