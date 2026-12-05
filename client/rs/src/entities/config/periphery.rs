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

  /// Environment mounts. Periphery writes the secrets of one or more
  /// environments on this device, and keeps them in sync. Each entry is a
  /// mount spec: `<environments>|<parameter>=<value>|...`.
  /// - Environments: by path or id, with `,` or `+` between them. A child
  ///   environment includes the secrets of its parents.
  /// - `kind`: `dir` (default) writes one file for each secret, `file`
  ///   writes one `.env` file, `kubernetes` writes a Kubernetes Secret.
  /// - Other parameters: `local`, `uid`, `gid`, `mode`, `keys`, `sync`,
  ///   `transport` and `clear`. With `kind=kubernetes`, also `secret`,
  ///   `namespace` and `secret_type`.
  ///
  /// Example:
  ///
  /// ```toml
  /// environments = [
  ///   "app/prod",                                   # one file for each secret of app/prod (and app), in /run/cicada/app/prod/
  ///   "env1,env2|local=app2|uid=1000",              # env1 and env2 merged (env2 wins), in /run/cicada/app2/, owned by uid 1000
  ///   "app/prod|kind=file|local=app.env",           # the .env file /run/cicada/app.env
  ///   "app/prod|keys=DB_PASSWORD,DB_USER|local=db", # only these two secrets, in /run/cicada/db/
  ///   "app/prod|kind=kubernetes|secret=app",        # the Kubernetes Secret app, in the namespace of the pod
  /// ]
  /// ```
  /// Docs: <https://docs.mogh.tech/cicada/docs/delivery/mounts#environment-mounts>
  ///
  /// In `CICADA_ENVIRONMENTS`, separate the specs with `;` or newlines.
  #[serde(default, deserialize_with = "spec_list")]
  pub environments: Vec<String>,

  /// Filesystem mounts. Periphery writes the files of a Cicada filesystem
  /// on this device, and keeps them in sync. Each entry is a mount spec:
  /// `<filesystem>|<parameter>=<value>|...`.
  /// - `kind`: `tmpfs` (default) writes the files to a directory in
  ///   memory, `fuse` serves them live from Cicada (host binary only),
  ///   `kubernetes` writes a Kubernetes Secret or ConfigMap.
  /// - `env`: the environments that interpolate the templates, with `,`
  ///   or `+` between them. Without `env`, the templates get no secrets.
  /// - Other parameters: `local`, `remote`, `uid`, `gid`, `rw`,
  ///   `interpolated`, `allow`, `sync`, `transport` and `clear`. With
  ///   `kind=kubernetes`, also `secret`, `configmap`, `namespace` and
  ///   `secret_type`.
  ///
  /// Example:
  ///
  /// ```toml
  /// filesystems = [
  ///   "app1",                                             # tmpfs at /run/cicada/app1
  ///   "app2|local=/custom/app2|uid=1000|rw=true",         # at /custom/app2, owned by uid 1000, local edits synced back to Cicada
  ///   "app3|env=app/prod",                                # templates interpolated with the secrets of app/prod (and app)
  ///   "netbird|remote=conf/config.yaml",                  # one file, at /run/cicada/netbird/config.yaml
  ///   "app4|kind=fuse|local=/custom/app4",                # served live over FUSE at /custom/app4
  ///   "app5|kind=kubernetes|configmap=app5|env=app/prod", # the Kubernetes ConfigMap app5
  /// ]
  /// ```
  /// Docs: <https://docs.mogh.tech/cicada/docs/delivery/mounts#filesystem-mounts>
  ///
  /// In `CICADA_FILESYSTEMS`, separate the specs with `;` or newlines.
  #[serde(default, deserialize_with = "spec_list")]
  pub filesystems: Vec<String>,

  /// Change hooks. Periphery runs a hook after the contents of a mount
  /// change, so that the application that reads the mount reloads or
  /// restarts. An application that embeds `cicada_loader` gets the changes
  /// itself. Each entry is a hook spec:
  /// `<mounts>|<action>=<target>|<parameter>=<value>|...`.
  /// - Mounts: a filesystem name, an environment mount (`app/prod`, or
  ///   `app+prod` for several environments), a local path, a Kubernetes
  ///   object (`<namespace>/<name>`), or `*` for all. Use `,` between
  ///   two of them.
  /// - Action, exactly one: `container=` (a container), `service=` (a
  ///   Docker Swarm service), `rollout=` (a Kubernetes workload), `http=`
  ///   (a request), `exec=` (a command), or `process=` (a signal to a
  ///   process).
  /// - Common parameters: `debounce=` (default: `hook_debounce_ms`) and
  ///   `retries=` (default: 3).
  ///
  /// Example:
  ///
  /// ```toml
  /// hooks = [
  ///   "app+prod|container=app",                          # restart the container 'app' when the app+prod mount changes
  ///   "app+prod,app-config|container=app|signal=HUP",    # send it SIGHUP instead, when one of the two mounts changes
  ///   "*|container=label:cicada.reload=true|signal=HUP", # each container with that label, when a mount changes
  ///   "app+prod|service=mystack_app",                    # restart the Swarm service 'app' of the stack 'mystack'
  ///   "prometheus|http=http://prometheus:9090/-/reload", # a reload endpoint
  ///   "nginx|exec=systemctl reload nginx",               # on a host, with no container
  ///   "app|process=app|signal=HUP",                      # a sidecar in the PID namespace of the app
  ///   "app/prod|rollout=deployment/app",                 # roll the Deployment that reads the Secret or volume
  /// ]
  /// ```
  /// Docs: <https://docs.mogh.tech/cicada/docs/delivery/change-hooks>
  ///
  /// In `CICADA_HOOKS`, separate the specs with `;` or newlines.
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

  /// Where the container engine's API is for `container=` and `service=`
  /// hooks. Docker serves this API, and Podman serves it as its
  /// compatibility API (`podman.socket`). In DOCKER_HOST / CONTAINER_HOST
  /// syntax: `unix:///var/run/docker.sock`,
  /// `unix:///run/podman/podman.sock`, or `tcp://socket-proxy:2375`.
  /// Access to the engine socket is the same as root access on the host.
  /// A socket proxy can permit only the restarts. A `service=` hook must
  /// get to a Swarm manager. Individual hooks override this with `host=`.
  /// A Swarm secret driver (`swarm_secret_driver`) reads the secrets of
  /// the swarm and restarts services through it, and does not start with
  /// a value that Periphery cannot read.
  /// Also read as `docker_host`.
  /// Docs: <https://docs.mogh.tech/cicada/docs/delivery/change-hooks#reach-the-docker-api>
  ///
  /// Default: empty. Periphery reads `CONTAINER_HOST`, then
  /// `DOCKER_HOST`, then uses the first socket it finds:
  /// `/var/run/docker.sock`, `/run/podman/podman.sock`, or the rootless
  /// Podman socket.
  #[serde(default, alias = "docker_host")]
  pub container_host: String,

  /// The Kubernetes API server, for `kind=kubernetes` mounts, the
  /// objects that workloads declare (`kubernetes_discover`),
  /// `rollout=` hooks and token reviews, as a base url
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

  /// The namespaces in which Periphery reads the annotations of
  /// Deployments, StatefulSets, DaemonSets, CronJobs and Jobs. A workload
  /// gives the mount specs of its Secrets and ConfigMaps in the annotations
  /// `cicada.moghtech.com/environments` and
  /// `cicada.moghtech.com/filesystems`. Periphery makes these objects and
  /// keeps them in sync. No mount spec is necessary in this configuration
  /// for them. With `cicada.moghtech.com/restart: "true"`, Periphery also
  /// restarts the workload when its objects change.
  /// `*` is all namespaces. A workload can get all that this device can
  /// read in Cicada. Give the device access only to the data of these
  /// namespaces.
  /// Docs: <https://docs.mogh.tech/cicada/docs/delivery/kubernetes#periphery-writing-secrets-and-configmaps>
  ///
  /// Default: empty (Periphery reads no workloads)
  #[serde(default)]
  pub kubernetes_discover: Vec<String>,

  /// The name of the Docker Swarm secret driver that this Periphery is.
  /// Periphery opens the socket `<swarm_plugin_directory>/<name>.sock`. A
  /// Swarm secret with `driver: <name>` then gets its value from Periphery.
  /// The labels of the secret give its source: `cicada.environment` and
  /// `cicada.secret`, or `cicada.filesystem` and `cicada.file`. No mount
  /// spec is necessary in this configuration. With the label
  /// `cicada.restart: "true"`, Periphery restarts the services that use
  /// the secret when its value changes, and when a deploy gives it labels
  /// with a new source (after the first sync of that source).
  /// Operate Periphery on each manager node. Each Periphery on a node must
  /// have a different name.
  /// The name has ASCII letters, digits, `-`, `_` and `.`. It starts with a
  /// letter or a digit, and has 64 characters at most.
  /// Docs: <https://docs.mogh.tech/cicada/docs/delivery/swarm#swarm-secrets>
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
  /// path, resolved normally: a symlink on the way is followed, and
  /// so is one at a directory target. A file target (an env file, a
  /// single file of a filesystem) must be a regular file or not there
  /// yet: a symlink, a special file or a directory there stops the
  /// mount, as periphery removes nothing outside the root. It must
  /// sit in directories only root or the periphery user can change.
  /// The start warns for a directory on the way that another user can
  /// change (`/dev/shm` and `/tmp` too): that user can make the target
  /// first. Periphery writes nothing into a file of another user at a
  /// target, it replaces such a file.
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
  /// on disk. If a mount does not get ready, the time counts from
  /// the first mount that is, so the secrets of the other mounts do
  /// not stay on the host. For a mount with `clear=true`, the time
  /// also counts from a sync that stops with an error and keeps
  /// secrets on the host. The sync wrote these secrets, or a previous
  /// start of Periphery wrote them. For a mount with `clear=false`,
  /// such a sync does not start the time.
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
  /// usual (but not with `kubernetes_discover` or
  /// `swarm_secret_driver`, which keep their declared mounts): this
  /// only covers a configuration with no mounts at all.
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
