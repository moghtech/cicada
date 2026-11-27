use std::{
  collections::HashMap,
  path::{Component, Path, PathBuf},
  str::FromStr,
  time::Duration,
};

use anyhow::anyhow;
use cicada_client::entities::filesystem::{
  FilesystemId, FilesystemRecord,
};

use crate::config::periphery_config;

#[derive(Debug, Clone)]
pub struct FilesystemMountOptions {
  pub name: String,
  pub filesystem: FilesystemId,
  pub remote_path: Option<PathBuf>,
  /// The mountpoint on the device; for [MountKind::Kubernetes]
  /// the object's `<namespace>/<name>`, never a path on the device
  /// but what names the mount in logs, hook selectors, the
  /// declaration to Core and the duplicate check.
  pub local_mountpoint: PathBuf,
  pub kind: MountKind,
  /// The Secret or ConfigMap the files are written into, for
  /// [MountKind::Kubernetes] (and only then).
  pub kubernetes: Option<crate::kubernetes::ObjectTarget>,
  pub rw: bool,
  pub interpolated: bool,
  /// The secret environments to interpolate, in order.
  /// Later environments win on secret name collisions.
  pub environments: Vec<String>,
  pub uid: Option<u32>,
  pub gid: Option<u32>,
  /// How often tmpfs mounts re-sync contents
  /// from the source filesystem. Unused for fuse.
  pub sync_interval: Duration,
  /// Whether tmpfs mounts have their contents cleared
  /// (files truncated) on shutdown. Unused for fuse.
  pub clear_on_shutdown: bool,
  /// Additional allowed uids,
  /// in comma seperated list.
  ///
  /// By default these users are read only.
  /// To give user rw, add ':rw' to a uid entry.
  pub allow: Vec<(u32, bool)>,
  /// Which transport this mount's Core requests ride.
  pub transport: Transport,
}

/// Which transport a mount's Core requests ride: the supervised
/// websocket (default — pushed change events, fail-fast while
/// disconnected) or plain signed HTTP requests, for deployments
/// whose proxies cannot carry websockets. Http mounts still
/// benefit from pushed wakes whenever the websocket happens to be
/// connected; without it they fall back to their `sync` interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
  Ws,
  Http,
}

impl FromStr for Transport {
  type Err = anyhow::Error;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    match s.to_ascii_lowercase().as_str() {
      "ws" | "websocket" => Ok(Transport::Ws),
      "http" => Ok(Transport::Http),
      other => Err(anyhow!(
        "Unexpected transport: {other}, expected ws or http"
      )),
    }
  }
}

/// The configured `default_transport`, falling back to ws on an
/// unparseable value.
pub fn default_transport() -> Transport {
  let transport = &periphery_config().default_transport;
  transport.parse().unwrap_or_else(|e| {
    warn!(
      "Failed to parse default_transport from {transport} | {e:#} | using ws"
    );
    Transport::Ws
  })
}

/// The `transport=` parameter, falling back to `default_transport`.
fn parse_transport(kv_map: &HashMap<&str, &str>) -> Transport {
  kv_map
    .get("transport")
    .and_then(|transport| {
      transport
        .parse()
        .inspect_err(|e| {
          warn!(
            "Failed to parse mount transport from {transport}, using the default | {e:#}"
          )
        })
        .ok()
    })
    .unwrap_or_else(default_transport)
}

/// Whether any configured mount rides the websocket (the raw
/// specs alone decide, resolving mount options itself needs a
/// working transport). When nothing does, startup must not block
/// on the first websocket connection. An all-http configuration
/// exists exactly for environments where it may never succeed.
/// With no mounts at all, the default transport decides.
pub fn any_ws_transport() -> bool {
  specs_need_ws(
    crate::config::filesystem_specs()
      .chain(crate::config::environment_specs()),
    default_transport(),
  )
}

/// The transport for a request tied to no particular mount (the
/// startup filesystem listing, hook run reports): the default,
/// except that in an all-http configuration the websocket may
/// never connect — such a request rides http with the mounts
/// instead.
pub fn unbound_transport() -> Transport {
  if any_ws_transport() {
    default_transport()
  } else {
    Transport::Http
  }
}

fn specs_need_ws<'a>(
  specs: impl Iterator<Item = &'a str>,
  default: Transport,
) -> bool {
  let mut any_spec = false;
  for spec in specs {
    any_spec = true;
    let rest = spec
      .split_once('|')
      .map(|(_, rest)| rest.trim())
      .unwrap_or("");
    let transport = parse_kv_map(rest)
      .get("transport")
      .and_then(|transport| transport.parse().ok())
      .unwrap_or(default);
    if transport == Transport::Ws {
      return true;
    }
  }
  !any_spec && default == Transport::Ws
}

fn default_sync_interval() -> Duration {
  let interval = &periphery_config().default_sync_interval;
  parse_duration(interval).unwrap_or_else(|e| {
    warn!(
      "Failed to parse default_sync_interval from {interval} | {e:#} | using 300s"
    );
    Duration::from_secs(300)
  })
}

/// The duration syntax of `sync=`, `default_sync_interval` and
/// `auto_shutdown` (`60`, `60s`, `5m`, `2h`, `1d`), shared with the
/// other config fields that take one.
pub use cicada_client::entities::config::parse_duration;

/// Splits a spec's parameters (everything after the first `|`) into
/// `(key, value)` pairs, in order, repeats included (the hook specs
/// take a repeatable `header=`). Entries without a `=` are dropped
/// with a warning: `app|rw` silently meaning something other than
/// `app|rw=true` would be a trap. The warning shows the entry only
/// when it reads as a parameter name ([reads_as_key]).
pub(crate) fn parse_kv_pairs(rest: &str) -> Vec<(&str, &str)> {
  let mut pairs = Vec::new();
  for kv_pair in rest.split('|') {
    let kv_pair = kv_pair.trim();
    let Some((key, value)) = kv_pair.split_once('=') else {
      if reads_as_key(kv_pair) {
        warn!(
          "Ignoring spec parameter '{kv_pair}' without a value | write '{kv_pair}=true'"
        );
      } else if !kv_pair.is_empty() {
        warn!(
          "Ignoring a spec parameter without '=' (not shown: it does not read as a parameter name) | parameters are key=value"
        );
      }
      continue;
    };
    pairs.push((key.trim(), value.trim()));
  }
  pairs
}

/// Whether a spec segment that is not a known parameter may be
/// shown in a log line: only when it reads as a parameter name
/// (lowercase letters and `_`, at most 20), a typo of one. Anything
/// else may be a credential that lost its key: `Authorization:
/// Bearer ...` pasted without `header=`, or a token whose base64
/// `=` padding makes the segment parse as `token=` with the token
/// as its key.
pub(crate) fn reads_as_key(text: &str) -> bool {
  !text.is_empty()
    && text.len() <= 20
    && text
      .bytes()
      .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// [parse_kv_pairs] as a `key -> value` map. A repeated key keeps
/// its last value, with a warning.
fn parse_kv_map(rest: &str) -> HashMap<&str, &str> {
  let mut kv_map = HashMap::new();
  for (key, value) in parse_kv_pairs(rest) {
    // Last wins, but never silently: a spec repeating a key
    // (`rw=true|rw=false`) means one of the two is not doing what
    // its author thinks it is.
    if let Some(previous) = kv_map.insert(key, value) {
      warn!(
        "Mount spec parameter '{key}' is set more than once ('{previous}', then '{value}') | using the last one"
      );
    }
  }
  kv_map
}

/// A boolean parameter: `true` / `false` (case insensitive).
/// Anything else warns and falls back to the default, so a typo
/// never silently flips a mount's behavior.
fn parse_bool(
  kv_map: &HashMap<&str, &str>,
  key: &str,
  default: bool,
) -> bool {
  parse_bool_value(key, kv_map.get(key).copied(), default)
}

/// See [parse_bool].
pub(crate) fn parse_bool_value(
  key: &str,
  value: Option<&str>,
  default: bool,
) -> bool {
  match value {
    None => default,
    Some(value) => match value.to_ascii_lowercase().as_str() {
      "true" => true,
      "false" => false,
      _ => {
        warn!(
          "Invalid spec parameter {key}={value} (expected true or false) | using {default}"
        );
        default
      }
    },
  }
}

/// The parameters a tmpfs or FUSE filesystem mount takes, aliases
/// included (see [FilesystemMountOptions::parse]).
const FILESYSTEM_PARAMS: &[&str] = &[
  "remote",
  "path",
  "folder",
  "file",
  "kind",
  "type",
  "local",
  "mount",
  "rw",
  "interpolated",
  "env",
  "envs",
  "environments",
  "uid",
  "gid",
  "allow",
  "sync",
  "interval",
  "clear",
  "transport",
];

/// The parameters a `kind=kubernetes` filesystem mount takes,
/// aliases included (see [FilesystemMountOptions::parse_kubernetes]).
/// `local=`, `rw=true` and the file parameters (`uid=`, `gid=`,
/// `allow=`, `clear=`) are taken to be refused, or ignored with a
/// warning of their own.
const FILESYSTEM_KUBERNETES_PARAMS: &[&str] = &[
  "remote",
  "path",
  "folder",
  "file",
  "kind",
  "type",
  "secret",
  "configmap",
  "namespace",
  "ns",
  "secret_type",
  "interpolated",
  "env",
  "envs",
  "environments",
  "sync",
  "interval",
  "transport",
  "local",
  "mount",
  "rw",
  "uid",
  "gid",
  "allow",
  "clear",
];

/// The parameters an environment file or secret directory mount
/// takes, aliases included (see [EnvironmentMountOptions::parse]).
const ENVIRONMENT_PARAMS: &[&str] = &[
  "kind",
  "format",
  "local",
  "mount",
  "uid",
  "gid",
  "mode",
  "perm",
  "sync",
  "interval",
  "clear",
  "transport",
];

/// The parameters a `kind=kubernetes` environment mount takes,
/// aliases included (see [EnvironmentMountOptions::parse_kubernetes]).
/// `local=` and the file parameters (`uid=`, `gid=`, `mode=`,
/// `clear=`) are taken to be refused, or ignored with a warning of
/// their own.
const ENVIRONMENT_KUBERNETES_PARAMS: &[&str] = &[
  "kind",
  "format",
  "secret",
  "name",
  "namespace",
  "ns",
  "secret_type",
  "sync",
  "interval",
  "transport",
  "local",
  "mount",
  "uid",
  "gid",
  "mode",
  "perm",
  "clear",
];

/// The parameters of a spec its kind of mount does not take (not in
/// `takes`), sorted: a typo (`uuid=`, `intepolated=`), or one of
/// another kind of mount (`mode=` on a filesystem mount, whose files
/// take Cicada's perm; `allow=` on an environment mount).
fn unknown_params<'a>(
  kv_map: &HashMap<&'a str, &str>,
  takes: &[&str],
) -> Vec<&'a str> {
  let mut unknown = kv_map
    .keys()
    .copied()
    .filter(|key| !takes.contains(key))
    .collect::<Vec<_>>();
  unknown.sort_unstable();
  unknown
}

/// Warns once about each of a spec's [unknown_params], as the hook
/// specs do: a typo would otherwise leave the default the operator
/// meant to change (owner, mode, `interpolated=false` delivering
/// resolved secrets where the templates were asked for), without a
/// word. The key is shown only when it reads as a parameter name
/// ([reads_as_key]). `mount` names the spec's mount as configured
/// (`filesystem app`, `environment app/prod`), `hint` what its kind
/// takes.
fn warn_unknown_params(
  kv_map: &HashMap<&str, &str>,
  takes: &[&str],
  mount: &str,
  hint: &str,
) {
  for key in unknown_params(kv_map, takes) {
    let elsewhere = [
      FILESYSTEM_PARAMS,
      FILESYSTEM_KUBERNETES_PARAMS,
      ENVIRONMENT_PARAMS,
      ENVIRONMENT_KUBERNETES_PARAMS,
    ]
    .iter()
    .any(|params| params.contains(&key));
    if !reads_as_key(key) {
      warn!(
        "Ignoring an unknown spec parameter of the {mount} mount (its key is not shown: it does not read as a parameter name) | {hint}"
      );
    } else if elsewhere {
      warn!(
        "Ignoring spec parameter '{key}=' of the {mount} mount, which this kind of mount does not take | {hint}"
      );
    } else {
      warn!(
        "Ignoring unknown spec parameter '{key}=' of the {mount} mount | {hint}"
      );
    }
  }
}

/// The first of `keys` present in a spec, with the key as the spec
/// spelled it, so a refusal can name the parameter that was used.
/// The primary spelling comes first and wins when a spec gives both.
fn spec_param<'a>(
  kv_map: &HashMap<&'a str, &'a str>,
  keys: &[&'static str],
) -> Option<(&'static str, &'a str)> {
  keys
    .iter()
    .find_map(|key| kv_map.get(*key).map(|value| (*key, *value)))
}

/// The `local=` (or `mount=`) parameter. An absolute value is taken
/// as is, without `..`: every check on a mountpoint (never the
/// mount root or one of its parents, never inside another mount, a
/// secret directory's foreign entries) compares paths component by
/// component, so `/run/cicada/..` would pass them all while meaning
/// `/run`. A relative one resolves under the mount root (for
/// filesystems, under the filesystem's own directory there), so it
/// must stay inside: `..` would escape it, defeating the
/// per-filesystem layout. Only plain name components are accepted
/// below the root. An empty value is refused rather than silently
/// meaning "the directory it would have resolved under".
fn validate_relative_mount<'a>(
  key: &str,
  mount: &'a str,
) -> anyhow::Result<&'a Path> {
  if mount.is_empty() {
    return Err(anyhow!(
      "Invalid empty {key}= | remove the parameter to use the default mountpoint, or give it a path"
    ));
  }
  let path = Path::new(mount);
  if path.is_absolute() {
    if has_parent_dir(path) {
      return Err(anyhow!(
        "Invalid {key}={mount} | an absolute mountpoint may not contain '..', which the checks on mountpoints cannot see through | give the path without it"
      ));
    }
    return Ok(path);
  }
  if path.components().any(|component| {
    !matches!(component, Component::Normal(_) | Component::CurDir)
  }) {
    return Err(anyhow!(
      "Invalid {key}={mount} | a relative mountpoint resolves under the mount root and may not contain '..' | use an absolute path to mount elsewhere"
    ));
  }
  Ok(path)
}

/// The filesystem name as Core reports it, used as the mount's own
/// directory below the mount root. Core validates the name on
/// write, but it decides where this device writes files, so a name
/// from an older Core (or one edited straight in the database) is
/// checked here as well: `../../root/.ssh` would otherwise point a
/// mount (with `rw=true`, a two way one) anywhere on the host. The
/// name is one entry of the mount root, so it follows the rule of
/// any entry a mount writes ([is_plain_file_name]), the length
/// included: Core does not limit it, but a longer entry cannot be
/// created. Only checked where the name places the mount: an
/// absolute `local=` does not use it.
///
/// [is_plain_file_name]: crate::filesystem::is_plain_file_name
fn validate_filesystem_name(name: &str) -> anyhow::Result<&Path> {
  if crate::filesystem::is_plain_file_name(name) {
    return Ok(Path::new(name));
  }
  Err(anyhow!(
    "Invalid filesystem name {name:?} | it is mounted at <default_mount_root>/<name>, which requires a single plain path component (not empty, not '.' or '..', no '/' or NUL, at most {} bytes) | rename the filesystem in Cicada, or give the mount an absolute mount=",
    crate::filesystem::NAME_MAX
  ))
}

/// A configured environment item (an id like `env_01...`, or a
/// path like `app/prod`) as a relative filesystem path, for the
/// default mountpoint of an environment mount. The item is sent to
/// Core verbatim; only when it decides where this device writes
/// files is it checked here, segment by segment: `..` or an empty
/// segment would otherwise place the file outside its directory
/// under the mount root. Unlike a filesystem name, the item may
/// hold several segments (the `/` of an environment path nests its
/// directories), so each segment between the `/`s follows the
/// entry rule of [is_plain_file_name]. Core enforces the same leaf
/// name rule (not empty, not `.` / `..`, no `/` or NUL) on
/// environment names, so a valid path always passes.
///
/// [is_plain_file_name]: crate::filesystem::is_plain_file_name
fn environment_path(item: &str) -> anyhow::Result<PathBuf> {
  let mut path = PathBuf::new();
  for segment in item.split('/') {
    if !crate::filesystem::is_plain_file_name(segment) {
      return Err(anyhow!(
        "Invalid environment {item:?} | it is mounted under <default_mount_root>/{item}, so every segment of the path must be a plain name (not empty, not '.' or '..', no NUL, at most {} bytes) | set an explicit mount= on this spec to place it elsewhere",
        crate::filesystem::NAME_MAX
      ));
    }
    path.push(segment);
  }
  Ok(path)
}

/// The default mountpoint of an environment mount (no `local=`).
/// One environment nests its path as directories: `app/prod` is
/// written to `<root>/app/prod/.env` (or the directory
/// `<root>/app/prod` for `kind=dir`), so a child's file sits in a
/// sub directory next to its parent's `.env`, which no mount owns
/// (an env file mount's mountpoint is the file). Several environments keep
/// the `-` joined name of old (`base,prod` → `<root>/base-prod/.env`),
/// each item's `/` replaced by `-` so the file stays one level
/// below the root; such mounts are better placed by an explicit
/// `local=`. Every item is validated by [environment_path] first.
fn default_mountpoint(
  root: &Path,
  environments: &[String],
  format: EnvironmentFormat,
) -> anyhow::Result<PathBuf> {
  let paths = environments
    .iter()
    .map(|environment| environment_path(environment))
    .collect::<anyhow::Result<Vec<_>>>()?;
  let dir = match paths.as_slice() {
    [path] => root.join(path),
    _ => root.join(
      environments
        .iter()
        .map(|environment| environment.replace('/', "-"))
        .collect::<Vec<_>>()
        .join("-"),
    ),
  };
  Ok(match format {
    EnvironmentFormat::EnvFile => dir.join(".env"),
    EnvironmentFormat::Dir | EnvironmentFormat::Kubernetes => dir,
  })
}

/// Whether the path has a `..` component.
fn has_parent_dir(path: &Path) -> bool {
  path
    .components()
    .any(|component| component == Component::ParentDir)
}

/// The resolved mountpoint may not be the mount root itself, nor
/// one of its parents. A mount owns everything at its mountpoint:
/// a tmpfs filesystem mount prunes what is not in its source, a
/// secret directory holds exactly its secrets. So a mountpoint of
/// `/run/cicada` (or `/run`, or `/`) would put every other mount's
/// files, and whatever else lives there, under one mount's control.
/// Compared component by component, so a mount root holding `..`
/// is refused too (see [validate_relative_mount]).
fn validate_mountpoint(
  mountpoint: &Path,
  root: &Path,
) -> anyhow::Result<()> {
  if has_parent_dir(root) {
    return Err(anyhow!(
      "Invalid default_mount_root {root:?} | it may not contain '..', which the checks on mountpoints cannot see through | give the path without it"
    ));
  }
  if root.starts_with(mountpoint) {
    return Err(anyhow!(
      "Invalid mountpoint {mountpoint:?} | it is the mount root {root:?} itself, or one of its parents, which the mount would take ownership of | mount into a directory below the root instead"
    ));
  }
  Ok(())
}

/// The owner of a mount's files: its `uid=` / `gid=`, each
/// defaulting to periphery's own.
pub fn owner(uid: Option<u32>, gid: Option<u32>) -> (u32, u32) {
  (
    uid.unwrap_or_else(|| unsafe { libc::getuid() }),
    gid.unwrap_or_else(|| unsafe { libc::getgid() }),
  )
}

/// The `uid=` / `gid=` parameters. An omitted gid inherits the uid.
fn parse_uid_gid(
  kv_map: &HashMap<&str, &str>,
) -> (Option<u32>, Option<u32>) {
  let uid = kv_map.get("uid").and_then(|uid| {
    uid
      .parse::<u32>()
      .inspect_err(|e| {
        warn!("Failed to parse uid from {uid} | {e:?}")
      })
      .ok()
  });
  let gid = kv_map
    .get("gid")
    .and_then(|gid| {
      gid
        .parse::<u32>()
        .inspect_err(|e| {
          warn!("Failed to parse gid from {gid} | {e:?}")
        })
        .ok()
    })
    // gid inherits uid if not defined
    .or(uid);
  (uid, gid)
}

/// The `sync=` (or `interval=`) parameter, falling back to
/// `default_sync_interval`.
fn parse_sync_interval(kv_map: &HashMap<&str, &str>) -> Duration {
  kv_map
    .get("sync")
    .or(kv_map.get("interval"))
    .and_then(|interval| {
      parse_duration(interval)
        .inspect_err(|e| {
          warn!(
            "Failed to parse sync interval from {interval}, using default ({}s) | {e:#}",
            default_sync_interval().as_secs()
          )
        })
        .ok()
    })
    .unwrap_or_else(default_sync_interval)
    // A zero interval would hot loop against Core.
    .max(Duration::from_secs(1))
}

/// The `clear=` parameter: clear on shutdown unless `clear=false`.
fn parse_clear_on_shutdown(kv_map: &HashMap<&str, &str>) -> bool {
  parse_bool(kv_map, "clear", true)
}

/// The `env=` (or `envs=` / `environments=`) parameter: the
/// secret environments, in application order.
fn parse_environments(kv_map: &HashMap<&str, &str>) -> Vec<String> {
  kv_map
    .get("env")
    .or(kv_map.get("envs"))
    .or(kv_map.get("environments"))
    .map(|environments| {
      environments
        .split([',', '+'])
        .map(str::trim)
        .filter(|environment| !environment.is_empty())
        .map(String::from)
        .collect()
    })
    .unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountKind {
  Tmpfs,
  Fuse,
  /// The files directly under the mounted path written into a
  /// Kubernetes Secret or ConfigMap, see
  /// [FilesystemMountOptions::kubernetes].
  Kubernetes,
}

impl From<MountKind> for cicada_client::api::ws::MountKind {
  fn from(kind: MountKind) -> Self {
    match kind {
      MountKind::Tmpfs => cicada_client::api::ws::MountKind::Tmpfs,
      MountKind::Fuse => cicada_client::api::ws::MountKind::Fuse,
      // The resolved options tell a ConfigMap from a Secret, see
      // [FilesystemMountOptions::ws_kind].
      MountKind::Kubernetes => {
        cicada_client::api::ws::MountKind::KubernetesSecret
      }
    }
  }
}

impl FromStr for MountKind {
  type Err = anyhow::Error;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    // Case insensitive like every other spec value (transport=,
    // rw=, the environment formats).
    match s.to_ascii_lowercase().as_str() {
      "tmpfs" => Ok(MountKind::Tmpfs),
      "fuse" => Ok(MountKind::Fuse),
      "kubernetes" | "k8s" => Ok(MountKind::Kubernetes),
      other => Err(anyhow!(
        "Unexpected mount kind: {other} | expected tmpfs, fuse or kubernetes"
      )),
    }
  }
}

/// The error of a filesystem mount spec with a filesystem that is
/// not in the list from Core. Core lists a filesystem for a device
/// only if the device has access to it. As a result, Periphery
/// cannot tell if the device has no access, or if the name is
/// incorrect.
///
/// The other parts of such a spec are correct: an error in them
/// comes before this error ([FilesystemMountOptions::parse]).
#[derive(Debug)]
pub struct NotListed {
  /// The name or the id that the spec gives.
  pub filesystem: String,
  /// The options that the spec gives, if the filesystem has the
  /// name that is in the spec. Its mountpoint is the mountpoint of
  /// the mount after Core lists the filesystem. If the spec gives
  /// an id, the default mountpoint is possibly different, because
  /// the name of the filesystem is not known.
  pub options: Box<FilesystemMountOptions>,
}

impl std::fmt::Display for NotListed {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "No filesystem found matching {}", self.filesystem)
  }
}

impl std::error::Error for NotListed {}

/// The filesystem of a mount spec: its id and its name.
struct SpecFilesystem {
  id: FilesystemId,
  name: String,
}

impl FilesystemMountOptions {
  pub fn parse(
    filesystem_spec: &str,
    filesystems: &[FilesystemRecord],
  ) -> anyhow::Result<FilesystemMountOptions> {
    let filesystem_spec = filesystem_spec.trim();

    // A bare `name-or-id` spec is the same as one with no
    // parameters: every default applies, the mountpoint included.
    let (name_or_id, rest) = filesystem_spec
      .split_once('|')
      .map(|(f, s)| (f.trim(), s.trim()))
      .unwrap_or((filesystem_spec, ""));

    // An id wins over a name spelling it, as in Core: a name is any
    // single component, an id's included, and one write grant is
    // enough to rename a filesystem. Matched in one pass (in Core's
    // list order, by name), a filesystem renamed to another's id
    // would take over that one's mounts.
    let listed =
      filesystems.iter().find(|fs| fs.id.0 == name_or_id).or_else(
        || filesystems.iter().find(|fs| fs.name == name_or_id),
      );
    let Some(listed) = listed else {
      // The rest of the spec is parsed as for a filesystem with the
      // name the spec gives: a spec which is wrong whatever Core
      // lists says so now, not once the filesystem is granted.
      let options = Self::parse_options(
        name_or_id,
        rest,
        &SpecFilesystem {
          id: FilesystemId(name_or_id.to_string()),
          name: name_or_id.to_string(),
        },
      )?;
      return Err(
        NotListed {
          filesystem: name_or_id.to_string(),
          options: Box::new(options),
        }
        .into(),
      );
    };
    Self::parse_options(
      name_or_id,
      rest,
      &SpecFilesystem {
        id: listed.id.clone(),
        name: listed.name.clone(),
      },
    )
  }

  /// Reads the options of a filesystem mount spec: `rest` is the
  /// text after the name or the id (`name_or_id`), and `filesystem`
  /// is the filesystem of the spec.
  fn parse_options(
    name_or_id: &str,
    rest: &str,
    filesystem: &SpecFilesystem,
  ) -> anyhow::Result<FilesystemMountOptions> {
    let kv_map = parse_kv_map(rest);

    let path =
      spec_param(&kv_map, &["remote", "path", "folder", "file"])
        .map(|(_, path)| PathBuf::from(path));

    let kind = MountKind::from_str(
      kv_map
        .get("kind")
        .or(kv_map.get("type"))
        .unwrap_or(&"tmpfs"),
    )?;
    if kind == MountKind::Kubernetes {
      return Self::parse_kubernetes(filesystem, path, &kv_map);
    }
    warn_unknown_params(
      &kv_map,
      FILESYSTEM_PARAMS,
      &format!("filesystem {name_or_id}"),
      "tmpfs and fuse mounts take remote=, local=, kind=, rw=, interpolated=, env=, uid=, gid=, allow=, sync=, clear=, transport=",
    );

    // Relative mountpoints resolve under the filesystem's own
    // directory in the mount root. Without a mountpoint, a remote
    // path is placed there under its own name, so eg. `path=a/b.yaml`
    // ends up at `$root/$name/b.yaml`. An absolute mountpoint owes
    // nothing to the name, which is then not checked.
    let root = &periphery_config().default_mount_root;
    let base = || -> anyhow::Result<PathBuf> {
      Ok(root.join(validate_filesystem_name(&filesystem.name)?))
    };
    let mountpoint = match spec_param(&kv_map, &["local", "mount"]) {
      Some((key, mount)) => {
        match validate_relative_mount(key, mount)? {
          mount if mount.is_absolute() => mount.to_path_buf(),
          mount => base()?.join(mount),
        }
      }
      None => match path.as_ref().and_then(|path| path.file_name()) {
        Some(name) => base()?.join(name),
        None => base()?,
      },
    };
    validate_mountpoint(&mountpoint, root)?;

    let rw = parse_bool(&kv_map, "rw", false);

    // The default is the opposite of rw: an editing surface works
    // on the raw templates, a read only mount gets resolved files.
    let interpolated = parse_bool(&kv_map, "interpolated", !rw);

    // Pushing interpolated contents back would overwrite the secret
    // templates in Cicada with the resolved secret values, so the
    // combination is rejected for every mount kind.
    if rw && interpolated {
      return Err(anyhow!(
        "mounts cannot combine rw=true with interpolated=true | local changes are written back to Cicada, which would leak interpolated secrets into the source files"
      ));
    }

    let environments = parse_environments(&kv_map);

    let (uid, gid) = parse_uid_gid(&kv_map);

    let allow = kv_map
      .get("allow")
      .map(|allow| {
        allow
          .split([',', '+'])
          // `1001, 1002` (natural in TOML and CICADA_FILESYSTEMS)
          // is two uids, as for env=.
          .map(str::trim)
          .filter(|uid| !uid.is_empty())
          .filter_map(|uid| {
            // `:rw` / `:ro` (case insensitive), read only by
            // default. Anything else warns and stays read only, so
            // a typo never silently grants (or is assumed to grant)
            // write access.
            let (uid, rw) = uid
              .split_once(':')
              .map(|(uid, mode)| {
                let (uid, mode) = (uid.trim(), mode.trim());
                let rw = if mode.eq_ignore_ascii_case("rw") {
                  true
                } else if mode.eq_ignore_ascii_case("ro") {
                  false
                } else {
                  warn!(
                    "Invalid filesystem config allow list mode {uid}:{mode} (expected rw or ro) | using ro"
                  );
                  false
                };
                (uid, rw)
              })
              .unwrap_or((uid, false));
            Some((
              uid
                .parse()
                .inspect_err(|_| {
                  warn!(
                    "Invalid filesystem config allow list uid: {uid}"
                  )
                })
                .ok()?,
              rw,
            ))
          })
          .collect()
      })
      .unwrap_or_default();

    let sync_interval = parse_sync_interval(&kv_map);
    let clear_on_shutdown = parse_clear_on_shutdown(&kv_map);
    let transport = parse_transport(&kv_map);

    Ok(FilesystemMountOptions {
      name: filesystem.name.clone(),
      filesystem: filesystem.id.clone(),
      remote_path: path,
      local_mountpoint: mountpoint,
      kind,
      kubernetes: None,
      interpolated,
      environments,
      rw,
      uid,
      gid,
      allow,
      sync_interval,
      clear_on_shutdown,
      transport,
    })
  }

  /// A `kind=kubernetes` spec: the files directly under `remote=`
  /// (the whole filesystem's root without it) written into the
  /// Secret `secret=` or the ConfigMap `configmap=` (default: a
  /// Secret named after the filesystem, see
  /// [crate::kubernetes::default_secret_name]) in `namespace=`
  /// (default: `kubernetes_namespace`, else the pod's own), a
  /// Secret of `secret_type=` (default `Opaque`), interpolated with
  /// `env=` unless `interpolated=false`. Nothing is written to the
  /// device and nothing is written back: `local=` and `rw=true` are
  /// refused, and the file parameters (owner, allowed uids, the
  /// shutdown clear) are ignored with a warning.
  fn parse_kubernetes(
    filesystem: &SpecFilesystem,
    path: Option<PathBuf>,
    kv_map: &HashMap<&str, &str>,
  ) -> anyhow::Result<FilesystemMountOptions> {
    use crate::kubernetes::{
      ENVIRONMENTS_ANNOTATION, FILESYSTEM_ANNOTATION, ObjectKind,
      ObjectTarget, PATH_ANNOTATION,
    };
    warn_unknown_params(
      kv_map,
      FILESYSTEM_KUBERNETES_PARAMS,
      &format!("filesystem {}", filesystem.name),
      "kind=kubernetes filesystem mounts take remote=, secret=, configmap=, namespace=, secret_type=, env=, interpolated=, sync=, transport=",
    );
    if let Some((key, _)) = spec_param(kv_map, &["local", "mount"]) {
      return Err(anyhow!(
        "Invalid {key}= with kind=kubernetes | the files are not mounted on the device: name the object with secret= or configmap= (and place it with namespace=)"
      ));
    }
    if parse_bool(kv_map, "rw", false) {
      return Err(anyhow!(
        "Invalid rw=true with kind=kubernetes | nothing is written back from a Secret or ConfigMap"
      ));
    }
    for key in ["uid", "gid", "allow", "clear"] {
      if kv_map.contains_key(key) {
        warn!(
          "Ignoring filesystem spec parameter {key}= | a Kubernetes Secret or ConfigMap has no owner, allowed uids or shutdown clear"
        );
      }
    }
    let object_name = |kind: ObjectKind, name: &str| {
      let name = name.trim();
      if crate::kubernetes::valid_name(name) {
        Ok(name.to_string())
      } else {
        Err(anyhow!(
          "Invalid {}={name} | the name is a lowercase DNS subdomain name (alphanumerics, '-' and '.', at most 253 characters)",
          match kind {
            ObjectKind::Secret => "secret",
            ObjectKind::ConfigMap => "configmap",
          }
        ))
      }
    };
    let (kind, name) =
      match (kv_map.get("secret"), kv_map.get("configmap")) {
        (Some(_), Some(_)) => {
          return Err(anyhow!(
            "Both secret= and configmap= in filesystem spec | a mount writes one object: give it one of them"
          ));
        }
        (Some(name), None) => {
          (ObjectKind::Secret, object_name(ObjectKind::Secret, name)?)
        }
        (None, Some(name)) => (
          ObjectKind::ConfigMap,
          object_name(ObjectKind::ConfigMap, name)?,
        ),
        (None, None) => (
          ObjectKind::Secret,
          crate::kubernetes::default_secret_name(std::slice::from_ref(
            &filesystem.name,
          ))
          .ok_or_else(|| {
            anyhow!(
              "No object name for filesystem {} | the name derived from the filesystem's is not a valid Secret name, set secret= or configmap= on this spec",
              filesystem.name
            )
          })?,
        ),
      };
    let namespace =
      match kv_map.get("namespace").or(kv_map.get("ns")) {
        Some(namespace) => {
          let namespace = namespace.trim();
          if !crate::kubernetes::valid_label(namespace) {
            return Err(anyhow!(
              "Invalid namespace={namespace} | a namespace is a lowercase DNS label (alphanumerics and '-', at most 63 characters)"
            ));
          }
          namespace.to_string()
        }
        None => crate::kubernetes::default_namespace()?.ok_or_else(|| {
          anyhow!(
            "No namespace for the {kind} {name} | set namespace= on this spec, or kubernetes_namespace (CICADA_KUBERNETES_NAMESPACE); a pod knows its own"
          )
        })?,
      };
    let secret_type = match kv_map.get("secret_type") {
      Some(secret_type) if kind == ObjectKind::ConfigMap => {
        warn!(
          "Ignoring filesystem spec parameter secret_type={secret_type} | a ConfigMap has no type"
        );
        String::from("Opaque")
      }
      Some(secret_type) if !secret_type.trim().is_empty() => {
        secret_type.trim().to_string()
      }
      _ => String::from("Opaque"),
    };
    let environments = parse_environments(kv_map);
    let mut annotations =
      vec![(FILESYSTEM_ANNOTATION, filesystem.name.clone())];
    if let Some(path) = &path {
      annotations.push((PATH_ANNOTATION, path.display().to_string()));
    }
    if !environments.is_empty() {
      annotations
        .push((ENVIRONMENTS_ANNOTATION, environments.join(",")));
    }
    Ok(FilesystemMountOptions {
      name: filesystem.name.clone(),
      filesystem: filesystem.id.clone(),
      remote_path: path,
      local_mountpoint: PathBuf::from(format!("{namespace}/{name}")),
      kind: MountKind::Kubernetes,
      kubernetes: Some(ObjectTarget {
        kind,
        namespace,
        name,
        secret_type,
        annotations,
      }),
      interpolated: parse_bool(kv_map, "interpolated", true),
      environments,
      rw: false,
      uid: None,
      gid: None,
      allow: Vec::new(),
      sync_interval: parse_sync_interval(kv_map),
      clear_on_shutdown: false,
      transport: parse_transport(kv_map),
    })
  }

  /// The kind the mount is declared to Core as: a Kubernetes mount
  /// by the object it writes.
  pub fn ws_kind(&self) -> cicada_client::api::ws::MountKind {
    match self.kubernetes.as_ref().map(|target| target.kind) {
      Some(crate::kubernetes::ObjectKind::ConfigMap) => {
        cicada_client::api::ws::MountKind::KubernetesConfigMap
      }
      Some(crate::kubernetes::ObjectKind::Secret) => {
        cicada_client::api::ws::MountKind::KubernetesSecret
      }
      None => self.kind.into(),
    }
  }
}

impl FilesystemMountOptions {
  /// The mount declaration sent to Core over the websocket
  /// (event subscriptions + operator visibility).
  pub fn mount_info(&self) -> cicada_client::api::ws::MountInfo {
    cicada_client::api::ws::MountInfo {
      filesystem: Some(self.filesystem.0.clone()),
      environments: self.environments.clone(),
      kind: self.ws_kind(),
      mountpoint: self.local_mountpoint.display().to_string(),
      rw: self.rw,
    }
  }
}

/// A best-effort mount declaration straight from the raw specs,
/// for the first Hello: the resolved options need a Core
/// connection (filesystem list), which needs a Hello first. The
/// filesystem reference stays the raw configured string (id or
/// name — Core resolves either) and the mountpoint is
/// approximate; [crate::ws::set_mounts] replaces this with the
/// resolved declaration once mounting starts.
pub fn preliminary_mount_infos()
-> Vec<cicada_client::api::ws::MountInfo> {
  use cicada_client::api::ws as ws_api;
  let config = periphery_config();
  let mut mounts = Vec::new();
  for spec in crate::config::filesystem_specs() {
    let (name_or_id, rest) = spec
      .split_once('|')
      .map(|(f, s)| (f.trim(), s.trim()))
      .unwrap_or((spec, ""));
    let kv_map = parse_kv_map(rest);
    let kind = kv_map
      .get("kind")
      .or(kv_map.get("type"))
      .and_then(|kind| MountKind::from_str(kind).ok())
      .unwrap_or(MountKind::Tmpfs);
    let rw = parse_bool(&kv_map, "rw", false);
    let environments = parse_environments(&kv_map);
    mounts.push(ws_api::MountInfo {
      filesystem: Some(name_or_id.to_string()),
      environments,
      kind: if kind == MountKind::Kubernetes
        && kv_map.contains_key("configmap")
      {
        ws_api::MountKind::KubernetesConfigMap
      } else {
        kind.into()
      },
      mountpoint: config
        .default_mount_root
        .join(name_or_id)
        .display()
        .to_string(),
      rw,
    });
  }
  // Parsed once (the specs need no Core), so their warnings are
  // given once too.
  mounts.extend(
    crate::config::environment_mount_options()
      .iter()
      .map(EnvironmentMountOptions::mount_info),
  );
  mounts
}

/// How an environment mount lays its secrets out: on disk, or in a
/// cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentFormat {
  /// One file in `.env` syntax holding every secret.
  EnvFile,
  /// A directory holding one file per secret, named after the
  /// secret and containing its value verbatim: the layout of
  /// docker secrets and Kubernetes secret volumes.
  Dir,
  /// A Kubernetes `Secret` object holding one key per secret,
  /// written through the cluster's API (see
  /// [EnvironmentMountOptions::kubernetes]).
  Kubernetes,
}

impl EnvironmentFormat {
  /// The default file mode, `0400`, for the env file (one file
  /// carrying every secret) and for each secret file alike: read
  /// only for the owner, as a read-only tmpfs mount delivers its
  /// files (see `mask_rw` in [crate::filesystem::tmpfs]). An
  /// environment mount never syncs an edit back, so a write by the
  /// application would only be clobbered by the next sync; without
  /// the write bit it fails at once instead. `mode=` widens it.
  pub const DEFAULT_MODE: u32 = 0o400;

  /// Lowercase label for logs, eg. `environment file`.
  pub fn label(self) -> &'static str {
    match self {
      EnvironmentFormat::EnvFile => "environment file",
      EnvironmentFormat::Dir => "secret directory",
      EnvironmentFormat::Kubernetes => "kubernetes secret",
    }
  }

  /// Sentence case label for logs, eg. `Environment file`.
  pub fn title(self) -> &'static str {
    match self {
      EnvironmentFormat::EnvFile => "Environment file",
      EnvironmentFormat::Dir => "Secret directory",
      EnvironmentFormat::Kubernetes => "Kubernetes Secret",
    }
  }
}

impl From<EnvironmentFormat> for cicada_client::api::ws::MountKind {
  fn from(format: EnvironmentFormat) -> Self {
    match format {
      EnvironmentFormat::EnvFile => {
        cicada_client::api::ws::MountKind::EnvFile
      }
      EnvironmentFormat::Dir => {
        cicada_client::api::ws::MountKind::SecretDir
      }
      EnvironmentFormat::Kubernetes => {
        cicada_client::api::ws::MountKind::KubernetesSecret
      }
    }
  }
}

impl FromStr for EnvironmentFormat {
  type Err = anyhow::Error;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    match s.to_ascii_lowercase().as_str() {
      "env" | "envfile" | "env-file" | "env_file" | "file" => {
        Ok(EnvironmentFormat::EnvFile)
      }
      "dir" | "directory" | "files" | "secrets" => {
        Ok(EnvironmentFormat::Dir)
      }
      "kubernetes" | "k8s" | "kubernetes-secret"
      | "kubernetes_secret" | "k8s-secret" => {
        Ok(EnvironmentFormat::Kubernetes)
      }
      other => Err(anyhow!(
        "Unexpected environment mount kind: {other} | expected env, dir or kubernetes"
      )),
    }
  }
}

/// The `kind=` (or `format=`) parameter of an environment spec.
/// Default: env file.
fn parse_environment_format(
  kv_map: &HashMap<&str, &str>,
) -> anyhow::Result<EnvironmentFormat> {
  kv_map
    .get("kind")
    .or(kv_map.get("format"))
    .map(|kind| kind.parse())
    .unwrap_or(Ok(EnvironmentFormat::EnvFile))
}

/// The `mode=` (or `perm=`) parameter: the octal mode of the
/// written file(s), eg. `0644` or `0o444`. Falls back to
/// [EnvironmentFormat::DEFAULT_MODE] with a warning on a value that
/// does not parse; set-id and sticky bits are rejected the same way.
fn parse_file_mode(kv_map: &HashMap<&str, &str>) -> u32 {
  let Some(mode) = kv_map.get("mode").or(kv_map.get("perm")) else {
    return EnvironmentFormat::DEFAULT_MODE;
  };
  match u32::from_str_radix(mode.trim_start_matches("0o"), 8) {
    Ok(parsed) if parsed <= 0o777 => parsed,
    _ => {
      warn!(
        "Invalid mount spec parameter mode={mode} (expected an octal mode like 0644) | using {:04o}",
        EnvironmentFormat::DEFAULT_MODE
      );
      EnvironmentFormat::DEFAULT_MODE
    }
  }
}

/// An environment mount: the merged secrets of one or more
/// environments, kept written to a file in `.env` syntax or to a
/// directory holding one file per secret (see [EnvironmentFormat]).
/// See the `environments` field of the periphery config.
#[derive(Debug, Clone)]
pub struct EnvironmentMountOptions {
  /// Display name for logs: the environments as configured,
  /// joined with `,`.
  pub name: String,
  /// The environments merged into the mount, each by id or path
  /// (`app/prod`: a child inherits its ancestors, so one path
  /// covers `app` too), passed to Core in order: later
  /// environments win on secret name collisions, and a child over
  /// its ancestors wherever they are listed.
  ///
  /// Without `local=`, one environment is written under its path
  /// (`<root>/app/prod/.env`); several keep the `-` joined name
  /// with `/` replaced (`app/prod,app2/prod` →
  /// `<root>/app-prod-app2-prod/.env`), so a multi-environment
  /// mount of paths should set `local=` explicitly.
  pub environments: Vec<String>,
  /// The layout the secrets are written in.
  pub format: EnvironmentFormat,
  /// The Kubernetes Secret the secrets are written into, for
  /// [EnvironmentFormat::Kubernetes] (and only then).
  pub kubernetes: Option<crate::kubernetes::ObjectTarget>,
  /// The file the merged env file is written to, or the
  /// directory the secret files are written into. For a Kubernetes
  /// Secret, `<namespace>/<name>`: never a path on the device, but
  /// what names the mount in logs, hook selectors, the declaration
  /// to Core and the duplicate check.
  pub local_mountpoint: PathBuf,
  pub uid: Option<u32>,
  pub gid: Option<u32>,
  /// The mode of the written file(s), default `0400`.
  pub file_mode: u32,
  /// How often the file is re-fetched from Core.
  pub sync_interval: Duration,
  /// Whether the file contents are cleared (truncated) on shutdown.
  pub clear_on_shutdown: bool,
  /// Which transport this mount's Core requests ride.
  pub transport: Transport,
}

impl EnvironmentMountOptions {
  pub fn parse(
    environment_spec: &str,
  ) -> anyhow::Result<EnvironmentMountOptions> {
    let environment_spec = environment_spec.trim();
    let (names, rest) = environment_spec
      .split_once('|')
      .map(|(names, rest)| (names.trim(), rest.trim()))
      .unwrap_or((environment_spec, ""));

    let environments = names
      .split([',', '+'])
      .map(str::trim)
      .filter(|environment| !environment.is_empty())
      .map(String::from)
      .collect::<Vec<_>>();
    if environments.is_empty() {
      return Err(anyhow!("No environments in spec"));
    }

    let kv_map = parse_kv_map(rest);
    let format = parse_environment_format(&kv_map)?;
    if format == EnvironmentFormat::Kubernetes {
      return Self::parse_kubernetes(environments, &kv_map);
    }
    warn_unknown_params(
      &kv_map,
      ENVIRONMENT_PARAMS,
      &format!("environment {}", environments.join(",")),
      "env and dir mounts take kind=, local=, uid=, gid=, mode=, sync=, clear=, transport=",
    );

    // Relative mountpoints resolve under the mount root. Without a
    // mountpoint, the file (or directory) is named after the
    // environments.
    let root = &periphery_config().default_mount_root;
    let local_mountpoint =
      match spec_param(&kv_map, &["local", "mount"]) {
        Some((key, mount)) => {
          root.join(validate_relative_mount(key, mount)?)
        }
        None => default_mountpoint(root, &environments, format)?,
      };
    validate_mountpoint(&local_mountpoint, root)?;

    let (uid, gid) = parse_uid_gid(&kv_map);

    Ok(EnvironmentMountOptions {
      name: environments.join(","),
      environments,
      format,
      kubernetes: None,
      local_mountpoint,
      uid,
      gid,
      file_mode: parse_file_mode(&kv_map),
      sync_interval: parse_sync_interval(&kv_map),
      clear_on_shutdown: parse_clear_on_shutdown(&kv_map),
      transport: parse_transport(&kv_map),
    })
  }

  /// A `kind=kubernetes` spec: the Secret `secret=` (default: a
  /// name derived from the environments, see
  /// [crate::kubernetes::default_secret_name]) in `namespace=`
  /// (default: the pod's own, see
  /// [crate::kubernetes::default_namespace]), of `secret_type=`
  /// (default `Opaque`). The names go into API paths, so they are
  /// held to the API's rules here. Nothing is written to the
  /// device: `local=` is refused, and the file parameters (owner,
  /// mode, the shutdown clear) are ignored with a warning.
  fn parse_kubernetes(
    environments: Vec<String>,
    kv_map: &HashMap<&str, &str>,
  ) -> anyhow::Result<EnvironmentMountOptions> {
    warn_unknown_params(
      kv_map,
      ENVIRONMENT_KUBERNETES_PARAMS,
      &format!("environment {}", environments.join(",")),
      "kind=kubernetes environment mounts take secret=, namespace=, secret_type=, sync=, transport=",
    );
    if let Some((key, _)) = spec_param(kv_map, &["local", "mount"]) {
      return Err(anyhow!(
        "Invalid {key}= with kind=kubernetes | a Kubernetes Secret is not mounted on the device: name it with secret= (and place it with namespace=)"
      ));
    }
    for key in ["uid", "gid", "mode", "perm", "clear"] {
      if kv_map.contains_key(key) {
        warn!(
          "Ignoring environment spec parameter {key}= | a Kubernetes Secret has no owner, mode or shutdown clear"
        );
      }
    }
    let name = match kv_map.get("secret").or(kv_map.get("name")) {
      Some(name) => {
        let name = name.trim();
        if !crate::kubernetes::valid_name(name) {
          return Err(anyhow!(
            "Invalid secret={name} | a Secret's name is a lowercase DNS subdomain name (alphanumerics, '-' and '.', at most 253 characters)"
          ));
        }
        name.to_string()
      }
      None => crate::kubernetes::default_secret_name(&environments)
        .ok_or_else(|| {
          anyhow!(
            "No Secret name for environments {} | the name derived from them is not a valid Secret name, set secret= on this spec",
            environments.join(",")
          )
        })?,
    };
    let namespace =
      match kv_map.get("namespace").or(kv_map.get("ns")) {
        Some(namespace) => {
          let namespace = namespace.trim();
          if !crate::kubernetes::valid_label(namespace) {
            return Err(anyhow!(
              "Invalid namespace={namespace} | a namespace is a lowercase DNS label (alphanumerics and '-', at most 63 characters)"
            ));
          }
          namespace.to_string()
        }
        None => crate::kubernetes::default_namespace()?.ok_or_else(|| {
          anyhow!(
            "No namespace for the Secret {name} | set namespace= on this spec, or kubernetes_namespace (CICADA_KUBERNETES_NAMESPACE); a pod knows its own"
          )
        })?,
      };
    let secret_type = kv_map
      .get("secret_type")
      .map(|secret_type| secret_type.trim())
      .filter(|secret_type| !secret_type.is_empty())
      .unwrap_or("Opaque")
      .to_string();
    Ok(EnvironmentMountOptions {
      name: environments.join(","),
      local_mountpoint: PathBuf::from(format!("{namespace}/{name}")),
      kubernetes: Some(crate::kubernetes::ObjectTarget {
        kind: crate::kubernetes::ObjectKind::Secret,
        annotations: vec![(
          crate::kubernetes::ENVIRONMENTS_ANNOTATION,
          environments.join(","),
        )],
        namespace,
        name,
        secret_type,
      }),
      environments,
      format: EnvironmentFormat::Kubernetes,
      uid: None,
      gid: None,
      file_mode: EnvironmentFormat::DEFAULT_MODE,
      sync_interval: parse_sync_interval(kv_map),
      clear_on_shutdown: false,
      transport: parse_transport(kv_map),
    })
  }

  /// The mount declaration sent to Core over the websocket.
  pub fn mount_info(&self) -> cicada_client::api::ws::MountInfo {
    cicada_client::api::ws::MountInfo {
      filesystem: None,
      environments: self.environments.clone(),
      kind: self.format.into(),
      mountpoint: self.local_mountpoint.display().to_string(),
      rw: false,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn filesystems() -> [FilesystemRecord; 1] {
    filesystems_named("app")
  }

  fn filesystems_named(name: &str) -> [FilesystemRecord; 1] {
    [FilesystemRecord {
      checkpoint_retention: None,
      encryption_key_name: None,
      provider_name: None,
      id: FilesystemId("id-1".into()),
      name: name.into(),
      checkpointing: Default::default(),
      interpolation: Default::default(),
      encryption_key: None,
      unrotated_nodes: 0,
      capabilities: Vec::new(),
      provider: None,
      repo: None,
      link: None,
      git_ref: None,
      subpath: String::new(),
      source_environments: Vec::new(),
      synced_commit: None,
      last_sync: None,
      last_error: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    }]
  }

  /// A filesystem can be named after another's id (a single
  /// component, so a valid name), and renaming one takes only
  /// write access to it. A spec addressing a filesystem by id must
  /// still get that one, whichever is listed first (Core lists by
  /// name): an id wins over a name spelling it, as in Core.
  #[test]
  fn an_id_wins_over_a_name_spelling_it() {
    let [a] = filesystems_named("app");
    let [mut b] = filesystems_named("other");
    b.id = FilesystemId("id-2".into());
    b.name = a.id.0.clone();
    let filesystems = [b, a];
    let resolved =
      FilesystemMountOptions::parse("id-1", &filesystems).unwrap();
    assert_eq!(resolved.filesystem.0, "id-1");
    assert_eq!(resolved.name, "app");
    // A name nothing claims as an id still resolves by name.
    let resolved =
      FilesystemMountOptions::parse("app", &filesystems).unwrap();
    assert_eq!(resolved.filesystem.0, "id-1");
  }

  /// A spec with a filesystem that is not in the list from Core
  /// gives the error [NotListed]. The error has the options that
  /// the spec gives for a filesystem of that name. An error in a
  /// different part of the spec comes first: such a spec is
  /// incorrect with each list. An error in the options of a
  /// filesystem that is in the list is not [NotListed].
  #[test]
  fn a_filesystem_not_in_the_list_is_its_own_error() {
    let filesystems = filesystems();
    let root = periphery_config().default_mount_root.clone();
    for (spec, mountpoint) in [
      ("billing", root.join("billing")),
      ("billing|uid=1000", root.join("billing")),
      (
        " billing | remote=conf/app.yaml ",
        root.join("billing/app.yaml"),
      ),
      ("id-9|local=/etc/app", PathBuf::from("/etc/app")),
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      let name = spec.split('|').next().unwrap().trim();
      let not_listed = err
        .downcast_ref::<NotListed>()
        .unwrap_or_else(|| panic!("{spec}: {err:#}"));
      assert_eq!(not_listed.filesystem, name, "{spec}");
      assert_eq!(not_listed.options.name, name, "{spec}");
      assert_eq!(
        not_listed.options.local_mountpoint, mountpoint,
        "{spec}"
      );
      assert_eq!(
        format!("{err:#}"),
        format!("No filesystem found matching {name}")
      );
    }
    // An error that does not come from the list: the spec is
    // incorrect also after Core lists the filesystem.
    for (spec, why) in [
      ("billing|kind=nfs", "Unexpected mount kind"),
      ("billing|rw=true|interpolated=true", "cannot combine"),
      ("billing|local=../up", "local="),
      ("bill/ing", "bill/ing"),
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(
        err.downcast_ref::<NotListed>().is_none(),
        "{spec}: {err:#}"
      );
      assert!(format!("{err:#}").contains(why), "{spec}: {err:#}");
    }
    let err =
      FilesystemMountOptions::parse("app|kind=nfs", &filesystems)
        .unwrap_err();
    assert!(err.downcast_ref::<NotListed>().is_none(), "{err:#}");
  }

  #[test]
  fn resolves_mountpoints_under_root_and_name() {
    let filesystems = filesystems();
    let root = periphery_config().default_mount_root.clone();
    let mountpoint = |spec: &str| {
      FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .local_mountpoint
    };

    assert_eq!(mountpoint("app"), root.join("app"));
    assert_eq!(mountpoint("app|rw=false"), root.join("app"));
    assert_eq!(
      mountpoint("app|mount=sub/dir"),
      root.join("app/sub/dir")
    );
    assert_eq!(
      mountpoint("app|mount=/custom/app"),
      PathBuf::from("/custom/app")
    );
    assert_eq!(
      mountpoint("app|path=conf/config.yaml"),
      root.join("app/config.yaml")
    );
    assert_eq!(
      mountpoint("app|path=conf/config.yaml|mount=netbird.yaml"),
      root.join("app/netbird.yaml")
    );
    // The primary spellings place the mount the same as the aliases
    assert_eq!(
      mountpoint("app|remote=conf/config.yaml|local=netbird.yaml"),
      root.join("app/netbird.yaml")
    );
    assert_eq!(
      mountpoint("app|local=/custom/app"),
      PathBuf::from("/custom/app")
    );
  }

  #[test]
  fn rejects_relative_mountpoints_escaping_the_root() {
    let filesystems = filesystems();
    // A relative mountpoint lives under the filesystem's directory
    // in the mount root: `..` would escape it, putting the mount
    // (and with rw=true, write-back) somewhere nothing else on this
    // device expects, so it is refused at parse time.
    for (spec, param) in [
      ("app|mount=../x", "mount=../x"),
      ("app|mount=sub/../../x", "mount=sub/../../x"),
      ("app|mount=..", "mount=.."),
      ("app|local=../x", "local=../x"),
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err()
        .to_string();
      assert!(err.contains(".."), "spec {spec:?}: {err}");
      // The refusal names the parameter as the spec spelled it
      assert!(
        err.contains(&format!("Invalid {param}")),
        "spec {spec:?}: {err}"
      );
    }
    for spec in ["env1|mount=../x.env", "env1|mount=a/../b.env"] {
      let err = EnvironmentMountOptions::parse(spec).unwrap_err();
      assert!(err.to_string().contains(".."), "spec {spec:?}: {err}");
    }
    // Plain nested names and absolute paths stay fine.
    let root = periphery_config().default_mount_root.clone();
    assert_eq!(
      FilesystemMountOptions::parse(
        "app|mount=./sub/dir",
        &filesystems
      )
      .unwrap()
      .local_mountpoint,
      root.join("app/sub/dir")
    );
    assert_eq!(
      FilesystemMountOptions::parse(
        "app|mount=/custom/app",
        &filesystems
      )
      .unwrap()
      .local_mountpoint,
      PathBuf::from("/custom/app")
    );
    // Absolute, but holding `..`: refused (see
    // rejects_mountpoints_at_or_above_the_mount_root).
    let err = FilesystemMountOptions::parse(
      "app|mount=/custom/../app",
      &filesystems,
    )
    .unwrap_err();
    assert!(err.to_string().contains("'..'"), "{err}");
  }

  /// The name comes from Core and decides the mount's directory
  /// below the mount root: a filesystem renamed to `../../root` (or
  /// straight into the database) must not move the mount there.
  #[test]
  fn rejects_filesystem_names_that_are_not_one_component() {
    let long = "x".repeat(crate::filesystem::NAME_MAX + 1);
    for name in [
      "../evil", "sub/dir", ".", "..", "", "/abs", "/", "app/",
      "app/.", "a\0b", &long,
    ] {
      let filesystems = filesystems_named(name);
      // Addressed by id, so it is the name itself that fails.
      let err = FilesystemMountOptions::parse("id-1", &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("Invalid filesystem name"),
        "name {name:?}: {err}"
      );
      // As does a relative mount=, which resolves below it.
      let err =
        FilesystemMountOptions::parse("id-1|mount=sub", &filesystems)
          .unwrap_err();
      assert!(
        err.to_string().contains("Invalid filesystem name"),
        "name {name:?}: {err}"
      );
      // An absolute mount= does not use the name: what the error
      // advises works.
      assert_eq!(
        FilesystemMountOptions::parse(
          "id-1|mount=/srv/app",
          &filesystems
        )
        .unwrap()
        .local_mountpoint,
        PathBuf::from("/srv/app"),
        "name {name:?}"
      );
    }
    // A plain name is fine, and still mounts under the root.
    let filesystems = filesystems_named("app");
    assert_eq!(
      FilesystemMountOptions::parse("id-1", &filesystems)
        .unwrap()
        .local_mountpoint,
      periphery_config().default_mount_root.join("app")
    );
  }

  /// The mount root is shared by every mount (and, on the host, by
  /// other software): a mountpoint at it or above it would let one
  /// mount prune / rewrite everything there.
  #[test]
  fn rejects_mountpoints_at_or_above_the_mount_root() {
    let filesystems = filesystems();
    let root = periphery_config().default_mount_root.clone();
    let parent = root.parent().unwrap().display().to_string();
    let root = root.display().to_string();
    for spec in [
      format!("app|mount={root}"),
      format!("app|mount={parent}"),
      "app|mount=/".to_string(),
    ] {
      let err = FilesystemMountOptions::parse(&spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("mount root"),
        "spec {spec:?}: {err}"
      );
    }
    // `kind=dir|mount=.` resolved to the mount root itself, which
    // the secret directory sync would then empty.
    for spec in [
      "env1|kind=dir|mount=.".to_string(),
      "env1|kind=dir|mount=./".to_string(),
      format!("env1|kind=dir|mount={root}"),
      format!("env1|mount={parent}"),
    ] {
      let err = EnvironmentMountOptions::parse(&spec).unwrap_err();
      assert!(
        err.to_string().contains("mount root"),
        "spec {spec:?}: {err}"
      );
    }
    // An empty local= is a typo, never "the directory it would
    // resolve under". The refusal names the parameter as spelled.
    for (spec, param) in [
      ("app|mount=", "empty mount="),
      ("app|local=", "empty local="),
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains(param),
        "spec {spec:?}: {err}"
      );
    }
    let err =
      EnvironmentMountOptions::parse("env1|mount=").unwrap_err();
    assert!(err.to_string().contains("empty mount="), "{err}");

    // The checks compare paths component by component: a `..` in
    // an absolute mount= passes them while meaning the root's
    // parent (or the root itself), which a tmpfs mount would then
    // own and prune.
    let name =
      Path::new(&root).file_name().unwrap().to_str().unwrap();
    for spec in [
      format!("app|mount={root}/.."),
      format!("app|mount={root}/../{name}"),
      format!("app|mount={root}/x/../.."),
    ] {
      let err = FilesystemMountOptions::parse(&spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("'..'"),
        "spec {spec:?}: {err}"
      );
    }
    for spec in [
      format!("env1|kind=dir|mount={root}/x/../.."),
      format!("env1|kind=dir|mount={root}/.."),
    ] {
      let err = EnvironmentMountOptions::parse(&spec).unwrap_err();
      assert!(
        err.to_string().contains("'..'"),
        "spec {spec:?}: {err}"
      );
    }
  }

  #[test]
  fn allow_list_modes_are_case_insensitive() {
    let filesystems = filesystems();
    let allow = |spec: &str| {
      FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .allow
    };
    assert_eq!(
      allow("app|allow=1001:rw,1002:RW+1003:ro,1004:Ro,1005"),
      vec![
        (1001, true),
        (1002, true),
        (1003, false),
        (1004, false),
        (1005, false)
      ]
    );
    // A garbage suffix warns and falls back to read only; a bad
    // uid is dropped.
    assert_eq!(
      allow("app|allow=1001:write,abc:rw,1002"),
      vec![(1001, false), (1002, false)]
    );
    // Spaces around entries and modes are not part of them: `1002`
    // was dropped (EACCES on every operation for that user), and
    // `1001 :rw` too.
    assert_eq!(
      allow("app|kind=fuse|allow=1001, 1002:rw"),
      vec![(1001, false), (1002, true)]
    );
    assert_eq!(
      allow("app|kind=fuse|allow= 1001 : RW ,, 1002 + 1003: ro"),
      vec![(1001, true), (1002, false), (1003, false)]
    );
  }

  #[test]
  fn parses_environments_in_order() {
    let filesystems = filesystems();
    let environments = |spec: &str| {
      FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .environments
    };
    assert!(environments("app").is_empty());
    assert_eq!(
      environments("app|env=base, prod"),
      vec!["base".to_string(), "prod".to_string()]
    );
    assert_eq!(
      environments("app|environments=prod,base"),
      vec!["prod".to_string(), "base".to_string()]
    );
  }

  #[test]
  fn rejects_rw_with_interpolated_for_every_kind() {
    let filesystems = filesystems();
    // Write-back would push resolved secrets into the source
    // files, so the combination is rejected regardless of kind.
    for spec in [
      "app|rw=true|interpolated=true",
      "app|kind=fuse|rw=true|interpolated=true",
    ] {
      let err = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap_err();
      assert!(
        err.to_string().contains("interpolated"),
        "spec {spec:?}"
      );
    }
    for spec in [
      "app|rw=true",
      "app|kind=fuse|rw=true",
      "app|interpolated=true",
    ] {
      assert!(
        FilesystemMountOptions::parse(spec, &filesystems).is_ok(),
        "spec {spec:?}"
      );
    }
  }

  #[test]
  fn parses_transports() {
    assert_eq!("ws".parse::<Transport>().unwrap(), Transport::Ws);
    assert_eq!(
      "WebSocket".parse::<Transport>().unwrap(),
      Transport::Ws
    );
    assert_eq!("http".parse::<Transport>().unwrap(), Transport::Http);
    assert!("https".parse::<Transport>().is_err());
    assert!("".parse::<Transport>().is_err());
  }

  #[test]
  fn spec_transports_decide_whether_ws_is_required() {
    let need = |specs: &[&str], default| {
      specs_need_ws(specs.iter().copied(), default)
    };
    // No mounts: the default decides.
    assert!(need(&[], Transport::Ws));
    assert!(!need(&[], Transport::Http));
    // Unmarked specs inherit the default.
    assert!(need(&["app1", "app2|rw=true"], Transport::Ws));
    assert!(!need(&["app1", "app2|rw=true"], Transport::Http));
    // Any explicit ws spec requires the socket.
    assert!(need(
      &["app1|transport=http", "app2|transport=ws"],
      Transport::Http
    ));
    // All-http overrides under a ws default do not.
    assert!(!need(
      &["app1|transport=http", "env1|transport=http|mount=e.env"],
      Transport::Ws
    ));
    // An unparseable override falls back to the default.
    assert!(need(&["app1|transport=carrier-pigeon"], Transport::Ws));
  }

  /// Guards the deliberate duplication between the raw-spec scan
  /// ([specs_need_ws], which runs before mounts can be resolved)
  /// and the real option parsers: both must resolve the same spec
  /// to the same transport.
  #[test]
  fn raw_spec_scan_agrees_with_parsed_options() {
    let filesystems = filesystems();
    for (spec, expected) in [
      ("app|transport=http", Transport::Http),
      ("app|transport=ws", Transport::Ws),
      // Default (test config) is ws.
      ("app|rw=true", Transport::Ws),
      ("app|transport=carrier-pigeon", Transport::Ws),
    ] {
      let parsed = FilesystemMountOptions::parse(spec, &filesystems)
        .unwrap()
        .transport;
      assert_eq!(parsed, expected, "spec {spec:?}");
      assert_eq!(
        specs_need_ws([spec].into_iter(), default_transport()),
        expected == Transport::Ws,
        "raw scan disagrees for {spec:?}"
      );
    }
    assert_eq!(
      EnvironmentMountOptions::parse("env1|transport=http")
        .unwrap()
        .transport,
      Transport::Http
    );
  }

  #[test]
  fn parses_environment_mount_specs() {
    let root = periphery_config().default_mount_root.clone();

    let options = EnvironmentMountOptions::parse("env1").unwrap();
    assert_eq!(options.environments, vec!["env1".to_string()]);
    assert_eq!(options.local_mountpoint, root.join("env1/.env"));
    assert_eq!(options.uid, None);
    assert!(options.clear_on_shutdown);

    let options = EnvironmentMountOptions::parse(
      "env2, env3|mount=app2.env|uid=1000|sync=30|clear=false",
    )
    .unwrap();
    assert_eq!(options.name, "env2,env3");
    assert_eq!(
      options.environments,
      vec!["env2".to_string(), "env3".to_string()]
    );
    assert_eq!(options.local_mountpoint, root.join("app2.env"));
    assert_eq!(options.uid, Some(1000));
    // gid inherits uid
    assert_eq!(options.gid, Some(1000));
    assert_eq!(options.sync_interval, Duration::from_secs(30));
    assert!(!options.clear_on_shutdown);

    let options = EnvironmentMountOptions::parse(
      "base,prod|mount=/custom/app.env",
    )
    .unwrap();
    assert_eq!(
      options.local_mountpoint,
      PathBuf::from("/custom/app.env")
    );
    // Default file name joins the environments.
    let options =
      EnvironmentMountOptions::parse("base,prod").unwrap();
    assert_eq!(options.local_mountpoint, root.join("base-prod/.env"));

    // One environment path nests as directories.
    let options =
      EnvironmentMountOptions::parse("app1/prod").unwrap();
    assert_eq!(options.environments, vec!["app1/prod".to_string()]);
    assert_eq!(options.name, "app1/prod");
    assert_eq!(options.local_mountpoint, root.join("app1/prod/.env"));
    let options =
      EnvironmentMountOptions::parse("app1/prod|kind=dir").unwrap();
    assert_eq!(options.local_mountpoint, root.join("app1/prod"));
    // Several keep the joined name, `/` replaced.
    let options =
      EnvironmentMountOptions::parse("app1/prod,app2/prod").unwrap();
    assert_eq!(
      options.local_mountpoint,
      root.join("app1-prod-app2-prod/.env")
    );
    // An id is a single segment.
    let options =
      EnvironmentMountOptions::parse("env_01abc").unwrap();
    assert_eq!(options.local_mountpoint, root.join("env_01abc/.env"));
    // A relative mount= lands under the root.
    let options =
      EnvironmentMountOptions::parse("base,prod|mount=x.env")
        .unwrap();
    assert_eq!(options.local_mountpoint, root.join("x.env"));

    assert!(EnvironmentMountOptions::parse("").is_err());
    assert!(EnvironmentMountOptions::parse("|mount=x.env").is_err());
  }

  /// An environment item decides the default mountpoint under the
  /// mount root, so a segment that would leave its directory (or
  /// name nothing) is refused at parse time. With an explicit
  /// `local=` the item only reaches Core, which refuses it there.
  #[test]
  fn rejects_environment_items_that_escape_the_root() {
    let long =
      format!("a/{}", "x".repeat(crate::filesystem::NAME_MAX + 1));
    for item in
      ["../x", "a/../b", "a//b", "./a", "a/.", "a\0b", "a/", &long]
    {
      let err = EnvironmentMountOptions::parse(item).unwrap_err();
      assert!(
        err.to_string().contains(&format!("{item:?}")),
        "item {item:?}: {err}"
      );
      // Also when joined with a valid one.
      let spec = format!("ok,{item}");
      let err = EnvironmentMountOptions::parse(&spec).unwrap_err();
      assert!(
        err.to_string().contains(&format!("{item:?}")),
        "spec {spec:?}: {err}"
      );
      let spec = format!("{item}|kind=dir");
      assert!(
        EnvironmentMountOptions::parse(&spec).is_err(),
        "spec {spec:?}"
      );
    }
    let options =
      EnvironmentMountOptions::parse("../x|mount=/tmp/x.env")
        .unwrap();
    assert_eq!(options.environments, vec!["../x".to_string()]);
    assert_eq!(options.local_mountpoint, PathBuf::from("/tmp/x.env"));
  }

  #[test]
  fn parses_secret_directory_specs() {
    let root = periphery_config().default_mount_root.clone();

    let options = EnvironmentMountOptions::parse("env1").unwrap();
    assert_eq!(options.format, EnvironmentFormat::EnvFile);
    assert_eq!(options.file_mode, 0o400);
    assert_eq!(
      options.mount_info().kind,
      cicada_client::api::ws::MountKind::EnvFile
    );

    // Default directory: the joined names, no extension.
    let options =
      EnvironmentMountOptions::parse("base,prod|kind=dir").unwrap();
    assert_eq!(options.format, EnvironmentFormat::Dir);
    assert_eq!(options.local_mountpoint, root.join("base-prod"));
    assert_eq!(options.file_mode, 0o400);
    assert_eq!(
      options.mount_info().kind,
      cicada_client::api::ws::MountKind::SecretDir
    );

    let options = EnvironmentMountOptions::parse(
      "env1|format=Directory|mount=app1|mode=0644|uid=1000",
    )
    .unwrap();
    assert_eq!(options.format, EnvironmentFormat::Dir);
    assert_eq!(options.local_mountpoint, root.join("app1"));
    assert_eq!(options.file_mode, 0o644);
    assert_eq!(options.uid, Some(1000));

    // mode= applies to the env file too, and accepts the 0o form.
    let options =
      EnvironmentMountOptions::parse("env1|mode=0o640").unwrap();
    assert_eq!(options.format, EnvironmentFormat::EnvFile);
    assert_eq!(options.file_mode, 0o640);

    // Invalid modes fall back to the default rather than failing.
    let options =
      EnvironmentMountOptions::parse("env1|kind=dir|mode=rwx")
        .unwrap();
    assert_eq!(options.file_mode, 0o400);
    let options =
      EnvironmentMountOptions::parse("env1|kind=dir|mode=4755")
        .unwrap();
    assert_eq!(options.file_mode, 0o400);

    assert!(
      EnvironmentMountOptions::parse("env1|kind=fuse").is_err()
    );
  }

  /// A `kind=kubernetes` filesystem spec names a Secret (by
  /// default after the filesystem) or a ConfigMap instead of a
  /// path, interpolated unless said otherwise, declared to Core by
  /// the object's kind; `local=` and `rw=true` are refused, the
  /// names held to the API's rules, the file parameters ignored.
  #[test]
  fn parses_kubernetes_filesystem_specs() {
    use crate::kubernetes::{
      ENVIRONMENTS_ANNOTATION, FILESYSTEM_ANNOTATION, ObjectKind,
      PATH_ANNOTATION,
    };
    let filesystems = filesystems_named("app-config");
    let parse =
      |spec: &str| FilesystemMountOptions::parse(spec, &filesystems);
    let options =
      parse("app-config|kind=kubernetes|namespace=apps").unwrap();
    assert_eq!(options.kind, MountKind::Kubernetes);
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.kind, ObjectKind::Secret);
    assert_eq!(target.name, "app-config");
    assert_eq!(target.namespace, "apps");
    assert_eq!(
      target.annotations,
      vec![(FILESYSTEM_ANNOTATION, String::from("app-config"))]
    );
    assert!(options.interpolated);
    assert!(!options.rw);
    assert_eq!(
      options.local_mountpoint,
      PathBuf::from("apps/app-config")
    );
    assert_eq!(
      options.mount_info().kind,
      cicada_client::api::ws::MountKind::KubernetesSecret
    );

    let options = parse(
      "app-config|kind=k8s|configmap=cfg|ns=apps|path=conf/d|env=app/prod|interpolated=false|uid=1000|secret_type=x",
    )
    .unwrap();
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.kind, ObjectKind::ConfigMap);
    assert_eq!(target.name, "cfg");
    assert_eq!(target.secret_type, "Opaque");
    assert_eq!(
      target.annotations,
      vec![
        (FILESYSTEM_ANNOTATION, String::from("app-config")),
        (PATH_ANNOTATION, String::from("conf/d")),
        (ENVIRONMENTS_ANNOTATION, String::from("app/prod")),
      ]
    );
    assert_eq!(options.remote_path, Some(PathBuf::from("conf/d")));
    assert!(!options.interpolated);
    assert_eq!(options.uid, None);
    assert_eq!(
      options.mount_info().kind,
      cicada_client::api::ws::MountKind::KubernetesConfigMap
    );
    // The hooks see the object, selectable by the filesystem's name
    // or by `<namespace>/<name>`.
    let mount_ref = crate::hooks::MountRef::filesystem(&options);
    assert_eq!(
      mount_ref.kind,
      cicada_client::api::ws::MountKind::KubernetesConfigMap
    );
    assert_eq!(mount_ref.name, "app-config");
    assert_eq!(mount_ref.mountpoint, PathBuf::from("apps/cfg"));

    for spec in [
      "app-config|kind=kubernetes|namespace=apps|mount=x",
      "app-config|kind=kubernetes|namespace=apps|rw=true",
      "app-config|kind=kubernetes|namespace=apps|secret=a|configmap=b",
      "app-config|kind=kubernetes|namespace=apps|configmap=Cfg",
      "app-config|kind=kubernetes|namespace=a.b",
    ] {
      assert!(parse(spec).is_err(), "{spec}");
    }
    // A filesystem name derives the object's (`App_Config` →
    // `app-config`); one no valid name derives from needs secret=
    // or configmap=.
    let odd = filesystems_named("App_Config");
    let options = FilesystemMountOptions::parse(
      "App_Config|kind=kubernetes|namespace=apps",
      &odd,
    )
    .unwrap();
    assert_eq!(
      options.kubernetes.as_ref().unwrap().name,
      "app-config"
    );
    let dotted = filesystems_named("app.");
    assert!(
      FilesystemMountOptions::parse(
        "app.|kind=kubernetes|namespace=apps",
        &dotted
      )
      .is_err()
    );
    assert!(
      FilesystemMountOptions::parse(
        "app.|kind=kubernetes|namespace=apps|configmap=app",
        &dotted
      )
      .is_ok()
    );
  }

  /// A `kind=kubernetes` spec names a Secret instead of a path:
  /// derived from the environments unless `secret=` says
  /// otherwise, in the given namespace (no pod to take one from
  /// here), declared to Core as `<namespace>/<name>` of the
  /// Kubernetes kind; `local=` is refused, the names are held to
  /// the API's rules, and the file parameters are ignored.
  #[test]
  fn parses_kubernetes_secret_specs() {
    let options = EnvironmentMountOptions::parse(
      "app/prod|kind=kubernetes|namespace=apps",
    )
    .unwrap();
    assert_eq!(options.format, EnvironmentFormat::Kubernetes);
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.namespace, "apps");
    assert_eq!(target.name, "app-prod");
    assert_eq!(target.secret_type, "Opaque");
    assert_eq!(
      target.annotations,
      vec![(
        crate::kubernetes::ENVIRONMENTS_ANNOTATION,
        String::from("app/prod")
      )]
    );
    assert_eq!(
      options.local_mountpoint,
      PathBuf::from("apps/app-prod")
    );
    assert!(!options.clear_on_shutdown);
    let info = options.mount_info();
    assert_eq!(
      info.kind,
      cicada_client::api::ws::MountKind::KubernetesSecret
    );
    assert_eq!(info.mountpoint, "apps/app-prod");
    assert_eq!(info.environments, vec!["app/prod".to_string()]);

    let options = EnvironmentMountOptions::parse(
      "base,prod|kind=k8s|secret=my-app|ns=team-a|secret_type=kubernetes.io/basic-auth|uid=1000|sync=30",
    )
    .unwrap();
    let target = options.kubernetes.as_ref().unwrap();
    assert_eq!(target.name, "my-app");
    assert_eq!(target.namespace, "team-a");
    assert_eq!(target.secret_type, "kubernetes.io/basic-auth");
    assert_eq!(target.annotations[0].1, "base,prod");
    assert_eq!(options.uid, None);
    assert_eq!(options.sync_interval, Duration::from_secs(30));

    for spec in [
      "app/prod|kind=kubernetes|namespace=apps|mount=app",
      "app/prod|kind=kubernetes|namespace=apps|secret=App",
      "app/prod|kind=kubernetes|namespace=Apps",
      "app/prod|kind=kubernetes|namespace=a.b",
      // A name no valid Secret name derives from, and no secret=.
      "app/|kind=kubernetes|namespace=apps",
    ] {
      assert!(
        EnvironmentMountOptions::parse(spec).is_err(),
        "{spec}"
      );
    }
  }

  #[test]
  fn mount_kinds_are_case_insensitive() {
    let filesystems = filesystems();
    for spec in ["app|kind=FUSE", "app|type=Fuse"] {
      assert!(
        matches!(
          FilesystemMountOptions::parse(spec, &filesystems)
            .unwrap()
            .kind,
          MountKind::Fuse
        ),
        "spec {spec:?}"
      );
    }
    assert!(matches!(
      FilesystemMountOptions::parse("app|kind=TMPFS", &filesystems)
        .unwrap()
        .kind,
      MountKind::Tmpfs
    ));
    assert!(
      FilesystemMountOptions::parse("app|kind=nfs", &filesystems)
        .is_err()
    );
  }

  /// A repeated key keeps last-wins (changing that would break
  /// specs in the wild) but must not be silent.
  #[test]
  fn duplicate_spec_keys_keep_the_last_value() {
    let filesystems = filesystems();
    assert!(
      FilesystemMountOptions::parse(
        "app|rw=false|rw=true",
        &filesystems
      )
      .unwrap()
      .rw
    );
  }

  /// A segment that is no known parameter is shown only when it
  /// reads as a parameter name: anything else may be a credential
  /// that lost its key.
  #[test]
  fn only_parameter_names_are_shown() {
    for key in ["rw", "intepolated", "content_type", "token"] {
      assert!(reads_as_key(key), "{key}");
    }
    for secret in [
      "",
      "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
      "dGhpcyBpcyBhIHRva2VuIQ",
      "ghp_0123456789abcdef",
      "bearer:tok",
      "a_parameter_name_too_long",
    ] {
      assert!(!reads_as_key(secret), "{secret}");
    }
  }

  /// The parameters of `spec` its kind does not take, as its parser
  /// warns about them (see [warn_unknown_params]).
  fn ignored<'a>(spec: &'a str, takes: &[&str]) -> Vec<&'a str> {
    unknown_params(&parse_kv_map(spec), takes)
  }

  /// A tmpfs / FUSE filesystem spec warns about a typo and about a
  /// parameter of another kind of mount, never about its own
  /// (aliases included). Each parses as before.
  #[test]
  fn filesystem_specs_warn_about_parameters_they_do_not_take() {
    let own = "remote=a|path=a|folder=a|file=a|kind=fuse|type=fuse|local=x|mount=x|rw=false|interpolated=true|env=e|envs=e|environments=e|uid=1|gid=1|allow=2|sync=5m|interval=5m|clear=true|transport=ws";
    assert!(ignored(own, FILESYSTEM_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "uuid=1000|alow=1001|mode=0444|intepolated=false|secret=s",
        FILESYSTEM_PARAMS
      ),
      ["alow", "intepolated", "mode", "secret", "uuid"]
    );
    let options = FilesystemMountOptions::parse(
      "app|uuid=1000|mode=0444",
      &filesystems(),
    )
    .unwrap();
    assert_eq!(options.uid, None);
  }

  /// A `kind=kubernetes` filesystem spec takes the object
  /// parameters; the file parameters it ignores with a warning of
  /// their own are not warned about twice.
  #[test]
  fn kubernetes_filesystem_specs_warn_about_parameters_they_do_not_take()
   {
    let own = "remote=a|kind=kubernetes|secret=s|configmap=c|namespace=n|ns=n|secret_type=t|interpolated=false|env=e|sync=5m|transport=http|uid=1|gid=1|allow=2|clear=false|rw=false";
    assert!(ignored(own, FILESYSTEM_KUBERNETES_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "namespce=apps|mode=0444|name=s|format=dir",
        FILESYSTEM_KUBERNETES_PARAMS
      ),
      ["format", "mode", "name", "namespce"]
    );
  }

  /// An environment file / secret directory spec: `allow=` and
  /// `rw=` are a filesystem mount's, `type=` is not its kind's
  /// alias (`format=` is), and `env=` is no parameter of it (the
  /// environments lead the spec).
  #[test]
  fn environment_specs_warn_about_parameters_they_do_not_take() {
    let own = "kind=dir|format=dir|local=x|mount=x|uid=1|gid=1|mode=0440|perm=0440|sync=5m|interval=5m|clear=true|transport=ws";
    assert!(ignored(own, ENVIRONMENT_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "allow=1001|rw=true|type=dir|env=x|mdoe=0444",
        ENVIRONMENT_PARAMS
      ),
      ["allow", "env", "mdoe", "rw", "type"]
    );
    let options =
      EnvironmentMountOptions::parse("app/prod|allow=1001").unwrap();
    assert_eq!(options.format, EnvironmentFormat::EnvFile);
  }

  /// A `kind=kubernetes` environment spec takes the Secret
  /// parameters; `configmap=` is a filesystem mount's.
  #[test]
  fn kubernetes_environment_specs_warn_about_parameters_they_do_not_take()
   {
    let own = "kind=kubernetes|format=k8s|secret=s|name=s|namespace=n|ns=n|secret_type=t|sync=5m|interval=5m|transport=http|uid=1|gid=1|mode=0400|perm=0400|clear=false";
    assert!(ignored(own, ENVIRONMENT_KUBERNETES_PARAMS).is_empty());
    assert_eq!(
      ignored(
        "configmap=c|rw=true|remote=a|secert=s",
        ENVIRONMENT_KUBERNETES_PARAMS
      ),
      ["configmap", "remote", "rw", "secert"]
    );
  }
}
